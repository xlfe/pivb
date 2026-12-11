package pivsigner

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestTouchPromptClosesDelayedIDOnce(t *testing.T) {
	created := make(chan []string, 1)
	allowID := make(chan struct{})
	closed := make(chan []string, 2)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	finish := startTouchPrompt([]string{"/bin/notify-send", "pivb"}, "request details", logger,
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 2*time.Second {
				t.Error("notification subprocess has no bounded deadline")
			}
			if name == "/bin/notify-send" {
				created <- args
				<-allowID
				return []byte("42\n"), nil
			}
			closed <- append([]string{name}, args...)
			return nil, nil
		})
	select {
	case args := <-created:
		if want := []string{"--print-id", "--expire-time=0", "pivb", "request details"}; !reflect.DeepEqual(args, want) {
			t.Fatalf("creation args = %q, want %q", args, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("notification did not start")
	}
	finish(true)
	finish(true)
	close(allowID)
	select {
	case args := <-closed:
		want := []string{"busctl", "--user", "--timeout=2s", "call", "org.freedesktop.Notifications",
			"/org/freedesktop/Notifications", "org.freedesktop.Notifications", "CloseNotification", "u", "42"}
		if !reflect.DeepEqual(args, want) {
			t.Fatalf("close args = %q, want %q", args, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("successful request did not close its delayed notification")
	}
}

func TestTouchPromptKeepsFailuresAndRejectsInvalidIDs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		id      string
		err     error
		success bool
	}{
		{"failed request", "42", nil, false},
		{"zero ID", "0", nil, true},
		{"invalid ID", "not an ID", nil, true},
		{"overflow ID", "4294967296", nil, true},
		{"missing notifier", "", errors.New("executable missing"), true},
		{"notifier timeout", "", context.DeadlineExceeded, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var closeCalls atomic.Int32
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			completed := make(chan bool, 1)
			completed <- tc.success
			deliverTouchPrompt([]string{"notify-send", "pivb"}, "details", logger,
				func(_ context.Context, name string, _ ...string) ([]byte, error) {
					if name == "busctl" {
						closeCalls.Add(1)
					}
					return []byte(tc.id), tc.err
				}, completed)
			if got := closeCalls.Load(); got != 0 {
				t.Fatalf("close calls = %d", got)
			}
		})
	}
}

func TestTouchPromptsKeepLateHandlesAfterFailure(t *testing.T) {
	prompts := &touchPrompts{}
	var outcomes []bool
	finish := func(success bool) { outcomes = append(outcomes, success) }
	prompts.add(finish)
	prompts.finish(false)
	// A cancelled worker may still reach the notification call, or eventually
	// complete signing. Neither event can turn a failed request into success.
	prompts.add(finish)
	prompts.finish(true)
	if !reflect.DeepEqual(outcomes, []bool{false, false}) {
		t.Fatalf("prompt outcomes = %v", outcomes)
	}
}

func TestTouchPromptPreservesCustomNotifierSeam(t *testing.T) {
	var message string
	h := &Hardware{
		Notify:     []string{"/nonexistent/custom-notifier"},
		notifyFunc: func(got string) { message = got },
	}
	finish := h.touchPrompt("request details")
	finish(true)
	if message != "request details" {
		t.Fatalf("custom notifier received %q", message)
	}
	// Disabled notifications also return a usable completion callback.
	(&Hardware{}).touchPrompt("disabled")(false)
}

type gatedNotificationSigner struct {
	public  crypto.PublicKey
	started chan struct{}
	release chan struct{}
}

func (s *gatedNotificationSigner) Public() crypto.PublicKey { return s.public }
func (s *gatedNotificationSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	close(s.started)
	<-s.release
	return []byte("signature"), nil
}

func TestSigningPromptOutcome(t *testing.T) {
	cert, key := testCertificate(t)
	for _, tc := range []struct {
		name        string
		errs        []error
		wantSuccess bool
	}{
		{"success", []error{nil}, true},
		{"failure", []error{errors.New("sign failed")}, false},
		{"retry success", []error{sharingErr, nil}, true},
		{"retry failure", []error{sharingErr, errors.New("sign failed")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opens int
			var results []bool
			h := &Hardware{
				Serials:     []uint32{22},
				listReaders: func() ([]string, error) { return []string{"reader"}, nil },
				openReader: func(string) (card, error) {
					err := tc.errs[opens]
					opens++
					return &fakeCard{serial: 22, cert: cert, private: &fakeCryptoSigner{public: &key.PublicKey, err: err}}, nil
				},
				touchPromptFunc: func(string) func(bool) {
					return func(success bool) { results = append(results, success) }
				},
			}
			h.setVerifiedSerial(22)
			_, _, err := h.Sign(context.Background(), "details", "pin", func(uint32, *x509.Certificate) ([]byte, error) { return make([]byte, 32), nil })
			if (err == nil) != tc.wantSuccess {
				t.Fatalf("Sign error = %v", err)
			}
			if len(results) != len(tc.errs) {
				t.Fatalf("prompt outcomes = %v", results)
			}
			for _, success := range results {
				if success != tc.wantSuccess {
					t.Fatalf("prompt outcomes = %v", results)
				}
			}
		})
	}
}

func TestUnsuccessfulSigningKeepsPromptAfterLateSuccess(t *testing.T) {
	t.Run("cancelled", func(t *testing.T) { testLateSigningSuccess(t, false) })
	t.Run("timed out", func(t *testing.T) { testLateSigningSuccess(t, true) })
}

func testLateSigningSuccess(t *testing.T, timeout bool) {
	cert, key := testCertificate(t)
	signer := &gatedNotificationSigner{public: &key.PublicKey, started: make(chan struct{}), release: make(chan struct{})}
	fake := &fakeCard{serial: 22, cert: cert, private: signer}
	var completions atomic.Int32
	var dismissals atomic.Int32
	h := &Hardware{
		Serials:     []uint32{22},
		listReaders: func() ([]string, error) { return []string{"reader"}, nil },
		openReader:  func(string) (card, error) { return fake, nil },
		touchPromptFunc: func(string) func(bool) {
			return func(success bool) {
				completions.Add(1)
				if success {
					dismissals.Add(1)
				}
			}
		},
	}
	h.setVerifiedSerial(22)
	h.minTouchWindow = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	if timeout {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), 500*time.Millisecond)
	}
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := h.Sign(ctx, "missed request", "pin", func(uint32, *x509.Certificate) ([]byte, error) { return make([]byte, 32), nil })
		result <- err
	}()
	select {
	case <-signer.started:
	case <-time.After(5 * time.Second):
		t.Fatal("signing did not start")
	}
	if !timeout {
		cancel()
	}
	select {
	case err := <-result:
		wantErr := context.Canceled
		if timeout {
			wantErr = context.DeadlineExceeded
		}
		if !errors.Is(err, wantErr) {
			t.Fatalf("Sign error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled request did not return")
	}
	close(signer.release)
	deadline := time.Now().Add(5 * time.Second)
	for fake.closeCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if fake.closeCount.Load() == 0 {
		t.Fatal("late worker did not finish")
	}
	if completions.Load() != 1 || dismissals.Load() != 0 {
		t.Fatalf("completions/dismissals = %d/%d", completions.Load(), dismissals.Load())
	}
}

func TestCloudTouchPromptsCompleteIndependently(t *testing.T) {
	gcp := &touchPrompts{}
	aws := &touchPrompts{}
	dismissed := make(chan string, 2)
	register := func(cloud string, prompts *touchPrompts) {
		prompts.add(func(success bool) {
			if success {
				dismissed <- cloud
			}
		})
	}
	register("GCP", gcp)
	register("AWS", aws)

	go gcp.finish(true)
	select {
	case got := <-dismissed:
		if got != "GCP" {
			t.Fatalf("GCP signing dismissed %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("GCP prompt did not dismiss")
	}
	select {
	case got := <-dismissed:
		t.Fatalf("another prompt was dismissed: %s", got)
	default:
	}

	go aws.finish(true)
	select {
	case got := <-dismissed:
		if got != "AWS" {
			t.Fatalf("AWS signing dismissed %q", got)
		}
	case <-time.After(time.Second):
		t.Fatal("AWS prompt did not dismiss")
	}
}
