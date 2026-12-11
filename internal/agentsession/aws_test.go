package agentsession

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
	"github.com/xlfe/pivb/internal/uds"
)

func TestAWSCacheCoalescesColdCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now()
	gate := make(chan struct{})
	var calls atomic.Int32
	cache := &awsCache{ctx: ctx, now: func() time.Time { return now }, mint: func(context.Context) (sessionapi.AWSCredentials, error) {
		calls.Add(1)
		<-gate
		return sessionapi.AWSCredentials{Version: 1, AccessKeyId: "first", SecretAccessKey: "secret", SessionToken: "token", Expiration: now.Add(time.Hour)}, nil
	}}
	socket := filepath.Join(shortRuntimeDir(t), "session.sock")
	listener, err := uds.Listen(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	api := (&sessionapi.API{AWS: cache.get}).Handler()
	requests := make(chan struct{}, 20)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- struct{}{}
		api.ServeHTTP(w, r)
	})
	relayDone := make(chan error, 1)
	go func() { relayDone <- uds.ServeListenerCancelRequests(ctx, listener, handler) }()
	var group sync.WaitGroup
	for range 20 {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := sessionapi.FetchAWS(ctx, socket)
			if err != nil || result.AccessKeyId != "first" {
				t.Errorf("cache result %q / %v", result.AccessKeyId, err)
			}
		}()
	}
	for range 20 {
		select {
		case <-requests:
		case <-ctx.Done():
			t.Error("credential requests did not reach the relay")
		}
	}
	close(gate)
	group.Wait()
	cancel()
	if err := <-relayDone; err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("mint called %d times", got)
	}
}

func TestAWSCacheFailedRenewalAndCooldown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	timeout := &tokenapi.APIError{Status: 503, Code: tokenapi.CodeTouchTimeout}
	locked := &tokenapi.APIError{Status: 503, Code: tokenapi.CodeLocked}
	mintError := locked
	calls := 0
	cache := &awsCache{ctx: ctx, now: func() time.Time { return now }, mint: func(context.Context) (sessionapi.AWSCredentials, error) {
		calls++
		return sessionapi.AWSCredentials{}, mintError
	}, current: sessionapi.AWSCredentials{AccessKeyId: "cached", Expiration: now.Add(11 * time.Minute)}}
	for range 2 {
		result, err := cache.get(ctx)
		if err != nil || result.AccessKeyId != "cached" {
			t.Fatalf("locked renewal did not fall back: %q / %v", result.AccessKeyId, err)
		}
	}
	if calls != 2 {
		t.Fatal("pre-prompt failure blocked immediate retry")
	}
	mintError = timeout
	for range 2 {
		result, err := cache.get(ctx)
		if err != nil || result.AccessKeyId != "cached" {
			t.Fatalf("touch failure or cooldown did not fall back: %q / %v", result.AccessKeyId, err)
		}
	}
	if calls != 3 {
		t.Fatal("touch timeout did not suppress the next prompt")
	}
	now = now.Add(time.Minute)
	result, err := cache.get(ctx)
	if result.AccessKeyId != "" || !errors.Is(err, timeout) {
		t.Fatalf("served cache at mandatory refresh threshold: %q / %v", result.AccessKeyId, err)
	}
}
