package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
)

func TestCredentialProcessChild(t *testing.T) {
	socket := os.Getenv("PIVB_TEST_HELPER_SOCKET")
	if socket == "" {
		return
	}
	os.Args = []string{os.Args[0], "--socket", socket}
	main()
}

func TestCredentialProcess(t *testing.T) {
	for _, locked := range []bool{false, true} {
		name := "success"
		if locked {
			name = "locked"
		}
		t.Run(name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "session.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			api := &sessionapi.API{AWS: func(context.Context) (sessionapi.AWSCredentials, error) {
				if locked {
					return sessionapi.AWSCredentials{}, &tokenapi.APIError{
						Status: http.StatusConflict, Code: tokenapi.CodeLocked, Message: "PIN cache is locked", Remedy: "run pivb unlock",
					}
				}
				return sessionapi.AWSCredentials{Version: 1, AccessKeyId: "example", SecretAccessKey: "fixture-secret",
					SessionToken: "fixture-token", Expiration: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}, nil
			}}
			server := &http.Server{Handler: api.Handler()}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })
			var stdout, stderr bytes.Buffer
			cmd := exec.Command(os.Args[0], "-test.run=^TestCredentialProcessChild$")
			cmd.Env = append(os.Environ(), "PIVB_TEST_HELPER_SOCKET="+socket)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err = cmd.Run()
			if locked {
				if _, ok := err.(*exec.ExitError); !ok || stdout.Len() != 0 || !strings.Contains(stderr.String(), "PIVB_LOCKED: PIN cache is locked (remedy: run pivb unlock)") {
					t.Fatalf("exit %v, stdout %q, stderr %q", err, &stdout, &stderr)
				}
				return
			}
			const want = `{"Version":1,"AccessKeyId":"example","SecretAccessKey":"fixture-secret","SessionToken":"fixture-token","Expiration":"2030-01-02T03:04:05Z"}` + "\n"
			if err != nil || stdout.String() != want || stderr.Len() != 0 {
				t.Fatalf("exit %v, stdout %q, stderr %q", err, &stdout, &stderr)
			}
		})
	}
}
