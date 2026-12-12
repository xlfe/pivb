package core

import (
	"strings"
	"testing"

	"github.com/xlfe/pivb/internal/tokenapi"
)

func TestAWSRouteRejectionRedactsPeerFields(t *testing.T) {
	const artefact = "private-artefact-from-peer"
	for _, tc := range []struct{ code, want string }{
		{artefact, tokenapi.CodeUnavailable},
		{tokenapi.CodeLocked, tokenapi.CodeLocked},
		{tokenapi.CodeTouchTimeout, tokenapi.CodeTouchTimeout},
	} {
		got := safeAWSRouteRejection(&tokenapi.APIError{Status: 409, Code: tc.code, Message: artefact, Remedy: artefact})
		if got.Code != tc.want || strings.Contains(got.Error(), artefact) {
			t.Fatalf("unexpected sanitised response: %v", got)
		}
		if tc.code == tokenapi.CodeLocked && !strings.Contains(got.Remedy, "pivb unlock") {
			t.Fatal("locked response lost unlock instructions")
		}
	}
}
