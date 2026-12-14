package main

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/xlfe/pivb/internal/config"
	"github.com/xlfe/pivb/internal/core"
	"github.com/xlfe/pivb/internal/tokenapi"
)

// An AWS-only configuration has no [wif] table. GCP discovery must refuse with
// a configuration error rather than describe an empty issuer, and it must do
// so before the card: this backend's signer is nil, so reaching the card would
// report a signer fault instead. AWS discovery still works on the same host.
func TestForwardDiscoveryWithoutWIF(t *testing.T) {
	cfg := &config.Config{
		PIVSlot: "9c", PINCache: "session",
		Keys: map[string]config.Key{"12345678": {JWKKid: strings.Repeat("k", 43)}},
		Aliases: map[string]config.Alias{
			"aws-ro": {
				Cloud: "aws", DurationS: 3600,
				TrustAnchorARN: "arn:aws:rolesanywhere:ap-southeast-2:123456789012:trust-anchor/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				ProfileARN:     "arn:aws:rolesanywhere:ap-southeast-2:123456789012:profile/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
				RoleARN:        "arn:aws:iam::123456789012:role/aws-ro",
			},
		},
	}
	backend := forwardBackend{
		core:   core.New(cfg, nil, "test"),
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	for name, call := range map[string]func() *tokenapi.APIError{
		"describe": func() *tokenapi.APIError { _, apiErr := backend.Describe(context.Background()); return apiErr },
		"policy":   func() *tokenapi.APIError { _, apiErr := backend.Policy(context.Background()); return apiErr },
	} {
		apiErr := call()
		if apiErr == nil || apiErr.Status != 409 || apiErr.Code != tokenapi.CodeConfig ||
			!strings.Contains(apiErr.Message, "[wif]") || !strings.Contains(apiErr.Remedy, "[wif]") {
			t.Errorf("%s without [wif] = %+v, want 409/%s naming [wif]", name, apiErr, tokenapi.CodeConfig)
		}
	}

	policy := backend.AWSPolicy()
	if _, ok := policy.Aliases["aws-ro"]; !ok || len(policy.EnrolledKeys) != 1 {
		t.Fatalf("AWS policy without [wif] = %+v", policy)
	}
}
