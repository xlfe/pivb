package core

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/config"
)

func TestAWSAndGCPUseOneEnrolledKey(t *testing.T) {
	cfg := testConfig("session")
	const awsAlias = "aws-read"
	cfg.Aliases[awsAlias] = config.Alias{
		Cloud: "aws", DurationS: 1200,
		TrustAnchorARN: "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ProfileARN:     "arn:aws:rolesanywhere:us-east-1:123456789012:profile/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		RoleARN:        "arn:aws:iam::123456789012:role/read",
	}
	c, signer := newTestCore(t, cfg, serialA)
	card := signer.cards[serialA]
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &card.key.PublicKey, card.key)
	if err != nil {
		t.Fatal(err)
	}
	card.cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer.cards[serialA] = card
	c.SetNowForTest(func() time.Time { return now })
	unlockOK(t, c, pinA)

	ctx := context.Background()
	awsReq := AWSRequest{Alias: awsAlias, Attachment: attachment.LocalAllowed(), Binding: cfg.Aliases[awsAlias].AWSBinding()}
	awsDone := make(chan error, 1)
	go func() {
		signed, err := c.AWSCreateSessionSign(ctx, awsReq)
		if err == nil {
			err = awsroles.Verify(awsReq.Binding, signed, now, now)
		}
		awsDone <- err
	}()
	mintOK(t, c, roRequest())
	if err := <-awsDone; err != nil {
		t.Fatal(err)
	}
	labels := strings.Join(signer.snapshotLabels(), "\n")
	if !strings.Contains(labels, "GCP ro") || !strings.Contains(labels, "AWS aws-read") {
		t.Fatalf("unexpected signing prompts: %s", labels)
	}

	c.SetNowForTest(func() time.Time { return now.Add(2 * time.Hour) })
	if _, err := c.AWSCreateSessionSign(ctx, awsReq); err == nil || !strings.Contains(err.Error(), "validity period") {
		t.Fatalf("expected expired-leaf rejection, got %v", err)
	}
	mintOK(t, c, roRequest())
}
