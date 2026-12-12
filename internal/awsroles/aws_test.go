package awsroles

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

var fixtureBinding = Binding{
	TrustAnchorARN: "arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	ProfileARN:     "arn:aws:rolesanywhere:us-east-1:123456789012:profile/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
	RoleARN:        "arn:aws:iam::123456789012:role/example",
	DurationS:      1200,
}

var fixtureDate = time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)

func fixtureLeaf() x509.Certificate {
	return x509.Certificate{
		SerialNumber: big.NewInt(123456), NotBefore: fixtureDate.Add(-time.Hour), NotAfter: fixtureDate.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.SHA256WithRSA,
	}
}

func TestRequestDigestFixture(t *testing.T) {
	cert := fixtureLeaf()
	cert.Raw = []byte("abc")
	cert.PublicKey = &rsa.PublicKey{}
	_, digest, err := SigningDigest(fixtureBinding, 22, &cert, fixtureDate)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(digest); got != "b98e2300cbf22af5efd37b49d493a998a1888aad13d29699fdc627f9780249fb" {
		t.Fatalf("AWS string-to-sign digest = %s", got)
	}
}

func signedFixture(t *testing.T, date time.Time) SignedRequest {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := fixtureLeaf()
	der, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signed, digest, err := SigningDigest(fixtureBinding, 22, cert, date)
	if err != nil {
		t.Fatal(err)
	}
	signed.Signature, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerifyDatesAndBinding(t *testing.T) {
	signed := signedFixture(t, fixtureDate)
	for _, tt := range []struct {
		started, received time.Time
		valid             bool
	}{
		{fixtureDate.Add(time.Minute), fixtureDate.Add(80 * time.Second), true},
		{fixtureDate.Add(61 * time.Second), fixtureDate.Add(81 * time.Second), false},
		{fixtureDate.Add(-50 * time.Second), fixtureDate.Add(-30 * time.Second), true},
		{fixtureDate.Add(-51 * time.Second), fixtureDate.Add(-31 * time.Second), false},
	} {
		err := Verify(fixtureBinding, signed, tt.started, tt.received)
		if (err == nil) != tt.valid {
			t.Fatalf("Verify with started %s, received %s: %v", tt.started, tt.received, err)
		}
	}
	changed := fixtureBinding
	changed.DurationS++
	if err := Verify(changed, signed, fixtureDate, fixtureDate); err == nil {
		t.Fatal("signature validated against a different duration")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExchangeValidatesAndRedactsResponse(t *testing.T) {
	signed := signedFixture(t, fixtureDate)
	for _, tt := range []struct {
		name     string
		status   int
		duration time.Duration
		want     string
	}{
		{"valid", 201, 1200 * time.Second, ""},
		{"short", 201, 17 * time.Minute, "AWS Date 2025"},
		{"rejected", 403, 1200 * time.Second, "HTTP 403"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.URL.String() != "https://rolesanywhere.us-east-1.amazonaws.com/sessions" || r.GetBody != nil {
					t.Fatalf("unexpected AWS request shape")
				}
				if !strings.Contains(r.Header.Get("Authorization"), "Credential=123456/20250101/us-east-1/rolesanywhere/aws4_request") {
					t.Fatal("AWS credential scope mismatch")
				}
				b := fmt.Sprintf(`{"credentialSet":[{"roleArn":%q,"credentials":{"accessKeyId":"access","secretAccessKey":"redact-this","sessionToken":"token","expiration":%d}}]}`, fixtureBinding.RoleARN, fixtureDate.Add(tt.duration).Unix())
				return &http.Response{StatusCode: tt.status, Header: http.Header{"Date": {fixtureDate.Format(http.TimeFormat)}}, Body: io.NopCloser(strings.NewReader(b))}, nil
			})}
			got, err := exchange(context.Background(), client, func() time.Time { return fixtureDate }, fixtureBinding, signed, fixtureDate, fixtureDate)
			if tt.want == "" {
				if err != nil || got.Version != 1 || got.SessionToken != "token" {
					t.Fatalf("unexpected credentials or error: %v", err)
				}
			} else {
				var postTouch *ExchangeError
				if !errors.As(err, &postTouch) || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "redact-this") {
					t.Fatalf("unexpected rejection: %v", err)
				}
			}
		})
	}
}

// The expected full header comes from the independent Python/OpenSSL request
// dump in testdata/generate-authorization.py, following the AWS signing docs.
func TestAuthorizationHeaderFixture(t *testing.T) {
	certificate, err := os.ReadFile("testdata/authorization-leaf.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certificate)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := os.ReadFile("../wif/testdata/key-a.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ = pem.Decode(privateKey)
	parsedKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2027, time.December, 1, 12, 0, 0, 0, time.UTC)
	request, err := build(fixtureBinding, cert, at)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := rsa.SignPKCS1v15(rand.Reader, parsedKey, crypto.SHA256, request.digest[:])
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/authorization.txt")
	if err != nil {
		t.Fatal(err)
	}
	if got := request.authorization(cert, signature); got != string(want) {
		t.Fatalf("Authorization header = %q, want %q", got, want)
	}
}
