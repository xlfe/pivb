// Package awsroles implements the fixed IAM Roles Anywhere CreateSession request.
package awsroles

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/xlfe/pivb/internal/wif"
)

const (
	DefaultDuration = 3600
	MinDuration     = 1200
	MaxDuration     = 43200

	algorithm     = "AWS4-X509-RSA-SHA256"
	dateLayout    = "20060102T150405Z"
	sessionPath   = "/sessions"
	signedHeaders = "content-type;host;x-amz-date;x-amz-x509"
)

var (
	accountPattern    = regexp.MustCompile(`^[0-9]{12}$`)
	regionPattern     = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)
	resourceIDPattern = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	rolePattern       = regexp.MustCompile(`^role/(?:[!-~]+/)?[A-Za-z0-9_+=,.@-]{1,64}$`)
)

type Binding struct {
	TrustAnchorARN string `json:"trust_anchor_arn"`
	ProfileARN     string `json:"profile_arn"`
	RoleARN        string `json:"role_arn"`
	DurationS      int    `json:"duration_s"`
}

type arn struct {
	partition, service, region, account, resource string
}

func parseARN(value string) (arn, error) {
	p := strings.SplitN(value, ":", 6)
	if len(p) != 6 || p[0] != "arn" || !accountPattern.MatchString(p[4]) {
		return arn{}, errors.New("invalid AWS ARN")
	}
	return arn{p[1], p[2], p[3], p[4], p[5]}, nil
}

func rolesARN(value, resourceType string) (arn, error) {
	a, err := parseARN(value)
	id, ok := strings.CutPrefix(a.resource, resourceType+"/")
	if err != nil || a.service != "rolesanywhere" || !regionPattern.MatchString(a.region) || !ok || !resourceIDPattern.MatchString(id) {
		return arn{}, fmt.Errorf("expected a Roles Anywhere %s ARN with a region and resource ID", resourceType)
	}
	return a, nil
}

func (b Binding) Validate() error {
	_, _, err := b.endpoint()
	return err
}

func (b Binding) endpoint() (string, string, error) {
	a, err := rolesARN(b.TrustAnchorARN, "trust-anchor")
	if err != nil {
		return "", "", err
	}
	p, err := rolesARN(b.ProfileARN, "profile")
	if err != nil {
		return "", "", err
	}
	r, err := parseARN(b.RoleARN)
	if err != nil || r.service != "iam" || r.region != "" || !rolePattern.MatchString(r.resource) {
		return "", "", errors.New("expected an IAM role ARN")
	}
	if a.account != p.account || a.account != r.account || a.partition != p.partition || a.partition != r.partition || a.region != p.region {
		return "", "", errors.New("AWS ARNs must share an account and partition, and the anchor and profile must share a region")
	}
	var suffix string
	switch {
	case a.partition == "aws-us-gov" && strings.HasPrefix(a.region, "us-gov-"):
		suffix = "amazonaws.com"
	case a.partition == "aws-cn" && strings.HasPrefix(a.region, "cn-"):
		suffix = "amazonaws.com.cn"
	case a.partition == "aws" && !strings.HasPrefix(a.region, "us-gov-") && !strings.HasPrefix(a.region, "cn-") && !strings.Contains(a.region, "-iso"):
		suffix = "amazonaws.com"
	default:
		return "", "", errors.New("unsupported AWS region and partition combination")
	}
	if b.DurationS < MinDuration || b.DurationS > MaxDuration {
		return "", "", fmt.Errorf("duration_s must be between %d and %d", MinDuration, MaxDuration)
	}
	return "rolesanywhere." + a.region + "." + suffix, a.region, nil
}

// SignedRequest carries the only variable fields needed to reconstruct the
// fixed request. Treat it as a credential until AWS rejects its timestamp.
type SignedRequest struct {
	Date        string `json:"date"`
	Certificate []byte `json:"certificate"`
	Signature   []byte `json:"signature"`
	Serial      uint32 `json:"serial"`
}

type request struct {
	host        string
	certificate string
	scope       string
	body        []byte
	digest      [sha256.Size]byte
}

func validateLeaf(cert *x509.Certificate, at time.Time) error {
	if cert == nil || len(cert.Raw) == 0 || cert.SerialNumber == nil || cert.SerialNumber.Sign() <= 0 {
		return errors.New("missing or invalid Roles Anywhere leaf certificate")
	}
	if at.Before(cert.NotBefore) || at.After(cert.NotAfter) {
		return errors.New("Roles Anywhere leaf certificate is outside its validity period")
	}
	if !cert.BasicConstraintsValid || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("Roles Anywhere leaf certificate requires CA:FALSE and digitalSignature")
	}
	if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
		return errors.New("Roles Anywhere leaf certificate must carry the slot 9c RSA key")
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		return nil
	default:
		return errors.New("Roles Anywhere leaf certificate requires a SHA-256 or stronger certificate signature")
	}
}

func build(b Binding, cert *x509.Certificate, date time.Time) (request, error) {
	host, region, err := b.endpoint()
	if err != nil {
		return request{}, err
	}
	if err := validateLeaf(cert, date); err != nil {
		return request{}, err
	}
	body, err := json.Marshal(struct {
		DurationS      int    `json:"durationSeconds"`
		ProfileARN     string `json:"profileArn"`
		RoleARN        string `json:"roleArn"`
		TrustAnchorARN string `json:"trustAnchorArn"`
	}{b.DurationS, b.ProfileARN, b.RoleARN, b.TrustAnchorARN})
	if err != nil {
		return request{}, err
	}
	x509Header := base64.StdEncoding.EncodeToString(cert.Raw)
	dateHeader := date.UTC().Format(dateLayout)
	scope := dateHeader[:8] + "/" + region + "/rolesanywhere/aws4_request"
	payloadHash := sha256.Sum256(body)
	canonical := fmt.Sprintf("POST\n%s\n\ncontent-type:application/json\nhost:%s\nx-amz-date:%s\nx-amz-x509:%s\n\n%s\n%x",
		sessionPath, host, dateHeader, x509Header, signedHeaders, payloadHash)
	canonicalHash := sha256.Sum256([]byte(canonical))
	input := fmt.Sprintf("%s\n%s\n%s\n%x", algorithm, dateHeader, scope, canonicalHash)
	return request{host: host, certificate: x509Header, scope: scope, body: body, digest: sha256.Sum256([]byte(input))}, nil
}

// SigningDigest prepares the fixed request for the hardware signer.
func SigningDigest(b Binding, serial uint32, cert *x509.Certificate, now time.Time) (SignedRequest, []byte, error) {
	r, err := build(b, cert, now)
	if err != nil {
		return SignedRequest{}, nil, err
	}
	return SignedRequest{Date: now.UTC().Format(dateLayout), Certificate: cert.Raw, Serial: serial}, r.digest[:], nil
}

func VerifyEnrollment(s SignedRequest, expectedJWKKid string) error {
	cert, err := x509.ParseCertificate(s.Certificate)
	if err != nil {
		return errors.New("invalid signed Roles Anywhere leaf certificate")
	}
	kid, err := wif.CertificateKeyID(cert)
	if err != nil || s.Serial == 0 || expectedJWKKid == "" || kid != expectedJWKKid {
		return errors.New("signed Roles Anywhere key does not match enrolment")
	}
	return nil
}

func Verify(b Binding, s SignedRequest, started, received time.Time) error {
	_, _, err := verify(b, s, started, received)
	return err
}

func verify(b Binding, s SignedRequest, started, received time.Time) (request, *x509.Certificate, error) {
	date, err := time.Parse(dateLayout, s.Date)
	if err != nil || date.Before(started.Truncate(time.Second).Add(-2*wif.ClockSkew)) || date.After(received.Add(wif.ClockSkew)) {
		return request{}, nil, errors.New("signed Roles Anywhere request has an invalid or stale date")
	}
	cert, err := x509.ParseCertificate(s.Certificate)
	if err != nil {
		return request{}, nil, errors.New("invalid signed Roles Anywhere leaf certificate")
	}
	if err := validateLeaf(cert, received); err != nil {
		return request{}, nil, err
	}
	r, err := build(b, cert, date)
	if err != nil {
		return request{}, nil, err
	}
	key := cert.PublicKey.(*rsa.PublicKey)
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, r.digest[:], s.Signature); err != nil {
		return request{}, nil, errors.New("Roles Anywhere signature does not match the configured request")
	}
	return r, cert, nil
}

func (r request) authorization(cert *x509.Certificate, signature []byte) string {
	return fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		algorithm, cert.SerialNumber.String(), r.scope, signedHeaders, hex.EncodeToString(signature))
}
