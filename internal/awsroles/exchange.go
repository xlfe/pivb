package awsroles

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/xlfe/pivb/internal/tokenapi"
)

type Credentials struct {
	Version         int
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// The AWS JSON API represents timestamps as epoch seconds. Accept RFC3339
// as well so this boundary does not depend on the response encoder's format.
type awsExpiration struct{ time.Time }

func (t *awsExpiration) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &t.Time)
	}
	var value float64
	if err := json.Unmarshal(b, &value); err != nil || value <= 0 || value > 253402300799 {
		return errors.New("invalid AWS expiration")
	}
	seconds, fraction := math.Modf(value)
	t.Time = time.Unix(int64(seconds), int64(fraction*float64(time.Second))).UTC()
	return nil
}

var exchangeClient = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// ExchangeError reports a failed exchange after a signed request was verified.
type ExchangeError struct{ Err error }

func (e *ExchangeError) Error() string { return e.Err.Error() }
func (e *ExchangeError) Unwrap() error { return e.Err }

func Exchange(ctx context.Context, b Binding, s SignedRequest, started, received time.Time) (Credentials, error) {
	return exchange(ctx, exchangeClient, time.Now, b, s, started, received)
}

func exchange(ctx context.Context, client *http.Client, now func() time.Time, b Binding, s SignedRequest, started, received time.Time) (_ Credentials, resultErr error) {
	r, cert, err := verify(b, s, started, received)
	if err != nil {
		return Credentials{}, err
	}
	defer func() {
		if resultErr != nil {
			resultErr = &ExchangeError{Err: resultErr}
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+r.host+sessionPath, bytes.NewReader(r.body))
	if err != nil {
		return Credentials{}, errors.New("could not construct the Roles Anywhere request")
	}
	// Disable request-body replay, including transport-level retries.
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Amz-Date", s.Date)
	req.Header.Set("X-Amz-X509", r.certificate)
	req.Header.Set("Authorization", r.authorization(cert, s.Signature))
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, errors.New("could not reach the Roles Anywhere endpoint")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return Credentials{}, fmt.Errorf("Roles Anywhere CreateSession returned HTTP %d", resp.StatusCode)
	}
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return Credentials{}, errors.New("could not read the bounded Roles Anywhere response")
	}
	var result struct {
		CredentialSet []struct {
			RoleARN     string `json:"roleArn"`
			Credentials struct {
				AccessKeyID     string        `json:"accessKeyId"`
				SecretAccessKey string        `json:"secretAccessKey"`
				SessionToken    string        `json:"sessionToken"`
				Expiration      awsExpiration `json:"expiration"`
			} `json:"credentials"`
		} `json:"credentialSet"`
	}
	if err := json.Unmarshal(body, &result); err != nil || len(result.CredentialSet) != 1 || result.CredentialSet[0].RoleARN != b.RoleARN {
		return Credentials{}, errors.New("Roles Anywhere returned an invalid credential set")
	}
	aws := result.CredentialSet[0].Credentials
	out := Credentials{
		Version: 1, AccessKeyID: aws.AccessKeyID, SecretAccessKey: aws.SecretAccessKey, SessionToken: aws.SessionToken, Expiration: aws.Expiration.Time,
	}
	if out.AccessKeyID == "" || out.SecretAccessKey == "" || out.SessionToken == "" || out.Expiration.IsZero() {
		return Credentials{}, errors.New("Roles Anywhere returned incomplete credentials")
	}
	at := now().UTC()
	if out.Expiration.Sub(at) < 19*time.Minute {
		awsDate := "unavailable"
		if serverTime, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			awsDate = serverTime.UTC().Format(time.RFC3339)
		}
		return Credentials{}, &tokenapi.APIError{
			Status: http.StatusBadGateway, Code: "PIVB_AWS_DURATION",
			Message: fmt.Sprintf("AWS credentials have under 19 minutes remaining (local receipt %s, AWS Date %s, expiration %s)", at.Format(time.RFC3339), awsDate, out.Expiration.UTC().Format(time.RFC3339)),
			Remedy:  "check host clock synchronisation and the Roles Anywhere profile duration and IAM role session limit",
		}
	}
	return out, nil
}
