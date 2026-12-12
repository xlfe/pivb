package sessionapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/xlfe/pivb/internal/jsonhttp"
	"github.com/xlfe/pivb/internal/tokenapi"
	"github.com/xlfe/pivb/internal/uds"
)

const awsPath = "/v1/aws/credentials"

type AWSCredentials struct {
	Version         int
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

func (a *API) awsCredentials(w http.ResponseWriter, r *http.Request) {
	if a.AWS == nil {
		writeError(w, http.StatusForbidden, "AWS is not delegated", tokenapi.CodeEnv, "")
		return
	}
	if r.ContentLength != 0 || r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "AWS credential requests take no parameters", tokenapi.CodeEnv, "")
		return
	}
	result, err := a.AWS(r.Context())
	if err != nil {
		var apiErr *tokenapi.APIError
		if errors.As(err, &apiErr) {
			writeError(w, apiErr.Status, apiErr.Message, apiErr.Code, apiErr.Remedy)
			return
		}
		writeError(w, http.StatusServiceUnavailable, "AWS credentials are unavailable", tokenapi.CodeUnavailable, "")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonhttp.Write(w, http.StatusOK, result)
}

func FetchAWS(ctx context.Context, socket string) (AWSCredentials, error) {
	var out AWSCredentials
	client := uds.NewHTTPClient(socket, 55*time.Second)
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pivb-agent"+awsPath, nil)
	if err != nil {
		return out, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	dec := json.NewDecoder(io.LimitReader(resp.Body, uds.MaxResponseBody))
	if resp.StatusCode != http.StatusOK {
		var failure tokenapi.ErrorResponse
		if err := dec.Decode(&failure); err != nil || failure.Code == "" {
			return out, errors.New("invalid AWS credential error")
		}
		return out, &tokenapi.APIError{Status: resp.StatusCode, Code: failure.Code, Message: failure.Error, Remedy: failure.Remedy}
	}
	if err := dec.Decode(&out); err != nil {
		return AWSCredentials{}, errors.New("invalid AWS credential response")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF || out.Version != 1 || out.AccessKeyId == "" || out.SecretAccessKey == "" || out.SessionToken == "" || out.Expiration.IsZero() {
		return AWSCredentials{}, errors.New("incomplete AWS credential response")
	}
	return out, nil
}
