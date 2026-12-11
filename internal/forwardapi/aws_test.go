package forwardapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthorizeRequiresEntireDelegationSet(t *testing.T) {
	delegations := []Delegation{{Cloud: "gcp", Alias: "read"}, {Cloud: "aws", Alias: "deploy"}}
	for _, tc := range []struct {
		name      string
		response  AuthorizeResponse
		wantError bool
	}{
		{"full set", AuthorizeResponse{Version: AWSProtocolVersion, Authorized: true}, false},
		{"partial set", AuthorizeResponse{Version: AWSProtocolVersion}, true},
		{"version mismatch", AuthorizeResponse{Version: AWSProtocolVersion + 1, Authorized: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				var body AuthorizeRequest
				if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
					t.Error(err)
				}
				if req.URL.Path != "/v1/aws/authorize" || body.Version != AWSProtocolVersion || len(body.Delegations) != 2 || body.Delegations[0] != delegations[0] || body.Delegations[1] != delegations[1] {
					t.Errorf("unexpected authorisation request: %s %+v", req.URL.Path, body)
				}
				_ = json.NewEncoder(w).Encode(tc.response)
			})
			client := Client{HTTP: &http.Client{Transport: handlerTransport{handler}}}
			if err := client.Authorize(context.Background(), delegations); (err != nil) != tc.wantError {
				t.Fatalf("Authorize error = %v, want error %t", err, tc.wantError)
			}
		})
	}
}

type handlerTransport struct{ http.Handler }

func (h handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	result := httptest.NewRecorder()
	h.ServeHTTP(result, req)
	return result.Result(), nil
}

func TestAWSSignRefusesVersionSkew(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/aws/create-session/sign" {
			t.Errorf("unexpected signing path %s", r.URL.Path)
		}
		var in AWSSignRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Version != AWSProtocolVersion || in.Alias != "deploy" {
			t.Errorf("invalid signing request: %v, %+v", err, in)
		}
		_ = json.NewEncoder(w).Encode(AWSSignResponse{Version: AWSProtocolVersion + 1})
	})
	client := Client{HTTP: &http.Client{Transport: handlerTransport{handler}}}
	if _, err := client.AWSSign(context.Background(), AWSSignRequest{Alias: "deploy"}); err == nil {
		t.Fatal("accepting an incompatible signing response")
	}
}
