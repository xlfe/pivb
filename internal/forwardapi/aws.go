package forwardapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/xlfe/pivb/internal/agentsource"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/jsonhttp"
	"github.com/xlfe/pivb/internal/tokenapi"
)

const AWSProtocolVersion = 1

type Delegation struct {
	Cloud          string `json:"cloud"`
	Alias          string `json:"alias"`
	Target         string `json:"target,omitempty"`
	Audience       string `json:"audience,omitempty"`
	TrustAnchorARN string `json:"trust_anchor_arn,omitempty"`
	ProfileARN     string `json:"profile_arn,omitempty"`
	RoleARN        string `json:"role_arn,omitempty"`
	DurationS      int    `json:"duration_s,omitempty"`
}

type AuthorizeRequest struct {
	Version     int          `json:"version"`
	Delegations []Delegation `json:"delegations"`
}

type AuthorizeResponse struct {
	Version    int  `json:"version"`
	Authorized bool `json:"authorized"`
}

type AWSSignRequest struct {
	Version        int                `json:"version"`
	Alias          string             `json:"alias"`
	Binding        awsroles.Binding   `json:"binding"`
	RequestSource  agentsource.Source `json:"request_source"`
	ExpectedCard   CardIdentity       `json:"expected_card"`
	ForwardContext ForwardContext     `json:"forward_context"`
}

type AWSSignResponse struct {
	Version        int                    `json:"version"`
	Signed         awsroles.SignedRequest `json:"signed"`
	ExpectedCard   CardIdentity           `json:"expected_card"`
	ForwardContext ForwardContext         `json:"forward_context"`
}

func (c *Client) Authorize(ctx context.Context, delegations []Delegation) error {
	var out AuthorizeResponse
	err := c.awsPost(ctx, "/v1/aws/authorize", AuthorizeRequest{Version: AWSProtocolVersion, Delegations: delegations}, &out)
	if err == nil && (out.Version != AWSProtocolVersion || !out.Authorized) {
		return &ProtocolError{Err: errors.New("workspace route did not authorise all PIVB delegations")}
	}
	return err
}

func (c *Client) AWSSign(ctx context.Context, in AWSSignRequest) (AWSSignResponse, error) {
	in.Version = AWSProtocolVersion
	var out AWSSignResponse
	err := c.awsPost(ctx, "/v1/aws/create-session/sign", in, &out)
	if err == nil && out.Version != AWSProtocolVersion {
		err = &ProtocolError{Err: errors.New("unsupported PIVB AWS forwarding protocol")}
	}
	return out, err
}

func (c *Client) awsPost(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pivb-forward"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

type AWSBackend interface {
	AWSSign(context.Context, AWSSignRequest) (AWSSignResponse, *tokenapi.APIError)
}

func (a *API) awsSign(w http.ResponseWriter, r *http.Request) {
	backend, ok := a.Backend.(AWSBackend)
	if !ok {
		http.NotFound(w, r)
		return
	}
	var req AWSSignRequest
	if err := jsonhttp.Decode(r, &req, maxRequestBody); err != nil {
		writeAPIError(w, badRequestShape(err))
		return
	}
	if req.Version != AWSProtocolVersion {
		writeAPIError(w, &tokenapi.APIError{Status: http.StatusBadRequest, Code: tokenapi.CodeConfig, Message: "unsupported PIVB AWS forwarding protocol", Remedy: "upgrade PIVB and ZKA together"})
		return
	}
	response, apiErr := backend.AWSSign(r.Context(), req)
	if apiErr != nil {
		writeAPIError(w, apiErr)
		return
	}
	response.Version = AWSProtocolVersion
	w.Header().Set("Cache-Control", "no-store")
	jsonhttp.Write(w, http.StatusOK, response)
}

type AWSPolicy struct {
	Version      int                         `json:"version"`
	Aliases      map[string]awsroles.Binding `json:"aliases"`
	EnrolledKeys []EnrolledKey               `json:"enrolled_keys"`
}

func (a *API) awsPolicy(w http.ResponseWriter, r *http.Request) {
	backend, ok := a.Backend.(interface{ AWSPolicy() AWSPolicy })
	if !ok {
		http.NotFound(w, r)
		return
	}
	policy := backend.AWSPolicy()
	policy.Version = AWSProtocolVersion
	jsonhttp.Write(w, http.StatusOK, policy)
}
