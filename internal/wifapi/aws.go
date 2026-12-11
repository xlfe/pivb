package wifapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/xlfe/pivb/internal/agentsource"
	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/core"
	"github.com/xlfe/pivb/internal/jsonhttp"
	"github.com/xlfe/pivb/internal/uds"
)

const awsSignPath = "/v1/aws/create-session/sign"

type AWSSignRequest struct {
	Alias         string              `json:"alias"`
	Binding       awsroles.Binding    `json:"binding"`
	RequestSource *agentsource.Source `json:"request_source,omitempty"`
	RouteSocket   string              `json:"route_socket,omitempty"`
	RouteRequired bool                `json:"route_required,omitempty"`
}

type awsSigner interface {
	AWSCreateSessionSign(context.Context, core.AWSRequest) (awsroles.SignedRequest, error)
}

func (a *API) awsSign(w http.ResponseWriter, r *http.Request) {
	var req AWSSignRequest
	if err := jsonhttp.Decode(r, &req, maxRequestBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Roles Anywhere signing request", CodeConfig, "send the fixed AWS signing request shape")
		return
	}
	attached := attachment.LocalAllowed()
	if req.RouteRequired {
		attached = attachment.RouteRequired(attachment.ProtocolEnvironment, req.RouteSocket)
	} else if req.RouteSocket != "" {
		writeError(w, http.StatusBadRequest, "route_socket requires route_required", CodeRouteRequired, "use the complete managed attachment protocol")
		return
	}
	signer, ok := a.Core.(awsSigner)
	if !ok {
		writeError(w, http.StatusNotImplemented, "AWS signing is unavailable", CodeUnavailable, "")
		return
	}
	var source agentsource.Source
	if req.RequestSource != nil {
		source = *req.RequestSource
	}
	signed, err := signer.AWSCreateSessionSign(r.Context(), core.AWSRequest{
		Alias: req.Alias, Binding: req.Binding, RequestSource: source, Attachment: attached,
	})
	if err != nil {
		a.writeCoreError(w, r, req.Alias, source, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	jsonhttp.Write(w, http.StatusOK, signed)
}

func (c *Client) AWSCreateSessionSign(ctx context.Context, req AWSSignRequest) (awsroles.SignedRequest, error) {
	var out awsroles.SignedRequest
	body, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://pivb"+awsSignPath, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	request.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(request)
	if err != nil {
		return out, errors.New("could not reach the PIVB AWS signing socket")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, uds.MaxResponseBody+1))
	if err != nil || len(raw) > uds.MaxResponseBody {
		return out, errors.New("could not read the bounded PIVB AWS signing response")
	}
	if resp.StatusCode != http.StatusOK {
		var er errorResponse
		if json.Unmarshal(raw, &er) != nil || er.Code == "" {
			return out, &APIError{Status: resp.StatusCode, Code: CodeInternal, Message: "invalid PIVB AWS signing error"}
		}
		return out, &APIError{Status: resp.StatusCode, Code: er.Code, Message: er.Error, Remedy: er.Remedy}
	}
	if json.Unmarshal(raw, &out) != nil || out.Serial == 0 || out.Date == "" || len(out.Certificate) == 0 || len(out.Signature) == 0 {
		return awsroles.SignedRequest{}, errors.New("invalid PIVB AWS signing response")
	}
	return out, nil
}
