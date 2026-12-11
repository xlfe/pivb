package main

import (
	"context"
	"net/http"

	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/core"
	"github.com/xlfe/pivb/internal/forwardapi"
	"github.com/xlfe/pivb/internal/tokenapi"
)

func (b forwardBackend) AWSPolicy() forwardapi.AWSPolicy {
	if provider, ok := b.core.(interface{ AWSForwardPolicy() forwardapi.AWSPolicy }); ok {
		return provider.AWSForwardPolicy()
	}
	return forwardapi.AWSPolicy{}
}

func (b forwardBackend) AWSSign(ctx context.Context, req forwardapi.AWSSignRequest) (forwardapi.AWSSignResponse, *tokenapi.APIError) {
	card := req.ExpectedCard
	fc := req.ForwardContext
	if card.Serial == 0 || card.KeyID == "" || len(card.SPKIDER) == 0 || !validForwardContext(fc) || fc.WindowSeconds != 0 {
		return forwardapi.AWSSignResponse{}, &tokenapi.APIError{Status: http.StatusBadRequest, Code: tokenapi.CodeConfig, Message: "AWS request requires an authenticated ZKA claim and expected card without a reuse window"}
	}
	signer, ok := b.core.(interface {
		AWSCreateSessionSign(context.Context, core.AWSRequest) (awsroles.SignedRequest, error)
	})
	if !ok {
		return forwardapi.AWSSignResponse{}, &tokenapi.APIError{Status: http.StatusNotImplemented, Code: tokenapi.CodeConfig, Message: "AWS signing is unavailable"}
	}
	signed, err := signer.AWSCreateSessionSign(ctx, core.AWSRequest{
		Alias: req.Alias, Binding: req.Binding, RequestSource: req.RequestSource,
		ExpectedCard: card, ForwardContext: fc, Attachment: attachment.LocalAllowed(),
	})
	if err != nil {
		return forwardapi.AWSSignResponse{}, mapForwardError(err)
	}
	return forwardapi.AWSSignResponse{Signed: signed, ExpectedCard: card, ForwardContext: fc}, nil
}
