package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/xlfe/pivb/internal/agentsource"
	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/forwardapi"
	"github.com/xlfe/pivb/internal/pivsigner"
	"github.com/xlfe/pivb/internal/wif"
)

type AWSRequest struct {
	Alias          string
	Binding        awsroles.Binding
	RequestSource  agentsource.Source
	ExpectedCard   forwardapi.CardIdentity
	ForwardContext forwardapi.ForwardContext
	Attachment     attachment.Context
}

func (c *Core) AWSCreateSessionSign(ctx context.Context, req AWSRequest) (awsroles.SignedRequest, error) {
	if err := req.Attachment.Validate(); err != nil {
		return awsroles.SignedRequest{}, err
	}
	alias, ok := c.cfg.Aliases[req.Alias]
	if !ok || alias.Cloud != "aws" {
		return awsroles.SignedRequest{}, &UnknownAliasError{Alias: req.Alias}
	}
	if req.Binding != alias.AWSBinding() {
		return awsroles.SignedRequest{}, &RequestMismatchError{Field: "aws_binding", Got: "caller binding", Want: "configured binding"}
	}
	source, _, err := agentsource.Validate(req.RequestSource, req.Alias)
	if err != nil {
		return awsroles.SignedRequest{}, &RequestSourceError{Err: err}
	}
	req.RequestSource = source
	if req.Attachment.RouteRequired() {
		return c.RouteAWSSign(ctx, req)
	}
	if c.cfg.CardFree() {
		return awsroles.SignedRequest{}, &pivsigner.CardFreeError{Operation: "sign a Roles Anywhere request locally"}
	}

	label := "AWS " + agentsource.SigningLabel(source, req.Alias, alias.RoleARN)
	label += fmt.Sprintf("\nrequests credentials for %s", time.Duration(alias.DurationS)*time.Second)
	fc := req.ForwardContext
	switch {
	case fc.OperationID != "":
		ctx = pivsigner.RequireLease(pivsigner.WithOperation(ctx, pivsigner.OriginForwarded, fc.OperationID))
		label += fmt.Sprintf(" [ZKA origin=%s workspace=%s bundle=%s generation=%d operation=%s]",
			fc.OriginNodeID, fc.WorkspaceID, fc.Bundle, fc.ClaimGeneration, fc.OperationID)
	case source.Kind == agentsource.KindAgentSession:
		ctx = pivsigner.WithOperation(ctx, pivsigner.OriginAgentSession, source.SessionID)
	}

	c.mintMu.Lock()
	defer c.mintMu.Unlock()
	if err := ctx.Err(); err != nil {
		return awsroles.SignedRequest{}, err
	}
	pin, err := c.takePIN()
	if err != nil {
		return awsroles.SignedRequest{}, err
	}
	defer zero(pin)

	keys := c.cfg.KeysBySerial()
	var signed awsroles.SignedRequest
	var kid string
	sig, serial, err := c.signer.Sign(ctx, label, string(pin), func(serial uint32, cert *x509.Certificate) ([]byte, error) {
		liveKid, err := wif.CertificateKeyID(cert)
		if err != nil {
			return nil, err
		}
		key, enrolled := keys[serial]
		if !enrolled || liveKid != key.JWKKid {
			return nil, errors.New("Roles Anywhere signing card does not match enrolment")
		}
		if req.ExpectedCard.Serial != 0 && (serial != req.ExpectedCard.Serial || liveKid != req.ExpectedCard.KeyID ||
			!equalBytes(cert.RawSubjectPublicKeyInfo, req.ExpectedCard.SPKIDER)) {
			return nil, errors.New("Roles Anywhere signing card does not match the workspace claim")
		}
		next, digest, err := awsroles.SigningDigest(req.Binding, serial, cert, c.now().UTC())
		signed, kid = next, liveKid
		return digest, err
	})
	c.recordPINVerification(serial, err)
	if err != nil {
		return awsroles.SignedRequest{}, err
	}
	if len(sig) == 0 || signed.Serial == 0 || serial != signed.Serial {
		return awsroles.SignedRequest{}, errors.New("signer returned without signing for the observed card")
	}
	signed.Signature = sig
	c.mu.Lock()
	route := "local"
	if fc.OperationID != "" {
		route = "zka-workspace-provider"
	}
	c.lastSign = &SignEvent{
		Alias: req.Alias, Target: alias.RoleARN, Serial: serial, KeyID: kid, At: c.now().UTC(), Route: route, ForwardContext: fc,
	}
	c.mu.Unlock()
	return signed, nil
}
