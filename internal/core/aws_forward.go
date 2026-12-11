package core

import (
	"bytes"
	"context"
	"crypto/x509"

	"github.com/xlfe/pivb/internal/agentsource"
	"github.com/xlfe/pivb/internal/attachment"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/forwardapi"
	"github.com/xlfe/pivb/internal/wif"
)

func (c *Core) AWSForwardPolicy() forwardapi.AWSPolicy {
	policy := forwardapi.AWSPolicy{Aliases: make(map[string]awsroles.Binding)}
	for name, alias := range c.cfg.Aliases {
		if alias.Cloud == "aws" {
			policy.Aliases[name] = alias.AWSBinding()
		}
	}
	keys := c.cfg.KeysBySerial()
	for _, serial := range c.cfg.YubiKeySerials() {
		policy.EnrolledKeys = append(policy.EnrolledKeys, forwardapi.EnrolledKey{Serial: serial, KeyID: keys[serial].JWKKid})
	}
	return policy
}

func (c *Core) RouteAWSSign(ctx context.Context, req AWSRequest) (awsroles.SignedRequest, error) {
	if err := req.Attachment.Validate(); err != nil {
		return awsroles.SignedRequest{}, err
	}
	if !req.Attachment.RouteRequired() {
		return awsroles.SignedRequest{}, &attachment.PolicyError{Message: "routed AWS signing requires a workspace route"}
	}
	alias, ok := c.cfg.Aliases[req.Alias]
	if !ok || alias.Cloud != "aws" {
		return awsroles.SignedRequest{}, &UnknownAliasError{Alias: req.Alias}
	}
	source, _, err := agentsource.Validate(req.RequestSource, req.Alias)
	if err != nil {
		return awsroles.SignedRequest{}, &RequestSourceError{Err: err}
	}
	binding := alias.AWSBinding()
	started := c.now().UTC()
	client := forwardapi.NewClient(req.Attachment.RouteSocket)
	defer client.HTTP.CloseIdleConnections()
	out, err := client.AWSSign(ctx, forwardapi.AWSSignRequest{
		Alias: req.Alias, Binding: binding, RequestSource: source,
	})
	if err != nil {
		return awsroles.SignedRequest{}, mapRouteError(err)
	}
	card := out.ExpectedCard
	fc := out.ForwardContext
	if fc.WorkspaceID == "" || fc.OriginNodeID == "" || fc.ProviderNodeID == "" || fc.OperationID == "" || fc.Bundle == "" || fc.ClaimGeneration == 0 {
		return awsroles.SignedRequest{}, routeSecurityError("AWS response lacks the authenticated workspace claim")
	}
	cert, err := x509.ParseCertificate(out.Signed.Certificate)
	if err != nil || out.Signed.Serial != card.Serial || !bytes.Equal(cert.RawSubjectPublicKeyInfo, card.SPKIDER) {
		return awsroles.SignedRequest{}, routeSecurityError("AWS signing card does not match the workspace claim")
	}
	enrolled, ok := c.cfg.KeysBySerial()[card.Serial]
	kid, err := wif.CertificateKeyID(cert)
	if err != nil || !ok || kid != enrolled.JWKKid || kid != card.KeyID {
		return awsroles.SignedRequest{}, routeSecurityError("AWS signing card is not enrolled on the origin")
	}
	if err := awsroles.Verify(binding, out.Signed, started, c.now().UTC()); err != nil {
		return awsroles.SignedRequest{}, routeSecurityError("verify forwarded AWS request: " + err.Error())
	}
	return out.Signed, nil
}
