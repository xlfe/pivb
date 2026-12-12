package agentsession

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/xlfe/pivb/internal/agentsource"
	"github.com/xlfe/pivb/internal/awsroles"
	"github.com/xlfe/pivb/internal/forwardapi"
	"github.com/xlfe/pivb/internal/sessionapi"
	"github.com/xlfe/pivb/internal/tokenapi"
	"github.com/xlfe/pivb/internal/wif"
	"github.com/xlfe/pivb/internal/wifapi"
)

type Delegation struct {
	Alias          string `json:"alias"`
	SourceLabel    string `json:"source_label"`
	Target         string `json:"target,omitempty"`
	Audience       string `json:"external_account_audience,omitempty"`
	LifetimeS      int    `json:"token_lifetime_seconds,omitempty"`
	TrustAnchorARN string `json:"trust_anchor_arn,omitempty"`
	ProfileARN     string `json:"profile_arn,omitempty"`
	RoleARN        string `json:"role_arn,omitempty"`
	DurationS      int    `json:"duration_s,omitempty"`
}

func resolveDelegations(opts Options) (map[string]Delegation, []forwardapi.Delegation, error) {
	input := opts.Delegations
	if len(input) == 0 {
		input = []Delegation{{Alias: opts.Alias, SourceLabel: opts.SourceLabel}}
	} else if opts.Alias != "" || opts.SourceLabel != "" {
		return nil, nil, errors.New("cannot combine --delegate with --alias or --source-label")
	}
	resolved := make(map[string]Delegation, len(input))
	routes := make([]forwardapi.Delegation, 0, len(input))
	for _, req := range input {
		alias, ok := opts.Config.Aliases[req.Alias]
		if !ok {
			return nil, nil, fmt.Errorf("alias %q is not configured", req.Alias)
		}
		cloud := alias.Cloud
		if cloud == "" {
			cloud = "gcp"
		}
		if _, ok := resolved[cloud]; ok {
			return nil, nil, fmt.Errorf("more than one delegation for cloud %q", cloud)
		}
		if _, _, err := agentsource.Validate(agentsource.Agent(req.SourceLabel, strings.Repeat("0", agentsource.SessionIDLength)), req.Alias); err != nil {
			return nil, nil, fmt.Errorf("invalid --source-label: %w", err)
		}
		d := Delegation{Alias: req.Alias, SourceLabel: req.SourceLabel}
		switch cloud {
		case "gcp":
			d.Target, d.Audience, d.LifetimeS = alias.Target, opts.Config.Provider().ExternalAccountAudience(), alias.LifetimeS
		case "aws":
			d.TrustAnchorARN, d.ProfileARN, d.RoleARN, d.DurationS = alias.TrustAnchorARN, alias.ProfileARN, alias.RoleARN, alias.DurationS
		default:
			return nil, nil, fmt.Errorf("unsupported delegation cloud %q", cloud)
		}
		resolved[cloud] = d
		routes = append(routes, forwardapi.Delegation{
			Cloud: cloud, Alias: d.Alias, Target: d.Target, Audience: d.Audience,
			TrustAnchorARN: d.TrustAnchorARN, ProfileARN: d.ProfileARN, RoleARN: d.RoleARN, DurationS: d.DurationS,
		})
	}
	return resolved, routes, nil
}

func credentials(opts Options, delegations map[string]Delegation, dir string) error {
	socket := wif.AgentSessionSocketPath
	if opts.Host {
		socket = filepath.Join(dir, "session.sock")
	}
	if d, ok := delegations["gcp"]; ok {
		helper, err := helperPath("pivb-agent-subject-token", opts.Host)
		if err != nil {
			return err
		}
		data, err := wif.AgentCredentialFile(wif.AgentCredentialFileSpec{
			Provider: opts.Config.Provider(), Target: d.Target, LifetimeSeconds: d.LifetimeS,
			HelperPath: helper, SocketPath: socket,
		})
		if err != nil {
			return err
		}
		if err := writePrivate(filepath.Join(dir, "credential.json"), data); err != nil {
			return fmt.Errorf("write GCP credential config: %w", err)
		}
	}
	if _, ok := delegations["aws"]; ok {
		helper, err := helperPath("pivb-agent-aws-credentials", opts.Host)
		if err != nil {
			return err
		}
		for _, p := range []string{socket, helper} {
			if err := wif.ValidateExecutablePath(p); err != nil {
				return err
			}
			if strings.ContainsAny(p, "\"'\\") {
				return errors.New("AWS credential command paths cannot contain quotes or backslashes")
			}
		}
		data := []byte("[profile pivb]\ncredential_process = " + helper + " --socket " + socket + "\n")
		if err := writePrivate(filepath.Join(dir, "aws-config"), data); err != nil {
			return fmt.Errorf("write AWS credential config: %w", err)
		}
	}
	return nil
}

func helperPath(name string, host bool) (string, error) {
	if !host {
		return filepath.Join(wif.AgentSandboxRoot, name), nil
	}
	helper, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("find installed %s: %w", name, err)
	}
	return helper, nil
}

func hostEnvironment(env []string, dir string, delegations map[string]Delegation) []string {
	aws := map[string]string{
		"AWS_CONFIG_FILE":             filepath.Join(dir, "aws-config"),
		"AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
		"AWS_PROFILE":                 "pivb",
		"AWS_EC2_METADATA_DISABLED":   "true",
		"AWS_SDK_LOAD_CONFIG":         "1",
		"AWS_ACCESS_KEY_ID":           "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_SECURITY_TOKEN": "",
		"AWS_WEB_IDENTITY_TOKEN_FILE": "", "AWS_ROLE_ARN": "", "AWS_ROLE_SESSION_NAME": "",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI": "", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN": "", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "",
		"AWS_DEFAULT_PROFILE": "",
	}
	gcp := map[string]string{
		"GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES": "1",
		"GOOGLE_APPLICATION_CREDENTIALS":            filepath.Join(dir, "credential.json"),
		"CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE":    filepath.Join(dir, "credential.json"),
		"CLOUDSDK_AUTH_ACCESS_TOKEN":                "", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE": "",
		"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "",
	}
	_, useAWS := delegations["aws"]
	_, useGCP := delegations["gcp"]
	out := make([]string, 0, len(env))
	for _, item := range env {
		key, _, _ := strings.Cut(item, "=")
		_, awsKey := aws[key]
		_, gcpKey := gcp[key]
		if useAWS && (awsKey || strings.HasPrefix(key, "AWS_ENDPOINT_URL")) || useGCP && gcpKey {
			continue
		}
		out = append(out, item)
	}
	for cloud, values := range map[string]map[string]string{"aws": aws, "gcp": gcp} {
		if _, ok := delegations[cloud]; !ok {
			continue
		}
		for key, value := range values {
			if value != "" {
				out = append(out, key+"="+value)
			}
		}
	}
	return out
}

func awsMinter(opts Options, client *wifapi.Client, delegation Delegation, sessionID string, now func() time.Time) awsMint {
	cfg := opts.Config
	binding := cfg.Aliases[delegation.Alias].AWSBinding()
	keys := cfg.KeysBySerial()
	source := agentsource.Agent(delegation.SourceLabel, sessionID)
	return func(ctx context.Context) (sessionapi.AWSCredentials, error) {
		started := now().UTC()
		signed, err := client.AWSCreateSessionSign(ctx, wifapi.AWSSignRequest{
			Alias: delegation.Alias, Binding: binding, RequestSource: &source,
			RouteSocket: opts.Attachment.RouteSocket, RouteRequired: opts.Attachment.RouteRequired(),
		})
		received := now().UTC()
		if err != nil {
			return sessionapi.AWSCredentials{}, err
		}
		if err := awsroles.VerifyEnrollment(signed, keys[signed.Serial].JWKKid); err != nil {
			return sessionapi.AWSCredentials{}, &tokenapi.APIError{Status: 502, Code: tokenapi.CodeUnavailable, Message: err.Error()}
		}
		result, err := awsroles.Exchange(ctx, binding, signed, started, received)
		if err != nil {
			var apiErr *tokenapi.APIError
			if errors.As(err, &apiErr) {
				return sessionapi.AWSCredentials{}, err
			}
			failure := &tokenapi.APIError{Status: 502, Code: tokenapi.CodeUnavailable, Message: err.Error()}
			var exchangeErr *awsroles.ExchangeError
			if errors.As(err, &exchangeErr) {
				return sessionapi.AWSCredentials{}, &awsroles.ExchangeError{Err: failure}
			}
			return sessionapi.AWSCredentials{}, failure
		}
		return sessionapi.AWSCredentials{
			Version: result.Version, AccessKeyId: result.AccessKeyID, SecretAccessKey: result.SecretAccessKey,
			SessionToken: result.SessionToken, Expiration: result.Expiration,
		}, nil
	}
}
