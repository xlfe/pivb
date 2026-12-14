# AWS Roles Anywhere

PIVB uses the same slot 9c RSA key for GCP and AWS. Existing cards with
`CN=pivb-yk-<serial>` leaves issued directly by `CN=pivb Root CA` need no key
or certificate migration. YubiKey firmware 5.2.4 can report
`Private key type: EMPTY` when it cannot read key metadata. A successful
Roles Anywhere exchange confirms that the slot holds the signing key.

## Certificate and CA custody

Before creating or enabling the trust anchor, inspect a card's leaf and the root.

```fish
ykman piv certificates export 9c - | openssl x509 -noout -text
openssl x509 -in pivb-root-ca.pem -noout -text
```

The leaf must have `CA:FALSE`, `digitalSignature`, and a certificate signature
using SHA-256 or stronger. The root must have `CA:TRUE`, `keyCertSign`, and
`cRLSign`. Check that the leaf's issuer matches the root's subject and verify
the exported leaf against that root. PIVB checks leaf validity for AWS
signing. GCP continues to use its enrolled public key independently of leaf
expiry. [AWS certificate requirements](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html)

Record these items in the operator's private CA record and obtain sign-off
before enabling AWS trust.

- Identify the vault entry and who can access or export it.
- Record where the key is decrypted during certificate or CRL signing and who
  can access that environment. Prefer offline hardware that keeps the key
  non-exportable.
- Record every other use of the CA. Prefer a root dedicated to PIVB. Any other
  certificate issued directly by the root chains to the trust anchor and is
  subject to the same role trust policies.

The vault entry is as sensitive as the most privileged role trusting the CA.
Anyone who can decrypt the root key can issue a matching certificate for a key
they control and assume a reachable role without the YubiKey, PIVB or a touch.
The issuer and subject CN conditions limit provisioning mistakes. A root key
holder chooses both names.

## AWS resources and alias

Provision an IAM Roles Anywhere trust anchor with the PEM-encoded public root
certificate, a profile that allows the intended role, and the IAM role itself.
Attach the workload's required permissions to the role. Enable the profile and
anchor after the custody and certificate checks. Keep all three resources in the
same account and the Roles Anywhere resources in the same region.

Use this role trust policy for the listed cards. Replace the example account,
region, trust anchor ID and subject CNs. Update the allowlist on every role
that trusts this anchor when enrolment changes.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "rolesanywhere.amazonaws.com" },
      "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
      "Condition": {
        "ArnEquals": {
          "aws:SourceArn": "arn:aws:rolesanywhere:ap-southeast-2:123456789012:trust-anchor/11111111-2222-3333-4444-555555555555"
        },
        "StringEquals": {
          "aws:PrincipalTag/x509Issuer/CN": "pivb Root CA",
          "aws:PrincipalTag/x509Subject/CN": [
            "pivb-yk-12345678",
            "pivb-yk-23456789"
          ]
        }
      }
    }
  ]
}
```

[AWS role trust policies](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html)

Add the AWS resources to an alias in the PIVB config.

```toml
[aliases.aws-ro]
cloud = "aws"
trust_anchor_arn = "arn:aws:rolesanywhere:ap-southeast-2:123456789012:trust-anchor/11111111-2222-3333-4444-555555555555"
profile_arn = "arn:aws:rolesanywhere:ap-southeast-2:123456789012:profile/11111111-2222-3333-4444-666666666666"
role_arn = "arn:aws:iam::123456789012:role/PivbReadOnly"
duration_s = 3600
```

AWS takes the lesser of the requested duration and the profile's
`durationSeconds`. If that value exceeds the IAM role's `MaxSessionDuration`,
the exchange fails. Configure a profile of at least 1,200 seconds to leave room
for SDK refresh. At the 1,200-second minimum a continuously active workload can
need a touch roughly every three minutes. If PIVB rejects a short response,
compare local receipt time, the AWS HTTP `Date` when available, and expiration
before changing the profile. [AWS CreateSession](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html)

## Credential process

After unlocking PIVB on the trusted host, run an AWS identity check.

```fish
pivb agent-session --host --alias aws-ro --source-label operator:aws/aws-ro -- aws sts get-caller-identity
```

In a sandbox the supervisor writes `aws-config` with mode `0600` and this profile.

```ini
[profile pivb]
credential_process = /run/pivb-agent/pivb-agent-aws-credentials --socket /run/pivb-agent/session.sock
```

The static helper calls `POST /v1/aws/credentials` on the session socket and
emits AWS Version 1 JSON. It
does not read the PIVB config or make AWS requests. The supervisor requests
signing from `wif.sock`, verifies the signed request, and exchanges it directly
with AWS. The signer daemon remains networkless and never receives the AWS
credentials. AWS credentials live in the supervisor's memory for the duration
of the session. AWS work starts only when a helper requests credentials.

The supervisor reuses credentials with at least 17 minutes left and combines
concurrent renewals. After a failed renewal it can return the cached credentials
while more than 10 minutes remain. A touch timeout or a failed exchange after
signing suppresses new prompts for 60 seconds. These bounds let a running SDK
renew before the cached credentials enter its mandatory refresh period.

Scrub these settings before starting a delegated AWS workload. Also remove all
variables beginning with `AWS_ENDPOINT_URL`.

```text
AWS_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY
AWS_SESSION_TOKEN
AWS_SECURITY_TOKEN
AWS_WEB_IDENTITY_TOKEN_FILE
AWS_ROLE_ARN
AWS_ROLE_SESSION_NAME
AWS_CONTAINER_CREDENTIALS_FULL_URI
AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
AWS_CONTAINER_AUTHORIZATION_TOKEN
AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE
AWS_PROFILE
AWS_DEFAULT_PROFILE
AWS_CONFIG_FILE
AWS_SHARED_CREDENTIALS_FILE
```

The sandbox launcher sets the following values for AWS. The host supervisor
sets equivalent values in `--host` mode with the generated host config path.

```fish
set -gx AWS_CONFIG_FILE /run/pivb-agent/aws-config
set -gx AWS_SHARED_CREDENTIALS_FILE /dev/null
set -gx AWS_PROFILE pivb
set -gx AWS_EC2_METADATA_DISABLED true
set -gx AWS_SDK_LOAD_CONFIG 1
```

A signed `CreateSession` request is a bearer artefact for as long as AWS accepts
it. A ZKA hop that obtains the request could submit it and obtain more
credentials without a touch. The supervisor accepts the signed time from 60
seconds before it requested signing through 30 seconds after it received the
response. This is a local freshness check. AWS documents a five-minute window
for most SigV4 requests. The Roles Anywhere signing and exchange references
give no exact acceptance window. Keep signed requests out of logs,
persistent storage and sandbox responses. [AWS SigV4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html) · [Roles Anywhere signing](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-sign-process.html)

## Local acceptance

Run the host identity check with an enrolled card and confirm that AWS returns
the expected assumed role. In a supervised session, make 20 back-to-back AWS
CLI identity calls and confirm that they cost one touch. In a fresh session,
send concurrent initial calls and confirm one shared touch. Check discovery
with Go SDK v2, boto3 and a Go SDK v1 shared-config client. Let a long-running
boto3 process cross the renewal threshold and verify that it renews without
looping. Test an unanswered touch and record the active touch cadence at
`duration_s = 1200`.

Repeat identity checks with GCP and AWS simultaneously in `--host` mode and
in the same production sandbox. Repeat inside the Claude and Codex Bash tool
sandboxes. Follow the
[sandbox acceptance checks](../README.md#sandbox-acceptance-tests).

## Lost-card response

1. Remove the card's `pivb-yk-<serial>` CN from the
   `aws:PrincipalTag/x509Subject/CN` allowlist on **every** role that trusts this
   CA. This step needs no CA key. If no subjects remain, disable the affected
   trust statement. Verify denial after IAM propagation.
2. Look up the lost leaf's **X.509 certificate serial number** in the issuance
   records. If you have its saved public certificate, run
   `openssl x509 -in lost-card.pem -noout -subject -serial` to confirm it.
3. In the approved signing environment, use the root CA to revoke that
   certificate and sign a new cumulative CRL using the CA's issuance database
   and existing revocation records. Check the issuer, signature and inclusion
   of the lost serial before moving the CRL out of that environment.
4. Import the signed CRL into Roles Anywhere against the affected trust anchor
   or update its existing CRL. Enable it and verify that the imported object
   covers the affected anchor and blocks new sessions with the lost leaf.
   Keep the updated CRL and its revocation record. IAM Roles Anywhere continues
   to check manually imported CRLs after `nextUpdate`. Re-import when the CA
   publishes an update. [AWS imported CRLs](https://docs.aws.amazon.com/rolesanywhere/latest/userguide/trust-model.html#imported-crls)
5. Remove the corresponding GCP JWK and upload the complete remaining JWKS.
   Credentials already issued by either cloud can remain usable until expiry.

If exposure includes the root key, remove trust in that anchor and replace the
root and leaves. A CRL for the lost leaf cannot block newly issued leaves from
the compromised root.

## ZKA integration contract

PIVB keeps the GCP v3 mint and invalidation protocol and adds AWS forwarding
version 1. The workspace adapter lives in ZKA. Upgrade the ZKA adapter before
starting a routed session with the new supervisor.

Routed PIVB requires `[wif]` on the card provider, including for an AWS-only
session, because ZKA pins the live card through `GET /v1/describe`. Without
`[wif]`, `GET /v1/describe` and `GET /v1/policy` return HTTP 409
`PIVB_CONFIG` before any card access. `GET /v1/aws/policy` and local AWS
sessions do not need `[wif]`. A card-free origin that delegates only AWS also
does not need it.

| Endpoint | Handler | Purpose |
|---|---|---|
| `GET /v1/aws/policy` | Provider `forward.sock` | Returns `version`, the AWS `aliases` map, and `enrolled_keys` containing card serial and JWK key ID. |
| `POST /v1/aws/authorize` | ZKA workspace route | Checks the entire requested set against the active workspace claim without signing. |
| `POST /v1/aws/create-session/sign` | ZKA workspace route and provider `forward.sock` | Obtains the provider's signed request for a delegation in the active claim. |

At claim time, record the allowed cloud delegations, enrolled card identity
and generation. Validate the AWS aliases against AWS policy discovery and the
live card against provider discovery. Use the same stable workspace route
socket for every cloud. A route-required session has no local-card fallback.

The origin sends `{"version":1,"delegations":[...]}` to the authorisation
endpoint. Each entry contains `cloud` and `alias`. GCP entries include
`target` and `audience`. AWS entries include `trust_anchor_arn`,
`profile_arn`, `role_arn` and `duration_s`. Check every entry against the
claim. Return `{"version":1,"authorized":true}` only when the entire set
matches. Otherwise deny the request so the supervisor exits before launching
the child.

An AWS signing request carries `version`, `alias`, the AWS `binding` tuple,
and `request_source`. At the provider boundary it also requires
`expected_card` and `forward_context`. The workspace adapter supplies those
two objects from authenticated claim state and ignores any origin-supplied
values. Use the existing card identity fields `serial`, `jwk_kid` and
base64-encoded `spki_der` and the existing forwarding context fields. AWS
signatures do not use GCP authorisation windows. Check the claim generation
before dispatch and again before replying. Reject mismatches, including a
release or takeover during the touch wait. Forward the provider's `signed`
value unchanged and return the adapter's authenticated `expected_card` and
`forward_context` with `version: 1`. The `signed` object contains the card
`serial`, the AWS timestamp in `date`, and the base64-encoded DER
`certificate` and RSA `signature`. The origin reconstructs the request from the
binding and verifies the response before the exchange. Both adapters must keep signed requests out of logs and caches.

Update the outer launcher to consume descriptor v3, bind the selected helper
and credential file for each delegated cloud, and apply each enabled cloud's
environment. Only the single session socket enters the sandbox. The route and
provider sockets stay on their trusted hosts.

Before enabling remote AWS use, run a real dual-cloud session from a card-free
origin using a remote card. Verify authorisation failure before child launch
if either requested alias is outside the claim. Also exercise release,
takeover during mint and version mismatch. A released claim prevents new
mints. Credentials already issued remain subject to their AWS expiration.
