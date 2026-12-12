"""Generate the fixed Roles Anywhere request's Authorization header.

Run from the repository root with Python 3 and OpenSSL. The private key is an
existing test-only fixture. Canonicalisation follows AWS's Roles Anywhere
signing documentation and uses no PIVB code. The checked-in leaf was
created with openssl req -new -x509, SHA-256, decimal serial 123456,
a CA:FALSE basic constraint, and digitalSignature key usage.
"""

import base64
import hashlib
import json
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parent
key = root.parent.parent / "wif/testdata/key-a.pem"
certificate = subprocess.check_output([
    "openssl", "x509", "-in", str(root / "authorization-leaf.pem"), "-outform", "DER",
])
when = "20271201T120000Z"
scope = "20271201/us-east-1/rolesanywhere/aws4_request"
algorithm = "AWS4-X509-RSA-SHA256"
roles = "arn:aws:rolesanywhere:us-east-1:123456789012:"
identifier = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
body = json.dumps({
    "durationSeconds": 1200,
    "profileArn": roles + "profile/" + identifier,
    "roleArn": "arn:aws:iam::123456789012:role/example",
    "trustAnchorArn": roles + "trust-anchor/" + identifier,
}, sort_keys=True, separators=(",", ":")).encode()
headers = {
    "content-type": "application/json",
    "host": "rolesanywhere.us-east-1.amazonaws.com",
    "x-amz-date": when,
    "x-amz-x509": base64.b64encode(certificate).decode(),
}
names = sorted(headers)
signed_headers = ";".join(names)
canonical_headers = "".join(f"{name}:{headers[name]}\n" for name in names)
canonical = "\n".join([
    "POST", "/sessions", "", canonical_headers, signed_headers,
    hashlib.sha256(body).hexdigest(),
])
string_to_sign = "\n".join([
    algorithm, when, scope, hashlib.sha256(canonical.encode()).hexdigest(),
])
signature = subprocess.check_output(
    ["openssl", "dgst", "-sha256", "-sign", str(key)],
    input=string_to_sign.encode(),
)
print(f"{algorithm} Credential=123456/{scope}, "
      f"SignedHeaders={signed_headers}, Signature={signature.hex()}", end="")
