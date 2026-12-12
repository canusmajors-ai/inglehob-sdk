# inglehob-sdk API Reference

Client-side API for the `inglehob_sdk` Python package.

## SecureClient

`SecureClient` is the main entry point. It loads an agent's passport JSON and
Ed25519 private key, then generates signed authentication headers for every
request.

```python
from inglehob_sdk import SecureClient

client = SecureClient(
    passport_path="path/to/agent-passport.json",
    private_key_path="path/to/agent-private-key.pem",
    gateway_url="https://gateway.inglehob.example",
    control_plane_url="https://control-plane.inglehob.example",
)
```

### `SecureClient.get_headers() -> dict`

Generate authentication headers for an API request. Creates a fresh nonce and
UTC timestamp, signs the canonical message with the agent's private key, and
returns headers proving possession of the agent identity.

Returns a dict containing:

- `X-IngleHob-Agent-ID` — the agent's DID
- `X-IngleHob-Nonce` — 16-byte random nonce (hex-encoded)
- `X-IngleHob-Timestamp` — UTC timestamp (unix seconds)
- `X-IngleHob-Protocol` — protocol version (`v2`)
- `X-IngleHob-Signature` — Ed25519 signature (hex) of
  `INGLEHOB-AUTH-v1:<agent_id>:<nonce>:<timestamp>`

### `SecureClient.secure_request(url, method="GET", delegation_token=None, org_did=None, **kwargs) -> requests.Response`

Make an authenticated request. Automatically injects authentication headers.
Optionally attaches delegation and Org-DID headers.

- Uses a `requests.Session` with retry logic (3 retries with exponential backoff) for transient `502`, `503`, and `504` responses.
- Default timeout is `10` seconds; override via `kwargs["timeout"]`.

### `SecureClient.verify_passport() -> bool`

Local sanity check. Confirms the passport has a profile, agent ID, signature,
and public key. Does not contact the Control Plane.

### `SecureClient.check_attestation(attestation_id) -> dict | None`

Look up a Flare FDC attestation record via the Control Plane. Returns the
record dict if available, otherwise `None`.

## Exceptions

All SDK exceptions inherit from `IngleHobSDKError`:

- `AuthenticationError` — invalid passport, missing key, or signature error
- `ConfigurationError` — missing required file or misconfiguration
- `NetworkError` — network request to the gateway or control plane failed
- `VerificationError` — passport or delegation verification failed