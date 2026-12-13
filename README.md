# inglehob-sdk

Python SDK for IngleHob — verifiable cryptographic identity for autonomous AI agents.

`inglehob-sdk` gives autonomous AI agents a cryptographically verifiable identity (DID) and the tools to sign and verify requests against the IngleHob trust & gateway layer. Agents prove possession of their private key via signed, nonce-based authentication headers, so any receiver can verify agent credentials out-of-band — without contacting the issuer directly.

The SDK is the client-side half of the IngleHob trust plane: it issues signed requests that the IngleHob Gateway and Control Plane verify, enforce revocation against, and route. Backend internals (admin APIs, telemetry, revocation storage, and anchoring) remain private and are not part of this SDK.

## Installation

```powershell
pip install inglehob-sdk
```

## Quick Start

### Option 1: Environment variables (recommended for cloud / Docker / Kubernetes / AWS Lambda)

```powershell
$env:INGLEHOB_PASSPORT='{"profile":{"agent_id":"agent-1","name":"Agent One","status":"active"},"sig":"...","agent_pubkey_pem":"..."}'
$env:INGLEHOB_PRIVATE_KEY='-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'
```

```python
from inglehob_sdk import SecureClient

client = SecureClient()  # loads from INGLEHOB_PASSPORT and INGLEHOB_PRIVATE_KEY
```

### Option 2: File paths (local development)

```python
from inglehob_sdk import SecureClient

client = SecureClient(
    passport_path="path/to/agent-passport.json",
    private_key_path="path/to/agent-private-key.pem",
    gateway_url="https://gateway.inglehob.example",
    control_plane_url="https://control-plane.inglehob.example",
)

# Local sanity check
print("Passport valid:", client.verify_passport())

# Generate signed authentication headers
headers = client.get_headers()

# Make a signed request through the gateway
response = client.secure_request(
    "https://gateway.inglehob.example/api/v1/verify",
    method="POST",
    json={"passport": client.passport},
)
print("Gateway response:", response.status_code)
```



> Replace `gateway.inglehob.example` with your deployment URL (e.g. `https://api.inglehob.dev`). URLs in examples are placeholders.

## Security

Never commit `.env` files or private keys to version control. Use environment variables or a secrets manager (e.g. AWS Secrets Manager, HashiCorp Vault) to inject `INGLEHOB_PRIVATE_KEY` at runtime.

## Access

Hosted sandbox/gateway access and enterprise deployments are available to alpha, grant, and design partners. Please reach out through your IngleHob contact or submit a design-partner inquiry to request access.

## License

MIT
