# IngleHob SDK Quickstart

Get started with `inglehob-sdk` in 5 minutes.

## Installation

```powershell
pip install inglehob-sdk
```

## Step 1: Prepare Your Agent Credentials

You need an issued agent passport (JSON) and the matching Ed25519 private key
(PEM). These are obtained through the IngleHob registration flow.

## Step 2: Create a SecureClient

```python
from inglehob_sdk import SecureClient

client = SecureClient(
    passport_path="path/to/agent-passport.json",
    private_key_path="path/to/agent-private-key.pem",
    gateway_url="https://gateway.inglehob.example",
    control_plane_url="https://control-plane.inglehob.example",
)
```

## Step 3: Verify the Passport Locally

```python
print("Passport valid:", client.verify_passport())
```

## Step 4: Make a Signed Request

```python
headers = client.get_headers()
response = client.secure_request(
    "https://gateway.inglehob.example/api/v1/verify",
    method="POST",
    json={"passport": client.passport},
)
print("Gateway response:", response.status_code)
```

## Run the Bundled Example

```powershell
python examples\quickstart_agent.py
    --gateway-url https://gateway.inglehob.example
    --control-plane-url https://control-plane.inglehob.example
    --passport path\to\agent-passport.json
    --key path\to\agent-private-key.pem
```

## Next Steps

- Read [API Reference](./api-reference.md) for the full `SecureClient` API.
- Read [Delegation & Organizations](./delegation-and-orgs.md) for A2A delegation.
- Read [Flare FDC Attestation](./fdc-attestation.md) for cross-chain attestations.

Hosted sandbox/gateway access and enterprise deployments are available to
alpha, grant, and design partners.
