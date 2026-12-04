# Flare FDC Attestation

IngleHob supports Flare Data Connector (FDC) attestations for cross-chain
verification of off-chain data. Attestations provide a tamper-proof link
between on-chain records and the agent trust layer.

## Attestation Lifecycle

Attestations progress through a fail-closed state machine:

| Status | Meaning |
|--------|---------|
| `pending` | Attestation submitted, awaiting finalization |
| `finalized` | FDC voting round finalized |
| `verified` | DA proof present and document hash matches (terminal) |
| `failed` | Submission or proof verification failed |

`verified` is terminal — no further transitions are allowed. Any client or
proof error transitions the record to `failed` with a failure reason.

## SDK Helper

`SecureClient.check_attestation(attestation_id)` looks up an attestation via
the Control Plane:

```python
from inglehob_sdk import SecureClient

client = SecureClient(
    passport_path="path/to/agent-passport.json",
    private_key_path="path/to/agent-private-key.pem",
    control_plane_url="https://control-plane.inglehob.example",
)

record = client.check_attestation("att-abc123")
if record and record.get("status") == "verified":
    print("Attestation verified:", record.get("merkle_root"))
```

Attestation anchoring credentials (`FLARE_PRIVATE_KEY`,
`FDC_VERIFIER_API_KEY`) are runtime configuration and must never be committed
or logged.