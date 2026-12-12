# Delegation & Organizations

How organization-scoped requests and agent-to-agent delegation work with
`SecureClient`.

## Organization DIDs

Organization DIDs follow the format `inglehob:org:<uuid>`. Organizations can have
parent/child hierarchies. When an organization is revoked, revocation cascades
to descendant organizations and their member agents.

## Agent-to-Agent Delegation

Bounded delegation credentials enable agent-to-agent authorization chains
(`A -> B -> C`, max depth 2). Delegation properties include scope attenuation,
monotonic expiry, chain continuity, anti-cycle protection, nonce replay
prevention, and domain-separated Ed25519 signatures. Revoking any chain member
invalidates the entire chain.

## Using Delegation with SecureClient

`SecureClient.secure_request()` accepts optional `delegation_token` and
`org_did` parameters, which attach the following headers:

| Header | Purpose |
|--------|---------|
| `X-IngleHob-Delegation-Token` | Delegation token for delegated agent calls |
| `X-IngleHob-Org-DID` | Org-DID for organization-scoped requests |

```python
from inglehob_sdk import SecureClient

client = SecureClient(
    passport_path="path/to/agent-b-passport.json",
    private_key_path="path/to/agent-b-private-key.pem",
)

# Make a delegated request (agent B acting on behalf of agent A)
response = client.secure_request(
    "https://gateway.inglehob.example/api/v1/verify",
    method="POST",
    json={"passport": client.passport},
    delegation_token="del-abc123",
    org_did="inglehob:org:def456",
)
```

The gateway validates delegation and Org-DID headers as part of chain
verification.