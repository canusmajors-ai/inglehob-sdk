#!/usr/bin/env python3
"""IngleHob SDK quickstart example.

Demonstrates:
  - Loading an agent passport and private key with ``inglehob_sdk.SecureClient``
  - Verifying passport status locally
  - Making a signed request through the IngleHob Gateway
  - Graceful error output when the gateway is offline

Usage::

    python examples/quickstart_agent.py \\
        --gateway-url https://gateway.inglehob.example \\
        --control-plane-url https://control-plane.inglehob.example \\
        --passport path/to/agent-passport.json \\
        --key path/to/agent-private-key.pem
"""

from __future__ import annotations

import argparse
import json
import sys
import os

# Ensure the repo root is on sys.path so `inglehob_sdk` is importable
# when run directly from the examples/ directory.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from inglehob_sdk import (
    SecureClient,
    ConfigurationError,
    AuthenticationError,
    NetworkError,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="IngleHob SDK quickstart agent example"
    )
    parser.add_argument(
        "--gateway-url",
        default="https://gateway.inglehob.example",
        help="IngleHob Gateway base URL (default: https://gateway.inglehob.example)",
    )
    parser.add_argument(
        "--control-plane-url",
        default="https://control-plane.inglehob.example",
        help="Control Plane base URL (default: https://control-plane.inglehob.example)",
    )
    parser.add_argument(
        "--passport",
        required=True,
        help="Path to the agent passport JSON file",
    )
    parser.add_argument(
        "--key",
        required=True,
        help="Path to the agent Ed25519 private key PEM file",
    )
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    # 1. Load the client
    try:
        client = SecureClient(
            passport_path=args.passport,
            private_key_path=args.key,
            gateway_url=args.gateway_url,
            control_plane_url=args.control_plane_url,
        )
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1
    except AuthenticationError as exc:
        print(f"Authentication error: {exc}", file=sys.stderr)
        return 1

    print(f"Loaded agent: {client.agent_id}")

    # 2. Local passport sanity check
    if client.verify_passport():
        print("Passport structure: valid (active, signed, has public key)")
    else:
        print("Passport structure: INVALID", file=sys.stderr)
        return 1

    # 3. Generate signed headers
    headers = client.get_headers()
    print(f"Signed headers: Agent-ID={headers['X-IngleHob-Agent-ID']}, "
          f"Nonce={headers['X-IngleHob-Nonce'][:16]}..., "
          f"Protocol={headers['X-IngleHob-Protocol']}")

    # 4. Make a signed request through the IngleHob Gateway
    verify_url = f"{args.gateway_url}/api/v1/verify"
    print(f"Sending signed verification request to {verify_url} ...")

    try:
        response = client.secure_request(
            verify_url,
            method="POST",
            json={"passport": client.passport},
            timeout=10,
        )
    except NetworkError as exc:
        print(f"Network error: {exc}", file=sys.stderr)
        print(
            "Hint: Is the IngleHob Gateway running on https://gateway.inglehob.example?",
            file=sys.stderr,
        )
        return 1

    print(f"Gateway response: HTTP {response.status_code}")
    try:
        body = response.json()
        print(f"  Body: {json.dumps(body, indent=2)}")
    except (ValueError, json.JSONDecodeError):
        print(f"  Body: {response.text[:200]}")

    if response.status_code == 200:
        print("SUCCESS: Agent verified through the Go Gateway.")
        return 0
    else:
        print("FAILURE: Agent not verified.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())