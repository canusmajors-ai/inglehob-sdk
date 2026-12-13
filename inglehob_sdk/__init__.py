"""IngleHob Python SDK — Client library for autonomous AI agent integration.

The SDK provides ``SecureClient`` for cryptographically authenticated requests
to the IngleHob network, plus custom exceptions for error handling.

Example::

    from inglehob_sdk import SecureClient

    client = SecureClient(
        passport_path="data/passports/agent-123.json",
        private_key_path="keys/agent-agent-123_private.pem",
    )
    headers = client.get_headers()
    response = client.secure_request("http://127.0.0.1:8080/api/v1/verify")
"""

__version__ = "0.11.1"

from .client import SecureClient
from .errors import (
    AuthenticationError,
    ConfigurationError,
    IngleHobSDKError,
    NetworkError,
    VerificationError,
)

__all__ = [
    "SecureClient",
    "IngleHobSDKError",
    "AuthenticationError",
    "ConfigurationError",
    "NetworkError",
    "VerificationError",
]