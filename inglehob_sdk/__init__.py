"""IngleHob Python SDK — Client library for autonomous AI agent integration.

The SDK provides ``SecureClient`` for cryptographically authenticated requests
to the IngleHob network, plus custom exceptions for error handling.

Example::

    from inglehob_sdk import SecureClient

    client = SecureClient(
        passport_path="path/to/agent-passport.json",
        private_key_path="path/to/agent-private-key.pem",
    )
    headers = client.get_headers()
    response = client.secure_request("https://gateway.inglehob.example/api/v1/verify")
"""

__version__ = "0.11.0"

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
    "__version__",
]