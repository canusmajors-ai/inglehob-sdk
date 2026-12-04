"""Custom exceptions for the IngleHob Python SDK."""


class IngleHobSDKError(Exception):
    """Base exception for all IngleHob SDK errors."""

    pass


class AuthenticationError(IngleHobSDKError):
    """Raised when authentication fails (e.g., invalid passport, missing key, signature error)."""

    pass


class ConfigurationError(IngleHobSDKError):
    """Raised when the SDK is misconfigured (e.g., missing required file or env var)."""

    pass


class NetworkError(IngleHobSDKError):
    """Raised when a network request to the Control Plane or Gateway fails."""

    pass


class VerificationError(IngleHobSDKError):
    """Raised when passport or delegation verification fails."""

    pass