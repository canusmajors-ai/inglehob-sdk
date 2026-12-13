"""Secure client for making authenticated requests to the IngleHob network.

The :class:`SecureClient` loads an agent's passport JSON and Ed25519 private
key PEM, then generates signed authentication headers (``X-IngleHob-Agent-ID``,
``X-IngleHob-Nonce``, ``X-IngleHob-Timestamp``, ``X-IngleHob-Protocol``,
``X-IngleHob-Signature``) for every request.

The canonical signed message follows the format::

    INGLEHOB-AUTH-v1:<agent_id>:<nonce>:<timestamp>

matching the Go Gateway verification logic at ``gateway/main.go``.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from typing import Any, Dict, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .errors import AuthenticationError, ConfigurationError, NetworkError, VerificationError

# Canonical message domain separation prefix, matching the Go Gateway.
AUTH_PREFIX = "INGLEHOB-AUTH-v1"
# Protocol version advertised to the Gateway.
PROTOCOL_VERSION = "v2"
# Scope syntax: lowercase snake_case identifiers, e.g. "read_data", "write_data".
# Must match the permission_scope handling in the Python Control Plane (app.py).
VALID_SCOPE_PATTERN = r"^[a-z][a-z0-9_]*$"
# Max request size in bytes, matching the Go Gateway BodyLimit and Flask MAX_CONTENT_LENGTH.
MAX_REQUEST_SIZE = 10 * 1024  # 10KB
# ISO-8601 UTC format for expires_at fields, matching the Python Control Plane (app.py).
EXPIRY_FORMAT = "ISO-8601 UTC"
# Default HTTP timeout in seconds for SDK requests.
DEFAULT_TIMEOUT = 10


class SecureClient:
    """Client for making cryptographically authenticated requests to IngleHob.

    Each request is signed with the agent's Ed25519 private key to prove
    possession of the identity bound to the passport.  The Go Gateway verifies
    the signature, checks nonce freshness (anti-replay), and consults the Redis
    revocation cache before forwarding to the Control Plane.

    Args:
        passport_path: Filesystem path to the issued passport JSON file.
            If omitted, reads the ``INGLEHOB_PASSPORT`` environment variable
            (a JSON string) instead.
        private_key_path: Filesystem path to the agent's Ed25519 private key PEM.
            If omitted, reads the ``INGLEHOB_PRIVATE_KEY`` environment variable
            instead.
        gateway_url: Optional base URL of the Go Gateway
            (e.g. ``http://127.0.0.1:8080``).
        control_plane_url: Optional base URL of the Python Control Plane
            (e.g. ``http://127.0.0.1:5000``), used for verification helper calls.

    Raises:
        ConfigurationError: If the passport or private key cannot be loaded
            (missing path and missing env var, or malformed env var).
        AuthenticationError: If the private key is not an Ed25519 key.
    """

    def __init__(
        self,
        passport_path: Optional[str] = None,
        private_key_path: Optional[str] = None,
        gateway_url: Optional[str] = None,
        control_plane_url: Optional[str] = None,
    ) -> None:
        self.passport_path = passport_path
        self.private_key_path = private_key_path
        self.gateway_url = gateway_url.rstrip("/") if gateway_url else None
        self.control_plane_url = control_plane_url.rstrip("/") if control_plane_url else None

        # Build a requests session with retry logic for transient errors
        # (502, 503, 504) and connection errors, with exponential backoff.
        retry = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist={502, 503, 504},
            allowed_methods={"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"},
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self._session = requests.Session()
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

        # Load passport JSON: path arg > INGLEHOB_PASSPORT env var > ConfigurationError.
        if passport_path is not None:
            try:
                with open(passport_path, "r", encoding="utf-8") as f:
                    self.passport: Dict[str, Any] = json.load(f)
            except FileNotFoundError as exc:
                raise ConfigurationError(f"Passport file not found: {passport_path}") from exc
            except json.JSONDecodeError as exc:
                raise ConfigurationError(f"Invalid JSON in passport file: {passport_path}") from exc
            except OSError as exc:
                raise ConfigurationError(f"Cannot read passport file: {passport_path}") from exc
        else:
            passport_env = os.getenv("INGLEHOB_PASSPORT")
            if passport_env is None:
                raise ConfigurationError(
                    "Provide passport_path/private_key_path or set "
                    "INGLEHOB_PASSPORT/INGLEHOB_PRIVATE_KEY environment variables."
                )
            try:
                self.passport: Dict[str, Any] = json.loads(passport_env.strip())
            except (json.JSONDecodeError, ValueError) as exc:
                raise ConfigurationError(
                    "Invalid INGLEHOB_PASSPORT environment variable: must be valid JSON."
                ) from exc

        self.profile: Dict[str, Any] = self.passport.get("profile", {})
        self.agent_id: str = self.profile.get("agent_id", "")

        # Load Ed25519 private key PEM: path arg > INGLEHOB_PRIVATE_KEY env var > ConfigurationError.
        if private_key_path is not None:
            try:
                with open(private_key_path, "rb") as f:
                    private_key = serialization.load_pem_private_key(f.read(), password=None)
            except FileNotFoundError as exc:
                raise ConfigurationError(
                    f"Private key file not found: {private_key_path}"
                ) from exc
            except (ValueError, TypeError) as exc:
                raise ConfigurationError(
                    f"Invalid private key PEM in {private_key_path}: {exc}"
                ) from exc
            except OSError as exc:
                raise ConfigurationError(
                    f"Cannot read private key file: {private_key_path}"
                ) from exc
        else:
            private_key_env = os.getenv("INGLEHOB_PRIVATE_KEY")
            if private_key_env is None:
                raise ConfigurationError(
                    "Provide passport_path/private_key_path or set "
                    "INGLEHOB_PASSPORT/INGLEHOB_PRIVATE_KEY environment variables."
                )
            try:
                pem_bytes = private_key_env.replace("\\n", "\n").strip().encode("utf-8")
                private_key = serialization.load_pem_private_key(pem_bytes, password=None)
            except (ValueError, TypeError) as exc:
                raise ConfigurationError(
                    "Invalid INGLEHOB_PRIVATE_KEY environment variable: must be valid PEM."
                ) from exc

        if not isinstance(private_key, Ed25519PrivateKey):
            raise AuthenticationError("Private key must be an Ed25519 key")

        self.private_key: Ed25519PrivateKey = private_key

    # ------------------------------------------------------------------
    # Header generation
    # ------------------------------------------------------------------

    def get_headers(self) -> Dict[str, str]:
        """Generate authentication headers for an API request.

        Creates a fresh nonce and UTC timestamp, signs the canonical message
        with the agent's private key, and returns headers that prove
        possession of the agent identity.

        Returns:
            A dict containing ``X-IngleHob-Agent-ID``, ``X-IngleHob-Nonce``,
            ``X-IngleHob-Timestamp``, ``X-IngleHob-Protocol``, and
            ``X-IngleHob-Signature``.

        Raises:
            AuthenticationError: If signing fails.
        """
        try:
            nonce = secrets.token_bytes(16).hex()
            timestamp = str(int(time.time()))
            canonical_message = (
                f"{AUTH_PREFIX}:{self.agent_id}:{nonce}:{timestamp}"
            ).encode("utf-8")
            signature = self.private_key.sign(canonical_message)

            return {
                "X-IngleHob-Agent-ID": self.agent_id,
                "X-IngleHob-Nonce": nonce,
                "X-IngleHob-Timestamp": timestamp,
                "X-IngleHob-Protocol": PROTOCOL_VERSION,
                "X-IngleHob-Signature": signature.hex(),
            }
        except Exception as exc:  # pragma: no cover - defensive
            raise AuthenticationError(f"Failed to sign request: {exc}") from exc

    # ------------------------------------------------------------------
    # Signed requests
    # ------------------------------------------------------------------

    def secure_request(
        self,
        url: str,
        method: str = "GET",
        delegation_token: Optional[str] = None,
        org_did: Optional[str] = None,
        **kwargs: Any,
    ) -> requests.Response:
        """Make an authenticated request to the IngleHob network (or any URL).

        Automatically injects authentication headers (agent ID, nonce, signature)
        into the request before forwarding it.  Optionally attaches delegation
        and Org-DID headers for delegated agent calls.

        Args:
            url: The target URL.
            method: HTTP method (default ``"GET"``).
            delegation_token: Optional delegation token to attach as
                ``X-IngleHob-Delegation-Token``.
            org_did: Optional Org-DID to attach as ``X-IngleHob-Org-DID``.
            **kwargs: Additional arguments passed to ``requests.request()``.

        Returns:
            The :class:`requests.Response` object.

        Raises:
            NetworkError: If the request fails to complete.
        """
        headers = kwargs.pop("headers", {}) or {}
        headers.update(self.get_headers())

        if delegation_token:
            headers["X-IngleHob-Delegation-Token"] = delegation_token
        if org_did:
            headers["X-IngleHob-Org-DID"] = org_did

        # Default timeout of 10s; callers can override via kwargs["timeout"].
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT)

        try:
            return self._session.request(method, url, headers=headers, **kwargs)
        except requests.RequestException as exc:
            raise NetworkError(f"Request to {url} failed: {exc}") from exc

    # ------------------------------------------------------------------
    # Verification helpers
    # ------------------------------------------------------------------

    def verify_passport(self) -> bool:
        """Inspect the loaded passport and return whether it appears valid.

        This is a *local* sanity check: it confirms the passport has a profile,
        an agent ID, a signature, and a public key.  It does *not* contact the
        Control Plane.  For server-side verification use
        ``POST /api/v1/verify`` on the Control Plane or Gateway.

        Returns:
            ``True`` if the passport structure looks complete, ``False`` otherwise.
        """
        try:
            if not self.passport:
                return False
            if not self.profile:
                return False
            if not self.agent_id:
                return False
            if not self.passport.get("sig"):
                return False
            if not self.passport.get("agent_pubkey_pem"):
                return False
            if self.profile.get("status") != "active":
                return False
            return True
        except Exception:  # pragma: no cover - defensive
            return False

    def check_attestation(
        self,
        attestation_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Look up a Flare FDC attestation record via the Control Plane.

        Calls ``GET /receiver/attestation/<attestation_id>`` on the Control
        Plane.  Returns the JSON record if the Control Plane URL is configured
        and the request succeeds, otherwise ``None``.

        Args:
            attestation_id: The attestation ID to look up.

        Returns:
            The attestation record dict, or ``None`` if unavailable.
        """
        if not self.control_plane_url:
            return None
        url = f"{self.control_plane_url}/receiver/attestation/{attestation_id}"
        try:
            resp = requests.get(url, timeout=5)
            if resp.status_code == 200:
                return resp.json()
        except requests.RequestException:  # pragma: no cover - network
            pass
        return None

        if not isinstance(private_key, Ed25519PrivateKey):
            raise AuthenticationError("Private key must be an Ed25519 key")

        self.private_key: Ed25519PrivateKey = private_key
