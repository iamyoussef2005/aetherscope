"""
AetherScope: Authentication & Role-Based Access Control (RBAC) Module
=====================================================================
Provides pure-Python authentication using PBKDF2-HMAC-SHA256 password hashing,
timing-attack resistant verification, thread-safe per-username brute-force
lockout prevention, and role-based permissions (Admin & Analyst).
Automatically generates secure random credentials on initial launch if none
are configured via environment variables.
"""

import hashlib
import hmac
import logging
import math
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from aetherscope.config import DATA_DIR, AuthConfig, config

logger = logging.getLogger("AetherScope.Auth")


class SecurityAuthenticator:
    """Manages credential hashing, verification, and thread-safe brute-force lockout."""

    def __init__(
        self,
        auth_config: Optional[AuthConfig] = None,
        data_dir: Optional[Path] = None,
    ) -> None:
        self._auth_config: Optional[AuthConfig] = auth_config
        self._data_dir: Path = Path(data_dir) if data_dir is not None else DATA_DIR
        self._user_store: Dict[str, Dict[str, Any]] = {}
        self._failed_attempts: Dict[str, int] = {}
        self._lockouts: Dict[str, float] = {}
        self._lock: threading.Lock = threading.Lock()
        self._init_users()

    @property
    def auth_config(self) -> AuthConfig:
        """Returns the active AuthConfig instance."""
        return self._auth_config if self._auth_config is not None else config.auth

    def _get_or_create_credential(
        self,
        env_val: Optional[str],
        file_name: str,
        default_suffix: str,
    ) -> Tuple[str, bool]:
        """
        Retrieves password from environment, secret file, or generates a secure random one.
        Returns (password, newly_generated).
        """
        if env_val:
            return env_val, False

        secret_file = self._data_dir / file_name
        if secret_file.exists():
            try:
                with open(secret_file, "r", encoding="utf-8") as f:
                    saved = f.read().strip()
                    if saved:
                        return saved, False
            except Exception as e:
                logger.warning("Could not read %s: %s", secret_file, e)

        # Generate a cryptographically secure random initial password
        random_pass = f"AS_{secrets.token_urlsafe(12)}_{default_suffix}"
        try:
            self._data_dir.mkdir(parents=True, exist_ok=True)
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write(random_pass)
            if hasattr(os, "chmod"):
                os.chmod(secret_file, 0o600)
        except Exception as e:
            logger.warning("Could not write %s: %s", secret_file, e)

        return random_pass, True

    def _init_users(self) -> None:
        """Initializes salted password hashes for configured accounts without storing plaintext."""
        cfg = self.auth_config
        admin_user = cfg.admin_username
        analyst_user = cfg.analyst_username

        admin_pass, admin_created = self._get_or_create_credential(
            cfg.admin_password, ".admin_secret", "Adm!"
        )
        analyst_pass, analyst_created = self._get_or_create_credential(
            cfg.analyst_password, ".analyst_secret", "Ana!"
        )

        self._user_store[admin_user] = {
            **self.hash_password(admin_pass),
            "role": "SOC Administrator",
            "is_admin": True,
        }
        self._user_store[analyst_user] = {
            **self.hash_password(analyst_pass),
            "role": "Security Analyst",
            "is_admin": False,
        }

        generated: List[Tuple[str, str, str]] = []
        if admin_created:
            generated.append(("Administrator", admin_user, admin_pass))
        if analyst_created:
            generated.append(("Security Analyst", analyst_user, analyst_pass))

        if generated:
            self._display_first_run_credentials(generated)

    def _display_first_run_credentials(
        self, generated_accounts: List[Tuple[str, str, str]]
    ) -> None:
        """Outputs newly generated credentials notice to stderr on initial creation only."""
        print("\n" + "=" * 72, file=sys.stderr)
        print(" [AetherScope Security Notice: Initial Launch Credentials]", file=sys.stderr)
        print("=" * 72, file=sys.stderr)
        for label, username, password in generated_accounts:
            print(f" * {label} Account : {username}", file=sys.stderr)
            print(f" * {label} Password: {password}", file=sys.stderr)
        print("-" * 72, file=sys.stderr)
        print(
            f" [!] Passwords persisted to {self._data_dir}/.admin_secret & .analyst_secret",
            file=sys.stderr,
        )
        print(
            " [!] To override, set AETHERSCOPE_ADMIN_PASSWORD in environment/Docker.",
            file=sys.stderr,
        )
        print("=" * 72 + "\n", file=sys.stderr)

    @staticmethod
    def hash_password(password: str, salt: Optional[str] = None) -> Dict[str, str]:
        """Generates a PBKDF2-HMAC-SHA256 salted password hash with 100,000 iterations."""
        if not salt:
            salt = secrets.token_hex(16)
        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            100_000,
        )
        return {"hash": key.hex(), "salt": salt}

    def verify_credentials(
        self, username: str, password: str
    ) -> Tuple[bool, Optional[str], bool]:
        """
        Verifies login credentials using constant-time digest comparison.
        Returns (is_valid, role_name, is_admin).
        """
        user_record = self._user_store.get(username)
        if not user_record:
            return False, None, False

        computed = self.hash_password(password, salt=user_record["salt"])
        is_valid = hmac.compare_digest(computed["hash"], user_record["hash"])

        if is_valid:
            return True, user_record["role"], user_record["is_admin"]
        return False, None, False

    def is_locked_out(self, username: str) -> bool:
        """Checks whether the specified username is currently locked out."""
        normalized = username.strip()
        now = time.time()
        with self._lock:
            lockout_until = self._lockouts.get(normalized, 0.0)
            if now < lockout_until:
                return True
            if normalized in self._lockouts:
                self._lockouts.pop(normalized, None)
            return False

    def get_lockout_remaining(self, username: str) -> int:
        """Returns remaining lockout duration in whole seconds (0 if not locked out)."""
        normalized = username.strip()
        now = time.time()
        with self._lock:
            lockout_until = self._lockouts.get(normalized, 0.0)
            if now < lockout_until:
                return max(1, int(math.ceil(lockout_until - now)))
            if normalized in self._lockouts:
                self._lockouts.pop(normalized, None)
            return 0

    def authenticate(
        self, username: str, password: str
    ) -> Tuple[bool, Optional[str], bool, Optional[str]]:
        """
        Thread-safe authentication with per-username brute-force lockout protection.
        Returns (ok, role, is_admin, error_msg).
        """
        normalized = username.strip()
        now = time.time()

        with self._lock:
            lockout_until = self._lockouts.get(normalized, 0.0)
            if now < lockout_until:
                remaining = max(1, int(math.ceil(lockout_until - now)))
                return (
                    False,
                    None,
                    False,
                    f"Account locked due to excessive failed attempts. "
                    f"Please wait {remaining} seconds before retrying.",
                )
            if normalized in self._lockouts:
                self._lockouts.pop(normalized, None)

        valid, role_name, is_admin = self.verify_credentials(normalized, password)

        with self._lock:
            # Re-check lockout in case another concurrent request locked the user
            now = time.time()
            lockout_until = self._lockouts.get(normalized, 0.0)
            if now < lockout_until:
                remaining = max(1, int(math.ceil(lockout_until - now)))
                return (
                    False,
                    None,
                    False,
                    f"Account locked due to excessive failed attempts. "
                    f"Please wait {remaining} seconds before retrying.",
                )

            if valid:
                self._failed_attempts.pop(normalized, None)
                self._lockouts.pop(normalized, None)
                logger.info(
                    "User '%s' authenticated successfully as %s.",
                    normalized,
                    role_name,
                )
                return True, role_name, is_admin, None

            attempts = self._failed_attempts.get(normalized, 0) + 1
            max_attempts = max(1, self.auth_config.max_failed_logins)

            if attempts >= max_attempts:
                lockout_secs = max(1, self.auth_config.lockout_seconds)
                self._lockouts[normalized] = now + lockout_secs
                self._failed_attempts.pop(normalized, None)
                logger.warning(
                    "Brute force lockout triggered for user '%s' (%ds).",
                    normalized,
                    lockout_secs,
                )
                return (
                    False,
                    None,
                    False,
                    f"Too many failed attempts! Locked out for {lockout_secs} seconds.",
                )

            self._failed_attempts[normalized] = attempts
            remaining_attempts = max_attempts - attempts
            return (
                False,
                None,
                False,
                f"Invalid credentials. ({remaining_attempts} attempts remaining)",
            )
