"""
AetherScope: Authentication & Role-Based Access Control (RBAC) Module
=====================================================================
Provides secure session authentication for the SOC Dashboard using
PBKDF2-HMAC-SHA256 password hashing, timing-attack resistant verification,
brute-force lockout prevention, and role-based permissions (Admin & Analyst).
Automatically generates secure random credentials on initial launch if none
are configured via environment variables.
"""

import hashlib
import hmac
import logging
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import streamlit as st
from config import DATA_DIR, config

logger = logging.getLogger("AetherScope.Auth")


class SecurityAuthenticator:
    """Manages credentials hashing, session states, and brute-force prevention."""

    def __init__(self):
        self._user_store: Dict[str, Dict[str, Any]] = {}
        self._init_users()

    def _get_or_create_credential(self, env_val: Optional[str], file_name: str, default_suffix: str) -> str:
        """Retrieves password from environment, secret file, or generates a secure random one."""
        if env_val:
            return env_val

        secret_file = DATA_DIR / file_name
        if secret_file.exists():
            try:
                with open(secret_file, "r", encoding="utf-8") as f:
                    saved = f.read().strip()
                    if saved:
                        return saved
            except Exception as e:
                logger.warning(f"Could not read {secret_file}: {e}")

        # Generate a cryptographically secure random initial password
        random_pass = f"AS_{secrets.token_urlsafe(12)}_{default_suffix}"
        try:
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write(random_pass)
            if hasattr(os, "chmod"):
                os.chmod(secret_file, 0o600)
        except Exception as e:
            logger.warning(f"Could not write {secret_file}: {e}")

        return random_pass

    def _init_users(self) -> None:
        """Initializes salted password hashes for configured accounts without hardcoding."""
        admin_user = config.auth.admin_username
        analyst_user = config.auth.analyst_username

        admin_pass = self._get_or_create_credential(
            config.auth.admin_password, ".admin_secret", "Adm!"
        )
        analyst_pass = self._get_or_create_credential(
            config.auth.analyst_password, ".analyst_secret", "Ana!"
        )

        self._user_store[admin_user] = {
            **self.hash_password(admin_pass),
            "role": "SOC Administrator",
            "is_admin": True,
            "raw_temp": admin_pass,
        }
        self._user_store[analyst_user] = {
            **self.hash_password(analyst_pass),
            "role": "Security Analyst",
            "is_admin": False,
            "raw_temp": analyst_pass,
        }

        # Print initial security banner to console once
        self._display_first_run_credentials(admin_user, admin_pass, analyst_user, analyst_pass)

    def _display_first_run_credentials(self, admin_u: str, admin_p: str, ana_u: str, ana_p: str) -> None:
        """Outputs generated credentials notice to terminal on startup."""
        if not config.auth.admin_password or not config.auth.analyst_password:
            print("\n" + "=" * 72, file=sys.stderr)
            print(" [AetherScope Security Notice: Initial Launch Credentials]", file=sys.stderr)
            print("=" * 72, file=sys.stderr)
            print(f" * Administrator Account : {admin_u}", file=sys.stderr)
            print(f" * Administrator Password: {admin_p}", file=sys.stderr)
            print(f" * Security Analyst Account: {ana_u}", file=sys.stderr)
            print(f" * Security Analyst Password: {ana_p}", file=sys.stderr)
            print("-" * 72, file=sys.stderr)
            print(" [!] Passwords persisted to data/.admin_secret & data/.analyst_secret", file=sys.stderr)
            print(" [!] To override, set AETHERSCOPE_ADMIN_PASSWORD in environment/Docker.", file=sys.stderr)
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

    def verify_credentials(self, username: str, password: str) -> Tuple[bool, Optional[str], bool]:
        """
        Verifies login credentials using constant-time string comparison.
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

    @staticmethod
    def is_authenticated() -> bool:
        """Checks if current session is authenticated."""
        if not config.auth.auth_enabled:
            return True
        return st.session_state.get("authenticated", False)

    @staticmethod
    def get_current_user() -> Dict[str, Any]:
        """Retrieves logged-in user profile from session state."""
        return {
            "username": st.session_state.get("auth_user", "Anonymous"),
            "role": st.session_state.get("auth_role", "Guest"),
            "is_admin": st.session_state.get("is_admin", False),
        }

    @staticmethod
    def logout() -> None:
        """Terminates session and clears credentials from state."""
        st.session_state["authenticated"] = False
        st.session_state.pop("auth_user", None)
        st.session_state.pop("auth_role", None)
        st.session_state.pop("is_admin", None)
        st.rerun()

    def render_login_gate(self) -> bool:
        """
        Renders the secure SOC login gate modal if unauthenticated.
        Returns True if authenticated and access is granted.
        """
        if not config.auth.auth_enabled or self.is_authenticated():
            return True

        # Initialize rate limiting state in session
        if "failed_logins" not in st.session_state:
            st.session_state["failed_logins"] = 0
        if "lockout_until" not in st.session_state:
            st.session_state["lockout_until"] = 0.0

        now = time.time()
        lockout_time = st.session_state["lockout_until"]

        # Check brute force lockout
        if now < lockout_time:
            remaining = int(lockout_time - now)
            st.error(
                f"Account locked due to excessive failed attempts. "
                f"Please wait {remaining} seconds before retrying."
            )
            time.sleep(1)
            st.rerun()
            return False

        # Render Login Card
        col_space1, col_login, col_space2 = st.columns([1, 1.8, 1])

        with col_login:
            st.markdown(
                """
                <div style="background: linear-gradient(135deg, #131b2e 0%, #1e293b 100%);
                            border: 1px solid #38bdf8; border-radius: 12px; padding: 24px;
                            box-shadow: 0 8px 24px rgba(0, 0, 0, 0.6); margin-top: 50px;">
                    <div style="text-align: center; margin-bottom: 16px;">
                        <span style="font-size: 2.8rem;">📡</span>
                        <h2 style="color: #f8fafc; margin: 4px 0 0 0; font-size: 1.6rem;">AetherScope SOC Access</h2>
                        <div style="color: #94a3b8; font-size: 0.85rem;">Authentication Required for Network Telemetry</div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            with st.form("aetherscope_login_form"):
                username_input = st.text_input(
                    "Username",
                    placeholder="e.g. admin or analyst",
                    autocomplete="username",
                )
                password_input = st.text_input(
                    "Password",
                    type="password",
                    placeholder="Enter security passphrase",
                    autocomplete="current-password",
                )
                submitted = st.form_submit_button(
                    "ACCESS OPERATIONS CENTER",
                    type="primary",
                    use_container_width=True,
                )

                if submitted:
                    valid, role_name, is_admin = self.verify_credentials(
                        username_input.strip(), password_input
                    )
                    if valid:
                        st.session_state["authenticated"] = True
                        st.session_state["auth_user"] = username_input.strip()
                        st.session_state["auth_role"] = role_name
                        st.session_state["is_admin"] = is_admin
                        st.session_state["failed_logins"] = 0
                        logger.info(f"User '{username_input}' authenticated successfully as {role_name}.")
                        st.toast(f"Welcome back, {username_input}!", icon="🛡️")
                        st.rerun()
                    else:
                        st.session_state["failed_logins"] += 1
                        attempts = st.session_state["failed_logins"]
                        max_att = config.auth.max_failed_logins

                        if attempts >= max_att:
                            st.session_state["lockout_until"] = now + config.auth.lockout_seconds
                            st.session_state["failed_logins"] = 0
                            logger.warning(f"Brute force lockout triggered for user '{username_input}'.")
                            st.error(f"Too many failed attempts! Locked out for {config.auth.lockout_seconds}s.")
                            st.rerun()
                        else:
                            st.error(f"Invalid credentials. ({attempts}/{max_att} attempts remaining)")

            st.caption(
                "Protected by PBKDF2-HMAC-SHA256 encryption. "
                "Initial credentials generated in server console and saved to <code>data/.admin_secret</code>."
            )

        return False


# Global singleton authenticator instance
auth = SecurityAuthenticator()
