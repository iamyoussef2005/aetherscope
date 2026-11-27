"""
AetherScope: Streamlit Authentication UI Gate
=============================================
Provides the Streamlit login gate, session state helpers, and logout flow
backed by the pure-Python ``aetherscope.auth.SecurityAuthenticator``.
"""

import logging
from typing import Any, Dict, Optional

import streamlit as st

from aetherscope.auth import SecurityAuthenticator
from aetherscope.config import AuthConfig, config

logger = logging.getLogger("AetherScope.AuthUI")


def is_authenticated(auth_config: Optional[AuthConfig] = None) -> bool:
    """Checks whether the current Streamlit session is authenticated."""
    cfg = auth_config if auth_config is not None else config.auth
    if not cfg.auth_enabled:
        return True
    return bool(st.session_state.get("authenticated", False))


def get_current_user() -> Dict[str, Any]:
    """Retrieves the logged-in user profile from Streamlit session state."""
    return {
        "username": st.session_state.get("auth_user", "Anonymous"),
        "role": st.session_state.get("auth_role", "Guest"),
        "is_admin": bool(st.session_state.get("is_admin", False)),
    }


def logout() -> None:
    """Terminates the current session, clears user state, and triggers a rerun."""
    st.session_state["authenticated"] = False
    st.session_state.pop("auth_user", None)
    st.session_state.pop("auth_role", None)
    st.session_state.pop("is_admin", None)
    st.session_state.pop("login_attempted_user", None)
    st.rerun()


def render_login_gate(authenticator: SecurityAuthenticator) -> bool:
    """
    Renders the SOC login gate if the session is unauthenticated.

    Uses server-side lockout tracking from ``SecurityAuthenticator`` without any
    blocking sleep/rerun loops. Returns ``True`` if access is granted.
    """
    if not authenticator.auth_config.auth_enabled or is_authenticated(
        authenticator.auth_config
    ):
        return True

    _, col_login, _ = st.columns([1, 1.8, 1])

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
            username = username_input.strip()
            ok, role_name, is_admin, error_msg = authenticator.authenticate(
                username, password_input
            )
            if ok:
                st.session_state["authenticated"] = True
                st.session_state["auth_user"] = username
                st.session_state["auth_role"] = role_name or "Security Analyst"
                st.session_state["is_admin"] = bool(is_admin)
                st.session_state.pop("login_attempted_user", None)
                logger.info(
                    "User '%s' authenticated successfully as %s.",
                    username,
                    role_name,
                )
                st.toast(f"Welcome back, {username}!", icon="🛡️")
                st.rerun()
                return True

            st.session_state["login_attempted_user"] = username
            if authenticator.is_locked_out(username):
                remaining = authenticator.get_lockout_remaining(username)
                st.error(
                    error_msg
                    or f"Account locked due to excessive failed attempts. "
                    f"Please wait {remaining} seconds before retrying."
                )
            else:
                st.error(error_msg or "Invalid credentials.")
        else:
            attempted_user = st.session_state.get("login_attempted_user")
            if isinstance(attempted_user, str) and attempted_user:
                remaining = authenticator.get_lockout_remaining(attempted_user)
                if remaining > 0:
                    st.error(
                        f"Account '{attempted_user}' is locked due to excessive failed "
                        f"attempts. Please wait {remaining} seconds before retrying."
                    )

        st.caption(
            "Protected by PBKDF2-HMAC-SHA256 encryption. "
            "Initial credentials are generated in the server console and saved to "
            "`data/.admin_secret` and `data/.analyst_secret`."
        )

    return False
