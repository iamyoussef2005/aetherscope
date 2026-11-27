"""
AetherScope: Streamlit SOC Dashboard UI & RBAC Integration Tests
=================================================================
End-to-end headless UI tests using `streamlit.testing.v1.AppTest` covering:
1. Admin login and running Demo Replay directly from the dashboard.
2. Analyst login and strict RBAC enforcement (admin-only controls disabled).
"""

import shutil
import tempfile
import unittest
from pathlib import Path

import streamlit as st
from streamlit.testing.v1 import AppTest

from aetherscope.config import config

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


class TestDashboardUI(unittest.TestCase):
    """Tests authenticated SOC dashboard flows and RBAC enforcement."""

    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp()
        self._orig_db_path = config.db.db_path
        self._orig_admin_pw = config.auth.admin_password
        self._orig_analyst_pw = config.auth.analyst_password
        self._orig_auth_enabled = config.auth.auth_enabled

        config.db.db_path = Path(self.test_dir) / "ui_test.db"
        config.auth.auth_enabled = True
        config.auth.admin_password = "TestAdminPassword!99"
        config.auth.analyst_password = "TestAnalystPassword!99"
        st.cache_resource.clear()

    def tearDown(self) -> None:
        st.cache_resource.clear()
        config.db.db_path = self._orig_db_path
        config.auth.admin_password = self._orig_admin_pw
        config.auth.analyst_password = self._orig_analyst_pw
        config.auth.auth_enabled = self._orig_auth_enabled
        shutil.rmtree(self.test_dir, ignore_errors=True)

    @staticmethod
    def _login(at: AppTest, username: str, password: str) -> None:
        at.text_input[0].input(username)
        at.text_input[1].input(password)
        at.button[0].click().run()

    def test_admin_login_and_demo_replay(self) -> None:
        """Admin logs in, triggers Full Multi-Attack Demo, and sees populated threats."""
        at = AppTest.from_file(APP_PATH, default_timeout=20)
        at.run()
        self.assertFalse(at.exception)

        self._login(at, "admin", "TestAdminPassword!99")
        self.assertFalse(at.exception)
        self.assertTrue(at.session_state["authenticated"])
        self.assertTrue(at.session_state["is_admin"])

        # Trigger Full Multi-Attack Demo button
        demo_btn = next(b for b in at.button if "Full Multi-Attack Demo" in b.label)
        self.assertFalse(demo_btn.disabled)
        demo_btn.click().run()
        self.assertFalse(at.exception)

        summary = at.session_state["last_ingestion_summary"]
        self.assertEqual(summary["mode"], "DEMO")
        self.assertGreater(summary["packets_ingested"], 300)
        self.assertGreater(summary["alerts_generated"], 5)

    def test_analyst_rbac_restrictions(self) -> None:
        """Analyst logs in and all mutating/admin controls remain disabled."""
        at = AppTest.from_file(APP_PATH, default_timeout=20)
        at.run()
        self.assertFalse(at.exception)

        self._login(at, "analyst", "TestAnalystPassword!99")
        self.assertFalse(at.exception)
        self.assertTrue(at.session_state["authenticated"])
        self.assertFalse(at.session_state["is_admin"])

        restricted_labels = [
            "START",
            "CLEAR DB",
            "Recalibrate Baseline",
            "Send Test Notification",
            "Run Selected Scenario",
            "Full Multi-Attack Demo",
        ]
        for label_fragment in restricted_labels:
            matches = [b for b in at.button if label_fragment in b.label]
            self.assertTrue(matches, f"Expected button matching {label_fragment!r}")
            for btn in matches:
                self.assertTrue(
                    btn.disabled,
                    f"Button {btn.label!r} must be disabled for Security Analyst",
                )


if __name__ == "__main__":
    unittest.main()
