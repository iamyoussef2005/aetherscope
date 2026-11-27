"""
AetherScope: Authentication & RBAC Test Suite
=============================================
Pure-Python unit tests for PBKDF2 password hashing, credential validation,
secret file persistence, absence of plaintext `raw_temp`, and server-side
brute-force lockout & expiry mechanics.
Compatible with both pytest and python -m unittest.
"""

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from aetherscope.auth import SecurityAuthenticator
from aetherscope.config import AuthConfig


class TestSecurityAuthenticator(unittest.TestCase):
    """Tests password hashing, secret persistence, RBAC, and brute-force lockout."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.data_dir = Path(self.tmp_dir.name)
        self.auth_cfg = AuthConfig(
            auth_enabled=True,
            admin_username="admin",
            admin_password=None,
            analyst_username="analyst",
            analyst_password=None,
            max_failed_logins=3,
            lockout_seconds=5,
        )
        # Suppress first-run stderr banner during test setup
        with redirect_stderr(io.StringIO()):
            self.auth_engine = SecurityAuthenticator(
                auth_config=self.auth_cfg,
                data_dir=self.data_dir,
            )

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_password_hashing_salted(self) -> None:
        """Verifies that salting produces different hashes for identical passwords."""
        pass1 = "SecretPass123"
        h1 = self.auth_engine.hash_password(pass1)
        h2 = self.auth_engine.hash_password(pass1)

        self.assertNotEqual(h1["salt"], h2["salt"])
        self.assertNotEqual(h1["hash"], h2["hash"])
        self.assertEqual(len(h1["hash"]), 64)  # SHA-256 hex length

    def test_no_raw_temp_in_user_store(self) -> None:
        """Verifies plaintext passwords are never retained in _user_store."""
        for username, record in self.auth_engine._user_store.items():
            self.assertNotIn("raw_temp", record, f"raw_temp leaked in _user_store[{username}]")
            self.assertIn("hash", record)
            self.assertIn("salt", record)

    def test_secret_file_persistence_and_reload(self) -> None:
        """Verifies generated secrets persist to disk and reload silently without changing."""
        admin_secret_path = self.data_dir / ".admin_secret"
        analyst_secret_path = self.data_dir / ".analyst_secret"
        self.assertTrue(admin_secret_path.exists())
        self.assertTrue(analyst_secret_path.exists())

        admin_pass = admin_secret_path.read_text(encoding="utf-8").strip()
        analyst_pass = analyst_secret_path.read_text(encoding="utf-8").strip()
        self.assertTrue(admin_pass.startswith("AS_"))
        self.assertTrue(analyst_pass.startswith("AS_"))

        # Subsequent load must reuse persisted secrets and NOT emit first-run banner
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            reloaded = SecurityAuthenticator(
                auth_config=self.auth_cfg,
                data_dir=self.data_dir,
            )
        self.assertEqual(stderr_buf.getvalue(), "")

        ok_admin, role_admin, is_admin, err_admin = reloaded.authenticate("admin", admin_pass)
        self.assertTrue(ok_admin)
        self.assertTrue(is_admin)
        self.assertEqual(role_admin, "SOC Administrator")
        self.assertIsNone(err_admin)

        ok_analyst, role_analyst, is_analyst_admin, err_analyst = reloaded.authenticate(
            "analyst", analyst_pass
        )
        self.assertTrue(ok_analyst)
        self.assertFalse(is_analyst_admin)
        self.assertEqual(role_analyst, "Security Analyst")
        self.assertIsNone(err_analyst)

    def test_verify_valid_and_invalid_credentials(self) -> None:
        """Verifies correct credentials succeed and invalid credentials/users fail."""
        admin_pass = (self.data_dir / ".admin_secret").read_text(encoding="utf-8").strip()

        valid, role, is_admin = self.auth_engine.verify_credentials("admin", admin_pass)
        self.assertTrue(valid)
        self.assertTrue(is_admin)
        self.assertEqual(role, "SOC Administrator")

        bad_valid, bad_role, bad_admin = self.auth_engine.verify_credentials("admin", "WrongPassword!")
        self.assertFalse(bad_valid)
        self.assertIsNone(bad_role)
        self.assertFalse(bad_admin)

        unk_valid, unk_role, unk_admin = self.auth_engine.verify_credentials(
            "non_existent_user", "AnyPassword123"
        )
        self.assertFalse(unk_valid)
        self.assertIsNone(unk_role)
        self.assertFalse(unk_admin)

    def test_bruteforce_lockout_and_expiry(self) -> None:
        """Verifies server-side lockout triggers on max failures and clears after expiry."""
        admin_pass = (self.data_dir / ".admin_secret").read_text(encoding="utf-8").strip()
        fake_now = 1_700_000_000.0

        with patch("aetherscope.auth.time.time", side_effect=lambda: fake_now):
            # Attempts 1 and 2 fail without locking
            for expected_remaining in (2, 1):
                ok, role, is_admin, err = self.auth_engine.authenticate("admin", "bad-pass")
                self.assertFalse(ok)
                self.assertIsNone(role)
                self.assertFalse(is_admin)
                self.assertIn(f"{expected_remaining} attempts remaining", err or "")
                self.assertFalse(self.auth_engine.is_locked_out("admin"))

            # Attempt 3 hits max_failed_logins=3 and locks the account for 5s
            ok, _, _, err = self.auth_engine.authenticate("admin", "bad-pass")
            self.assertFalse(ok)
            self.assertIn("Locked out for 5 seconds", err or "")
            self.assertTrue(self.auth_engine.is_locked_out("admin"))
            self.assertEqual(self.auth_engine.get_lockout_remaining("admin"), 5)

            # Even the valid password is rejected while locked out
            ok_during_lock, _, _, err_during_lock = self.auth_engine.authenticate(
                "admin", admin_pass
            )
            self.assertFalse(ok_during_lock)
            self.assertIn("Account locked", err_during_lock or "")

            # Advance time past lockout_seconds (5s)
            fake_now += 6.0
            self.assertFalse(self.auth_engine.is_locked_out("admin"))
            self.assertEqual(self.auth_engine.get_lockout_remaining("admin"), 0)

            # Valid credentials now succeed
            ok_after, role_after, is_admin_after, err_after = self.auth_engine.authenticate(
                "admin", admin_pass
            )
            self.assertTrue(ok_after)
            self.assertTrue(is_admin_after)
            self.assertEqual(role_after, "SOC Administrator")
            self.assertIsNone(err_after)


if __name__ == "__main__":
    unittest.main()
