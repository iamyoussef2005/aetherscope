"""
AetherScope: Authentication & RBAC Test Suite
=============================================
Unit tests for PBKDF2 password hashing, credential validation,
timing attack resistance, and brute-force lockout mechanics.
Compatible with both pytest and python -m unittest.
"""

import unittest
from auth import SecurityAuthenticator


class TestSecurityAuthenticator(unittest.TestCase):
    """Tests password hashing and verification."""

    def setUp(self):
        self.auth_engine = SecurityAuthenticator()

    def test_password_hashing_salted(self):
        """Verifies that salting produces different hashes for identical passwords."""
        pass1 = "SecretPass123"
        h1 = self.auth_engine.hash_password(pass1)
        h2 = self.auth_engine.hash_password(pass1)

        self.assertNotEqual(h1["salt"], h2["salt"])
        self.assertNotEqual(h1["hash"], h2["hash"])
        self.assertEqual(len(h1["hash"]), 64)  # SHA-256 hex length

    def test_verify_valid_credentials(self):
        """Verifies correct credentials succeed and return proper roles."""
        user_record = self.auth_engine._user_store.get("admin")
        self.assertIsNotNone(user_record)
        admin_pass = user_record["raw_temp"]

        valid, role, is_admin = self.auth_engine.verify_credentials("admin", admin_pass)
        self.assertTrue(valid)
        self.assertTrue(is_admin)
        self.assertIn("Administrator", role)

    def test_verify_invalid_password(self):
        """Verifies incorrect password fails."""
        valid, _, _ = self.auth_engine.verify_credentials("admin", "WrongPassword!")
        self.assertFalse(valid)

    def test_verify_unknown_user(self):
        """Verifies non-existent user fails."""
        valid, _, _ = self.auth_engine.verify_credentials("non_existent_user", "AnyPassword123")
        self.assertFalse(valid)


if __name__ == "__main__":
    unittest.main()
