"""
Тести життєвого циклу токенів довіри: валідація, хешування,
закінчення терміну дії, обмеження використань, відкликання.

Шлях у проєкті: backend/tests/test_trust_tokens.py
"""

import pytest
import hashlib
from datetime import datetime, timedelta

from app.services.authorization_service import AuthorizationService


class TestTokenHashing:
    """Перевірка хешування токенів."""

    def test_hash_is_sha256(self):
        """Хеш токену — це SHA-256 у hex-форматі (64 символи)."""
        raw_token = "test_token_value_123"
        token_hash = AuthorizationService._hash_token(raw_token)

        assert len(token_hash) == 64
        # Hex рядок: лише символи 0-9 та a-f
        assert all(c in "0123456789abcdef" for c in token_hash)

    def test_hash_is_deterministic(self):
        """Один і той самий токен дає один і той самий хеш."""
        raw_token = "test_token_value"
        hash1 = AuthorizationService._hash_token(raw_token)
        hash2 = AuthorizationService._hash_token(raw_token)
        assert hash1 == hash2

    def test_different_tokens_give_different_hashes(self):
        """Різні токени дають різні хеші."""
        hash1 = AuthorizationService._hash_token("token_a")
        hash2 = AuthorizationService._hash_token("token_b")
        assert hash1 != hash2

    def test_hash_matches_python_sha256(self):
        """Хеш збігається з стандартним обчисленням SHA-256."""
        raw_token = "verify_me"
        expected = hashlib.sha256(raw_token.encode()).hexdigest()
        actual = AuthorizationService._hash_token(raw_token)
        assert actual == expected


class TestTokenValidity:
    """Перевірка стану валідності токену."""

    def test_fresh_token_is_valid(self, make_token):
        """Новий токен у межах терміну дії — валідний."""
        token = make_token(valid_minutes=60)
        assert token.is_valid() is True
        assert token.is_expired() is False

    def test_expired_token_is_invalid(self, make_token):
        """Прострочений токен невалідний."""
        token = make_token(valid_minutes=-10)  # вже минув
        assert token.is_expired() is True
        assert token.is_valid() is False

    def test_revoked_token_is_invalid(self, make_token):
        """Відкликаний токен невалідний."""
        token = make_token(is_revoked=True)
        assert token.is_valid() is False

    def test_exhausted_token_is_invalid(self, make_token):
        """Токен з вичерпаною квотою використань — невалідний."""
        token = make_token(max_uses=1, usage_count=1)
        assert token.is_valid() is False

    def test_partially_used_token_still_valid(self, make_token):
        """Токен з max_uses>1 та залишком використань — валідний."""
        token = make_token(max_uses=5, usage_count=2)
        assert token.is_valid() is True


class TestTokenLifecycle:
    """Перевірка переходів стану токену."""

    def test_token_becomes_invalid_after_max_uses(self, make_token):
        """Симуляція послідовних використань до вичерпання квоти."""
        token = make_token(max_uses=3, usage_count=0)
        assert token.is_valid()

        token.usage_count = 1
        assert token.is_valid()  # ще є запас

        token.usage_count = 3  # квота вичерпана
        assert not token.is_valid()

    def test_revocation_invalidates_token_immediately(self, make_token):
        """Відкликання робить токен невалідним негайно."""
        token = make_token(valid_minutes=60)
        assert token.is_valid()

        token.is_revoked = True
        assert not token.is_valid()

    def test_expired_token_invalid_regardless_of_uses(self, make_token):
        """Прострочений токен невалідний навіть якщо є залишок використань."""
        token = make_token(valid_minutes=-1, max_uses=10, usage_count=0)
        assert not token.is_valid()
