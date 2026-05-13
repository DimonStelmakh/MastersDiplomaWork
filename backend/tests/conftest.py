"""
Спільні фікстури для тестів.

Шлях у проєкті: backend/tests/conftest.py
"""

import pytest
from unittest.mock import MagicMock, AsyncMock
from uuid import uuid4
from datetime import datetime, timedelta

from app.models import (
    User, Session, Operation, TrustToken,
    UserRole, OperationType
)


@pytest.fixture
def make_user():
    """Фабрика користувачів різних ролей."""
    def _make_user(role: UserRole = UserRole.STUDENT, username: str = None):
        user = MagicMock(spec=User)
        user.id = uuid4()
        user.username = username or f"user_{role.value.lower()}"
        user.email = f"{user.username}@kpi.ua"
        user.role = role.value
        user.is_active = True
        user.is_verified = True
        return user
    return _make_user


@pytest.fixture
def make_session():
    """Фабрика сесій з налаштовуваним trust_score."""
    def _make_session(user_id=None, trust_score: float = 0.9, mfa_verified: bool = True):
        session = MagicMock(spec=Session)
        session.id = uuid4()
        session.user_id = user_id or uuid4()
        session.trust_score = trust_score
        session.mfa_verified = mfa_verified
        session.is_active = True
        session.expires_at = datetime.utcnow() + timedelta(hours=1)
        return session
    return _make_session


@pytest.fixture
def make_operation():
    """Фабрика операцій довідника."""
    def _make_operation(op_type: OperationType = OperationType.TYPE_A,
                        name: str = "test_operation"):
        op = MagicMock(spec=Operation)
        op.id = uuid4()
        op.operation_name = name
        op.operation_type = op_type.value
        op.description = f"Test op {name}"
        op.is_active = True
        return op
    return _make_operation


@pytest.fixture
def make_token():
    """Фабрика валідних токенів довіри."""
    def _make_token(
        operation_id=None,
        issued_to_id=None,
        valid_minutes: int = 60,
        max_uses: int = 1,
        usage_count: int = 0,
        is_revoked: bool = False
    ):
        token = MagicMock(spec=TrustToken)
        token.id = uuid4()
        token.token_hash = "a" * 64
        token.operation_id = operation_id or uuid4()
        token.issued_by_user_id = uuid4()
        token.issued_to_user_id = issued_to_id or uuid4()
        token.valid_until = datetime.utcnow() + timedelta(minutes=valid_minutes)
        token.is_revoked = is_revoked
        token.max_uses = max_uses
        token.usage_count = usage_count

        # Реалізація методів is_valid та is_expired
        token.is_expired = lambda: token.valid_until < datetime.utcnow()
        token.is_valid = lambda: (
            not token.is_revoked
            and not token.is_expired()
            and token.usage_count < token.max_uses
        )
        return token
    return _make_token


@pytest.fixture
def mock_db():
    """Макет асинхронної сесії бази даних."""
    db = AsyncMock()
    db.add = MagicMock()
    db.flush = AsyncMock()
    db.commit = AsyncMock()
    db.rollback = AsyncMock()
    return db


@pytest.fixture
def mock_redis():
    """Макет клієнта Redis."""
    redis = MagicMock()
    redis.get = AsyncMock(return_value=None)
    redis.set = AsyncMock(return_value=True)
    redis.delete = AsyncMock(return_value=1)
    return redis
