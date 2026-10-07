"""
Тести політики повторної автентифікації (step-up) перед операціями.

Політика (OPERATION_REAUTH_POLICY), поріг — settings.trust_score_threshold (0.7):
    TYPE_A, TYPE_B — повторна автентифікація не потрібна;
    TYPE_C         — TOTP, якщо trust_score < порогу;
    TYPE_D         — TOTP завжди; якщо trust_score < порогу — TOTP + код з пошти.

Шлях у проєкті: backend/tests/test_auth_thresholds.py
"""

import pytest
from unittest.mock import AsyncMock, MagicMock

from app.models import OperationType, OPERATION_REAUTH_POLICY, required_reauth_methods
from app.services.authorization_service import AuthorizationService

THRESHOLD = 0.7


class TestReauthPolicy:
    """Перевірка таблиці політик."""

    def test_policy_defined_for_all_types(self):
        for op_type in OperationType:
            assert OPERATION_REAUTH_POLICY[op_type] in {"none", "below_threshold", "always"}

    def test_policy_values(self):
        assert OPERATION_REAUTH_POLICY[OperationType.TYPE_A] == "none"
        assert OPERATION_REAUTH_POLICY[OperationType.TYPE_B] == "none"
        assert OPERATION_REAUTH_POLICY[OperationType.TYPE_C] == "below_threshold"
        assert OPERATION_REAUTH_POLICY[OperationType.TYPE_D] == "always"


class TestRequiredReauthMethods:
    """Перевірка вибору методів повторної автентифікації."""

    @pytest.mark.parametrize("trust_score,op_type,expected", [
        # TYPE_A / TYPE_B — ніколи
        (0.95, OperationType.TYPE_A, []),
        (0.10, OperationType.TYPE_A, []),
        (0.95, OperationType.TYPE_B, []),
        (0.10, OperationType.TYPE_B, []),
        # TYPE_C — лише нижче порогу, межа включно дозволяє
        (0.95, OperationType.TYPE_C, []),
        (0.70, OperationType.TYPE_C, []),
        (0.69, OperationType.TYPE_C, ["TOTP"]),
        (0.20, OperationType.TYPE_C, ["TOTP"]),
        # TYPE_D — завжди TOTP, нижче порогу ще й пошта
        (0.95, OperationType.TYPE_D, ["TOTP"]),
        (0.70, OperationType.TYPE_D, ["TOTP"]),
        (0.69, OperationType.TYPE_D, ["TOTP", "EMAIL_CODE"]),
        (0.20, OperationType.TYPE_D, ["TOTP", "EMAIL_CODE"]),
    ])
    def test_methods(self, trust_score, op_type, expected):
        assert required_reauth_methods(op_type, trust_score, THRESHOLD) == expected

    def test_email_only_added_below_threshold(self):
        """Код з пошти — ескалація лише при низькій довірі."""
        for op_type in OperationType:
            assert "EMAIL_CODE" not in required_reauth_methods(op_type, 0.99, THRESHOLD)


class TestTrustRequirementDecision:
    """Рішення сервісу авторизації з урахуванням підтвердження (reauth grant)."""

    @pytest.fixture
    def service(self, mock_db):
        redis = MagicMock()
        redis.client = MagicMock()
        redis.client.get = AsyncMock(return_value=None)
        return AuthorizationService(mock_db, redis)

    @pytest.mark.asyncio
    async def test_type_c_high_trust_allowed(self, service, make_session, make_operation):
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.9), make_operation(OperationType.TYPE_C),
            OperationType.TYPE_C, "own"
        )
        assert decision.allowed and not decision.requires_reauth

    @pytest.mark.asyncio
    async def test_type_c_low_trust_requires_totp(self, service, make_session, make_operation):
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.5), make_operation(OperationType.TYPE_C),
            OperationType.TYPE_C, "own"
        )
        assert not decision.allowed
        assert decision.requires_reauth
        assert decision.reauth_methods == ["TOTP"]
        assert decision.reason == "trust_below_threshold"

    @pytest.mark.asyncio
    async def test_type_d_always_requires_reauth(self, service, make_session, make_operation):
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.99), make_operation(OperationType.TYPE_D),
            OperationType.TYPE_D, "own"
        )
        assert not decision.allowed
        assert decision.reauth_methods == ["TOTP"]
        assert decision.reason == "reauth_always_required"

    @pytest.mark.asyncio
    async def test_type_d_low_trust_requires_totp_and_email(self, service, make_session, make_operation):
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.4), make_operation(OperationType.TYPE_D),
            OperationType.TYPE_D, "own"
        )
        assert decision.reauth_methods == ["TOTP", "EMAIL_CODE"]

    @pytest.mark.asyncio
    async def test_grant_allows_operation(self, service, make_session, make_operation):
        service.redis.client.get = AsyncMock(return_value="1")
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.4), make_operation(OperationType.TYPE_D),
            OperationType.TYPE_D, "own"
        )
        assert decision.allowed
        assert decision.details.get("reauth_grant_used") is True

    @pytest.mark.asyncio
    async def test_zero_trust_is_not_treated_as_full(self, service, make_session, make_operation):
        """trust_score = 0.0 не повинен трактуватися як 1.0."""
        decision = await service._check_trust_requirement(
            make_session(trust_score=0.0), make_operation(OperationType.TYPE_C),
            OperationType.TYPE_C, "own"
        )
        assert decision.requires_reauth


class TestBiometricThreshold:
    """Перевірка порогу формування біометричного профілю."""

    def test_minimum_samples_for_profile(self):
        from app.core.config import settings
        assert settings.min_training_samples == 30
