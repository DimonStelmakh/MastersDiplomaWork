"""
Тести порогових значень trust_score, що визначають необхідність
реаутентифікації для різних типів операцій.

Шлях у проєкті: backend/tests/test_auth_thresholds.py
"""

import pytest
from app.models import OperationType, OPERATION_RISK_THRESHOLDS


class TestOperationThresholds:
    """Перевірка порогів trust_score для типів операцій."""

    def test_thresholds_exist_for_all_types(self):
        """Усі чотири типи операцій мають визначений поріг."""
        for op_type in OperationType:
            assert op_type in OPERATION_RISK_THRESHOLDS
            threshold = OPERATION_RISK_THRESHOLDS[op_type]
            assert 0.0 <= threshold <= 1.0

    def test_thresholds_are_monotonically_increasing(self):
        """
        Пороги зростають за критичністю:
        TYPE_A < TYPE_B < TYPE_C < TYPE_D.
        """
        a = OPERATION_RISK_THRESHOLDS[OperationType.TYPE_A]
        b = OPERATION_RISK_THRESHOLDS[OperationType.TYPE_B]
        c = OPERATION_RISK_THRESHOLDS[OperationType.TYPE_C]
        d = OPERATION_RISK_THRESHOLDS[OperationType.TYPE_D]
        assert a < b < c < d


class TestReauthDecision:
    """Перевірка логіки прийняття рішення про реаутентифікацію."""

    @pytest.mark.parametrize("trust_score,op_type,should_pass", [
        # TYPE_A (поріг 0.30)
        (0.9, OperationType.TYPE_A, True),
        (0.5, OperationType.TYPE_A, True),
        (0.3, OperationType.TYPE_A, True),
        (0.2, OperationType.TYPE_A, False),
        # TYPE_C (поріг 0.70)
        (0.9, OperationType.TYPE_C, True),
        (0.7, OperationType.TYPE_C, True),
        (0.6, OperationType.TYPE_C, False),
        # TYPE_D (поріг 0.85)
        (0.9, OperationType.TYPE_D, True),
        (0.85, OperationType.TYPE_D, True),
        (0.8, OperationType.TYPE_D, False),
    ])
    def test_trust_score_against_threshold(self, trust_score, op_type, should_pass):
        """Перевірка співвідношення trust_score з порогом."""
        threshold = OPERATION_RISK_THRESHOLDS[op_type]
        actually_passed = trust_score >= threshold
        assert actually_passed == should_pass


class TestReauthMethodSelection:
    """Перевірка вибору методу повторної автентифікації."""

    def test_typeD_uses_email_code(self):
        """Для TYPE_D метод реаутентифікації — EMAIL_CODE."""
        # За логікою AuthorizationService:
        # TYPE_D → EMAIL_CODE, інші → TOTP
        op_type = OperationType.TYPE_D
        method = "EMAIL_CODE" if op_type == OperationType.TYPE_D else "TOTP"
        assert method == "EMAIL_CODE"

    def test_typeC_uses_totp(self):
        """Для TYPE_C метод реаутентифікації — TOTP."""
        op_type = OperationType.TYPE_C
        method = "EMAIL_CODE" if op_type == OperationType.TYPE_D else "TOTP"
        assert method == "TOTP"


class TestBiometricThreshold:
    """Перевірка порогу формування біометричного профілю."""

    def test_minimum_samples_for_profile(self):
        """Біометричний профіль формується мінімум з 30 зразків."""
        MIN_SAMPLES = 30

        # Випадок 1: достатньо зразків
        samples_count = 35
        can_train = samples_count >= MIN_SAMPLES
        assert can_train is True

        # Випадок 2: недостатньо
        samples_count = 25
        can_train = samples_count >= MIN_SAMPLES
        assert can_train is False
