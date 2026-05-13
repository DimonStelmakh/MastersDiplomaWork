"""
Тести RBAC: перевірка матриць мінімальних ролей для самостійного
виконання та виконання через токен делегування.

Шлях у проєкті: backend/tests/test_authorization_rbac.py
"""

import pytest
from app.models import UserRole, OperationType
from app.models import (
    ROLE_HIERARCHY, OPERATION_OWN_MIN_ROLE, OPERATION_DELEGATED_MIN_ROLE
)


# ============================================================
# Матриця "власної" ролі (самостійне виконання)
# ============================================================

class TestOwnRoleMatrix:
    """Перевірка дозволу самостійного виконання за роллю."""

    @pytest.mark.parametrize("user_role,op_type,should_allow", [
        # STUDENT — лише TYPE_A
        (UserRole.STUDENT, OperationType.TYPE_A, True),
        (UserRole.STUDENT, OperationType.TYPE_B, False),
        (UserRole.STUDENT, OperationType.TYPE_C, False),
        (UserRole.STUDENT, OperationType.TYPE_D, False),
        # STAFF — TYPE_A і TYPE_B
        (UserRole.STAFF, OperationType.TYPE_A, True),
        (UserRole.STAFF, OperationType.TYPE_B, True),
        (UserRole.STAFF, OperationType.TYPE_C, False),
        (UserRole.STAFF, OperationType.TYPE_D, False),
        # SENIOR_STAFF — TYPE_A, B, C
        (UserRole.SENIOR_STAFF, OperationType.TYPE_A, True),
        (UserRole.SENIOR_STAFF, OperationType.TYPE_B, True),
        (UserRole.SENIOR_STAFF, OperationType.TYPE_C, True),
        (UserRole.SENIOR_STAFF, OperationType.TYPE_D, False),
        # SUPER_ADMIN — все
        (UserRole.SUPER_ADMIN, OperationType.TYPE_A, True),
        (UserRole.SUPER_ADMIN, OperationType.TYPE_B, True),
        (UserRole.SUPER_ADMIN, OperationType.TYPE_C, True),
        (UserRole.SUPER_ADMIN, OperationType.TYPE_D, True),
    ])
    def test_own_role_matrix(self, user_role, op_type, should_allow):
        """Перевіряє, чи дозволено самостійне виконання за матрицею OWN."""
        user_level = ROLE_HIERARCHY[user_role]
        required_level = ROLE_HIERARCHY[OPERATION_OWN_MIN_ROLE[op_type]]
        actually_allowed = user_level >= required_level
        assert actually_allowed == should_allow, (
            f"{user_role.value} → {op_type.value}: "
            f"очікувалось allow={should_allow}, отримано allow={actually_allowed}"
        )


# ============================================================
# Матриця делегованої ролі (виконання через токен)
# ============================================================

class TestDelegatedRoleMatrix:
    """Перевірка дозволу делегованого виконання за роллю отримувача токену."""

    @pytest.mark.parametrize("recipient_role,op_type,can_use_token", [
        # TYPE_C: STAFF і вище можуть бути отримувачами токену
        (UserRole.STUDENT, OperationType.TYPE_C, False),
        (UserRole.STAFF, OperationType.TYPE_C, True),
        (UserRole.SENIOR_STAFF, OperationType.TYPE_C, True),
        # TYPE_D: SENIOR_STAFF і вище можуть бути отримувачами
        (UserRole.STUDENT, OperationType.TYPE_D, False),
        (UserRole.STAFF, OperationType.TYPE_D, False),
        (UserRole.SENIOR_STAFF, OperationType.TYPE_D, True),
    ])
    def test_delegated_role_matrix(self, recipient_role, op_type, can_use_token):
        """Перевіряє можливість прийняття делегування за роллю."""
        recipient_level = ROLE_HIERARCHY[recipient_role]
        required_level = ROLE_HIERARCHY[OPERATION_DELEGATED_MIN_ROLE[op_type]]
        actually_can = recipient_level >= required_level
        assert actually_can == can_use_token


# ============================================================
# Узгодженість матриць
# ============================================================

class TestMatricesConsistency:
    """Перевірка узгодженості між двома матрицями ролей."""

    @pytest.mark.parametrize("op_type", list(OperationType))
    def test_delegated_role_is_not_higher_than_own(self, op_type):
        """
        Мінімальна роль для делегування не може бути вищою за
        мінімальну для самостійного виконання — інакше токен не мав би сенсу.
        """
        own_level = ROLE_HIERARCHY[OPERATION_OWN_MIN_ROLE[op_type]]
        delegated_level = ROLE_HIERARCHY[OPERATION_DELEGATED_MIN_ROLE[op_type]]
        assert delegated_level <= own_level, (
            f"Для {op_type.value} delegated_min_role > own_min_role — це некоректно"
        )

    def test_role_hierarchy_is_strict(self):
        """Перевіряє, що ієрархія ролей строго зростаюча."""
        levels = [
            ROLE_HIERARCHY[UserRole.STUDENT],
            ROLE_HIERARCHY[UserRole.STAFF],
            ROLE_HIERARCHY[UserRole.SENIOR_STAFF],
            ROLE_HIERARCHY[UserRole.SUPER_ADMIN],
        ]
        assert levels == sorted(levels)
        assert len(set(levels)) == 4  # унікальні значення
