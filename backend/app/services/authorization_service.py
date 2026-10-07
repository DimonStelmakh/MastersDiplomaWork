"""
Сервіс авторизації (Authorization Service) — версія 2.0.

Реалізує:
1. RBAC з двома рівнями ролей:
   - OWN_MIN_ROLE — для самостійного виконання
   - DELEGATED_MIN_ROLE — для виконання через токен делегування
2. Адаптивна повторна автентифікація (step-up) на основі trust_score
   з єдиним порогом settings.trust_score_threshold, незалежна від
   шляху отримання дозволу (власна роль чи токен).
3. TrustToken з прив'язкою до конкретної операції (operation_id),
   SHA-256 хешуванням значення токену та підтримкою декількох використань.

ПОТІК ПРИЙНЯТТЯ РІШЕННЯ:
    1. Знайти операцію в довіднику за operation_id.
    2. Якщо роль користувача ≥ OWN_MIN_ROLE — шлях "own" (без токену).
    3. Інакше, якщо є валідний токен ТА роль ≥ DELEGATED_MIN_ROLE — шлях "delegated".
    4. Інакше — відмова (insufficient_role).
    5. Застосувати політику повторної автентифікації (OPERATION_REAUTH_POLICY):
       TYPE_A/B — не потрібна; TYPE_C — TOTP, якщо trust_score < порогу;
       TYPE_D — TOTP завжди, при trust_score < порогу — TOTP + код з пошти.
    6. Якщо потрібна і немає свіжого підтвердження — повернути
       requires_reauth=True (БЕЗ споживання токену).
    7. Інакше — дозволити, спожити токен і підтвердження (якщо використовувались).

Шлях у проєкті: backend/app/services/authorization_service.py
"""

from datetime import datetime, timedelta
from typing import Dict, Any, Optional, Tuple, List
from uuid import UUID
import secrets
import hashlib
import json
import random
import string
import logging

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.models import (
    User, Session, Operation, OperationExecution, TrustToken, SecurityEvent,
    UserRole, OperationType, EventType, ExecutionStatus,
    ROLE_HIERARCHY, OPERATION_OWN_MIN_ROLE, OPERATION_DELEGATED_MIN_ROLE,
    required_reauth_methods
)
from app.core.config import settings
from app.core.redis import RedisClient
from app.core.security import verify_totp
from app.services.email_service import email_service

logger = logging.getLogger(__name__)


class AuthorizationDecision:
    """
    Результат рішення про авторизацію.

    Інкапсулює рішення з усіма деталями для коректної реакції виклична сторони:
    дозволити, відмовити або запитати реаутентифікацію.
    """
    def __init__(
        self,
        allowed: bool,
        reason: Optional[str] = None,
        requires_reauth: bool = False,
        reauth_method: Optional[str] = None,
        reauth_methods: Optional[List[str]] = None,
        used_trust_token: Optional["TrustToken"] = None,
        role_path: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ):
        self.allowed = allowed
        self.reason = reason
        self.requires_reauth = requires_reauth
        self.reauth_method = reauth_method
        self.reauth_methods = reauth_methods or ([reauth_method] if reauth_method else [])
        self.used_trust_token = used_trust_token
        self.role_path = role_path  # "own" або "delegated"
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "requires_reauth": self.requires_reauth,
            "reauth_method": self.reauth_method,
            "reauth_methods": self.reauth_methods,
            "role_path": self.role_path,
            "used_trust_token_id": str(self.used_trust_token.id) if self.used_trust_token else None,
            "details": self.details
        }


class AuthorizationService:
    """Центральний сервіс авторизації Smart Energy Lab."""

    def __init__(self, db: AsyncSession, redis: RedisClient):
        self.db = db
        self.redis = redis

    # ============================================================
    # ОСНОВНА АВТОРИЗАЦІЯ
    # ============================================================

    async def authorize_operation(
        self,
        user: User,
        session: Session,
        operation_id: UUID,
        trust_token: Optional[str] = None
    ) -> AuthorizationDecision:
        """
        Головна точка входу для перевірки авторизації.

        Параметри:
            user: користувач, що виконує операцію.
            session: поточна сесія користувача.
            operation_id: ідентифікатор операції з довідника.
            trust_token: сирий токен делегування (опційно).
        """
        # Отримуємо операцію з довідника
        op_result = await self.db.execute(
            select(Operation).where(Operation.id == operation_id)
        )
        operation = op_result.scalar_one_or_none()

        if not operation:
            return AuthorizationDecision(
                allowed=False,
                reason="operation_not_found",
                details={"operation_id": str(operation_id)}
            )

        if not operation.is_active:
            return AuthorizationDecision(
                allowed=False,
                reason="operation_disabled",
                details={"operation_name": operation.operation_name}
            )

        try:
            op_type = OperationType(operation.operation_type)
        except ValueError:
            logger.error(f"Operation has invalid type: {operation.operation_type}")
            return AuthorizationDecision(allowed=False, reason="invalid_operation_type")

        logger.info(
            f"Authorize: user={user.username} role={user.role} "
            f"operation={operation.operation_name} type={op_type.value} "
            f"has_token={trust_token is not None}"
        )

        # 1. Перевірка ролі (з урахуванням можливого делегування)
        role_result = await self._check_role_access(
            user=user, operation=operation, op_type=op_type, raw_token=trust_token
        )
        if not role_result["allowed"]:
            return AuthorizationDecision(
                allowed=False,
                reason=role_result["reason"],
                details=role_result["details"]
            )

        used_token: Optional[TrustToken] = role_result.get("token")
        role_path: str = role_result["role_path"]

        # 2. Політика повторної автентифікації (незалежно від шляху отримання дозволу)
        trust_check = await self._check_trust_requirement(
            session=session, operation=operation, op_type=op_type, role_path=role_path
        )
        if not trust_check.allowed:
            # ВАЖЛИВО: токен НЕ споживаємо при reauth_required —
            # користувач спробує знову після успішної реаутентифікації.
            trust_check.details["operation_name"] = operation.operation_name
            return trust_check

        # 3. Все ОК — споживаємо токен (якщо використовувався) і одноразове
        #    підтвердження повторної автентифікації, після чого дозволяємо
        if used_token:
            await self._consume_trust_token(used_token)
        if trust_check.details.get("reauth_grant_used"):
            await self.redis.client.delete(self._grant_key(session.id, operation.id))

        return AuthorizationDecision(
            allowed=True,
            role_path=role_path,
            used_trust_token=used_token,
            details={
                "operation_name": operation.operation_name,
                "operation_type": op_type.value,
                "trust_score": session.trust_score,
                "role_path": role_path,
                "reauth_grant_used": bool(trust_check.details.get("reauth_grant_used"))
            }
        )

    # ============================================================
    # RBAC: ПЕРЕВІРКА РОЛІ
    # ============================================================

    async def _check_role_access(
        self,
        user: User,
        operation: Operation,
        op_type: OperationType,
        raw_token: Optional[str]
    ) -> Dict[str, Any]:
        """
        Перевіряє, чи дозволяє роль користувача виконання операції.

        Спочатку перевіряємо "власну" роль, потім за наявності токену —
        делеговану. Повертає словник з ключами allowed, reason, details,
        role_path, token (TrustToken | None).
        """
        try:
            user_role = UserRole(user.role)
        except ValueError:
            return {
                "allowed": False, "reason": "invalid_user_role",
                "details": {"user_role": user.role}, "role_path": None
            }

        user_level = ROLE_HIERARCHY[user_role]
        own_required_role = OPERATION_OWN_MIN_ROLE[op_type]
        own_required_level = ROLE_HIERARCHY[own_required_role]

        # Шлях "own" — самостійне виконання
        if user_level >= own_required_level:
            return {
                "allowed": True, "reason": None, "details": {},
                "role_path": "own", "token": None
            }

        # Шлях "delegated" — спроба через токен
        if not raw_token:
            return {
                "allowed": False,
                "reason": "insufficient_role",
                "details": {
                    "user_role": user_role.value,
                    "required_role": own_required_role.value,
                    "operation_type": op_type.value
                },
                "role_path": None
            }

        delegated_required_role = OPERATION_DELEGATED_MIN_ROLE[op_type]
        delegated_required_level = ROLE_HIERARCHY[delegated_required_role]

        if user_level < delegated_required_level:
            # Навіть з токеном роль недостатня
            return {
                "allowed": False,
                "reason": "insufficient_role_for_delegation",
                "details": {
                    "user_role": user_role.value,
                    "delegated_required_role": delegated_required_role.value,
                    "operation_type": op_type.value
                },
                "role_path": None
            }

        # Валідуємо токен
        token_obj, token_decision = await self._validate_trust_token(
            raw_token=raw_token, user=user, operation=operation
        )
        if not token_decision.allowed:
            return {
                "allowed": False,
                "reason": token_decision.reason,
                "details": token_decision.details,
                "role_path": None
            }

        return {
            "allowed": True, "reason": None,
            "details": {"token_id": str(token_obj.id)},
            "role_path": "delegated", "token": token_obj
        }

    # ============================================================
    # АДАПТИВНА РЕАУТЕНТИФІКАЦІЯ
    # ============================================================

    async def _check_trust_requirement(
        self,
        session: Session,
        operation: Operation,
        op_type: OperationType,
        role_path: str
    ) -> AuthorizationDecision:
        """
        Перевіряє, чи потрібна повторна автентифікація перед операцією
        (політика OPERATION_REAUTH_POLICY, поріг settings.trust_score_threshold).

        Перевірка не залежить від шляху отримання ролі — навіть з валідним
        токеном делегування діє та сама політика.
        Якщо для цієї сесії та операції вже є свіже підтвердження
        (reauth grant), операцію дозволено.
        """
        threshold = settings.trust_score_threshold
        current_trust = 1.0 if session.trust_score is None else session.trust_score
        methods = required_reauth_methods(op_type, current_trust, threshold)

        if not methods:
            return AuthorizationDecision(allowed=True, role_path=role_path)

        grant_key = self._grant_key(session.id, operation.id)
        if await self.redis.client.get(grant_key):
            return AuthorizationDecision(
                allowed=True, role_path=role_path,
                details={"reauth_grant_used": True}
            )

        reason = "trust_below_threshold" if current_trust < threshold else "reauth_always_required"
        return AuthorizationDecision(
            allowed=False,
            reason=reason,
            requires_reauth=True,
            reauth_method=methods[0],
            reauth_methods=methods,
            role_path=role_path,
            details={
                "trust_score": current_trust,
                "threshold": threshold,
                "operation_type": op_type.value,
                "reauth_methods": methods
            }
        )

    # ============================================================
    # ПОВТОРНА АВТЕНТИФІКАЦІЯ ПЕРЕД ОПЕРАЦІЄЮ (STEP-UP)
    # ============================================================

    REAUTH_CHALLENGE_TTL = 600  # 10 хвилин на введення кодів
    REAUTH_MAX_ATTEMPTS = 5

    @staticmethod
    def _grant_key(session_id: UUID, operation_id: UUID) -> str:
        return f"reauth_grant:{session_id}:{operation_id}"

    async def start_reauth(
        self,
        user: User,
        session: Session,
        operation_id: UUID,
        ip_address: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Створює виклик повторної автентифікації для операції.
        Методи визначаються політикою з поточним trust_score сесії.
        Якщо потрібен код з пошти — надсилає його одразу.
        """
        op_result = await self.db.execute(select(Operation).where(Operation.id == operation_id))
        operation = op_result.scalar_one_or_none()
        if not operation:
            raise ValueError("operation_not_found")

        op_type = OperationType(operation.operation_type)
        current_trust = 1.0 if session.trust_score is None else session.trust_score
        methods = required_reauth_methods(op_type, current_trust, settings.trust_score_threshold)
        if not methods:
            raise ValueError("reauth_not_required")

        # Без налаштованого TOTP замість нього використовується код з пошти
        if "TOTP" in methods and not user.totp_enabled:
            methods = ["EMAIL_CODE"]

        email_code = None
        if "EMAIL_CODE" in methods:
            email_code = "".join(random.choices(string.digits, k=6))
            await email_service.send_verification_code(
                to_email=user.email,
                username=user.username,
                code=email_code,
                reason="critical_operation",
                ip_address=ip_address
            )

        challenge_id = secrets.token_urlsafe(24)
        await self.redis.client.setex(
            f"reauth_challenge:{challenge_id}",
            self.REAUTH_CHALLENGE_TTL,
            json.dumps({
                "user_id": str(user.id),
                "session_id": str(session.id),
                "operation_id": str(operation.id),
                "methods": methods,
                "email_code": email_code,
                "attempts": 0
            })
        )

        await self._log_event(
            user_id=user.id,
            session_id=session.id,
            event_type=EventType.REAUTH_REQUIRED,
            details={
                "operation_name": operation.operation_name,
                "operation_type": op_type.value,
                "trust_score": current_trust,
                "methods": methods
            }
        )
        return {
            "challenge_id": challenge_id,
            "methods": methods,
            "operation_id": operation.id,
            "operation_name": operation.operation_name,
            "expires_in": self.REAUTH_CHALLENGE_TTL
        }

    async def verify_reauth(
        self,
        user: User,
        session: Session,
        challenge_id: str,
        totp_code: Optional[str] = None,
        email_code: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Перевіряє коди виклику. У разі успіху видає одноразове підтвердження
        (reauth grant) для цієї сесії та операції на reauth_grant_ttl_seconds.
        """
        key = f"reauth_challenge:{challenge_id}"
        raw = await self.redis.client.get(key)
        if not raw:
            raise ValueError("challenge_not_found_or_expired")
        challenge = json.loads(raw)

        if challenge["user_id"] != str(user.id) or challenge["session_id"] != str(session.id):
            raise ValueError("challenge_not_found_or_expired")

        errors = []
        if "TOTP" in challenge["methods"]:
            if not totp_code or not user.totp_secret or not verify_totp(user.totp_secret, totp_code.strip()):
                errors.append("invalid_totp_code")
        if "EMAIL_CODE" in challenge["methods"]:
            if not email_code or email_code.strip() != challenge.get("email_code"):
                errors.append("invalid_email_code")

        operation_id = UUID(challenge["operation_id"])

        if errors:
            challenge["attempts"] = challenge.get("attempts", 0) + 1
            if challenge["attempts"] >= self.REAUTH_MAX_ATTEMPTS:
                await self.redis.client.delete(key)
            else:
                ttl = await self.redis.client.ttl(key)
                await self.redis.client.setex(key, max(ttl, 1), json.dumps(challenge))
            await self._log_event(
                user_id=user.id, session_id=session.id,
                event_type=EventType.REAUTH_FAILED,
                details={"operation_id": str(operation_id), "errors": errors,
                         "attempts": challenge["attempts"]}
            )
            return {
                "verified": False,
                "errors": errors,
                "attempts_left": max(self.REAUTH_MAX_ATTEMPTS - challenge["attempts"], 0)
            }

        await self.redis.client.delete(key)
        await self.redis.client.setex(
            self._grant_key(session.id, operation_id),
            settings.reauth_grant_ttl_seconds,
            "1"
        )
        await self._log_event(
            user_id=user.id, session_id=session.id,
            event_type=EventType.REAUTH_SUCCESS,
            details={"operation_id": str(operation_id), "methods": challenge["methods"]}
        )
        return {
            "verified": True,
            "operation_id": operation_id,
            "valid_for_seconds": settings.reauth_grant_ttl_seconds
        }

    # ============================================================
    # TRUST TOKEN: ВАЛІДАЦІЯ
    # ============================================================

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        """SHA-256 хеш токену для безпечного зберігання у БД."""
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    async def _validate_trust_token(
        self,
        raw_token: str,
        user: User,
        operation: Operation
    ) -> Tuple[Optional[TrustToken], AuthorizationDecision]:
        """
        Валідація токену делегування.

        Перевіряє: існування, отримувач == поточний користувач,
        operation_id == операція, що виконується, не прострочений,
        не відкликаний, залишилися використання.
        """
        token_hash = self._hash_token(raw_token)
        result = await self.db.execute(
            select(TrustToken).where(TrustToken.token_hash == token_hash)
        )
        token = result.scalar_one_or_none()

        if not token:
            return None, AuthorizationDecision(
                allowed=False, reason="token_not_found"
            )

        if token.issued_to_user_id != user.id:
            await self._log_event(
                user_id=user.id,
                event_type=EventType.OPERATION_DENIED,
                details={"reason": "token_wrong_recipient", "token_id": str(token.id)}
            )
            return token, AuthorizationDecision(
                allowed=False, reason="token_wrong_recipient"
            )

        if token.operation_id != operation.id:
            return token, AuthorizationDecision(
                allowed=False,
                reason="token_wrong_operation",
                details={
                    "token_operation_id": str(token.operation_id),
                    "requested_operation_id": str(operation.id)
                }
            )

        if token.is_revoked:
            return token, AuthorizationDecision(
                allowed=False, reason="token_revoked"
            )

        if token.is_expired():
            await self._log_event(
                user_id=user.id,
                event_type=EventType.TRUST_TOKEN_EXPIRED,
                details={"token_id": str(token.id)}
            )
            return token, AuthorizationDecision(
                allowed=False, reason="token_expired"
            )

        if token.usage_count >= token.max_uses:
            return token, AuthorizationDecision(
                allowed=False,
                reason="token_exhausted",
                details={"max_uses": token.max_uses, "used": token.usage_count}
            )

        return token, AuthorizationDecision(
            allowed=True,
            details={
                "token_id": str(token.id),
                "issued_by": str(token.issued_by_user_id),
                "valid_until": token.valid_until.isoformat()
            }
        )

    async def _consume_trust_token(self, token: TrustToken):
        """Фіксація факту використання токену."""
        token.usage_count += 1
        await self._log_event(
            user_id=token.issued_to_user_id,
            event_type=EventType.TRUST_TOKEN_USED,
            details={
                "token_id": str(token.id),
                "usage_count": token.usage_count,
                "max_uses": token.max_uses
            }
        )

    # ============================================================
    # TRUST TOKEN: ВИДАЧА
    # ============================================================

    async def issue_trust_token(
        self,
        issuer: User,
        recipient_id: UUID,
        operation_id: UUID,
        valid_for_minutes: int = 60,
        max_uses: int = 1,
        notes: Optional[str] = None
    ) -> Tuple[TrustToken, str]:
        """
        Видача токену делегування на конкретну операцію.

        Повертає кортеж (token_object, raw_token).
        Сирий токен повертається ЛИШЕ ОДИН РАЗ у момент видачі —
        у БД зберігається тільки його SHA-256 хеш.

        ПРАВИЛА ВИДАЧІ:
        1. Видавець мусить мати OWN_MIN_ROLE для операції
           (тобто може виконувати її самостійно).
        2. Отримувач мусить мати DELEGATED_MIN_ROLE для операції
           (тобто може скористатися токеном).
        3. Термін дії обмежений (за замовчуванням 60 хвилин,
           макс. 7 днів = 10080 хвилин).
        """
        # Отримуємо операцію з довідника
        op_result = await self.db.execute(
            select(Operation).where(Operation.id == operation_id)
        )
        operation = op_result.scalar_one_or_none()
        if not operation:
            raise ValueError(f"Operation not found: {operation_id}")
        if not operation.is_active:
            raise ValueError(f"Operation is disabled: {operation.operation_name}")

        op_type = OperationType(operation.operation_type)

        # Перевірка ролі видавця
        try:
            issuer_role = UserRole(issuer.role)
        except ValueError:
            raise ValueError(f"Issuer has invalid role: {issuer.role}")

        own_required = OPERATION_OWN_MIN_ROLE[op_type]
        if ROLE_HIERARCHY[issuer_role] < ROLE_HIERARCHY[own_required]:
            raise ValueError(
                f"Issuer role {issuer_role.value} cannot delegate {op_type.value} "
                f"(requires {own_required.value} to perform it directly)"
            )

        # Перевірка отримувача
        recipient_result = await self.db.execute(
            select(User).where(User.id == recipient_id)
        )
        recipient = recipient_result.scalar_one_or_none()
        if not recipient:
            raise ValueError(f"Recipient user not found: {recipient_id}")
        if not recipient.is_active:
            raise ValueError("Cannot issue token to inactive user")
        if recipient.id == issuer.id:
            raise ValueError("Cannot issue token to self")

        try:
            recipient_role = UserRole(recipient.role)
        except ValueError:
            raise ValueError(f"Recipient has invalid role: {recipient.role}")

        delegated_required = OPERATION_DELEGATED_MIN_ROLE[op_type]
        if ROLE_HIERARCHY[recipient_role] < ROLE_HIERARCHY[delegated_required]:
            raise ValueError(
                f"Recipient role {recipient_role.value} is too low to accept "
                f"delegation for {op_type.value} (requires {delegated_required.value})"
            )

        # Створення токену
        raw_token = secrets.token_urlsafe(48)
        token_hash = self._hash_token(raw_token)

        token = TrustToken(
            token_hash=token_hash,
            issued_by_user_id=issuer.id,
            issued_to_user_id=recipient_id,
            operation_id=operation_id,
            valid_until=datetime.utcnow() + timedelta(minutes=valid_for_minutes),
            max_uses=max_uses,
            notes=notes
        )
        self.db.add(token)
        await self.db.flush()

        await self._log_event(
            user_id=issuer.id,
            event_type=EventType.TRUST_TOKEN_ISSUED,
            details={
                "token_id": str(token.id),
                "recipient_id": str(recipient_id),
                "operation_id": str(operation_id),
                "operation_name": operation.operation_name,
                "operation_type": op_type.value,
                "valid_for_minutes": valid_for_minutes,
                "max_uses": max_uses
            }
        )

        logger.info(
            f"TrustToken {token.id} issued by {issuer.username} "
            f"to user {recipient_id} for operation {operation.operation_name}"
        )

        return token, raw_token

    # ============================================================
    # TRUST TOKEN: ВІДКЛИКАННЯ
    # ============================================================

    async def revoke_trust_token(
        self,
        token_id: UUID,
        revoker: User,
        reason: Optional[str] = None
    ) -> bool:
        """
        Відкликання токену.

        Відкликати може видавець, отримувач або SUPER_ADMIN.
        """
        result = await self.db.execute(
            select(TrustToken).where(TrustToken.id == token_id)
        )
        token = result.scalar_one_or_none()

        if not token:
            raise ValueError("Token not found")

        can_revoke = (
            token.issued_by_user_id == revoker.id or
            token.issued_to_user_id == revoker.id or
            revoker.role == UserRole.SUPER_ADMIN.value
        )
        if not can_revoke:
            raise ValueError("No permission to revoke this token")

        if token.is_revoked:
            return False

        token.is_revoked = True
        token.revoked_at = datetime.utcnow()
        token.revoke_reason = reason

        await self._log_event(
            user_id=revoker.id,
            event_type=EventType.TRUST_TOKEN_REVOKED,
            details={"token_id": str(token.id), "reason": reason}
        )

        logger.info(f"TrustToken {token_id} revoked by {revoker.username}")
        return True

    # ============================================================
    # ЖУРНАЛ ВИКОНАНЬ ОПЕРАЦІЙ
    # ============================================================

    async def log_operation_execution(
        self,
        user: User,
        session: Session,
        operation_id: UUID,
        decision: AuthorizationDecision,
        context_risk: Optional[float] = None
    ) -> OperationExecution:
        """Записує спробу виконання операції до журналу."""
        if decision.allowed:
            status_value = ExecutionStatus.ALLOWED.value
        elif decision.requires_reauth:
            status_value = ExecutionStatus.REAUTH_REQUIRED.value
        else:
            status_value = ExecutionStatus.DENIED.value

        execution = OperationExecution(
            operation_id=operation_id,
            user_id=user.id,
            session_id=session.id,
            token_id=decision.used_trust_token.id if decision.used_trust_token else None,
            status=status_value,
            deny_reason=decision.reason if not decision.allowed else None,
            trust_score_at_execution=session.trust_score,
            context_risk_at_execution=context_risk,
            required_reauthentication=decision.requires_reauth,
            role_path=decision.role_path,
            details=decision.details
        )
        self.db.add(execution)
        await self.db.flush()

        event_type = EventType.OPERATION_EXECUTED if decision.allowed else EventType.OPERATION_DENIED
        await self._log_event(
            user_id=user.id,
            session_id=session.id,
            event_type=event_type,
            details={
                "operation_id": str(operation_id),
                "status": status_value,
                "role_path": decision.role_path,
                "reason": decision.reason
            }
        )

        return execution

    # ============================================================
    # ДОПОМІЖНІ МЕТОДИ
    # ============================================================

    async def list_operations(
        self,
        operation_type: Optional[OperationType] = None,
        active_only: bool = True
    ) -> List[Operation]:
        """Перелік операцій з довідника."""
        query = select(Operation)
        if active_only:
            query = query.where(Operation.is_active == True)
        if operation_type:
            query = query.where(Operation.operation_type == operation_type.value)
        result = await self.db.execute(query.order_by(Operation.operation_type, Operation.operation_name))
        return list(result.scalars().all())

    async def get_user_tokens(
        self,
        user: User,
        as_issuer: bool = False,
        include_invalid: bool = False
    ) -> List[TrustToken]:
        """Токени користувача — видані ним або видані йому."""
        if as_issuer:
            query = select(TrustToken).where(TrustToken.issued_by_user_id == user.id)
        else:
            query = select(TrustToken).where(TrustToken.issued_to_user_id == user.id)

        if not include_invalid:
            query = query.where(
                and_(
                    TrustToken.is_revoked == False,
                    TrustToken.valid_until > datetime.utcnow()
                )
            )

        result = await self.db.execute(query.order_by(TrustToken.created_at.desc()))
        return list(result.scalars().all())

    async def _log_event(
        self,
        user_id: UUID,
        event_type: EventType,
        details: Optional[Dict[str, Any]] = None,
        session_id: Optional[UUID] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ):
        event = SecurityEvent(
            user_id=user_id,
            session_id=session_id,
            event_type=event_type.value,
            details=details,
            ip_address=ip_address,
            user_agent=user_agent
        )
        self.db.add(event)
