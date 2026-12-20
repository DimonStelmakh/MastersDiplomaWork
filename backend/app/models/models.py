"""
Моделі даних з підтримкою RBAC, операцій (довідник + журнал) та TrustToken.

Версія 2.0 — узгоджено з концептуальною моделлю БД та use-case діаграмою.

КЛЮЧОВІ АРХІТЕКТУРНІ РІШЕННЯ:
1. Operation — ДОВІДНИК доступних операцій з полями operation_name,
   operation_type, description. Зберігає семантику кожної операції системи.
2. OperationExecution — журнал ВИКОНАНЬ операцій з прив'язкою до запису
   довідника, користувача, сесії та (опційно) використаного токену.
3. TrustToken прив'язаний до конкретної operation_id (не до operation_type).
   Це забезпечує точкову гранулярність делегування — токен видається на
   конкретну дію, а не на цілий клас операцій.
4. TrustToken зберігає token_hash (SHA-256), а не сам токен. Сирий токен
   повертається клієнту лише один раз — у момент видачі.
5. Дві матриці мінімальних ролей:
   - OPERATION_OWN_MIN_ROLE — для самостійного виконання
   - OPERATION_DELEGATED_MIN_ROLE — для виконання через токен делегування

Шлях у проєкті: backend/app/models/models.py
"""

from sqlalchemy import (
    Column, String, Boolean, DateTime, Float, Integer,
    ForeignKey, Text, ARRAY
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
import uuid
import enum

from app.core.database import Base


# ============================================================================
# ENUM-И ТА КОНСТАНТИ АВТОРИЗАЦІЇ
# ============================================================================

class UserRole(str, enum.Enum):
    """Чотирирівнева ієрархія ролей у Smart Energy Lab."""
    STUDENT = "STUDENT"
    STAFF = "STAFF"
    SENIOR_STAFF = "SENIOR_STAFF"
    SUPER_ADMIN = "SUPER_ADMIN"


# Числове представлення для порівняння "вище/нижче"
ROLE_HIERARCHY = {
    UserRole.STUDENT: 1,
    UserRole.STAFF: 2,
    UserRole.SENIOR_STAFF: 3,
    UserRole.SUPER_ADMIN: 4,
}


class OperationType(str, enum.Enum):
    """Чотирирівнева класифікація операцій за рівнем критичності."""
    TYPE_A = "TYPE_A"  # Базові: перегляд, читання
    TYPE_B = "TYPE_B"  # Просунуті: запуск стандартних дій
    TYPE_C = "TYPE_C"  # Критичні: керування важливим обладнанням
    TYPE_D = "TYPE_D"  # Адміністративні: керування системою


# Мінімальна роль для САМОСТІЙНОГО виконання операції (без токену делегування).
# Відповідає use-case "Виконувати ... без погоджень".
OPERATION_OWN_MIN_ROLE = {
    OperationType.TYPE_A: UserRole.STUDENT,
    OperationType.TYPE_B: UserRole.STAFF,
    OperationType.TYPE_C: UserRole.SENIOR_STAFF,
    OperationType.TYPE_D: UserRole.SUPER_ADMIN,
}

# Мінімальна роль для виконання операції ЧЕРЕЗ ТОКЕН ДЕЛЕГУВАННЯ.
# Відповідає use-case "Виконувати ... з погодженням ...".
# Для TYPE_A/B токен фактично не дає вигоди — отримувач має ту саму роль.
OPERATION_DELEGATED_MIN_ROLE = {
    OperationType.TYPE_A: UserRole.STUDENT,
    OperationType.TYPE_B: UserRole.STAFF,
    OperationType.TYPE_C: UserRole.STAFF,         # STAFF + токен від SENIOR_STAFF+
    OperationType.TYPE_D: UserRole.SENIOR_STAFF,  # SENIOR_STAFF + токен від SUPER_ADMIN
}

# Політика повторної автентифікації (step-up) для типів операцій.
# Перевіряється незалежно від шляху отримання дозволу (власна роль чи токен).
#   "none"            — достатньо ролі, trust_score не перевіряється (TYPE_A, TYPE_B)
#   "below_threshold" — TOTP, якщо trust_score сесії < TRUST_SCORE_THRESHOLD (TYPE_C)
#   "always"          — TOTP завжди; якщо ще й trust_score < порогу — TOTP + код з пошти (TYPE_D)
# Поріг той самий, що й для виявлення аномалій під час сесії (settings.trust_score_threshold).
OPERATION_REAUTH_POLICY = {
    OperationType.TYPE_A: "none",
    OperationType.TYPE_B: "none",
    OperationType.TYPE_C: "below_threshold",
    OperationType.TYPE_D: "always",
}


def required_reauth_methods(op_type: "OperationType", trust_score: float, threshold: float) -> list:
    """
    Повертає перелік методів повторної автентифікації, потрібних перед
    виконанням операції. Порожній список — повторна автентифікація не потрібна.
    """
    policy = OPERATION_REAUTH_POLICY[op_type]
    below = trust_score < threshold
    if policy == "none":
        return []
    if policy == "below_threshold":
        return ["TOTP"] if below else []
    # "always"
    return ["TOTP", "EMAIL_CODE"] if below else ["TOTP"]


class ExecutionStatus(str, enum.Enum):
    """Можливі стани виконання операції."""
    ALLOWED = "ALLOWED"
    DENIED = "DENIED"
    REAUTH_REQUIRED = "REAUTH_REQUIRED"


class EventType(str, enum.Enum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILED = "LOGIN_FAILED"
    LOGOUT = "LOGOUT"
    MFA_TRIGGERED = "MFA_TRIGGERED"
    MFA_SUCCESS = "MFA_SUCCESS"
    MFA_FAILED = "MFA_FAILED"
    ANOMALY_DETECTED = "ANOMALY_DETECTED"
    PASSWORD_RESET_REQUESTED = "PASSWORD_RESET_REQUESTED"
    PASSWORD_RESET_COMPLETED = "PASSWORD_RESET_COMPLETED"
    EMAIL_VERIFIED = "EMAIL_VERIFIED"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    ACCOUNT_UNLOCKED = "ACCOUNT_UNLOCKED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    TRUST_SCORE_LOW = "TRUST_SCORE_LOW"
    CONTEXT_SUSPICIOUS = "CONTEXT_SUSPICIOUS"
    CONTEXT_SAFE = "CONTEXT_SAFE"
    TOTP_REQUIRED = "TOTP_REQUIRED"
    EMAIL_CODE_SENT = "EMAIL_CODE_SENT"
    EMAIL_CODE_VERIFIED = "EMAIL_CODE_VERIFIED"
    EMAIL_CODE_FAILED = "EMAIL_CODE_FAILED"
    BIOMETRIC_ANOMALY = "BIOMETRIC_ANOMALY"
    # Події RBAC та TrustToken
    OPERATION_EXECUTED = "OPERATION_EXECUTED"
    OPERATION_DENIED = "OPERATION_DENIED"
    REAUTH_REQUIRED = "REAUTH_REQUIRED"
    TRUST_TOKEN_ISSUED = "TRUST_TOKEN_ISSUED"
    TRUST_TOKEN_USED = "TRUST_TOKEN_USED"
    TRUST_TOKEN_REVOKED = "TRUST_TOKEN_REVOKED"
    TRUST_TOKEN_EXPIRED = "TRUST_TOKEN_EXPIRED"
    ROLE_CHANGED = "ROLE_CHANGED"
    REAUTH_SUCCESS = "REAUTH_SUCCESS"
    REAUTH_FAILED = "REAUTH_FAILED"


class VerificationMethod(str, enum.Enum):
    NONE = "NONE"
    TOTP = "TOTP"
    EMAIL_CODE = "EMAIL_CODE"


class BiometricType(str, enum.Enum):
    KEYSTROKE = "KEYSTROKE"
    MOUSE = "MOUSE"
    TOUCH = "TOUCH"
    SENSOR_FUSION = "SENSOR_FUSION"


# ============================================================================
# КОРИСТУВАЧІ ТА СЕСІЇ
# ============================================================================

class User(Base):
    __tablename__ = "users"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)

    role = Column(String(20), default=UserRole.STUDENT.value, nullable=False)

    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)

    email_verification_token = Column(String(255))
    email_verification_expires = Column(DateTime)
    password_reset_token = Column(String(255))
    password_reset_expires = Column(DateTime)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime)

    totp_secret = Column(String(32))
    totp_enabled = Column(Boolean, default=False)
    backup_codes = Column(ARRAY(Text))

    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())

    sessions = relationship("Session", back_populates="user", cascade="all, delete-orphan")
    biometric_data = relationship("BiometricData", back_populates="user", cascade="all, delete-orphan")
    biometric_profiles = relationship("BiometricProfile", back_populates="user", cascade="all, delete-orphan")
    security_events = relationship("SecurityEvent", back_populates="user")
    operation_executions = relationship(
        "OperationExecution", back_populates="user", cascade="all, delete-orphan"
    )
    tokens_issued = relationship(
        "TrustToken", foreign_keys="TrustToken.issued_by_user_id",
        back_populates="issued_by", cascade="all, delete-orphan"
    )
    tokens_received = relationship(
        "TrustToken", foreign_keys="TrustToken.issued_to_user_id",
        back_populates="issued_to", cascade="all, delete-orphan"
    )


class Session(Base):
    __tablename__ = "sessions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_token = Column(String(255), unique=True, nullable=False, index=True)

    mfa_verified = Column(Boolean, default=False)
    trust_score = Column(Float, default=1.0)

    ip_address = Column(String(45))
    user_agent = Column(Text)
    device_fingerprint = Column(String(255))

    start_time = Column(DateTime, server_default=func.now())
    last_activity = Column(DateTime, server_default=func.now())
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True)

    user = relationship("User", back_populates="sessions")
    biometric_data = relationship("BiometricData", back_populates="session")
    trust_score_history = relationship(
        "TrustScoreHistory", back_populates="session", cascade="all, delete-orphan"
    )
    operation_executions = relationship("OperationExecution", back_populates="session")


# ============================================================================
# БІОМЕТРІЯ ТА КОНТЕКСТ
# ============================================================================

class BiometricData(Base):
    __tablename__ = "biometric_data"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_id = Column(UUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL"))

    data_type = Column(String(20), nullable=False)
    device_category = Column(String(10), default='desktop')
    raw_data = Column(JSONB, nullable=False)
    features = Column(JSONB)

    timestamp = Column(DateTime, server_default=func.now())
    is_training_data = Column(Boolean, default=False)

    user = relationship("User", back_populates="biometric_data")
    session = relationship("Session", back_populates="biometric_data")


class BiometricProfile(Base):
    __tablename__ = "biometric_profiles"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    data_type = Column(String(20), nullable=False)
    device_category = Column(String(10), default='desktop')
    profile_data = Column(JSONB, nullable=False)
    sample_count = Column(Integer, default=0)
    last_updated = Column(DateTime, server_default=func.now())
    model_version = Column(String(50))

    user = relationship("User", back_populates="biometric_profiles")


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"))
    session_id = Column(UUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL"))

    event_type = Column(String(30), nullable=False)
    details = Column(JSONB)

    ip_address = Column(String(45))
    user_agent = Column(Text)

    timestamp = Column(DateTime, server_default=func.now(), index=True)

    user = relationship("User", back_populates="security_events")


class TrustScoreHistory(Base):
    __tablename__ = "trust_score_history"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    session_id = Column(UUID(as_uuid=True), ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)

    score = Column(Float, nullable=False)
    keystroke_score = Column(Float)
    mouse_score = Column(Float)
    touch_score = Column(Float)
    sensor_score = Column(Float)

    anomaly_details = Column(JSONB)
    timestamp = Column(DateTime, server_default=func.now())

    session = relationship("Session", back_populates="trust_score_history")


# ============================================================================
# ОПЕРАЦІЇ (ДОВІДНИК) + TRUSTTOKEN + ЖУРНАЛ ВИКОНАНЬ
# ============================================================================

class Operation(Base):
    """
    Довідник доступних операцій системи.

    Кожен запис описує конкретну дію, яку можна виконати в системі,
    та її рівень критичності (operation_type). Перевірка прав і
    делегування виконуються відносно конкретного запису з цього довідника.

    Приклад запису:
        operation_name = "control_critical_equipment"
        operation_type = "TYPE_C"
        description    = "Керування критичним обладнанням лабораторії"
    """
    __tablename__ = "operations"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    operation_name = Column(String(100), unique=True, nullable=False, index=True)
    operation_type = Column(String(10), nullable=False)  # TYPE_A..TYPE_D
    description = Column(Text)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, server_default=func.now())

    executions = relationship("OperationExecution", back_populates="operation")
    trust_tokens = relationship("TrustToken", back_populates="operation")


class TrustToken(Base):
    """
    Токен делегування прав на конкретну операцію.

    Дозволяє користувачу A (issued_by) надати тимчасові права користувачу B
    (issued_to) на виконання конкретної операції (operation_id) з довідника.

    Адаптує capability-based access control до специфіки лабораторного
    середовища: токен прив'язаний до конкретної дії, а не до цілого класу
    операцій або ресурсу.

    БЕЗПЕКА:
    - У БД зберігається лише SHA-256 хеш токену (token_hash).
    - Сирий токен повертається клієнту одноразово в момент видачі.
    - При перевірці вхідний токен хешується і порівнюється з token_hash.
    """
    __tablename__ = "trust_tokens"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)

    issued_by_user_id = Column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    issued_to_user_id = Column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    operation_id = Column(
        UUID(as_uuid=True), ForeignKey("operations.id"), nullable=False
    )

    valid_until = Column(DateTime, nullable=False)
    is_revoked = Column(Boolean, default=False)
    revoked_at = Column(DateTime)
    revoke_reason = Column(String(200))

    max_uses = Column(Integer, default=1)
    usage_count = Column(Integer, default=0)

    notes = Column(Text)
    created_at = Column(DateTime, server_default=func.now())

    issued_by = relationship(
        "User", foreign_keys=[issued_by_user_id], back_populates="tokens_issued"
    )
    issued_to = relationship(
        "User", foreign_keys=[issued_to_user_id], back_populates="tokens_received"
    )
    operation = relationship("Operation", back_populates="trust_tokens")

    def is_expired(self) -> bool:
        from datetime import datetime
        return self.valid_until < datetime.utcnow()

    def is_valid(self) -> bool:
        return (
            not self.is_revoked
            and not self.is_expired()
            and self.usage_count < self.max_uses
        )


class OperationExecution(Base):
    """
    Журнал виконаних (або відмовлених) операцій.

    Кожен запис фіксує спробу виконання конкретної операції з довідника
    зі станом сесії на момент виконання. Використовується для аудиту
    та обчислення метрик безпеки (FAR/FRR, кількість відмов, частота
    реаутентифікацій тощо).
    """
    __tablename__ = "operation_executions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    operation_id = Column(UUID(as_uuid=True), ForeignKey("operations.id"), nullable=False)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    session_id = Column(UUID(as_uuid=True), ForeignKey("sessions.id", ondelete="SET NULL"))
    token_id = Column(UUID(as_uuid=True), ForeignKey("trust_tokens.id", ondelete="SET NULL"))

    status = Column(String(20), nullable=False)  # ALLOWED, DENIED, REAUTH_REQUIRED
    deny_reason = Column(String(100))
    trust_score_at_execution = Column(Float)
    context_risk_at_execution = Column(Float)
    required_reauthentication = Column(Boolean, default=False)
    role_path = Column(String(20))  # "own" або "delegated"

    details = Column(JSONB)
    executed_at = Column(DateTime, server_default=func.now(), index=True)

    operation = relationship("Operation", back_populates="executions")
    user = relationship("User", back_populates="operation_executions")
    session = relationship("Session", back_populates="operation_executions")
    token = relationship("TrustToken", foreign_keys=[token_id])

# ============================================================================
# РЕЄСТР ML-МОДЕЛЕЙ (ЗАРЕЗЕРВОВАНО)
# ============================================================================

class MLModel(Base):
    """
    Реєстр версій ML-моделей (зарезервовано).

    У поточній версії навчені моделі серіалізуються в biometric_profiles
    (profile_data) окремо для кожного користувача, каналу й типу пристрою.
    Таблиця ml_models зарезервована під централізований реєстр версій
    моделей: тип, шлях до файлу, точність, версія, час навчання, активність.
    """
    __tablename__ = "ml_models"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    model_type = Column(String(50), unique=True, nullable=False)
    model_path = Column(String(255))
    accuracy = Column(Float)
    version = Column(String(50))
    trained_at = Column(DateTime, server_default=func.now())
    is_active = Column(Boolean, default=True)
