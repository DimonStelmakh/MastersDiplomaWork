"""
Pydantic-схеми для модулів авторизації, операцій та токенів довіри.

Версія 2.0 — узгоджено з концептуальною моделлю БД.

Шлях у проєкті: backend/app/schemas/authorization_schemas.py
"""

from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime
from uuid import UUID


# ============================================================
# ОПЕРАЦІЇ
# ============================================================

class OperationInfo(BaseModel):
    """Інформація про операцію з довідника."""
    id: UUID
    operation_name: str
    operation_type: str
    description: Optional[str]
    is_active: bool

    class Config:
        from_attributes = True


class OperationsListResponse(BaseModel):
    operations: List[OperationInfo]
    total: int


# ============================================================
# ВИКОНАННЯ ОПЕРАЦІЙ
# ============================================================

class OperationExecuteRequest(BaseModel):
    """Запит на виконання операції."""
    operation_id: UUID = Field(..., description="ID операції з довідника")
    trust_token: Optional[str] = Field(
        None, description="Сирий токен делегування, якщо використовується"
    )


class OperationExecuteResponse(BaseModel):
    """Відповідь на запит виконання операції."""
    execution_id: UUID
    operation_id: UUID
    operation_name: Optional[str] = None
    operation_type: Optional[str] = None

    status: str  # ALLOWED, DENIED, REAUTH_REQUIRED
    allowed: bool
    reason: Optional[str] = None
    role_path: Optional[str] = None  # "own" або "delegated"

    requires_reauth: bool = False
    reauth_method: Optional[str] = None
    reauth_methods: List[str] = []  # ["TOTP"] або ["TOTP", "EMAIL_CODE"]

    used_trust_token_id: Optional[UUID] = None
    details: Dict[str, Any] = {}


# ============================================================
# ТОКЕНИ ДОВІРИ
# ============================================================

class TrustTokenIssueRequest(BaseModel):
    """Запит на видачу токену делегування."""
    recipient_id: UUID = Field(..., description="UUID користувача-отримувача")
    operation_id: UUID = Field(..., description="ID операції з довідника")
    valid_for_minutes: int = Field(
        60, ge=1, le=10080, description="Термін дії в хвилинах (макс. 7 днів)"
    )
    max_uses: int = Field(1, ge=1, le=100, description="Максимальна кількість використань")
    notes: Optional[str] = Field(None, max_length=500, description="Опис причини видачі")


class TrustTokenIssueResponse(BaseModel):
    """
    Відповідь на видачу токену.

    УВАГА: поле raw_token повертається ЛИШЕ ОДИН РАЗ — у момент видачі.
    У БД зберігається тільки SHA-256 хеш. Користувач має зберегти сирий
    токен у безпечному місці.
    """
    id: UUID
    raw_token: str  # ПОВЕРТАЄТЬСЯ ОДНОРАЗОВО!
    operation_id: UUID
    operation_name: str
    operation_type: str
    issued_by_user_id: UUID
    issued_to_user_id: UUID
    created_at: datetime
    valid_until: datetime
    max_uses: int
    notes: Optional[str]


class TrustTokenInfo(BaseModel):
    """Інформація про токен (без raw значення)."""
    id: UUID
    operation_id: UUID
    operation_name: Optional[str] = None
    operation_type: Optional[str] = None
    issued_by_user_id: UUID
    issued_to_user_id: UUID
    created_at: datetime
    valid_until: datetime
    is_revoked: bool
    revoked_at: Optional[datetime] = None
    revoke_reason: Optional[str] = None
    max_uses: int
    usage_count: int
    notes: Optional[str] = None

    class Config:
        from_attributes = True


class TrustTokenRevokeRequest(BaseModel):
    """Запит на відкликання токену."""
    reason: Optional[str] = Field(None, max_length=200)


class TrustTokenListResponse(BaseModel):
    tokens: List[TrustTokenInfo]
    total: int


# ============================================================
# ПОВТОРНА АВТЕНТИФІКАЦІЯ ПЕРЕД ОПЕРАЦІЄЮ (STEP-UP)
# ============================================================

class ReauthStartRequest(BaseModel):
    """Запит на початок повторної автентифікації для операції."""
    operation_id: UUID


class ReauthStartResponse(BaseModel):
    challenge_id: str
    methods: List[str]  # які коди треба ввести: TOTP, EMAIL_CODE
    operation_id: UUID
    operation_name: str
    expires_in: int  # секунд на введення


class ReauthVerifyRequest(BaseModel):
    challenge_id: str
    totp_code: Optional[str] = Field(None, max_length=9)
    email_code: Optional[str] = Field(None, max_length=6)


class ReauthVerifyResponse(BaseModel):
    verified: bool
    operation_id: Optional[UUID] = None
    valid_for_seconds: Optional[int] = None  # скільки діє підтвердження
    errors: List[str] = []
    attempts_left: Optional[int] = None
