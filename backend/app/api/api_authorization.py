"""
API endpoints для довідника операцій, авторизації та токенів довіри.

Версія 2.0 — узгоджено з концептуальною моделлю БД.

Шлях у проєкті: backend/app/api/authorization.py
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import Optional
from uuid import UUID

from app.core.database import get_db
from app.core.redis import get_redis, RedisClient
from app.services.authorization_service import AuthorizationService
from app.api.deps import get_current_user, get_current_session
from app.models import User, Session, Operation, TrustToken, OperationType

from app.schemas.authorization_schemas import (
    OperationInfo, OperationsListResponse,
    OperationExecuteRequest, OperationExecuteResponse,
    TrustTokenIssueRequest, TrustTokenIssueResponse,
    TrustTokenInfo, TrustTokenRevokeRequest, TrustTokenListResponse,
    ReauthStartRequest, ReauthStartResponse,
    ReauthVerifyRequest, ReauthVerifyResponse
)
from app.services.biometric_service import BiometricAnalyzer

router = APIRouter(prefix="/auth", tags=["Authorization"])


# ============================================================
# ДОВІДНИК ОПЕРАЦІЙ
# ============================================================

@router.get("/operations", response_model=OperationsListResponse)
async def list_operations(
    operation_type: Optional[str] = Query(None, description="TYPE_A, TYPE_B, TYPE_C або TYPE_D"),
    active_only: bool = Query(True),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """Перелік доступних операцій у системі."""
    op_type_enum = None
    if operation_type:
        try:
            op_type_enum = OperationType(operation_type)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid operation type: {operation_type}"
            )

    auth_service = AuthorizationService(db, redis)
    operations = await auth_service.list_operations(
        operation_type=op_type_enum, active_only=active_only
    )

    return OperationsListResponse(
        operations=[OperationInfo.model_validate(op) for op in operations],
        total=len(operations)
    )


# ============================================================
# ВИКОНАННЯ ОПЕРАЦІЙ
# ============================================================

@router.post("/operations/execute", response_model=OperationExecuteResponse)
async def execute_operation(
    request: OperationExecuteRequest,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """
    Виконати операцію з довідника.

    Можливі результати:
    - status=ALLOWED — операція дозволена і зафіксована
    - status=REAUTH_REQUIRED — потрібна повторна автентифікація
      (поле reauth_method вказує спосіб: TOTP або EMAIL_CODE)
    - status=DENIED — відмова через недостатню роль чи невалідний токен
    """
    # Свіжий trust_score сесії на момент виконання (ковзне вікно біометрії)
    await BiometricAnalyzer(db, redis).refresh_session_trust(user.id, session)

    auth_service = AuthorizationService(db, redis)
    decision = await auth_service.authorize_operation(
        user=user,
        session=session,
        operation_id=request.operation_id,
        trust_token=request.trust_token
    )

    execution = await auth_service.log_operation_execution(
        user=user,
        session=session,
        operation_id=request.operation_id,
        decision=decision
    )

    await db.commit()

    # Отримуємо інформацію про операцію для відповіді
    op_result = await db.execute(select(Operation).where(Operation.id == request.operation_id))
    operation = op_result.scalar_one_or_none()

    return OperationExecuteResponse(
        execution_id=execution.id,
        operation_id=request.operation_id,
        operation_name=operation.operation_name if operation else None,
        operation_type=operation.operation_type if operation else None,
        status=execution.status,
        allowed=decision.allowed,
        reason=decision.reason,
        role_path=decision.role_path,
        requires_reauth=decision.requires_reauth,
        reauth_method=decision.reauth_method,
        reauth_methods=decision.reauth_methods,
        used_trust_token_id=decision.used_trust_token.id if decision.used_trust_token else None,
        details=decision.details
    )


# ============================================================
# ПОВТОРНА АВТЕНТИФІКАЦІЯ ПЕРЕД ОПЕРАЦІЄЮ (STEP-UP)
# ============================================================

@router.post("/operations/reauth/start", response_model=ReauthStartResponse)
async def start_operation_reauth(
    request: ReauthStartRequest,
    http_request: Request,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """
    Почати повторну автентифікацію для операції, що повернула
    status=REAUTH_REQUIRED. Повертає challenge_id і перелік кодів,
    які треба ввести (TOTP, EMAIL_CODE). Код з пошти надсилається одразу.
    """
    await BiometricAnalyzer(db, redis).refresh_session_trust(user.id, session)
    auth_service = AuthorizationService(db, redis)
    try:
        result = await auth_service.start_reauth(
            user=user, session=session, operation_id=request.operation_id,
            ip_address=http_request.client.host if http_request.client else None
        )
        await db.commit()
    except ValueError as e:
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    return ReauthStartResponse(**result)


@router.post("/operations/reauth/verify", response_model=ReauthVerifyResponse)
async def verify_operation_reauth(
    request: ReauthVerifyRequest,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """
    Перевірити коди. У разі успіху операцію можна повторити через
    /operations/execute протягом valid_for_seconds (одноразово).
    """
    auth_service = AuthorizationService(db, redis)
    try:
        result = await auth_service.verify_reauth(
            user=user, session=session, challenge_id=request.challenge_id,
            totp_code=request.totp_code, email_code=request.email_code
        )
        await db.commit()
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    return ReauthVerifyResponse(**result)


# ============================================================
# ВИДАЧА ТОКЕНІВ ДЕЛЕГУВАННЯ
# ============================================================

@router.post("/trust-tokens/issue", response_model=TrustTokenIssueResponse)
async def issue_trust_token(
    request: TrustTokenIssueRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """
    Видати токен делегування іншому користувачу.

    Токен повертається ОДНОРАЗОВО в полі raw_token. Після відповіді
    цей рядок неможливо отримати повторно — у БД зберігається лише хеш.
    """
    auth_service = AuthorizationService(db, redis)

    try:
        token, raw_token = await auth_service.issue_trust_token(
            issuer=user,
            recipient_id=request.recipient_id,
            operation_id=request.operation_id,
            valid_for_minutes=request.valid_for_minutes,
            max_uses=request.max_uses,
            notes=request.notes
        )
        await db.commit()
    except ValueError as e:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(e)
        )

    # Отримуємо опис операції для відповіді
    op_result = await db.execute(select(Operation).where(Operation.id == request.operation_id))
    operation = op_result.scalar_one()

    return TrustTokenIssueResponse(
        id=token.id,
        raw_token=raw_token,
        operation_id=token.operation_id,
        operation_name=operation.operation_name,
        operation_type=operation.operation_type,
        issued_by_user_id=token.issued_by_user_id,
        issued_to_user_id=token.issued_to_user_id,
        created_at=token.created_at,
        valid_until=token.valid_until,
        max_uses=token.max_uses,
        notes=token.notes
    )


@router.post("/trust-tokens/{token_id}/revoke")
async def revoke_trust_token(
    token_id: UUID,
    request: TrustTokenRevokeRequest,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """Відкликати токен. Може зробити видавець, отримувач або SUPER_ADMIN."""
    auth_service = AuthorizationService(db, redis)

    try:
        revoked = await auth_service.revoke_trust_token(
            token_id=token_id, revoker=user, reason=request.reason
        )
        await db.commit()
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail=str(e)
        )

    return {"revoked": revoked, "token_id": str(token_id)}


# ============================================================
# ПЕРЕГЛЯД ТОКЕНІВ
# ============================================================

async def _tokens_to_response(tokens: list, db: AsyncSession) -> TrustTokenListResponse:
    """Допоміжна функція для збагачення токенів даними з довідника операцій."""
    op_ids = list({t.operation_id for t in tokens})
    operations_map = {}
    if op_ids:
        op_result = await db.execute(select(Operation).where(Operation.id.in_(op_ids)))
        operations_map = {op.id: op for op in op_result.scalars()}

    items = []
    for t in tokens:
        op = operations_map.get(t.operation_id)
        items.append(TrustTokenInfo(
            id=t.id,
            operation_id=t.operation_id,
            operation_name=op.operation_name if op else None,
            operation_type=op.operation_type if op else None,
            issued_by_user_id=t.issued_by_user_id,
            issued_to_user_id=t.issued_to_user_id,
            created_at=t.created_at,
            valid_until=t.valid_until,
            is_revoked=t.is_revoked,
            revoked_at=t.revoked_at,
            revoke_reason=t.revoke_reason,
            max_uses=t.max_uses,
            usage_count=t.usage_count,
            notes=t.notes
        ))
    return TrustTokenListResponse(tokens=items, total=len(items))


@router.get("/trust-tokens/my-issued", response_model=TrustTokenListResponse)
async def list_my_issued_tokens(
    include_invalid: bool = Query(False),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """Перелік токенів, виданих поточним користувачем."""
    auth_service = AuthorizationService(db, redis)
    tokens = await auth_service.get_user_tokens(
        user=user, as_issuer=True, include_invalid=include_invalid
    )
    return await _tokens_to_response(tokens, db)


@router.get("/trust-tokens/issued-to-me", response_model=TrustTokenListResponse)
async def list_tokens_issued_to_me(
    include_invalid: bool = Query(False),
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    """Перелік токенів, виданих поточному користувачу."""
    auth_service = AuthorizationService(db, redis)
    tokens = await auth_service.get_user_tokens(
        user=user, as_issuer=False, include_invalid=include_invalid
    )
    return await _tokens_to_response(tokens, db)
