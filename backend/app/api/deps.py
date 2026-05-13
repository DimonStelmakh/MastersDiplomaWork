from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload
from datetime import datetime
from uuid import UUID

from app.core.database import get_db
from app.core.security import decode_token
from app.models import User, Session

security = HTTPBearer()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: AsyncSession = Depends(get_db)
) -> User:
    token = credentials.credentials
    payload = decode_token(token)
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload"
        )
    
    try:
        result = await db.execute(
            select(User).where(User.id == UUID(user_id))
        )
        user = result.scalar_one_or_none()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user ID"
        )
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled"
        )
    
    return user


async def get_current_session(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: AsyncSession = Depends(get_db)
) -> Session:
    token = credentials.credentials
    payload = decode_token(token)
    
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    
    session_id = payload.get("session")
    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload"
        )
    
    try:
        result = await db.execute(
            select(Session)
            .options(selectinload(Session.user))
            .where(
                Session.id == UUID(session_id),
                Session.is_active == True,
                Session.expires_at > datetime.utcnow()
            )
        )
        session = result.scalar_one_or_none()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session ID"
        )
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid"
        )
    
    # Update last activity
    session.last_activity = datetime.utcnow()
    
    return session


async def get_current_admin(
    user: User = Depends(get_current_user)
) -> User:
    if user.role != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    return user


async def get_current_staff_or_higher(user: User = Depends(get_current_user)) -> User:
    from app.models import UserRole, ROLE_HIERARCHY
    try:
        user_role = UserRole(user.role)
    except ValueError:
        raise HTTPException(status_code=403, detail="Invalid user role")
    if ROLE_HIERARCHY[user_role] < ROLE_HIERARCHY[UserRole.STAFF]:
        raise HTTPException(status_code=403, detail="Staff access required")
    return user


async def get_current_senior_or_higher(user: User = Depends(get_current_user)) -> User:
    from app.models import UserRole, ROLE_HIERARCHY
    try:
        user_role = UserRole(user.role)
    except ValueError:
        raise HTTPException(status_code=403, detail="Invalid user role")
    if ROLE_HIERARCHY[user_role] < ROLE_HIERARCHY[UserRole.SENIOR_STAFF]:
        raise HTTPException(status_code=403, detail="Senior staff access required")
    return user


async def get_current_super_admin(user: User = Depends(get_current_user)) -> User:
    from app.models import UserRole
    if user.role != UserRole.SUPER_ADMIN.value:
        raise HTTPException(status_code=403, detail="Super admin access required")
    return user