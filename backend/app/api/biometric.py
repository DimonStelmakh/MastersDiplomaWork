from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from typing import List, Dict, Any

from app.core.database import get_db
from app.core.redis import get_redis, RedisClient
from app.services import BiometricAnalyzer
from app.schemas import BiometricDataSubmit, BiometricAnalysisResult, BiometricType, MessageResponse
from app.api.deps import get_current_user, get_current_session
from app.models import User, Session

router = APIRouter(prefix="/biometric", tags=["Biometric"])


@router.post("/collect", response_model=MessageResponse)
async def collect_biometric_data(
    data: BiometricDataSubmit,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    analyzer = BiometricAnalyzer(db, redis)
    
    device_category = data.device_category or 'desktop'
    
    await analyzer.collect_biometric_data(
        user_id=user.id,
        session_id=session.id,
        data_type=data.data_type,
        raw_data=data.data,
        device_category=device_category
    )
    await db.commit()
    
    return MessageResponse(message=f"Collected {len(data.data)} {data.data_type.value} samples ({device_category})")


@router.post("/analyze", response_model=BiometricAnalysisResult)
async def analyze_behavior(
    data_type: BiometricType = None,
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    analyzer = BiometricAnalyzer(db, redis)
    
    result = await analyzer.analyze_behavior(
        user_id=user.id,
        session_id=session.id,
        data_type=data_type
    )
    await db.commit()
    
    return result


@router.post("/update-profile", response_model=MessageResponse)
async def update_biometric_profile(
    data_type: BiometricType,
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
):
    analyzer = BiometricAnalyzer(db, redis)
    
    profile = await analyzer.update_profile(user.id, data_type)
    await db.commit()
    
    if profile:
        return MessageResponse(message=f"Profile updated with {profile.sample_count} samples")
    else:
        return MessageResponse(
            message=f"Not enough samples. Need {30} samples minimum.",
            success=False
        )


@router.get("/profile-status")
async def get_profile_status(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
) -> Dict[str, Any]:
    analyzer = BiometricAnalyzer(db, redis)
    return await analyzer.get_profile_status(user.id)


@router.get("/debug-samples")
async def debug_samples(
    user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
) -> Dict[str, Any]:
    from sqlalchemy import func
    from app.models import BiometricData, BiometricProfile
    
    # Count samples per type
    bio_types = ["KEYSTROKE", "MOUSE", "TOUCH", "SENSOR_FUSION"]
    sample_info = {}
    
    for bio_type in bio_types:
        # Total count
        count_result = await db.execute(
            select(func.count(BiometricData.id)).where(
                BiometricData.user_id == user.id,
                BiometricData.data_type == bio_type
            )
        )
        total = count_result.scalar() or 0
        
        # Training data count
        training_result = await db.execute(
            select(func.count(BiometricData.id)).where(
                BiometricData.user_id == user.id,
                BiometricData.data_type == bio_type,
                BiometricData.is_training_data == True
            )
        )
        training = training_result.scalar() or 0
        
        # Last sample time
        last_result = await db.execute(
            select(BiometricData.timestamp).where(
                BiometricData.user_id == user.id,
                BiometricData.data_type == bio_type
            ).order_by(BiometricData.timestamp.desc()).limit(1)
        )
        last_row = last_result.first()
        last_time = last_row[0].isoformat() if last_row else None
        
        sample_info[bio_type] = {
            "total_samples": total,
            "training_samples": training,
            "last_collected": last_time,
            "min_required": 30,
            "ready": total >= 30
        }
    
    # Get profile info
    profiles_result = await db.execute(
        select(BiometricProfile).where(BiometricProfile.user_id == user.id)
    )
    profiles = profiles_result.scalars().all()
    
    profile_info = {}
    for p in profiles:
        profile_info[p.data_type] = {
            "sample_count": p.sample_count,
            "model_version": p.model_version,
            "ml_trained": p.profile_data.get("ml_trained", False) if p.profile_data else False,
            "last_updated": p.last_updated.isoformat() if p.last_updated else None
        }
    
    return {
        "user_id": str(user.id),
        "samples": sample_info,
        "profiles": profile_info,
        "summary": {
            "total_samples": sum(s["total_samples"] for s in sample_info.values()),
            "types_ready": sum(1 for s in sample_info.values() if s["ready"]),
            "ml_models_trained": sum(1 for p in profile_info.values() if p.get("ml_trained"))
        }
    }


@router.get("/trust-score")
async def get_current_trust_score(
    user: User = Depends(get_current_user),
    session: Session = Depends(get_current_session),
    db: AsyncSession = Depends(get_db),
    redis: RedisClient = Depends(get_redis)
) -> Dict[str, Any]:
    """Поточний trust_score сесії (перераховується за ковзним вікном)."""
    from app.core.config import settings

    analyzer = BiometricAnalyzer(db, redis)
    result = await analyzer.refresh_session_trust(user.id, session)
    await db.commit()

    score = result["current_score"]
    threshold = settings.trust_score_threshold
    if score >= threshold:
        status = "normal"
    elif score >= 0.5:
        status = "warning"
    else:
        status = "critical"

    response = {
        "current_score": score,
        "threshold": threshold,
        "status": status,
        "session_id": str(session.id),
        "device_category": result.get("device_category"),
    }
    if result.get("note"):
        response["status"] = "normal"
        response["note"] = result["note"]
        response["note_message"] = result.get("note_message")
    return response
