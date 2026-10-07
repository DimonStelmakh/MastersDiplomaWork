"""
Стартові дані системи, що створюються під час запуску застосунку.

1. Довідник операцій Smart Energy Lab (таблиця operations) — без нього
   модуль авторизації не має з чим працювати на "чистій" БД.
2. Початковий SUPER_ADMIN — інакше на новому сервері немає жодного
   користувача з правом керувати ролями.

Обидві дії ідемпотентні: повторний запуск нічого не дублює.
Шлях у проєкті: backend/app/core/bootstrap.py
"""
import logging

from sqlalchemy import select

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.core.security import get_password_hash
from app.models import User, Operation, UserRole, OperationType

logger = logging.getLogger(__name__)


# Стартовий довідник операцій: (назва, тип критичності, опис)
OPERATIONS_CATALOG = [
    # TYPE_A — базові: перегляд, читання
    ("view_energy_telemetry", OperationType.TYPE_A,
     "Перегляд телеметрії енергосистеми лабораторії"),
    ("view_equipment_status", OperationType.TYPE_A,
     "Перегляд стану обладнання (інвертор, АКБ, сонячні панелі)"),
    ("export_energy_report", OperationType.TYPE_A,
     "Експорт звіту про енергоспоживання"),

    # TYPE_B — просунуті: запуск стандартних дій
    ("run_standard_experiment", OperationType.TYPE_B,
     "Запуск стандартного лабораторного експерименту"),
    ("change_monitoring_settings", OperationType.TYPE_B,
     "Зміна параметрів моніторингу та сповіщень"),

    # TYPE_C — критичні: керування важливим обладнанням
    ("control_critical_equipment", OperationType.TYPE_C,
     "Керування критичним обладнанням лабораторії"),
    ("change_inverter_mode", OperationType.TYPE_C,
     "Зміна режиму роботи гібридного інвертора"),
    ("control_battery_charging", OperationType.TYPE_C,
     "Керування режимами заряду/розряду акумуляторної батареї"),

    # TYPE_D — адміністративні: керування системою
    ("manage_user_roles", OperationType.TYPE_D,
     "Призначення та зміна ролей користувачів"),
    ("change_security_policy", OperationType.TYPE_D,
     "Зміна політик безпеки та порогів trust score"),
]


async def seed_operations(db) -> int:
    """Додає до довідника операції, яких у ньому ще немає."""
    result = await db.execute(select(Operation.operation_name))
    existing = set(result.scalars().all())

    added = 0
    for name, op_type, description in OPERATIONS_CATALOG:
        if name in existing:
            continue
        db.add(Operation(
            operation_name=name,
            operation_type=op_type.value,
            description=description,
            is_active=True,
        ))
        added += 1
    return added


async def ensure_bootstrap_admin(db) -> bool:
    """Створює початкового SUPER_ADMIN, якщо задані змінні оточення."""
    username = settings.bootstrap_admin_username
    password = settings.bootstrap_admin_password
    if not username or not password:
        return False

    result = await db.execute(select(User).where(User.username == username))
    if result.scalar_one_or_none():
        return False

    db.add(User(
        username=username,
        email=settings.bootstrap_admin_email or f"{username}@smartenergy.local",
        password_hash=get_password_hash(password),
        role=UserRole.SUPER_ADMIN.value,
        is_active=True,
        is_verified=True,
    ))
    return True


async def run_bootstrap():
    async with AsyncSessionLocal() as db:
        added_ops = await seed_operations(db) if settings.seed_operations else 0
        admin_created = await ensure_bootstrap_admin(db)
        await db.commit()

    if added_ops:
        logger.info(f"Bootstrap: додано {added_ops} операцій до довідника")
    if admin_created:
        logger.info(f"Bootstrap: створено SUPER_ADMIN '{settings.bootstrap_admin_username}'")
