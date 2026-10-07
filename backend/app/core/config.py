from pydantic_settings import BaseSettings
from functools import lru_cache
from typing import Optional


class Settings(BaseSettings):
    # Database
    database_url: str = "postgresql://pba_user:pba_secret_password@localhost:5432/passive_biometric_auth"
    
    # Redis
    redis_url: str = "redis://:redis_secret@localhost:6379/0"
    
    # Security
    secret_key: str = "your-super-secret-key-change-in-production"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    
    # TOTP
    totp_issuer: str = "PassiveBiometricAuth"
    
    # Trust Score
    trust_score_threshold: float = 0.7
    min_training_samples: int = 30
    # Ковзне вікно для trust_score сесії: скільки останніх пакетів даних
    # (пакет надсилається раз на 5 с) кожного каналу враховувати
    trust_window_batches: int = 24
    # Не частіше одного листа-сповіщення про аномалію на сесію за цей час
    anomaly_alert_cooldown_minutes: int = 15
    # Не частіше одного запису ANOMALY_DETECTED у журнал на сесію за цей час
    anomaly_event_cooldown_seconds: int = 60
    # Скільки діє підтвердження повторної автентифікації для операції
    reauth_grant_ttl_seconds: int = 300
    
    # Session
    session_timeout_minutes: int = 30
    max_failed_login_attempts: int = 5
    account_lockout_minutes: int = 30
    
    # Email
    smtp_host: Optional[str] = None
    smtp_port: int = 587
    smtp_user: Optional[str] = None
    smtp_password: Optional[str] = None
    # Адреса відправника; якщо не задана — використовується SMTP_USER
    # (у Brevo, Mailgun тощо логін SMTP і адреса відправника різні)
    smtp_from: Optional[str] = None
    smtp_from_name: str = "PBA Security System"
    # Режим шифрування: "auto" (465 → SSL, інакше STARTTLS), "ssl", "starttls", "none"
    smtp_security: str = "auto"
    smtp_timeout: int = 20
    
    # ML Models
    ml_models_path: str = "/app/ml_models"

    # Розгортання у спільній оболонці SmartEnergy Lab
    # CORS_ORIGINS — список дозволених origin через кому ("*" — усі)
    cors_origins: str = "*"
    # FRONTEND_URL — адреса сторінки модуля, на яку ведуть посилання з листів
    frontend_url: str = "http://localhost"
    # Початковий SUPER_ADMIN (створюється при старті, якщо ще не існує)
    bootstrap_admin_username: Optional[str] = None
    bootstrap_admin_email: Optional[str] = None
    bootstrap_admin_password: Optional[str] = None
    # Заповнювати довідник операцій стартовим набором
    seed_operations: bool = True
    # Якщо лист із кодом не вдалося надіслати — записати код у лог контейнера
    # (лише для демонстраційного стенду!)
    email_fallback_log_codes: bool = False
    
    class Config:
        env_file = ".env"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
