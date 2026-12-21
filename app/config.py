from typing import Literal

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str
    redis_url: str
    rate_limit_per_minute: int = 120
    rssi_at_1m: int = -40            # уровень сигнала на расстоянии 1 м
    path_loss_n: float = 3.0         # коэффициент затухания среды
    locate_window_seconds: int = 15  # за какое время собират RSSI для расчёта

    # Авторизация пользователей
    jwt_secret: str                  # обязательный, не ставится по умолчанию
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    password_iterations: int = 600_000
    admin_username: str = "admin"    # первый админ создаётся при старте
    admin_password: str = ""         # если в базе нет ни одного пользователя

# Оповещения
    alert_min_severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "CRITICAL"
    alert_cooldown_seconds: int = 300  # не чаще 1 уведомления в 5 минут
    alert_feed_size: int = 100         # сколько последних оповещений хранить


settings = Settings()