from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str
    redis_url: str
    rate_limit_per_minute: int = 120
    rssi_at_1m: int = -40            # уровень сигнала на расстоянии 1 м
    path_loss_n: float = 3.0         # коэффициент затухания среды
    locate_window_seconds: int = 15  # за какое время собираем RSSI для расчёта


settings = Settings()