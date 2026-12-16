from functools import cached_property
from pathlib import Path
from zoneinfo import ZoneInfo

from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

BASE_DIR = Path(__file__).resolve().parent.parent

# приложение полностью асинхронное: PostgreSQL через asyncpg, SQLite (тесты) через aiosqlite
POSTGRES_DRIVER = 'postgresql+asyncpg'
SQLITE_DRIVER = 'sqlite+aiosqlite'
_DRIVER_PREFIXES = {
    'postgres://': POSTGRES_DRIVER,
    'postgresql://': POSTGRES_DRIVER,
    'postgresql+psycopg://': POSTGRES_DRIVER,
    'postgresql+psycopg2://': POSTGRES_DRIVER,
    'sqlite://': SQLITE_DRIVER,
}


def normalize_database_url(url: str) -> str:
    """URL без драйвера или с синхронным драйвером -> асинхронный (asyncpg / aiosqlite)."""
    for prefix, driver in _DRIVER_PREFIXES.items():
        if url.startswith(prefix):
            return f'{driver}://{url[len(prefix):]}'
    return url


class Settings(BaseSettings):
    # .env лежит в корне проекта рядом с docker-compose.yml; в контейнере его нет — переменные передаёт compose
    model_config = SettingsConfigDict(env_file=BASE_DIR.parent / '.env', env_file_encoding='utf-8', extra='ignore')

    dev: bool = False
    debug: bool = False
    secret_key: str
    access_token_expire_minutes: int = 720
    cookie_secure: bool = False
    cors_origins: str = ''

    database_url: str = ''
    db_name: str = ''
    db_user: str = ''
    db_password: str = ''
    db_host: str = 'localhost'
    db_port: int = 5432

    time_zone: str = 'Asia/Bishkek'

    log_to_db: bool = True
    logs_dir: Path = BASE_DIR / 'logs'

    send_bot: bool = False
    chat_id: str = ''
    bot_id: str = ''

    events_api_token: str = ''

    cert_gov_api_url: str = ''
    cert_gov_username: str = ''
    cert_gov_password: str = ''

    database_gov_api_url: str = ''
    database_gov_username: str = ''
    database_gov_password: str = ''

    # MISP: события из инцидентов (кнопка «→ MISP»). Пустой MISP_URL — интеграция выключена
    misp_url: str = ''
    misp_api_key: str = ''
    misp_verify_ssl: bool = True

    # AbuseIPDB: репутация source IP (кнопка «Проверить»). Пустой ключ — проверка выключена
    abuseipdb_api_key: str = ''
    abuseipdb_api_url: str = 'https://api.abuseipdb.com/api/v2'
    abuseipdb_max_age_days: int = 90

    @property
    def sqlalchemy_url(self) -> str | URL:
        if self.database_url:
            return normalize_database_url(self.database_url)
        return URL.create(
            POSTGRES_DRIVER,
            username=self.db_user,
            password=self.db_password,
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )

    @property
    def cors_origin_list(self):
        return [item.strip() for item in self.cors_origins.split(',') if item.strip()]

    @cached_property
    def tz(self):
        return ZoneInfo(self.time_zone)


settings = Settings()

STAT_TEMPLATE_PATH = Path(__file__).resolve().parent / 'templates' / 'pattern.xlsx'
