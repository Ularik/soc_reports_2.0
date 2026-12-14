"""Работа с часовыми поясами.

В БД время хранится в UTC. Даты, которые вводит пользователь без пояса, и границы дней
считаются в settings.TIME_ZONE (как TIME_ZONE в Django).
"""
from datetime import date, datetime, time, timezone

from app.config import settings


def now_utc():
    return datetime.now(timezone.utc)


def localdate() -> date:
    return datetime.now(settings.tz).date()


def localtime(value: datetime) -> datetime:
    # SQLite возвращает время без пояса — это UTC
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(settings.tz)


def make_aware(value: datetime) -> datetime:
    """Время без пояса -> время в settings.TIME_ZONE."""
    return value.replace(tzinfo=settings.tz) if value.tzinfo is None else value


def to_utc(value: datetime) -> datetime:
    return make_aware(value).astimezone(timezone.utc)


def day_bounds(start: date, end: date):
    """Начало дня start и конец дня end в UTC."""
    return (
        to_utc(datetime.combine(start, time.min)),
        to_utc(datetime.combine(end, time.max)),
    )
