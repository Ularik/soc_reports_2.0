import logging
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, SmallInteger, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.types import pk_column
from app.timeutils import now_utc


class StatusLog(Base):
    """db_logger.StatusLog: логи приложения в БД."""
    __tablename__ = 'db_logger_statuslog'
    __table_args__ = (
        # PositiveSmallIntegerField
        CheckConstraint('level >= 0', name='db_logger_statuslog_level_check'),
        Index('db_logger_statuslog_level_576a2beb', 'level'),
    )

    id: Mapped[int] = pk_column()
    logger_name: Mapped[str] = mapped_column(String(100))
    level: Mapped[int] = mapped_column(SmallInteger, default=logging.ERROR)
    msg: Mapped[str] = mapped_column(Text)
    trace: Mapped[str | None] = mapped_column(Text)
    create_datetime: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
