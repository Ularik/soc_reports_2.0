from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.types import like_index, pk_column


class User(Base):
    """user.CustomUser из Django-проекта. Таблицы групп и прав Django не используются."""
    __tablename__ = 'user_customuser'
    __table_args__ = (
        UniqueConstraint('username', name='user_customuser_username_key'),
        UniqueConstraint('username_ru', name='user_customuser_username_ru_key'),
        like_index('user_customuser_username_24be6f7e_like', 'username'),
        like_index('user_customuser_username_ru_cfeaa103_like', 'username_ru'),
    )

    id: Mapped[int] = pk_column()
    password: Mapped[str] = mapped_column(String(128))
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    is_superuser: Mapped[bool] = mapped_column(Boolean, default=False)
    username: Mapped[str] = mapped_column(String(100))
    username_ru: Mapped[str | None] = mapped_column(String(100))
    is_staff: Mapped[bool] = mapped_column(Boolean, default=False)

    @property
    def display_name(self) -> str:
        return self.username_ru or self.username
