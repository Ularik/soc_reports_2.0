from sqlalchemy import String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.models.types import like_index, pk_column


class Organization(Base):
    __tablename__ = 'reports_organization'
    __table_args__ = (
        UniqueConstraint('name_en', name='reports_organization_name_en_key'),
        UniqueConstraint('name_ru', name='reports_organization_name_ru_key'),
        like_index('reports_organization_name_en_a1dbc028_like', 'name_en'),
        like_index('reports_organization_name_ru_b9e043f8_like', 'name_ru'),
    )

    id: Mapped[int] = pk_column()
    name_en: Mapped[str] = mapped_column(String(100))
    name_ru: Mapped[str] = mapped_column(String(100))
