from pydantic import BaseModel, Field

from app.schemas.common import ORMModel, Text


class OrganizationIn(BaseModel):
    name_en: Text = Field(min_length=1, max_length=100)
    name_ru: Text = Field(min_length=1, max_length=100)


class OrganizationOut(ORMModel):
    id: int
    name_en: str
    name_ru: str
