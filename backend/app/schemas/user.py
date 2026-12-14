from pydantic import BaseModel, Field

from app.schemas.common import ORMModel


class LoginIn(BaseModel):
    username: str
    password: str


class UserOut(ORMModel):
    id: int
    username: str
    username_ru: str | None
    display_name: str
    is_staff: bool
    is_superuser: bool


class UserShort(ORMModel):
    id: int
    username: str
    display_name: str


class UserCreateIn(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1)
    is_staff: bool = False
    username_ru: str | None = Field(default=None, max_length=100)
