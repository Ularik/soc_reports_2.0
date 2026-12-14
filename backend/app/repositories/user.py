from collections.abc import Sequence

from sqlalchemy import select

from app.models import User
from app.repositories.base import SQLAlchemyRepository


class UserRepository(SQLAlchemyRepository[User]):
    model = User

    async def get_by_username(self, username: str) -> User | None:
        return (await self.session.scalars(select(User).where(User.username == username))).first()

    async def list_ordered(self) -> Sequence[User]:
        return await self.find(order_by=[User.id])

    async def names_ru(self) -> dict[str, str | None]:
        """{username: username_ru}."""
        return dict((await self.session.execute(select(User.username, User.username_ru))).all())
