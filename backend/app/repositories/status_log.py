from app.models import StatusLog
from app.repositories.base import SQLAlchemyRepository


class StatusLogRepository(SQLAlchemyRepository[StatusLog]):
    model = StatusLog

    async def write(self, logger_name: str, level: int, msg: str, trace: str | None) -> StatusLog:
        return await self.add(StatusLog(logger_name=logger_name, level=level, msg=msg, trace=trace))
