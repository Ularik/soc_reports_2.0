from pydantic import BaseModel


class ChartData(BaseModel):
    """Данные графика: data[i] — количество отчётов со значением labels[i], total — всего отчётов."""
    labels: list[str | None]
    data: list[int]
    total: int


class IpCountry(BaseModel):
    country: str | None
    count: int


class IpCountItem(BaseModel):
    ip: str
    countries: list[IpCountry]


class IpCounts(BaseModel):
    items: list[IpCountItem]
    total: int


class StatReportUser(BaseModel):
    username: str | None
    display_name: str | None
    # {organization.name_en: {критичность: количество}}
    organizations: dict[str, dict[str, int]]


class StatReport(BaseModel):
    users: list[StatReportUser]
