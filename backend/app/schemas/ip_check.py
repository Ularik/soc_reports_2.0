from datetime import datetime

from pydantic import BaseModel


class AbuseIpAttribute(BaseModel):
    type: str
    value: str
    comment: str


class AbuseIpCategoryTag(BaseModel):
    # 'abuseipdb:port-scan'
    tag: str
    # в скольких жалобах встретилась категория
    count: int


class AbuseIpCheck(BaseModel):
    """Ответ AbuseIPDB /check по одному IP."""
    ip: str
    # 0–100: уверенность AbuseIPDB, что адрес вредоносный
    abuse_confidence_score: int
    total_reports: int
    num_distinct_users: int
    last_reported_at: datetime | None
    country_code: str | None
    country_name: str | None
    isp: str | None
    domain: str | None
    hostnames: list[str]
    usage_type: str | None
    is_tor: bool
    is_whitelisted: bool
    # за сколько дней учитываются жалобы (ABUSEIPDB_MAX_AGE_DAYS)
    max_age_days: int
    # страница IP на abuseipdb.com
    url: str
    # результат отдельными атрибутами (services/abuseipdb.attributes) — форма добавляет их автоматически
    attributes: list[AbuseIpAttribute]
    # категории жалоб тегами, самые частые первыми — форма предлагает их добавить
    category_tags: list[AbuseIpCategoryTag]
