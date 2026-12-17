"""Теги категорий AbuseIPDB (https://www.abuseipdb.com/categories): 'abuseipdb:<категория>'.

Форма инцидента показывает теги пространства abuseipdb кнопками для быстрого выбора (можно несколько).
Уже существующие теги не трогаются. Откат удаляет только теги, не привязанные к инцидентам.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-17
"""
import sqlalchemy as sa
from alembic import op

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None

BigId = sa.BigInteger().with_variant(sa.Integer(), 'sqlite')

# порядок — номера категорий AbuseIPDB 1–23
CATEGORIES = (
    'dns-compromise', 'dns-poisoning', 'fraud-orders', 'ddos-attack', 'ftp-brute-force', 'ping-of-death',
    'phishing', 'fraud-voip', 'open-proxy', 'web-spam', 'email-spam', 'blog-spam', 'vpn-ip', 'port-scan',
    'hacking', 'sql-injection', 'spoofing', 'brute-force', 'bad-web-bot', 'exploited-host', 'web-app-attack',
    'ssh', 'iot-targeted',
)
NAMES = [f'abuseipdb:{slug}' for slug in CATEGORIES]

tags = sa.table('tags', sa.column('id', BigId), sa.column('name', sa.String))
incident_tags = sa.table('incident_tags', sa.column('tag_id', BigId))


def upgrade():
    conn = op.get_bind()
    existing = set(conn.scalars(sa.select(tags.c.name).where(tags.c.name.in_(NAMES))))
    missing = [{'name': name} for name in NAMES if name not in existing]
    if missing:
        op.bulk_insert(tags, missing)


def downgrade():
    op.execute(tags.delete().where(
        tags.c.name.in_(NAMES),
        tags.c.id.not_in(sa.select(incident_tags.c.tag_id)),
    ))
