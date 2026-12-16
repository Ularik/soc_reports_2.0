"""Корреляция по полям у инцидента: свои галочки по типам атрибутов.

incidents.correlation_types — {тип атрибута: коррелировать}; NULL или нет ключа — значение
«коррелировать по умолчанию» типа из справочников. Галочка поля в карточке инцидента переключает
все атрибуты этого типа в инциденте и действует на атрибуты из новых отчётов.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-16
"""
import sqlalchemy as sa
from alembic import op

revision = '0009'
down_revision = '0008'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('incidents') as batch:
        batch.add_column(sa.Column('correlation_types', sa.JSON(), nullable=True))


def downgrade():
    with op.batch_alter_table('incidents') as batch:
        batch.drop_column('correlation_types')
