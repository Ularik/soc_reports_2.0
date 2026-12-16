import os
import tempfile

# настройки до импорта приложения: SQLite в памяти (aiosqlite), без логов в БД и без внешних сервисов
os.environ.update({
    'SECRET_KEY': 'test-secret-key-test-secret-key-123',
    'DATABASE_URL': 'sqlite://',
    'TIME_ZONE': 'UTC',
    'LOG_TO_DB': 'False',
    'LOGS_DIR': tempfile.mkdtemp(prefix='soc_logs_'),
    'CERT_GOV_API_URL': '',
    'DATABASE_GOV_API_URL': '',
    'EVENTS_API_TOKEN': '',
    'ABUSEIPDB_API_KEY': '',
})

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.db import Base, engine, new_session  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Organization, User  # noqa: E402
from app.security import hash_password  # noqa: E402

PASSWORD = 'S3cret-pass'


@pytest.fixture(autouse=True)
async def database():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest.fixture
async def db():
    async with new_session() as session:
        yield session


@pytest.fixture
async def user(db):
    user = User(username='analyst', username_ru='Аналитик А.А.', password=hash_password(PASSWORD, iterations=1000),
                is_staff=True, is_superuser=False)
    db.add(user)
    await db.commit()
    return user


@pytest.fixture
async def org(db):
    org = Organization(name_en='FIN', name_ru='Минфин')
    db.add(org)
    await db.commit()
    return org


@pytest.fixture
async def client():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url='http://testserver') as test_client:
        yield test_client


@pytest.fixture
async def auth_client(client, user):
    response = await client.post('/api/auth/login', json={'username': 'analyst', 'password': PASSWORD})
    assert response.status_code == 200, response.text
    return client
