from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.db import engine
from app.logging_setup import setup_logging
from app.routers import analytics, auth, database_gov, directories, incidents, ip_check, monthly, reports
from app.schemas import HealthOut

setup_logging()


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    await engine.dispose()


app = FastAPI(
    lifespan=lifespan,
    title='SOC Reports API',
    docs_url='/api/docs',
    redoc_url=None,
    openapi_url='/api/openapi.json',
    debug=settings.debug,
)

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=['*'],
        allow_headers=['*'],
    )

for module_router in (
    auth.router,
    auth.events_router,
    directories.router,
    reports.router,
    incidents.router,
    ip_check.router,
    database_gov.router,
    analytics.router,
    monthly.router,
):
    app.include_router(module_router, prefix='/api')


@app.get('/api/health', tags=['health'], response_model=HealthOut)
async def health():
    return {'status': 'ok'}
