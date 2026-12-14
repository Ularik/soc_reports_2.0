import asyncio
import logging

from fastapi import APIRouter, Header, HTTPException, Response, status

from app.config import settings
from app.deps import COOKIE_NAME, CurrentUser, UserRepo
from app.models import User
from app.repositories import ConflictError
from app.schemas import LoginIn, UserCreateIn, UserOut
from app.security import create_access_token, hash_password, verify_password
from app.timeutils import now_utc

logger = logging.getLogger('api')

router = APIRouter(prefix='/auth', tags=['auth'])
events_router = APIRouter(prefix='/events', tags=['events'])


@router.post('/login', response_model=UserOut)
async def login(body: LoginIn, response: Response, users: UserRepo):
    user = await users.get_by_username(body.username)
    # PBKDF2 (1 млн итераций) — в отдельном потоке, чтобы не блокировать event loop
    if user is None or not await asyncio.to_thread(verify_password, body.password, user.password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Неверный логин или пароль')

    await users.update(user, {'last_login': now_utc()})

    response.set_cookie(
        COOKIE_NAME,
        create_access_token(user.id),
        max_age=settings.access_token_expire_minutes * 60,
        httponly=True,
        samesite='lax',
        secure=settings.cookie_secure,
        path='/',
    )
    return user


@router.post('/logout', status_code=status.HTTP_204_NO_CONTENT)
async def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path='/')


@router.get('/me', response_model=UserOut)
async def me(user: CurrentUser):
    return user


@events_router.post('/user-create', response_model=str, responses={400: {}, 403: {}})
async def user_create(body: UserCreateIn, users: UserRepo, x_api_token: str | None = Header(default=None)):
    """Создание пользователя внешним сервисом (как /api/events/user-create в старом проекте).

    Если задан EVENTS_API_TOKEN, нужен заголовок X-Api-Token с этим значением.
    """
    if settings.events_api_token and x_api_token != settings.events_api_token:
        raise HTTPException(status.HTTP_403_FORBIDDEN, 'Неверный токен')

    try:
        password = await asyncio.to_thread(hash_password, body.password)
        user = await users.add(User(
            username=body.username,
            username_ru=body.username_ru or None,
            password=password,
            is_staff=body.is_staff,
            is_superuser=False,
        ))
    except ConflictError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'Пользователь с таким именем уже существует') from None
    logger.info('Пользователь %s создан', user.username)
    return 'user create'
