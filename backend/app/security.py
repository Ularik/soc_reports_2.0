"""Пароли в формате Django (pbkdf2_sha256) и JWT.

Формат хэшей совпадает с Django, поэтому пользователи из старой базы входят со своими паролями.
"""
import base64
import hashlib
import hmac
import secrets
import string
from datetime import timedelta

import jwt

from app.config import settings
from app.timeutils import now_utc

PASSWORD_ALGORITHM = 'pbkdf2_sha256'
PASSWORD_ITERATIONS = 1_000_000  # как в Django 5.2
SALT_CHARS = string.ascii_letters + string.digits
JWT_ALGORITHM = 'HS256'


def _pbkdf2(password: str, salt: str, iterations: int) -> str:
    digest = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), iterations)
    return base64.b64encode(digest).decode('ascii').strip()


def hash_password(password: str, iterations: int = PASSWORD_ITERATIONS) -> str:
    salt = ''.join(secrets.choice(SALT_CHARS) for _ in range(22))
    return f'{PASSWORD_ALGORITHM}${iterations}${salt}${_pbkdf2(password, salt, iterations)}'


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt, expected = encoded.split('$', 3)
        iterations = int(iterations)
    except (ValueError, AttributeError):
        return False
    if algorithm != PASSWORD_ALGORITHM:
        return False
    return hmac.compare_digest(_pbkdf2(password, salt, iterations), expected)


def create_access_token(user_id: int) -> str:
    payload = {
        'sub': str(user_id),
        'exp': now_utc() + timedelta(minutes=settings.access_token_expire_minutes),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> int | None:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[JWT_ALGORITHM])
        return int(payload['sub'])
    except (jwt.PyJWTError, KeyError, ValueError):
        return None
