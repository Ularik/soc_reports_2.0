"""Управление пользователями из консоли.

    python -m app.cli createuser admin --staff --superuser --name-ru "Иванов И.И."
    python -m app.cli setpassword admin
"""
import argparse
import asyncio
import getpass
import sys

from app.db import engine, new_session
from app.models import User
from app.repositories import ConflictError, UserRepository
from app.security import hash_password


def _ask_password():
    password = getpass.getpass('Пароль: ')
    if password != getpass.getpass('Пароль ещё раз: '):
        sys.exit('Пароли не совпадают')
    if not password:
        sys.exit('Пустой пароль')
    return password


async def createuser(args):
    async with new_session() as db:
        users = UserRepository(db)
        if await users.get_by_username(args.username):
            sys.exit(f'Пользователь {args.username} уже существует')
        try:
            user = await users.add(User(
                username=args.username,
                username_ru=args.name_ru,
                password=hash_password(args.password or _ask_password()),
                is_staff=args.staff or args.superuser,
                is_superuser=args.superuser,
            ))
        except ConflictError:
            sys.exit(f'ФИО {args.name_ru} уже занято другим пользователем')
        print(f'Пользователь {user.username} создан (id={user.id})')


async def setpassword(args):
    async with new_session() as db:
        users = UserRepository(db)
        user = await users.get_by_username(args.username)
        if user is None:
            sys.exit(f'Пользователь {args.username} не найден')
        await users.update(user, {'password': hash_password(args.password or _ask_password())})
        print('Пароль изменён')


async def _run(args):
    try:
        await args.func(args)
    finally:
        await engine.dispose()


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m app.cli')
    sub = parser.add_subparsers(dest='command', required=True)

    create = sub.add_parser('createuser', help='создать пользователя')
    create.add_argument('username')
    create.add_argument('--name-ru', dest='name_ru', default=None, help='ФИО для статистической формы')
    create.add_argument('--password', help='без флага пароль будет запрошен')
    create.add_argument('--staff', action='store_true', help='может редактировать справочники')
    create.add_argument('--superuser', action='store_true')
    create.set_defaults(func=createuser)

    passwd = sub.add_parser('setpassword', help='сменить пароль')
    passwd.add_argument('username')
    passwd.add_argument('--password')
    passwd.set_defaults(func=setpassword)

    args = parser.parse_args(argv)
    asyncio.run(_run(args))


if __name__ == '__main__':
    main()
