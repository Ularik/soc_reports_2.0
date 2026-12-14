"""Логи в консоль, файлы logs/*.log и таблицу db_logger_statuslog (+ Telegram для ошибок)."""
import asyncio
import atexit
import copy
import logging
import logging.config
import queue
from logging.handlers import QueueHandler, QueueListener

import httpx

from app.config import BASE_DIR, settings

db_default_formatter = logging.Formatter()


def _send_to_telegram(level_name, msg, trace):
    dev = '<b>DEV</b> ' if settings.dev else ''
    text = '\n'.join([f'{dev}<b>{level_name}</b>', msg, trace or ''])
    try:
        httpx.post(
            f'https://api.telegram.org/bot{settings.bot_id}/sendMessage',
            data={'text': text, 'parse_mode': 'html', 'chat_id': settings.chat_id},
            timeout=10,
        )
    except httpx.HTTPError:
        pass


class _DatabaseWriter(logging.Handler):
    """Работает в потоке QueueListener: пишет записи в StatusLog, ошибки дублирует в Telegram.

    У потока свой event loop и свой движок БД — соединения asyncpg нельзя делить между loop-ами.
    """

    def __init__(self):
        super().__init__()
        self._loop = None
        self._engine = None
        self._sessions = None

    def _start(self):
        """Ленивая инициализация — уже в потоке слушателя."""
        # импорт здесь: logging настраивается до того, как загружены модели
        from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
        from sqlalchemy.pool import NullPool

        from app.db import engine

        self._loop = asyncio.new_event_loop()
        self._engine = create_async_engine(engine.url, poolclass=NullPool)
        self._sessions = async_sessionmaker(self._engine, expire_on_commit=False)

    async def _write(self, record):
        from app.repositories import StatusLogRepository

        async with self._sessions() as db:
            await StatusLogRepository(db).write(record.name, record.levelno, record.db_msg, record.db_trace)

    def emit(self, record):
        try:
            if self._loop is None:
                self._start()
            self._loop.run_until_complete(self._write(record))
            level_name = {logging.ERROR: 'Error', logging.CRITICAL: 'Fatal'}.get(record.levelno)
            if level_name and settings.send_bot:
                _send_to_telegram(level_name, record.db_msg, record.db_trace)
        except Exception:  # noqa: BLE001 — логирование не должно ронять приложение
            self.handleError(record)

    def close(self):
        if self._loop is not None:
            self._loop.run_until_complete(self._engine.dispose())
            self._loop.close()
            self._loop = None
        super().close()


class DatabaseLogHandler(QueueHandler):
    """Логи в таблицу db_logger_statuslog (+ Telegram для Error/Fatal).

    Запись только ставится в очередь, а в БД её пишет отдельный поток — event loop
    приложения не ждёт ни базу, ни Telegram.
    """

    def __init__(self, log_queue=None):
        # dictConfig (Python 3.12+) передаёт свою очередь наследникам QueueHandler
        super().__init__(log_queue if log_queue is not None else queue.SimpleQueue())
        self._writer = _DatabaseWriter()
        # не `listener`: этот атрибут dictConfig (Python 3.12+) перезаписывает своим пустым слушателем
        self._db_listener = QueueListener(self.queue, self._writer)
        self._db_listener.start()
        atexit.register(self.stop)

    def prepare(self, record):
        # текст и трассировка вычисляются здесь, пока exc_info ещё есть
        record = copy.copy(record)
        record.db_trace = db_default_formatter.formatException(record.exc_info) if record.exc_info else None
        record.db_msg = self.format(record)
        record.msg, record.args, record.exc_info, record.exc_text = record.db_msg, None, None, None
        return record

    def stop(self):
        if self._db_listener is not None:
            self._db_listener.stop()  # дописывает оставшиеся записи
            self._writer.close()
            self._db_listener = None


def setup_logging():
    logs_dir = settings.logs_dir if settings.logs_dir.is_absolute() else BASE_DIR / settings.logs_dir
    logs_dir.mkdir(parents=True, exist_ok=True)

    app_handlers = ['console', 'file_reports'] + (['db_log'] if settings.log_to_db else [])
    db_handlers = {}
    if settings.log_to_db:
        # создаётся только при LOG_TO_DB: запускает поток записи логов в БД
        db_handlers['db_log'] = {
            'level': 'DEBUG', 'formatter': 'db_log', 'class': 'app.logging_setup.DatabaseLogHandler',
        }
    logging.config.dictConfig({
        'version': 1,
        'disable_existing_loggers': False,
        'formatters': {
            'console': {'format': '%(name)-12s %(levelname)-8s %(message)s'},
            'file': {'format': '%(asctime)s %(name)-12s %(levelname)-8s %(message)s'},
            'db_log': {'format': '%(name)-12s %(message)s'},
        },
        'handlers': {
            'console': {'class': 'logging.StreamHandler', 'formatter': 'console'},
            'file_reports': {
                'class': 'logging.FileHandler', 'formatter': 'file',
                'filename': str(logs_dir / 'reports.log'), 'encoding': 'utf-8',
            },
            'file_api': {
                'class': 'logging.FileHandler', 'formatter': 'file',
                'filename': str(logs_dir / 'api.log'), 'encoding': 'utf-8',
            },
            **db_handlers,
        },
        'loggers': {
            'reports': {'level': 'INFO', 'handlers': app_handlers, 'propagate': False},
            'api': {
                'level': 'INFO',
                'handlers': ['console', 'file_api'] + (['db_log'] if settings.log_to_db else []),
                'propagate': False,
            },
        },
    })
