# SOC Reports (FastAPI + Next.js)

Новая версия `soc_reports`: та же логика (отчёты об инцидентах, PDF, отправка в cert.gov.kg и
«Единую базу киберугроз», ежемесячный отчёт в Word, аналитика, статистическая Excel-форма),
но бэкенд — FastAPI, фронтенд — Next.js.

```
backend/    FastAPI + SQLAlchemy 2 (async) + asyncpg + Alembic, PostgreSQL
frontend/   Next.js 15 (App Router, TypeScript), Chart.js
```

## Запуск

### Бэкенд

Настройки — в одном файле `.env` в корне проекта (рядом с `docker-compose.yml`), его читают и compose,
и бэкенд при локальном запуске.

```
copy .env.example .env            # в корне проекта; заполнить SECRET_KEY и DB_* (или DATABASE_URL)
cd backend
python -m venv .venv
.venv\Scripts\activate            # Linux: source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
python -m app.cli createuser admin --staff --name-ru "Иванов И.И."
uvicorn app.main:app --reload --port 8000
```

Документация API: http://127.0.0.1:8000/api/docs

Тесты (SQLite в памяти через aiosqlite, PostgreSQL не нужен): `python -m pytest`. Линтер: `ruff check .`

### Структура бэкенда

Все команды запускаются из `backend/`, импорты абсолютные от этой папки: `from app.models import Report`
(относительные импорты запрещены правилом ruff `TID252`).

```
app/
  models/         модели SQLAlchemy (по файлу на таблицу), схема = схема Django-проекта
  schemas/        Pydantic-схемы запросов и ответов
  repositories/   вся работа с БД: SQLAlchemyRepository + репозиторий на модель
  services/       бизнес-логика (PDF, Excel, Word, внешние сервисы); с БД — только через репозитории
  routers/        эндпоинты FastAPI; репозитории приходят через Depends (app/deps.py)
alembic/          миграции
```

Репозитории одного запроса делят одну сессию. Методы записи (`add`, `update`, `delete`) по умолчанию
делают commit; `commit=False` позволяет сохранить изменения нескольких репозиториев одной транзакцией.
Нарушение уникальности превращается в `ConflictError`.

Всё асинхронное: эндпоинты, репозитории (`AsyncSession`, драйвер asyncpg), запросы во внешние сервисы
(`httpx.AsyncClient`; IP и CVE отправляются параллельно). Тяжёлое для CPU — проверка пароля PBKDF2,
генерация PDF, Excel и Word — выполняется в пуле потоков (`asyncio.to_thread`), чтобы не блокировать event loop.
Логи в БД пишет отдельный поток через очередь: запрос не ждёт ни базу, ни Telegram.

Правило для async: ленивой загрузки связей нет. `Report.user` и `Report.organization` грузятся JOIN-ом,
`Report.attributes` — вторым запросом (`selectin`). Новую связь загружайте в запросе
репозитория (`selectinload`/`joinedload`).

Новая миграция: `alembic revision --autogenerate -m "..."`. Autogenerate видит только таблицы моделей.

### Фронтенд

```
cd frontend
npm install
npm run dev          # http://localhost:3000
```

Запросы `/api/*` Next.js проксирует на бэкенд (`BACKEND_URL`, по умолчанию `http://127.0.0.1:8000`),
поэтому фронтенд и API работают с одного origin, а JWT хранится в httpOnly cookie.
Для production: `BACKEND_URL=... npm run build && npm start` — адрес прокси фиксируется **при сборке**.

### Docker Compose

Бэкенд и фронтенд собираются в отдельные контейнеры, PostgreSQL остаётся на хост-машине
(из контейнера она доступна как `host.docker.internal`, compose сам подставляет `DB_HOST`).

```
copy .env.example .env                     # заполнить SECRET_KEY и DB_*
docker compose up -d --build
docker compose exec backend python -m app.cli createuser admin --staff --name-ru "Иванов И.И."
```

Миграции схемы применяются автоматически: при каждом старте контейнера бэкенда сначала выполняется
`python -m app.migrate` (= `alembic upgrade head`, см. `CMD` в `backend/Dockerfile`), и только после
его успешного завершения запускается uvicorn. Если миграция упала, сервер не стартует — смотрите
`docker compose logs backend`.

Фронтенд: http://localhost:3000, API: http://localhost:8080/api/docs (порт — `BACKEND_PORT`). Логи бэкенда — в `backend/logs`.

- Если в `.env` задан `DATABASE_URL`, хост в нём должен быть `host.docker.internal`, а не `localhost`.
  То же для внешних сервисов на хосте (`CERT_GOV_API_URL` и т.п.).
- Linux: PostgreSQL должен слушать не только `localhost` (`listen_addresses`), а в `pg_hba.conf` нужно
  разрешить подсеть Docker (обычно `172.16.0.0/12`).
- Таблицы старого Django-проекта миграции не удаляют (см. ниже). Удалить их вручную, после бэкапа:
  `docker compose exec backend python -m app.migrate --drop-django-tables`.

## Переход со старой базы Django-проекта

Django-проект больше не используется. Его база переводится одной командой — укажите её в `.env` и выполните
(в Docker то же самое бэкенд делает сам при старте контейнера):

```
python -m app.migrate        # = alembic upgrade head
```

- `0001` видит, что таблицы уже есть, проверяет, что в старом проекте были применены все миграции
  (иначе просит один раз выполнить в нём `python manage.py migrate`), и ничего не меняет.
- `0002` добавляет индекс `reports_report.detection_date`.
- `0003` ничего не делает: служебные таблицы Django (`auth_*`, `django_*`, `user_customuser_groups`,
  `user_customuser_user_permissions`) **сохраняются**. Бэкенд их не использует, а старый Django-проект
  может продолжать работать с этой базой.
- `0004` добавляет инциденты, теги и observables, а в `reports_report` — необязательные `destination_port`
  и `incident_id` (Django-проекту они не мешают).
- `0005`–`0007` — ручная отправка отчётов (`auto_send`, `*_sent_at`), MISP (`misp_sent_at`), поле `payload`.
- `0008` — атрибуты инцидента (`incident_attributes`, как Attribute в MISP) вместо observables и колонок
  `incidents.cve/host/country`; у каждого атрибута свои IDS и корреляция. Атрибуты строятся из отчётов,
  привязанных к инцидентам; галочки корреляции переносятся. В инциденте остаются только ключевые колонки
  (IP, порт, тип атаки, средство) — по ним группируются отчёты и строится список.
- `0009` — `incidents.correlation_types`: галочки «корреляция по полю» у инцидента.
- `0010` — атрибуты отчёта (`report_attributes`) вместо колонок `reports_report.country/cve/host/payload`:
  отчёт гибридный, как инцидент (ключевые колонки + атрибуты). Значения переносятся (несколько CVE —
  отдельными атрибутами, хост-IP — `ip-dst`). Колонка `methods` удаляется **без переноса** — перед
  миграцией сделайте бэкап (`pg_dump`), если её содержимое нужно.
- `0011` — удаляется справочник шаблонов (`reports_pattern`) и `reports_report.pattern_id`, **без переноса**.
  Форму отчёта теперь заполняет тип угрозы: данные последнего отчёта или инцидента с тем же типом.
- `0012` — удаляются колонки `reports_report.protocols_ports` и `potential_impact`, **без переноса**.
- `0013` — «Краткое описание» и «Реагирование» становятся одним атрибутом `comment` («Комментарий»), «Data» —
  атрибутом `data` (у старых отчётов WAF с хостом — `payload`). Значения переносятся и в атрибуты инцидента
  отчёта; колонки `short_description`, `data_or_payload`, `response_actions` удаляются.
- `0014` — удаляются типы атрибутов «Порт», «Тип атаки», «Средство обнаружения» (дублировали колонки
  инцидента и отчёта), User-Agent, MD5/SHA1/SHA256, email; их строки **удаляются без переноса**. IP источника
  и назначения остаются атрибутами (корреляция по IP). Тип атаки уходит в MISP тегом события `attack-type:<тип>`.

Когда Django-проект точно не нужен, служебные таблицы можно удалить. Это необратимо — **сначала бэкап** (`pg_dump`).
Отчёты, пользователи, справочники и логи не затрагиваются:

```
python -m app.migrate --drop-django-tables
```

Таблицы приложения сохраняют прежние имена (`user_customuser`, `reports_report`, …), а пароли — формат
`pbkdf2_sha256`, поэтому пользователи входят со старыми паролями. На новой (пустой) базе те же миграции
создают точно такую же схему.

Драйвер — asyncpg (`postgresql+asyncpg`). `DATABASE_URL` можно указать и без драйвера (`postgresql://…`).

## Отличия от Django-версии

| Было | Стало |
|---|---|
| Сессии Django, `/user/login/` | JWT в httpOnly cookie: `POST /api/auth/login`, `/logout`, `GET /api/auth/me` |
| Админка Django для организаций и шаблонов | Страница «Справочники» (`/api/organizations`; изменять может staff). Шаблоны заменены автозаполнением по типу угрозы |
| `manage.py createsuperuser` | `python -m app.cli createuser` / `setpassword` |
| Отправка PDF в cert.gov.kg до выдачи файла | Файл отдаётся сразу, отправка — фоновой задачей |
| Excel как base64 внутри JSON | `GET /api/analytics/stat-report/xlsx` отдаёт файл; JSON — `/api/analytics/stat-report` |
| «Прочие» на графике типов атак — в процентах | Все значения графиков — количества, `total` — всего отчётов; проценты считает фронтенд |
| Круговые диаграммы | Горизонтальные столбцы + таблица значений под графиком |
| `/api/events/user-create` без проверки | То же, но если задан `EVENTS_API_TOKEN`, нужен заголовок `X-Api-Token` |
| Redis-кэш в настройках (не использовался) | Не нужен |

Даты: в БД — UTC; ввод «ГГГГ/ММ/ДД чч:мм:сс» и границы дней считаются в `TIME_ZONE` (по умолчанию Asia/Bishkek, UTC+6;
как в Django-проекте). Фронтенд показывает даты в том же поясе (`GET /api/meta`).

## API

| Метод и путь | Назначение |
|---|---|
| `GET /api/meta` | часовой пояс, уровни критичности, средства обнаружения |
| `GET/POST /api/reports` | список (`start`, `end`, `page`; по 20) / создание → `{report, notices}`; при создании IP и CVE сразу уходят в базу киберугроз (`DATABASE_GOV_API_URL`), кроме `auto_send: false` (отчёт к инциденту из его карточки) |
| `GET /api/reports/{id}` | карточка |
| `GET /api/reports/{id}/pdf` | PDF + отправка в cert.gov.kg (кроме отчётов инцидентов, созданных напрямую) |
| `POST /api/reports/{id}/send/database-gov`, `/send/cert-gov` | отправить отчёт в базу киберугроз / cert.gov.kg вручную (повторно — безопасно) |
| `GET /api/database-gov/ioc-options`, `POST /api/database-gov/ioc` | справочники IOC сервиса / новый IOC в базе киберугроз: `ioc_type`, `value`, `threat_type`, `severity`, `source`, `comment`, `first_seen`, `last_seen` → `{notices}` |
| `POST /api/database-gov/threat-list` | новая запись threat-list в базе киберугроз: `cve`, `product`, `cvss`, `exploitation`, `description`, `response_measures` → `{notices}` |
| `GET/POST /api/incidents` | список / создание инцидента напрямую: только ключевые поля (организация, дата, IP, порт, тип атаки, средство, критичность, название, теги) и атрибуты; отчёт не создаётся, ничего не отправляется |
| `GET /api/incidents/similar?source_ip=&exclude=` | инциденты, где IP уже встречался (источником или назначением) — проверка перед созданием |
| `GET /api/incidents/{id}` | карточка: атрибуты, галочки полей, отчёты, корреляции |
| `PUT /api/incidents/{id}/correlation-fields` | корреляция по полям: `{fields: {"ip-src": false}}` переключает все атрибуты типа в инциденте и действует на новые; `{fields: null}` — сброс к справочникам |
| `POST /api/incidents/{id}/attributes`, `PATCH`/`DELETE …/attributes/{attr_id}` | атрибуты инцидента: добавить (значение проверяется по типу, повтор — 409), изменить комментарий/IDS/корреляцию, удалить |
| `POST /api/incidents/{id}/send/misp` | создать/обновить событие MISP из атрибутов инцидента |
| `GET/PUT /api/attribute-types` | типы атрибутов; «коррелировать по умолчанию» для новых атрибутов (изменение — только staff) |
| `GET /api/reports/same-ip-today?ip=` | отчёты за сегодня с тем же source IP |
| `GET /api/ip-check/abuseipdb?ip=` | репутация IP в AbuseIPDB (кнопка «Проверить» у source IP); частные IP — 400, без `ABUSEIPDB_API_KEY` — 503 |
| `POST /api/incidents/{id}/abuseipdb` | проверить IP источника инцидента в AbuseIPDB и сохранить результат атрибутами |
| `GET /api/analytics/attack-types`, `/risk-assessments`, `/countries`, `/ip-counts` | графики (`start`, `end`, `department`) |
| `GET /api/analytics/stat-report[/xlsx]` | статистика по сотрудникам / Excel-форма |
| `GET /api/monthly`, `POST /api/monthly/priorities`, `GET /api/monthly/export` | ежемесячный отчёт |
| `POST /api/events/user-create` | создание пользователя внешним сервисом |
