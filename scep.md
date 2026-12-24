# SOC Reports — техническая документация

Система учёта отчётов SOC об атаках и инцидентах ИБ: создание отчётов, автоматическая группировка
в инциденты, атрибуты и корреляция (по модели MISP), PDF-отчёт, отправка во внешние сервисы
(cert.gov.kg, «Единая база киберугроз», MISP), аналитика, ежемесячный отчёт (Word) и статистическая
форма (Excel).

Проект — переписанная Django-версия `soc_reports`: схема БД и формат паролей сохранены, база старого
проекта переводится миграциями без переноса данных.

---

## 1. Стек

| Слой | Технологии |
|---|---|
| Бэкенд | Python 3.13, FastAPI, SQLAlchemy 2 (async), asyncpg, Alembic, Pydantic 2 / pydantic-settings, PyJWT, httpx |
| Документы | reportlab (PDF), python-docx (Word), openpyxl (Excel) |
| БД | PostgreSQL (в тестах — SQLite в памяти через aiosqlite) |
| Фронтенд | Next.js 15 (App Router), React 19, TypeScript, Chart.js / react-chartjs-2 |
| Инфраструктура | Docker Compose (backend + frontend; PostgreSQL на хосте) |
| Качество | pytest + pytest-asyncio, ruff |

## 2. Структура репозитория

```
.env / .env.example        единые настройки (читают compose и бэкенд)
docker-compose.yml         сервисы backend и frontend
README.md                  краткая инструкция по запуску
scep.md                    этот документ
backend/
  Dockerfile               python:3.13-slim + шрифт DejaVu; при старте: миграции -> uvicorn
  alembic.ini, alembic/    миграции 0001–0010
  app/
    main.py                приложение FastAPI, подключение роутеров, /api/health
    config.py              Settings (pydantic-settings), URL БД, часовой пояс
    constants.py           уровни критичности, средства обнаружения, статусы, типы атрибутов
    db.py                  движок, сессии, Base с NAMING_CONVENTION
    deps.py                зависимости: репозитории, текущий пользователь, staff
    security.py            pbkdf2_sha256 (формат Django) и JWT
    timeutils.py           UTC <-> TIME_ZONE, границы дней
    normalize.py           нормализация IP/CVE/хоста/порта/тегов/значений атрибутов
    logging_setup.py       логи: консоль, файлы, БД (отдельный поток), Telegram
    cli.py                 createuser / setpassword
    migrate.py             alembic upgrade head; удаление таблиц Django
    models/                модели SQLAlchemy (файл на таблицу)
    schemas/               Pydantic-схемы запросов/ответов
    repositories/          весь доступ к БД
    services/              бизнес-логика и интеграции
    routers/               эндпоинты
    templates/pattern.xlsx шаблон статистической формы
  tests/                   pytest
  logs/                    reports.log, api.log
frontend/
  app/                     страницы (App Router)
  components/              компоненты UI
  lib/api.ts               клиент API, разбор ошибок 422
  lib/types.ts, format.ts  типы ответов, форматирование дат
  middleware.ts            редирект на /login без cookie
  next.config.ts           прокси /api/* -> бэкенд
```

## 3. Архитектура

```
Браузер ──> Next.js (:3000) ──rewrite /api/*──> FastAPI (:8000) ──> PostgreSQL (хост)
                                                   ├──> cert.gov.kg        (PDF)
                                                   ├──> База киберугроз    (IP, CVE)
                                                   ├──> MISP               (события)
                                                   ├──> AbuseIPDB          (репутация IP)
                                                   └──> Telegram           (ошибки из логов)
```

- Фронтенд и API работают с одного origin (прокси Next.js), поэтому JWT хранится в httpOnly cookie
  и CORS не нужен. `CORS_ORIGINS` — только если клиент ходит к API напрямую с другого домена.
- Адрес прокси (`BACKEND_URL`) фиксируется **при сборке** фронтенда.

### 3.1. Слои бэкенда

`routers` → `services` → `repositories` → `models`.

- **Роутеры** получают репозитории через `Depends` (`app/deps.py`), проверяют права, превращают
  ошибки сервисов в HTTP-ответы (ошибки полей — 422 в формате FastAPI с `loc`).
- **Сервисы** содержат бизнес-логику; с БД работают только через репозитории.
- **Репозитории** наследуют `SQLAlchemyRepository` (`get`, `find`, `count`, `add`, `update`, `delete`,
  `commit`). Все репозитории запроса делят одну `AsyncSession` (зависимость `get_db` кэшируется),
  поэтому `commit=False` позволяет сохранить изменения нескольких репозиториев одной транзакцией.
  `IntegrityError` → `ConflictError` (транзакция уже откатана).

### 3.2. Асинхронность

- Всё асинхронное: эндпоинты, `AsyncSession` (asyncpg), внешние запросы (`httpx.AsyncClient`).
- CPU-тяжёлое (PBKDF2 на 1 млн итераций, PDF, Excel, Word) — в `asyncio.to_thread`.
- Ленивой загрузки связей нет: `Report.user`, `Report.organization`, `Incident.organization` —
  `lazy='joined'`; `Incident.tags` и `Report.attributes` — `selectin`.
  Новые связи загружать в запросе репозитория.
- После `commit` объекты с новыми связями перечитываются `get(id, reload=True)`.

### 3.3. Время

- В БД — UTC (`DateTime(timezone=True)`).
- Ввод без пояса (`ГГГГ/ММ/ДД чч:мм[:сс]`, `ГГГГ-ММ-ДД …` или ISO) и границы дней считаются
  в `TIME_ZONE` (по умолчанию `Asia/Bishkek`, UTC+6) — `app/timeutils.py`.
- Фронтенд получает пояс из `GET /api/meta` и показывает даты в нём.
- «Единая база киберугроз» принимает даты по Бишкеку без пояса (`SERVICE_TZ` в `database_gov.py`).

## 4. Конфигурация (`.env`)

Файл лежит в корне проекта. Локально его читает бэкенд (`BASE_DIR.parent / '.env'`),
в Docker — compose (`env_file`).

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `SECRET_KEY` | — (обязательна) | подпись JWT |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | 720 | срок жизни входа |
| `COOKIE_SECURE` | False | cookie только по https |
| `CORS_ORIGINS` | пусто | список origin через запятую |
| `EVENTS_API_TOKEN` | пусто | токен для `POST /api/events/user-create` (`X-Api-Token`); пусто — без проверки |
| `DATABASE_URL` | пусто | URL целиком; без драйвера или с psycopg приводится к `postgresql+asyncpg` |
| `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT` | `localhost`, 5432 | если `DATABASE_URL` не задан |
| `TIME_ZONE` | Asia/Bishkek | пояс ввода и показа дат |
| `LOG_TO_DB` | True | писать логи в `db_logger_statuslog` |
| `LOGS_DIR` | `backend/logs` | папка файловых логов |
| `SEND_BOT`, `CHAT_ID`, `BOT_ID` | False | Telegram для ошибок |
| `CERT_GOV_API_URL`, `CERT_GOV_USERNAME`, `CERT_GOV_PASSWORD` | пусто | cert.gov.kg; пустой URL — выключено |
| `DATABASE_GOV_API_URL`, `DATABASE_GOV_USERNAME`, `DATABASE_GOV_PASSWORD` | пусто | «Единая база киберугроз» |
| `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFY_SSL` | пусто, True | MISP |
| `ABUSEIPDB_API_KEY`, `ABUSEIPDB_MAX_AGE_DAYS`, `ABUSEIPDB_API_URL` | пусто, 90, `https://api.abuseipdb.com/api/v2` | AbuseIPDB; пустой ключ — проверка выключена |
| `BACKEND_PORT` | 8080 | порт API на хосте (compose) |
| `DEV`, `DEBUG` | False | пометка DEV в Telegram / debug FastAPI |

Фронтенд: `BACKEND_URL` (по умолчанию `http://127.0.0.1:8000`, в Docker — `http://backend:8000`).

## 5. Модель данных

Таблицы из Django-проекта сохраняют имена, индексы и ограничения (заданы в моделях явно).
Внешние ключи Django-таблиц — `DEFERRABLE INITIALLY DEFERRED` без `ON DELETE` в БД.
Новые таблицы (инциденты) используют `NAMING_CONVENTION` и `ON DELETE` на уровне БД.
Первичные ключи — `BIGINT GENERATED BY DEFAULT AS IDENTITY`; IP — `inet` в PostgreSQL.

| Таблица | Модель | Содержимое |
|---|---|---|
| `user_customuser` | `User` | логин, ФИО (`username_ru`, уникально), пароль pbkdf2_sha256, `is_staff`, `is_superuser`, `last_login` |
| `reports_organization` | `Organization` | `name_en`, `name_ru` (оба уникальны). `name_en` — код ведомства для Excel-формы и cert.gov.kg |
| `reports_report` | `Report` | отчёт об атаке (см. ниже) |
| `report_attributes` | `ReportAttribute` | атрибуты отчёта: страна, CVE, хост, payload, URL, хэши… |
| `incidents` | `Incident` | инцидент (аналог MISP Event) |
| `incident_attributes` | `IncidentAttribute` | атрибуты инцидента (аналог MISP Attribute) |
| `tags`, `incident_tags` | `Tag` | теги вида `namespace:value` в нижнем регистре |
| `attribute_types` | `AttributeTypeSetting` | изменённое в справочниках «коррелировать по умолчанию» |
| `db_logger_statuslog` | `StatusLog` | логи приложения |

**Report** — гибридный, как инцидент. Ключевые поля (колонки, по ним отчёт группируется в инцидент):
`detection_date`, `organization_id`, `source_ip`, `destination_ip`, `destination_port`, `attack_type`,
`detection_tool`, `risk_assessment`; служебные: `user_id`, `incident_id`, `created_date`,
`auto_send`, `database_gov_sent_at`, `cert_gov_sent_at`. Остальные значения — строки `report_attributes`
(`type`, `value`, `value_normalized`, `comment`; уникальны в пределах отчёта) тех же типов, что атрибуты
инцидента: страна — `country`, CVE — `vulnerability` (по атрибуту на CVE), хост — `hostname`, payload —
`payload`, Data — `data`, комментарий (описание атаки и реагирование) — `comment`, а также URL, хэши, домены
и т.д. Все атрибуты необязательны: отчёт можно собрать из любого инцидента (ключевые поля + его атрибуты).
`data` и `comment` в MISP не отправляются (`MISP_EXCLUDED_TYPES`). Корреляции и флагов IDS у атрибутов отчёта нет — они у атрибутов
инцидента. Поля `methods` больше нет.

**Incident** — `uuid`, `organization_id`, `title`, `status` (`new`/`in_progress`/`resolved`/`false_positive`),
`severity`, ключевые поля первого отчёта (`source_ip`, `destination_ip`, `destination_port`,
`attack_type`, `detection_tool`), `first_seen`, `last_seen`, `reports_count`, `misp_sent_at`,
`correlation_types` (JSON: галочки «корреляция по полю»).

**IncidentAttribute** — `uuid`, `incident_id`, `report_id` (NULL — добавлен вручную), `type`, `value`
(для показа), `value_normalized` (для корреляции; длиннее 255 — `sha256:<hex>`), `value_inet` (только IP),
`correlation_group`, `comment`, `to_ids`, `disable_correlation`. Уникальность: `(incident_id, type, value_normalized)`.
Частичный индекс `(correlation_group, value_normalized) WHERE NOT disable_correlation`.

### 5.1. Справочные значения (`app/constants.py`)

- Критичность (порядок важен, от высокой): `Критическая`, `Высокая`, `Средняя`, `Низкая` (по умолчанию).
- Средства обнаружения: `WAF`, `IPS`, `EDR`, `SIEM`, `Other` («Другое»).
- Типы атрибутов `ATTRIBUTE_TYPES`: `ip-src`, `ip-dst`, `vulnerability` (CVE), `hostname`, `domain`, `url`,
  `payload`, `data`, `filename`, `country`, `comment`, `text`. IP источника и назначения создаются и из
  ключевых колонок (по ним корреляция); порт, тип атаки и средство обнаружения — только колонки (миграция
  0014; там же удалены User-Agent, хэши, email). Для каждого: подпись, MISP-тип и категория, способ проверки
  (`kind`), группа корреляции (`ip-src`/`ip-dst` → `ip`, `hostname`/`domain` → `host`),
  флаги `correlate` и `to_ids` по умолчанию. Новый тип добавляется только в коде (нужен `kind`).

## 6. Бизнес-логика

### 6.1. Нормализация (`app/normalize.py`)

Применяется и к ключевым полям (валидаторы схем), и к значениям атрибутов отчёта и инцидента — иначе
корреляция не сработает.

- IP — каноническая запись; `::ffff:1.2.3.4` → `1.2.3.4`.
- CVE — одна на атрибут, `cve 2021 41773` → `CVE-2021-41773`. В атрибуте отчёта можно ввести несколько
  (`cve 2021 41773; CVE_2021_42013`) — они сохраняются отдельными атрибутами.
- Хост — нижний регистр, без схемы, пути, порта и завершающей точки; IP — канонически.
  Хост, оказавшийся IP, становится атрибутом `ip-dst`.
- Порт — `443`, `443/tcp`, `TCP/443`, `tcp:443` → `443`; диапазон 0–65535.
- Страна — двухбуквенный код заглавными. Тег — `TLP : Amber` → `tlp:amber`.

### 6.2. Создание отчёта (`POST /api/reports`, `services/reports.py`)

1. Проверяется организация; если указан `incident_id` — инцидент должен существовать и принадлежать
   той же организации.
2. Атрибуты (`attributes: [{type, value, comment}]`) нормализуются до записи в БД; повторы и значения,
   совпадающие с ключевыми полями, отбрасываются. Ошибка — 422 с `loc = ['body', 'attributes', i, 'value']`.
3. Привязка к инциденту (`services/incidents.attach_report`):
   - явный `incident_id`, иначе открытый инцидент той же организации с теми же `source_ip`,
     `destination_ip`, `destination_port`, `attack_type`, чей период `[first_seen, last_seen]`
     не дальше 24 ч (`INCIDENT_GROUPING_WINDOW_HOURS`) от `detection_date`; закрытые статусы
     (`resolved`, `false_positive`) не подходят;
   - иначе создаётся новый инцидент с заголовком `Тип атаки: источник → назначение:порт`;
   - у инцидента обновляются `first_seen`/`last_seen`, `reports_count`, `severity` (наивысшая), порт;
     добавляются теги;
   - IP отчёта и его атрибуты (с комментариями) становятся атрибутами инцидента без повторов; порт, тип
     атаки и средство остаются только колонками. У отчёта остаётся своя копия: второй отчёт с той же страной
     хранит её у себя, хотя в инциденте она одна.
5. Всё сохраняется одной транзакцией.
6. Ищутся корреляции; если `auto_send=true` — IP и CVE отправляются в «Базу киберугроз».
7. Ответ: `{report, incident, incident_created, correlations, notices}`.

`auto_send=false` — отчёт, добавленный из карточки инцидента: во внешние сервисы уходит только кнопками.

### 6.3. Инцидент напрямую (`POST /api/incidents`)

Ключевые поля, критичность, название, теги и список атрибутов. Атрибуты проверяются до записи
(ошибка — с `loc` конкретной строки). IP из ключевых полей тоже становятся атрибутами. Отчёт не создаётся,
ничего не отправляется.

### 6.4. Корреляция

- Совпадение: другой инцидент (любой организации) с атрибутом той же `correlation_group` и тем же
  `value_normalized`, корреляция включена у обоих (`disable_correlation = false`). Лимит — 50 инцидентов.
- Значение `disable_correlation` нового атрибута: галочка поля в инциденте (`correlation_types`) →
  иначе «коррелировать по умолчанию» из справочников (`attribute_types`) → иначе значение из `constants`.
- `PUT /incidents/{id}/correlation-fields` с `{fields: {...}}` переключает все атрибуты типа в инциденте
  и запоминает выбор для новых; `{fields: null}` — сброс к справочникам.
- `GET /incidents/similar?source_ip=` — инциденты, где IP встречался источником или назначением
  (проверка перед созданием); `GET /reports/same-ip-today?ip=` — отчёты за сегодня с тем же source IP.

### 6.5. Внешние интеграции

Все интеграции не бросают исключений наружу: результат — список `Notice {level, text}`
(`success`/`warning`/`error`/`info`), который фронтенд показывает пользователю. Ошибки логируются.
Пустой URL выключает интеграцию (при ручной отправке — ошибка «не настроена»).

**«Единая база киберугроз»** (`services/database_gov.py`): JWT через `POST /api/token/pair`, затем
- `POST /api/cti/black-list-ip` — `{ip_source, country_source, attack_date, abuse_confidence?, abuse_reports?}`;
  нужна страна (первый атрибут `country`) кодом ISO 3166-1 alpha-2: код уходит как есть, название
  переводится в код по справочнику сервиса `GET /api/cti/countries` (не распознано — IP не отправляется).
  `abuse_confidence`/`abuse_reports` — из атрибутов `abuse-score`/`abuse-reports`, если они есть.
  Страна и данные AbuseIPDB, которых нет в отчёте, берутся из атрибутов его инцидента;
- `POST /api/cti/threat-list` — по записи на каждый атрибут `vulnerability`: `{cve, description,
  response_measures}` (без продукта); `description` и `response_measures` — комментарий отчёта
  (без комментария запись не создаётся). Запись уникальна по паре CVE + продукт.
IP и CVE отправляются параллельно. 201 — создано, 200 — обновлено, повтор безопасен.
Успех пишется в `database_gov_sent_at`.

Запись threat-list с продуктом, CVSS и эксплуатацией создаётся вручную — карточка «База CVE: новая запись»
на страницах отчёта и инцидента, `POST /api/database-gov/threat-list`
`{cve?, product?, cvss?, exploitation?, description, response_measures}` (к `database_gov_sent_at` не относится).

IOC создаётся так же вручную — карточка «База IOC: новый индикатор»: `GET /api/database-gov/ioc-options`
(справочники сервиса `GET /api/cti/ioc-options` — типы IOC, типы угроз, критичность; пополняются в админке
сервиса) и `POST /api/database-gov/ioc` → `POST /api/cti/ioc-list`
`{ioc_type, value, threat_type?, severity, source?, comment, first_seen?, last_seen?}`. Значение предлагается
из IP источника и атрибутов `domain`/`hostname`/`url`/хэшей, критичность — из критичности инцидента/отчёта,
даты — его первое/последнее обнаружение (уходят по Бишкеку без пояса). IOC уникален по паре тип + значение.

**cert.gov.kg** (`services/cert_gov.py`): JWT через `/api/token/pair`, затем
`POST /api/router/report-create` (multipart: `body` JSON `{username, organization: name_en, name: attack_type}`
и PDF), заголовок `Idempotency-Key` = имя файла. Автоматически — фоновой задачей после скачивания PDF
(если `auto_send`), вручную — кнопкой. Успех — `cert_gov_sent_at`.

**MISP** (`services/misp.py`): событие с `uuid` инцидента, атрибуты с `uuid` атрибутов, теги.
`GET /events/view/{uuid}` → 404: `POST /events/add`, иначе `POST /events/edit/{uuid}` — повтор не создаёт
дублей. Критичность → `threat_level_id`, статус → `analysis`, `distribution = 0`, `published = false`.
Удалённые в приложении атрибуты в MISP не удаляются. Успех — `misp_sent_at`.

**AbuseIPDB** (`services/abuseipdb.py`, `routers/ip_check.py`): кнопка «Проверить» у source IP в формах
отчёта и инцидента вызывает `GET /api/ip-check/abuseipdb?ip=`; бэкенд запрашивает
`GET {ABUSEIPDB_API_URL}/check?ipAddress=&maxAgeInDays=&verbose` с заголовком `Key` (ключ в браузер не попадает).
Ответ: Abuse Confidence Score (0–100), число жалоб и источников, последняя жалоба, страна, провайдер,
тип использования, домен, хосты, Tor, белый список, ссылка на abuseipdb.com. Частные и служебные адреса
(`is_global = false`) в сервис не отправляются — 400. Нет ключа — 503, ошибка сервиса (401, 429 — лимит) — 502.
На фронтенде — панель `AbuseIpPanel`: кнопка «Подставить страну» заполняет поле «Страна» отчёта
(в форме инцидента — атрибут «Страна»). После каждой успешной проверки результат
автоматически добавляется в атрибуты формы (ответ содержит `attributes`, их собирает
`services/abuseipdb.attributes`; в форме — `withAbuseAttributes`): `abuse-score` (0–100, в комментарии — Tor / белый список),
`abuse-reports` (жалобы, источники, период; в комментарии — последняя жалоба), `country` (если страны ещё нет),
`isp`, `isp-domain` (домен провайдера: MISP-тип `domain`, своя группа корреляции — не сравнивается
с «Доменом» и «Хостом»), `usage-type`, `hostname` на каждый хост, `link` (страница abuseipdb.com).
Комментарий атрибутов начинается с «AbuseIPDB» — повторная проверка заменяет их, а не дублирует; лишние строки
можно удалить до сохранения. Новые типы — категория MISP External analysis, по умолчанию не коррелируют.
`GET /ip-check/abuseipdb` ничего не сохраняет в БД: атрибуты сохраняются вместе с отчётом/инцидентом.
На странице инцидента кнопка «Проверить в AbuseIPDB» (карточка атрибутов) вызывает
`POST /api/incidents/{id}/abuseipdb`: проверяет IP источника и сразу сохраняет атрибуты инцидента по тем же правилам
(прежние атрибуты из проверки заменяются, страна — только если её нет, совпадения не дублируются).

Внешние сервисы не следуют за редиректами POST: при 3xx выводится подсказка исправить URL
(часто `http://` вместо `https://`).

### 6.6. Документы

- **PDF** (`services/pdf.py`, reportlab): таблица «Поле — Значение», теги инцидента; шрифт с кириллицей
  (DejaVu Serif в Docker, Times/Arial в Windows). Имя: `{id}_{name_en}_{source_ip}.pdf`.
- **Ежемесячный отчёт** (`services/monthly.py`): по организации и периоду, по одной строке на source IP —
  запись с наивысшей критичностью (при равенстве — самая ранняя), все destination IP, число запросов.
  Критичность «представителей» можно поменять (`POST /api/monthly/priorities`). Экспорт — Word.
- **Статистическая форма** (`services/stat_report.py`): заполняет `templates/pattern.xlsx` — по
  сотрудникам и ведомствам (`name_en`: FIN, GTS, GNS, GP, MID, ADM), «Н» = Критическая+Высокая,
  «М» = Средняя+Низкая, итоговые формулы `SUM`.

### 6.7. Аналитика

`GET /api/analytics/attack-types | risk-assessments | countries | ip-counts` с `start`, `end` (ISO;
дата без времени в `end` — конец дня; без дат — сегодня) и `department` (id организации).
Ответ графиков: `{labels, data, total}` — количества; топ-10, остальное — «Прочие». Проценты считает фронтенд.
Страна берётся из атрибутов `country` отчёта: отчёт без страны — значение `null`, отчёт с несколькими
странами учитывается у каждой.

## 7. API

Все пути с префиксом `/api`. Swagger: `/api/docs`, схема: `/api/openapi.json`.
Авторизация — cookie `access_token` или `Authorization: Bearer <jwt>`. «staff» — `is_staff` или `is_superuser`.

| Метод и путь | Доступ | Назначение |
|---|---|---|
| `GET /health` | все | `{status: ok}` |
| `POST /auth/login` | все | вход, ставит cookie |
| `POST /auth/logout` | все | удаляет cookie |
| `GET /auth/me` | вход | текущий пользователь |
| `POST /events/user-create` | `X-Api-Token` | создание пользователя внешним сервисом |
| `GET /meta` | все | пояс, критичности, средства обнаружения, статусы инцидентов |
| `GET/POST /organizations`, `PUT/DELETE /organizations/{id}` | чтение — вход, запись — staff | организации |
| `GET /reports?start&end&page` | вход | список (по 20, свежие сверху) |
| `POST /reports` | вход | создание отчёта |
| `GET /reports/same-ip-today?ip=` | вход | отчёты за сегодня с тем же IP |
| `GET /reports/attack-types` | вход | типы угроз из отчётов и инцидентов, недавние первыми (подсказки формы) |
| `GET /reports/prefill?attack_type=` | вход | последний отчёт или инцидент (созданный напрямую) с этим типом угрозы: тексты, средство, критичность, атрибуты из `PREFILL_ATTRIBUTE_TYPES`, теги; `null` — нет |
| `GET /ip-check/abuseipdb?ip=` | вход | репутация IP в AbuseIPDB (+ результат атрибутами) |
| `POST /incidents/{id}/abuseipdb` | вход | проверить IP источника инцидента и сохранить результат атрибутами |
| `GET /reports/{id}` | вход | карточка |
| `GET /reports/{id}/pdf` | вход | PDF (+ фоновая отправка в cert.gov.kg) |
| `POST /reports/{id}/send/database-gov`, `/send/cert-gov` | вход | ручная отправка |
| `GET /incidents?status&organization_id&tag&source_ip&page` | вход | список |
| `POST /incidents` | вход | инцидент напрямую |
| `GET /incidents/similar?source_ip&exclude` | вход | инциденты с этим IP |
| `GET /incidents/{id}` | вход | карточка: атрибуты, галочки, отчёты, корреляции |
| `PATCH /incidents/{id}` | вход | название, статус, критичность |
| `PUT /incidents/{id}/tags` | вход | замена тегов |
| `GET /incidents/{id}/correlations` | вход | связанные инциденты |
| `POST /incidents/{id}/attributes` | вход | добавить атрибут (повтор — 409) |
| `PATCH/DELETE /incidents/{id}/attributes/{attr_id}` | вход | комментарий/IDS/корреляция; удаление |
| `PUT /incidents/{id}/correlation-fields` | вход | корреляция по полям |
| `POST /incidents/{id}/send/misp` | вход | создать/обновить событие MISP |
| `GET /tags` | вход | все теги |
| `GET /attribute-types`, `PUT /attribute-types` | чтение — вход, запись — staff | типы атрибутов |
| `GET /analytics/attack-types`, `/risk-assessments`, `/countries`, `/ip-counts` | вход | графики |
| `GET /analytics/stat-report`, `/stat-report/xlsx` | вход | статистика / Excel |
| `GET /monthly?org_id&start&end`, `POST /monthly/priorities`, `GET /monthly/export` | вход | ежемесячный отчёт |

Ошибки: 400 — бизнес-ошибка, 401 — нет входа, 403 — нет прав, 404 — не найдено, 409 — дубль атрибута,
502/503 — ошибка внешнего сервиса / интеграция не настроена, 422 — валидация (`detail: [{loc, msg, type}]`; фронтенд сопоставляет `loc` с полями формы).

## 8. Безопасность

- Пароли — `pbkdf2_sha256$1000000$salt$hash` (совместимо с Django: старые пароли работают).
  Проверка — в отдельном потоке.
- JWT HS256, `sub` = id пользователя, срок — `ACCESS_TOKEN_EXPIRE_MINUTES`.
- Cookie: `httpOnly`, `SameSite=Lax`, `Secure` при `COOKIE_SECURE=True`.
- Middleware фронтенда перенаправляет на `/login?next=…` без cookie; истёкший токен (401) обрабатывает `lib/api.ts`.
- Контейнер бэкенда работает от непривилегированного пользователя `app`; API в compose слушает только `127.0.0.1`.

## 9. Логирование

- Логгеры `reports` (бизнес-события) и `api`.
- Обработчики: консоль; `logs/reports.log`, `logs/api.log`; при `LOG_TO_DB` — таблица `db_logger_statuslog`.
- Запись в БД — через очередь в отдельном потоке со своим event loop и движком (`NullPool`):
  запрос не ждёт ни БД, ни Telegram. Ошибки (ERROR/CRITICAL) дублируются в Telegram при `SEND_BOT=True`.

## 10. Миграции

`python -m app.migrate` (= `alembic upgrade head`; в Docker — при каждом старте контейнера, uvicorn
запускается только после успеха).

| Ревизия | Изменение |
|---|---|
| 0001 | исходная схема; на базе Django проверяет, что все Django-миграции применены, и ничего не меняет |
| 0002 | индекс `reports_report.detection_date` |
| 0003 | пустая: таблицы Django сохраняются |
| 0004 | инциденты, теги; `reports_report.destination_port`, `incident_id` |
| 0005 | `auto_send`, `database_gov_sent_at`, `cert_gov_sent_at` |
| 0006 | `incidents.misp_sent_at` |
| 0007 | `reports_report.payload` |
| 0008 | `incident_attributes`, `attribute_types` вместо observables; перенос данных из отчётов |
| 0009 | `incidents.correlation_types` |
| 0010 | `report_attributes` вместо `reports_report.country/cve/host/payload` (с переносом); `methods` удалён |

Новая миграция: `alembic revision --autogenerate -m "..."` (видит только таблицы моделей).
Удаление служебных таблиц Django (необратимо, сначала `pg_dump`): `python -m app.migrate --drop-django-tables`.

## 11. Фронтенд

Страницы (`frontend/app`):

| Путь | Назначение |
|---|---|
| `/login` | вход |
| `/` | новый отчёт (`ReportForm`): тип угрозы с автозаполнением по прошлому отчёту/инциденту (`AttackTypeField`, он же в `IncidentForm`), проверка IP (`SameIpPanel`, `SimilarIncidentsPanel`, AbuseIPDB — `AbuseIpPanel`), теги, последний отчёт |
| `/reports`, `/reports/[id]` | список по периоду, карточка, PDF, кнопки отправки (`SendActions`) |
| `/incidents`, `/incidents/new`, `/incidents/[id]`, `/incidents/[id]/report` | список с фильтрами, создание (`IncidentForm`), карточка (атрибуты, корреляции, MISP), отчёт к инциденту (`auto_send=false`, поля и атрибуты — из инцидента) |
| `/analytics` | графики (`BarChartCard`) и статистика сотрудников (`StatReportTable`), выгрузка Excel |
| `/monthly` | ежемесячный отчёт, смена критичности, выгрузка Word |
| `/directories` | организации, типы атрибутов (изменение — staff) |

`AppProvider` хранит пользователя и `meta`; `lib/api.ts` — `apiGet/apiSend`, `ApiError` с `fieldErrors`
и `validation` (разбор 422), подписи полей `FIELD_LABELS`.

## 12. Запуск

**Локально**

```
copy .env.example .env      # SECRET_KEY, DB_*
cd backend
python -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
python -m app.migrate
python -m app.cli createuser admin --staff --name-ru "Иванов И.И."
uvicorn app.main:app --reload --port 8000

cd ../frontend
npm install
npm run dev                 # http://localhost:3000
```

**Docker Compose** (PostgreSQL на хосте, из контейнера — `host.docker.internal`):

```
docker compose up -d --build
docker compose exec backend python -m app.cli createuser admin --staff --name-ru "Иванов И.И."
```

Фронтенд — `:3000`, API — `127.0.0.1:${BACKEND_PORT:-8080}`. Логи бэкенда — `backend/logs`,
ошибки старта — `docker compose logs backend`. На Linux PostgreSQL должен слушать не только localhost,
а `pg_hba.conf` — разрешать подсеть Docker (обычно `172.16.0.0/12`).

Пользователи: `python -m app.cli createuser <login> [--staff] [--superuser] [--name-ru ...] [--password ...]`,
`python -m app.cli setpassword <login>`.

## 13. Тесты и соглашения

- `cd backend && python -m pytest` — SQLite в памяти, внешние сервисы отключены (`tests/conftest.py`),
  `TIME_ZONE=UTC`. Наборы: `test_api`, `test_services`, `test_incidents`, `test_sending`,
  `test_database_gov`, `test_misp`, `test_abuseipdb`.
- `ruff check .` — правила `E, F, I, TID`, длина строки 120, относительные импорты запрещены (`TID252`):
  только `from app.... import ...`, команды запускаются из `backend/`.
- Фронтенд: `npm run typecheck`.
- Тексты для пользователя и комментарии — на русском.
