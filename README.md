# Mimir — backend

Сервер Mimir: корпоративная DLP-система с транспортом защищённого
мессенджера. FastAPI + PostgreSQL. Архитектура — `mimir_architecture_v2.md`,
схема данных и решения по ней — `mimir_db_migration_contract.md`.

## Установка

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements.lock        # сервер
pip install --require-hashes -r requirements-dev.lock    # + автотесты (для разработки)

cp .env.example .env                   # и заполнить, см. комментарии внутри
```

### Зависимости и контрольные суммы

- `requirements.txt`, `requirements-dev.txt` — что нужно проекту (прямые
  зависимости, версии зафиксированы). Правятся руками.
- `requirements.lock`, `requirements-dev.lock` — полный список пакетов,
  включая зависимости зависимостей, **с контрольными суммами** (sha256).
  С `--require-hashes` pip откажется ставить пакет, если его файл на PyPI
  подменили, даже при той же версии (модель угроз П7.2). Руками не правятся.

После изменения `requirements*.txt` пересоберите оба `.lock` (нужен [uv](https://docs.astral.sh/uv/)):

```bash
uv pip compile --universal --generate-hashes --python-version 3.12 --no-header requirements.txt -o requirements.lock
uv pip compile --universal --generate-hashes --python-version 3.12 --no-header requirements-dev.txt -o requirements-dev.lock
```

CI проверяет, что `.lock` соответствуют `.txt`: если забыть пересобрать, проверка упадёт.

## База данных

PostgreSQL 16 в Docker, схема — файлы `migrations/NNN_*.sql`.

```bash
docker compose up -d db        # локальный PostgreSQL (mimir/mimir/mimir)
python -m core.migrate         # применить новые миграции (повторный запуск безопасен)
```

Правило: применённый файл `migrations/NNN_*.sql` не редактируется —
изменения схемы только новым файлом со следующим номером.

Миграции, которые меняют данные, а не только схему:
- `004_remove_standalone_dlp_events.sql` — удаляет из `dlp_event_records`
  DLP-записи standalone-аккаунтов (без одобренного членства в организации),
  накопленные до того, как их переписку перестали проверять. Необратимо: на
  базе с реальными данными сначала сделайте `pg_dump -t dlp_event_records`;
  запрос для подсчёта удаляемых записей — в заголовке файла.

## Запуск

```bash
uvicorn api.server:app --reload --no-access-log
```

Сервер не записывает IP-адреса (аудит Б24): журнал запросов uvicorn
содержит адрес клиента, поэтому он выключен — флагом `--no-access-log` и
ещё раз при старте приложения. Обратный прокси (Nginx) при развёртывании
тоже настраивается без записи адресов.

Интерактивная документация всех эндпоинтов: http://localhost:8000/docs

## Автотесты

Тесты работают с настоящим PostgreSQL, но с отдельной базой, которая
очищается перед каждым тестом. Создать её один раз:

```bash
docker compose exec db createdb -U mimir mimir_test
pytest
```

Время, которое видит DLP (день недели, время суток), в тестах
зафиксировано — фикстура `dlp_clock` в `tests/conftest.py`, по умолчанию
будний день. Результат не зависит от дня запуска; тест может задать своё
время через `dlp_clock.set(...)`.

## Проверка в CI

GitHub Actions (`.github/workflows/ci.yml`) на каждый push в `master`, на
каждый pull request и раз в неделю:

- **Тесты** — на настоящем PostgreSQL 16, пакеты ставятся только с
  проверкой контрольных сумм, устаревшие вызовы считаются ошибкой.
- **Зависимости** — `.lock` соответствуют `requirements*.txt`; `pip-audit`
  ищет известные уязвимости в пакетах сервера и тестов (раз в неделю — и в
  уже зафиксированных версиях).
- **Статический анализ** — `bandit` и открытые правила `semgrep` ищут
  типовые ошибки безопасности. Срабатывания, проверенные вручную и
  признанные ложными, записаны в `.bandit-baseline.json` или помечены
  в коде `# nosemgrep` с объяснением; CI падает только на новых.

Те же проверки локально:

```bash
pip install --require-hashes -r requirements-ci.lock
pip-audit --require-hashes --disable-pip -r requirements.lock -r requirements-dev.lock
bandit -q -r api core -b .bandit-baseline.json
```

## Структура

```
api/
  server.py      — сборка приложения: жизненный цикл, CORS, подключение маршрутов
  deps.py        — экземпляры сторов, текущий пользователь, проверки прав
  schemas.py     — модели запросов/ответов
  routes/        — маршруты по областям (auth, users, contacts, messages,
                   moderation, orgs, org_dlp)
core/
  db.py, migrate.py          — подключение к PostgreSQL, транзакции, миграции
  *_store.py                 — хранилища (по одному на сущность)
  mailer.py                  — отправка писем (код подтверждения email)
  delivery_gate.py           — интерфейс «проверяющий перед доставкой» (сторона транспорта)
  dlp_gate.py                — DLP как проверяющий: решение, удержание, изоляция
  offboarding.py             — исключение и выход из организации, отмена, стирание через 7 дней
  message_parser.py,
  message_bridge.py,
  dlp_features.py,
  dlp_heuristics.py          — DLP: признаки сообщения и их классификация
  config.py                  — настройки (config.yaml + .env)
migrations/ — схема БД
tests/      — автотесты (pytest)
```

**Граница слоёв.** Транспорт (`core/messages_store.py`, `core/delivery_gate.py`,
`api/routes/messages.py`) не импортирует DLP, модерацию, изоляцию и
организации: перед доставкой он спрашивает проверяющего (`DeliveryGate`) и
выполняет ответ — доставить / удержать / отказать. Проверяющего нет —
доставляет всегда. Граница проверяется `tests/test_layer_boundary.py`.
`DLP_ENABLED=false` в `.env` — мессенджер без DLP-проверки на отправке
(маршруты `/moderation/*` и `/orgs/*` при этом остаются).

## Эндпоинты

Все, кроме `/health`, `/auth/register`, `/auth/login` и
`/link-whitelist/default`, требуют `Authorization: Bearer <token>`.

**Авторизация.** Пароль — от 8 символов, сессия действует 30 дней.
После 5 неудачных попыток входа по одному email за 15 минут вход временно
закрыт — ответ `429` с заголовком `Retry-After`. IP-адреса не учитываются
и не записываются.

**Подтверждение email.** После регистрации на адрес уходит код из 6 цифр
(живёт 15 минут, 5 попыток ввода). Пока email не подтверждён, аккаунт может
только войти, посмотреть `/auth/me`, подтвердить почту и выйти — остальное
отвечает `403`; написать такому аккаунту и увидеть его профиль тоже нельзя.
Поле `user.email_verified` в ответах `/auth/*` подсказывает клиенту, какой
экран показать. В разработке (`MAIL_BACKEND=log`) письма не отправляются —
код пишется в лог сервера.
- `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`
- `POST /auth/verify-email` `{"code": "123456"}` — подтвердить email
- `POST /auth/verify-email/resend` — новый код, не чаще раза в минуту (`429` + `Retry-After`)
- `POST /auth/password` `{"current_password", "new_password"}` — сменить пароль; все остальные сессии завершаются

**Пользователи.** Профиль виден только связанным: коллегам по организации,
собеседникам и тем, у кого человек в контактах.
- `GET /users/{user_id}`, `GET /users?ids=a&ids=b` — имя и email

**Контакты.**
- `POST /contacts/sync` — заменить список контактов присланным
- `POST /contacts` `{"name", "email", "phone"}` — добавить один (если email принадлежит пользователю Мимира, контакт с ним сопоставляется)
- `GET /contacts`, `DELETE /contacts/{contact_id}`

**Сообщения** (с DLP-проверкой на отправке).

DLP проверяет только аккаунты с одобренным членством в организации:
исходящее — если в организации отправитель; входящее — отдельно для каждого
получателя-сотрудника, по правилам его организации (в т.ч. если пишет
standalone-аккаунт). Переписку standalone-аккаунтов (без организации или с
заявкой, ещё не одобренной) сервер не проверяет ни в одном направлении и
DLP-событий о них не пишет.

Получатель для DLP — **внутренний** (одобренный член той же организации),
**доверенный внешний** (лицо, внесённое officer'ом в `/orgs/{org_id}/counterparties`,
с подтверждённым email) или **внешний** (все остальные: заявка `pending`,
другая организация даже с тем же доменом, standalone). Маркер
конфиденциальности внешнему — THREAT (удержание), доверенному — ANOMALY;
для доверенного не срабатывают «новый внешний» и «личная почта». Групповое
сообщение с угрозой хотя бы по одному получателю удерживается целиком.

- `POST /messages/send` — multipart/form-data: `recipient_ids` (повторяющееся поле), `text`, `files`, `device_id`. Вложения — не больше 10 файлов, 25 МБ на файл и 50 МБ на сообщение (`UPLOAD_MAX_*` в `.env`); превышение — 413, ничего не сохраняется. Исходящий THREAT → ответ `pending_moderation` и удержание до решения officer'а; входящий THREAT → сообщение доставляется, получатель-сотрудник изолируется
- `GET /conversations` — список чатов с последним сообщением, свежие первыми
- `GET /conversations/{conversation_key}/messages` — сообщения чата (и группового)
- `GET /messages/history/{other_user_id}` — переписка 1-на-1
- `GET /messages/inbox` — общая лента всех сообщений
- `GET /messages/{message_id}/attachments/{attachment_id}` — скачать вложение (отправитель — своё, пока не стёрто; получатель — только доставленного)

Списки постраничные: `?limit=50` (до 200) и `?before=<next_before из прошлого ответа>`.
Первая страница — самые свежие, внутри страницы — от старых к новым.

**Модерация** (security_officer своей организации).
Своё удержанное сообщение отправитель не разбирает и в очереди не видит.
Удержанное сообщение офицера, владельца или заместителя разбирает другой
офицер, владелец или заместитель (последние два — даже без роли офицера);
если такого нет, сообщение ждёт назначения.
- `GET /moderation/pending` — очередь удержанных
- `GET /moderation/{hold_id}/attachments/{attachment_id}` — вложение удержанного сообщения, пока удержание открыто
- `POST /moderation/{hold_id}/approve`, `POST /moderation/{hold_id}/reject` — тело `{"reviewer_confidence": "confident" | "unsure"}` по желанию
- `GET /moderation/decisions` — журнал решений
- `GET /moderation/anomaly-summary` — сводка ANOMALY по сотрудникам; организация события — снимок на момент проверки, поэтому исключённый виден в сводке, пока его аккаунт не стёрт
- `GET /moderation/isolated` — изолированные аккаунты
- `POST /moderation/isolated/{user_id}/lift` — снять изоляцию, тело `{"verdict": "threat_confirmed" | "false_positive", "reviewer_confidence": ...}`; изолированного officer'а снимает владелец или его заместитель
- `GET /moderation/isolation-decisions` — журнал вердиктов по изоляциям

**Организации и роли.**
- `POST /orgs` — создать (создатель — владелец и первый security_officer)
- `POST /orgs/{org_id}/join`, `GET /orgs/{org_id}/pending`, `POST /orgs/memberships/{id}/approve`, `POST /orgs/memberships/{id}/reject`
- `GET /me/membership` — своё активное членство
- `GET /orgs/{org_id}/members` — состав организации
- `POST /orgs/{org_id}/officers` `{"user_id"}`, `DELETE /orgs/{org_id}/officers/{user_id}` — назначить/снять officer'а (владелец или заместитель)
- `GET|PUT|DELETE /orgs/{org_id}/deputy` — заместитель владельца (назначает и снимает только владелец)
- `POST /orgs/{org_id}/members/{user_id}/remove` — исключить: сотрудника — officer, владелец или заместитель; officer'а — владелец или заместитель; заместителя — только владелец; владельца — нельзя
- `POST /orgs/{org_id}/leave` — выйти самому (изолированный не может)
- `POST /orgs/{org_id}/members/{user_id}/restore` — отменить исключение до стирания; человек возвращается рядовым сотрудником со всей перепиской
- `GET /orgs/{org_id}/removals` — исключённые, чьи данные ещё не стёрты

Исключение и выход закрывают доступ сразу: членство снимается, роль officer'а и назначение заместителем — тоже, изоляция снимается, вход закрыт, все сессии завершены. Через 7 дней фоновая задача стирает данные аккаунта (email, имя, пароль, адресную книгу) и всю его переписку у всех участников; журналы решений и DLP-события остаются со ссылкой на стёртый аккаунт.

**DLP-базы организации** (security_officer; удаление мягкое — запись остаётся для статистики).
- `/orgs/{org_id}/watchlist` — домены под наблюдением
- `/orgs/{org_id}/link-whitelist`, `GET /link-whitelist/default` — разрешённые ссылки
- `/orgs/{org_id}/devices` — зарегистрированные устройства
- `/orgs/{org_id}/access/legitimate`, `/orgs/{org_id}/access/elevated` — согласованный доступ и повышенные права
- `/orgs/{org_id}/counterparties` — доверенные контрагенты: `POST` `{"name", "contacts": [{"email", "name"}]}`, `GET`, `DELETE /{counterparty_id}` (вместе со всеми лицами); лица — `POST /{counterparty_id}/contacts` `{"email", "name"}`, `DELETE /{counterparty_id}/contacts/{contact_id}`. Доверие выдаётся точным адресам, не доменам; один адрес — одно действующее доверие в организации; действует только для аккаунта с подтверждённым email; список видит только officer

Каждая группа: `POST` — добавить, `GET` — список, `DELETE .../{entry_id}` — убрать.

**Служебное.** `GET /health`

## Датасет для обучения классификатора

Представление `dlp_dataset` в БД: каждое DLP-событие (24 признака) и
метка человека — `threat` / `not_threat` / `NULL` (не размечено). Метки
дают решения модерации (исходящие) и вердикты при снятии изоляции
(входящие). Уровень эвристики (`level`) — не метка, а её догадка.
В датасет попадают только события сотрудников организаций — о
standalone-аккаунтах DLP-данные не собираются.

```sql
SELECT * FROM dlp_dataset WHERE label IS NOT NULL;
```
