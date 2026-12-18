# AGENTS.md — Pfleet

Краткая «память проекта» для разработчиков и AI-агентов. Полная документация — `README.md`,
отчёт о пентесте — `docs/PENTEST_REPORT.md`.

## Что это

Pfleet — веб-сервис централизованного управления парком pfSense через **pfREST community API v2**
(`/api/v2`, заголовок `X-API-Key`).

Стек: Python 3.12 / FastAPI / SQLAlchemy async (SQLite по умолчанию, PostgreSQL через asyncpg) +
React 18 / Vite / TypeScript (RU/EN) + Caddy (HTTPS и reverse proxy) + Docker Compose.

## Быстрый старт

### Docker (продакшен/демо)

```bash
cp .env.example .env
# обязательно задать SECRET_KEY (и FERNET_KEY), ADMIN_PASSWORD
docker compose up -d --build
```

- UI: `https://localhost` (или `PFLEET_SITE_ADDRESS`), порты хоста — `PFLEET_HTTPS_PORT` / `PFLEET_HTTP_PORT`
- API/Swagger: `https://<host>/api/docs` (отключается `EXPOSE_API_DOCS=false`)
- backend (8000) и mock-pfsense (8100) наружу не публикуются — только внутри compose-сети
- при `DEMO_MODE=true` создаются демо-пользователи `operator/operator`, `viewer/viewer` и два узла
  на мок-сервер; админ — из `ADMIN_USERNAME` / `ADMIN_PASSWORD`

### Локальная разработка без Docker (Windows-песочница)

Зависимости Python ставятся в `.deps` (`pip --target`), запуск с `PYTHONPATH=.deps;backend`.
Тесты:

```powershell
cd backend
$env:PYTHONPATH="<repo>\.deps"
python -m pytest -q
```

Мок pfSense: `uvicorn app.mock_pfsense:app --port 8100`.
Backend: `DATABASE_URL=sqlite+aiosqlite:///./data/pfleet.db DEMO_MODE=true MOCK_PFSENSE_URL=http://localhost:8100 uvicorn app.main:app --port 8000`.
Frontend: `pnpm install && pnpm dev` (прокси `/api` → 8000) или `pnpm build`.
HTTPS-превью готовой сборки: `python scripts/preview_gateway.py` → `https://127.0.0.1:9999`
(самоподписанный сертификат в `.tmp/preview-certs`).

## Структура

```
backend/app/
  main.py          create_app(settings, http_transport), lifespan, CORS, /api/health
  config.py        Settings (pydantic-settings, env)
  database.py      Runtime: engine/session_factory, SecretBox
  models.py        User, Node, MetricSample, Backup, Alert, NotificationChannel, AuditLog,
                   CentralRule/Target, CentralAlias/Target, RuleStat, FirewallLogState,
                   AuthLogState, LogCursor, PackageConfig, VerificationResult, VerificationRun
  security.py      PBKDF2-пароли, JWT HS256, Fernet SecretBox
  mock_pfsense.py  мок pfREST v2 (2 узла по X-API-Key: mock-core-key / mock-edge-key)
  pfsense/client.py  async-клиент pfREST + URL-алиасы/настройка пакетов через command_prompt
  pfsense/ssh.py     SSH-фолбэк чтения config.xml
  services/        nodes, monitor, backups, firewall, updates, alerts, scheduler, seed,
                   serializers, rule_stats, auth_logs, log_cursor, packages, remote_logging,
                   hygiene, network_inventory, central, verification
  api/             auth, users, nodes, firewall, backups, vpn, alerts, channels, audit,
                   dashboard, central, packages, hygiene, logging, network, verification, deps
frontend/src/
  App.tsx, api.ts, types.ts, i18n.tsx, ui.tsx, styles.css
  pages/ Dashboard, Nodes, NodeDetail, Firewall, Backups, Alerts, Admin, Central, Packages,
         Hygiene, Logging, Network, Verification, NodeSelector, Login
frontend/Caddyfile  HTTPS, SPA, reverse_proxy /api/*
scripts/           preview_gateway.py, smoke_preview.py, security_audit.py
docs/              PENTEST_REPORT.md, OpenAPI pfREST
```

## Важные договорённости и грабли

### Правила и алиасы

- Централизованное правило: `uid` (`CR-000001`), общий `tracker` на всех узлах, описание на узле
  с префиксом `[CR-000001]`. Алиасы сопоставляются по имени.
- Создание/изменение/удаление **не применяется автоматически**: ручная кнопка Apply
  (`POST /api/central/firewall/apply` или `/nodes/{id}/firewall/apply`). Перед apply делается
  best-effort pre-change бэкап (`source="pre-change"`).
- `dry_run` и drift-проверки не меняют конфигурацию.
- **Порядок правил (актуально для Beta 0.0.5):** новые `block`/`reject` вставляются в начало
  (`placement: 0`), новые `pass` добавляются в конец — чтобы разрешающее правило не перекрыло
  существующий запрет. Это делает `PfSenseClient.create_rule`; мок поддерживает `placement`.
  Существующие правила не двигаются.
- Удаление правила/алиаса сдвигает id (id = позиция в списке) — не полагаться на сохранённые id,
  искать по `tracker`/`descr`/имени.

### URL-таблицы алиасов

pfREST `/firewall/alias` поддерживает только `host/network/port`, поэтому `urltable` и
`urltable_ports` читаются из `config.xml` и пишутся туда фиксированным PHP-скриптом через
`diagnostics/command_prompt` (нужны права command prompt; лимит команды ~1000 байт).
В списке алиасов узла id таких записей — строка `url:<ИМЯ>`.

### Статистика и аудит

- `RuleStat` считается из `/status/logs/firewall` (filterlog CSV: tracker, action, interface,
  protocol, length). Байты = сумма длин пакетов; учитываются только правила с включённым `log`.
  Курсор — хеш последней обработанной строки (`FirewallLogState`).
- Аудит авторизаций на узлах: `/status/logs/auth` → записи `node.auth.login_success` /
  `node.auth.login_failed` (пользователь, IP, узел, время, исходная строка). Курсор — `AuthLogState`.
- Счётчики хранятся в SQLite (`rule_stats`), mock генерирует строки логов при каждом чтении.

### Верификация политик

- `services/verification.py` + `/api/verification/*` (summary, results, history, run): проверяет,
  реально ли правила/алиасы установлены, совпадают и применены на узлах.
- Статусы: `verified`, `pending_apply`, `drifted`, `missing`, `error`, `stale`. Для проблемных
  статусов создаются оповещения `policy_verification` (автозакрытие после успешной проверки).
- Запуск: после мутаций правил/алиасов и центральных политик, по расписанию
  (`VERIFICATION_INTERVAL_SECONDS`, stale — `VERIFICATION_STALE_SECONDS`, история —
  `VERIFICATION_HISTORY_DAYS`), вручную из раздела «Верификация».
- `services/log_cursor.py` — общий курсор обработки логов (fingerprints), используется вместо
  старых одиночных курсоров.

### Пакеты и Zabbix

- Каталог/установка/удаление через `/system/package(s)`.
- Профили `zabbix-agent`, `zabbix-proxy`: пакет подбирается по шаблону (`*zabbix*agent*`,
  `*zabbix*proxy*`), настройки пишутся в `installedpackages.<key>.config[0]` PHP-скриптом через
  `command_prompt` (маркер `PFLEET_PACKAGE_CONFIG=`), затем перезапуск сервиса.
- Проверять на реальном pfSense: структура конфига Zabbix зависит от версии пакета.

### Удалённое логирование

`GET/PATCH /api/v2/status/logs/settings` — до 3 syslog-серверов, категории, IPv4/IPv6,
`logconfigchanges`, `log_enable...`. В Pfleet: `/api/central/remote-logging` (только admin,
есть dry-run).

### Best practices / сеть

- `services/hygiene.py`: проверки правил (any→any, админ-порты на WAN, без лога/описания,
  дубликаты), алиасов (пустые, /0, неиспользуемые, HTTP URL), NAT, TLS-верификации, версии,
  бэкапов, обновлений.
- `services/network_inventory.py`: VLAN и статические маршруты — **read-only**, drift и конфликты
  (дубли, перекрытия с разными шлюзами, неизвестный шлюз и т.п.).
- Глобальных настроек в БД нет — всё через env (`Settings`).

### HTTPS / Caddy (важно!)

- `frontend/Caddyfile`: `{$PFLEET_SITE_ADDRESS:localhost}`; для IP/домена Caddy выпускает
  сертификат (для localhost/IP — внутренний CA). В глобальном блоке:
  `default_sni {$PFLEET_SITE_ADDRESS:localhost}` — иначе `curl https://IP` (без SNI) получает
  `tlsv1 alert internal error`; `skip_install_trust` — в контейнере не трогать trust store.
- `PFLEET_SITE_ADDRESS` — только имя/IP **без схемы и порта**; порт хоста задаётся
  `PFLEET_HTTPS_PORT` (Caddy внутри всегда 443).
- Тома `pfleet-caddy-data:/data` и `pfleet-caddy-config:/config` — чтобы CA/сертификаты жили
  между пересозданиями контейнера.
- За Nginx Proxy Manager (NPM): указать `https://IP:9999`, выключить **Verify SSL Certificate**
  (или `proxy_ssl_verify off;`), иначе 502.
- Caddyfile копируется в образ при сборке → после изменений `docker compose up -d --build frontend`.

### Безопасность

- `SECRET_KEY` по умолчанию не задан: без него генерируется эфемерный ключ на запуск
  (сессии/зашифрованные данные не переживут рестарт). В продакшене задавать `SECRET_KEY` и `FERNET_KEY`
  до первого запуска.
- Пароли ≥ 8 символов; PBKDF2-SHA256. JWT HS256; в токене есть `pv` (версия хэша пароля):
  смена пароля инвалидирует старые токены, отключение пользователя тоже блокирует доступ.
- Rate limit логина: 5 неудач / 5 мин на (IP, username), in-memory.
- `X-Forwarded-For` учитывается в `client_ip()` только если непосредственный peer входит в
  `TRUSTED_PROXIES` (CIDR через запятую; по умолчанию loopback + приватные сети Docker).
  Для прямого доступа к backend оставлять пустым.
- Секреты узлов/каналов/бэкапов шифруются Fernet; API их не возвращает. Backup content/diff — только
  admin/operator.
- `EXPOSE_API_DOCS=false` скрывает `/api/docs` и `/api/openapi.json`.
- Остаточный риск: оператор может добавить узел с произвольным URL (SSRF по дизайну) — ограничивать
  egress backend контейнера сетями управления pfSense.
- `scripts/security_audit.py` — black-box проверки (43 PASS после исправлений).

## Тесты и проверки

- `backend/tests` — 40 тестов (pytest-asyncio, мок pfREST через `httpx.ASGITransport`),
  включая `test_verification.py` и `test_hardening.py`. Версии Python-зависимостей
  запинены в `requirements*.txt`.
  В тестах не используется `tmp_path` pytest (в Windows-песочнице удаление каталогов ломается) —
  своя фикстура `workdir` в `conftest.py`.
- `scripts/smoke_preview.py` — E2E по HTTPS на 9999 (требует запущенный стек и свежую БД с demo).
- `scripts/security_audit.py [base_url]` — пентест приложения; не запускать на проде без нужды.
- Windows-песочница: `pip` требует TMP/TEMP в workspace и прав на временные файлы; Vite/esbuild
  требует запуск с расширенными правами (`spawn EPERM`), `pnpm` ставился с `node-linker=hoisted`
  и `allowBuilds: esbuild: true` (`frontend/pnpm-workspace.yaml`).

## Окружение на разных устройствах

- В git едут: код, `docker-compose.yml`, `.env.example`, `Caddyfile`, lock-файлы, docs, скрипты.
- НЕ едут (и не должны): `.env`, `.tmp/`, `.deps/`, `node_modules/`, SQLite-БД (`data/`),
  тома Docker (`pfleet-data`, `pfleet-caddy-*`), сертификаты, токены.
- На новом устройстве: `git clone` → `cp .env.example .env` → задать `SECRET_KEY`/`FERNET_KEY`/
  `ADMIN_PASSWORD` → `docker compose up -d --build`. Для локальной разработки — см. выше.
- Токены/секреты не коммитить; `.tmp/github_token.txt` в `.gitignore`, удалять после использования.
- «Память» агента/разработчика — этот файл + README + история коммитов + `docs/PENTEST_REPORT.md`.
  После значимых изменений обновлять `AGENTS.md` (и при необходимости README).

## Текущее состояние / что дальше

Сделано (Beta 0.0.5): мониторинг, бэкапы/diff, firewall/алиасы/NAT (ручной Apply), VPN,
обновления/пакеты, алерты и каналы, аудит (включая авторизации узлов), централизованные
правила/алиасы (dry-run, drift, синхронизация, URL-таблицы), статистика правил, пакеты/Zabbix-
профили, удалённое логирование, проверки best practices, read-only VLAN/маршруты, HTTPS/Caddy,
центр верификации политик, hardening по пентесту (в т.ч. привязка JWT к версии пароля,
доверенные прокси, запиненные зависимости).

Идеи на будущее: запись VLAN/статических маршрутов через Pfleet с dry-run/drift/pre-change backup;
серверный отзыв JWT; `pip-audit` в CI; персистентный rate limit; вынести глобальные настройки в БД.
