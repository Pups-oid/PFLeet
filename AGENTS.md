# AGENTS.md — Pfleet

Краткая «память проекта» для разработчиков и AI-агентов. Полная документация — `README.md`,
отчёт о пентесте — `docs/PENTEST_REPORT.md`, история версий — `CHANGELOG.md`.
Текущая версия — **Beta 0.0.8**.

### Релизный процесс (обязательно)

Каждый коммит с изменениями сопровождается:

1. подъёмом версии: `backend/app/__init__.py` (`__version__`) и `frontend/package.json` (`version`) —
   например `0.0.8-beta` (и при необходимости в README «Текущая версия»);
2. записью в `CHANGELOG.md` (что изменено);
3. коммитом и пушем в `main`;
4. тегом `vX.Y.Z-beta` на коммит и GitHub Release с названием `Beta X.Y.Z` (prerelease = true),
   описание — из CHANGELOG. Без тега/Release версия в списке релизов GitHub не появится.

Проверка после пуша: `GET /repos/Pups-oid/PFLeet/releases` содержит новый тег.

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
- **mock-pfsense — только для демо**: сервис имеет `profiles: ["demo"]`. При `COMPOSE_PROFILES=` (пусто)
  в `.env` команда `docker compose up -d --build` собирает и запускает только `backend` и `frontend`,
  mock-контейнер даже не компилируется. Для демо: `COMPOSE_PROFILES=demo`, `DEMO_MODE=true`,
  `ENVIRONMENT=development` и `docker compose up -d --build` (или `docker compose --profile demo up -d --build`
  при тех же значениях в `.env`).
  `backend` не имеет `depends_on` на mock, поэтому без профиля запуск не блокируется.
- `DEMO_MODE` в compose по умолчанию `false`: в продакшене с `ENVIRONMENT=production` слабый
  `ADMIN_PASSWORD` останавливает запуск. Демо — явно `DEMO_MODE=true` и `ENVIRONMENT=development`
  (или демо-пароль): создаются `operator/operator`, `viewer/viewer` и два узла на мок-сервер.
  При `DEMO_MODE=false` демо-аккаунты с дефолтными паролями автоматически деактивируются;
  сильный `ADMIN_PASSWORD` однократно применяется к админу, если у него оставался дефолтный пароль
  (принудительно — `ADMIN_PASSWORD_FORCE_RESET=true`).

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
                   AuthLogState, LogCursor, PackageConfig, VerificationResult, VerificationRun,
                   SshHostKey, ProvisioningSession
  security.py      PBKDF2-пароли, JWT HS256, Fernet SecretBox
  mock_pfsense.py  мок pfREST v2 (mock-core-key, mock-edge-key + mock-bare-key для мастера;
                   только Compose-профиль demo / локальный запуск)
  pfsense/client.py  async-клиент pfREST + URL-алиасы/настройка пакетов через command_prompt
  pfsense/ssh.py     SSH-фолбэк чтения config.xml
  services/        nodes, monitor, backups, firewall, updates, alerts, scheduler, seed,
                   serializers, rule_stats, auth_logs, log_cursor, packages, remote_logging,
                   hygiene, network_inventory, central, verification, provisioning
  api/             auth, users, nodes, firewall, backups, vpn, alerts, channels, audit,
                   dashboard, central, packages, hygiene, logging, network, verification,
                   provisioning, deps
frontend/src/
  App.tsx, api.ts, types.ts, i18n.tsx, ui.tsx, styles.css
  pages/ Dashboard, Nodes, NodeDetail, Firewall, Backups, Alerts, Admin, Central, Packages,
         Hygiene, Logging, Network, Verification, Provisioning, NodeSelector, Login
frontend/Caddyfile  HTTPS, SPA, reverse_proxy /api/*
scripts/           preview_gateway.py, smoke_preview.py, security_audit.py
docs/              PENTEST_REPORT.md, OpenAPI pfREST
```

## Важные договорённости и грабли

### Правила и алиасы

- Централизованное правило: `uid` (`CR-<12hex>`), общий `tracker` на всех узлах, описание на узле
  с префиксом `[CR-<12hex>]`. Алиасы сопоставляются по имени.
- Создание/изменение/удаление **не применяется автоматически**: ручная кнопка Apply
  (`POST /api/central/firewall/apply` или `/nodes/{id}/firewall/apply`). Перед apply делается
  best-effort pre-change бэкап (`source="pre-change"`).
- `dry_run` и drift-проверки не меняют конфигурацию.
- **Порядок правил (актуально с Beta 0.0.5):** новые `block`/`reject` вставляются в начало
  (`placement: 0`), новые `pass` добавляются в конец — чтобы разрешающее правило не перекрыло
  существующий запрет. Это делает `PfSenseClient.create_rule`; мок поддерживает `placement`.
  Существующие правила не двигаются.
- Удаление правила/алиаса сдвигает id (id = позиция в списке) — не полагаться на сохранённые id,
  искать по `tracker`/`descr`/имени.
- **UID** центральных правил/алиасов — случайный (`CR-<12hex>`, `CA-<12hex>`), не `MAX(id)+1`
  (не переиспользуется после удаления, безопаснее при параллельном создании).
- **Переименование алиаса:** старое имя удаляется только на узлах, где алиас уже был под
  управлением Pfleet (`prior_node_ids` — цели до обновления), и только если локальный id
  совпадает с `node_alias_id`. Новый узел с одноимённым локальным алиасом → `action: "conflict"`,
  локальный объект не трогается. Dry-run показывает `would_rename` + `would_delete`.
- **Конфликт правил:** `_find_rule` останавливает операцию, если tracker или префикс `[UID]`
  совпадают с несколькими разными правилами (drift → `state: "conflict"`).
- **Apply после удаления:** apply выполняется на каждом узле даже если объект уже удалён
  (повтор после сбоя Apply реально применяет изменения). Все пути применения идут через
  `apply_with_backup`/`apply_client_with_backup` (pre-change бэкап). Частичные удаления
  всегда пишутся в аудит.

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

### SSH-фолбэк

- Ключ хоста закрепляется за узлом при первом успешном подключении (TOFU, SHA-256 fingerprint
  в таблице `ssh_host_keys`, событие аудита `ssh.host_key_trusted`). При изменении ключа
  аутентификация не выполняется, создаётся critical-оповещение `ssh_host_key_mismatch` и
  аудит `ssh.host_key_mismatch`. Сброс: `DELETE /api/nodes/{id}/ssh-host-key` (admin).

### Инициализация узлов (Provisioning Wizard, Beta 0.0.8)

- Только **admin**: UI «Инициализация» (`frontend/src/pages/Provisioning.tsx`), API `/api/provisioning/*`
  (`api/provisioning.py`), оркестратор `services/provisioning.py`, модель `ProvisioningSession`.
- Шаги: `preflight` → `install_pfrest` → `api_access` → `rotate_admin` → `identity` → `dns` →
  `interfaces` → `management_vlan` → `dhcp` → (`awaiting_confirm`) → `firewall` → `firewall_apply` →
  `acceptance`. Шаги и события хранятся в JSON сессии; пароли/API-ключ/снимок отката — Fernet-encrypted.
- `mode=mock`: перед сессией `POST /api/v2/mock/reset_bare` сбрасывает `mock-bare-key`; мастер работает
  с ним через HTTP (в тестах — `httpx.ASGITransport`). Демо-узлы `mock-core-key`/`mock-edge-key` не затрагиваются.
  В mock генерируется отдельный API-ключ (`mock-key-*`), добавляемый в `STATES`; сервисный пользователь
  `pfleet-automation`, пароль admin меняется с `pfsense` на сгенерированный.
- `mode=real`: SSH bootstrap через asyncssh (TOFU fingerprint в `session.ssh_host_fingerprint`), установка
  `pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-{base}-pkg-RESTAPI.pkg`,
  Basic API `/auth/jwt` и `/user`, `POST /auth/key`, затем pfREST с полученным ключом. **На реальном pfSense не проверялось.**
- **DNS pfSense** (`_step_dns`): `PATCH /system/dns` (`dnsserver`, `dnslocalhost` None/local/remote,
  `dnsallowoverride`), `PATCH /services/dns_resolver/settings` (`enable`, `dnssec`, `forwarding`),
  `POST /services/dns_resolver/apply`. Валидация: IP, max 10 серверов, `remote`/forwarding требуют серверы.
  В UI раздел «3. DNS самого pfSense»; в отчёт приёмки входят `system_dns` и `dns_resolver`.
- IP интерфейсов: список `{interface: <if>, type: none|static|dhcp, ip_cidr, gateway, descr}`; `static`
  парсится в `ipaddr/subnet`, отправляется `PATCH /interface` + `POST /interface/apply`.
- Management VLAN: `mgmt_vlan {enabled, parent_if (hwif или if), tag 1..4094, ip_cidr, gateway, descr}` →
  `POST /interface/vlan {"if": parent_hwif,"tag","descr"}`. Mock автосоздаёт назначенный `optN` и возвращает
  `assigned_if`; real ищет назначенный интерфейс по `assigned_if`/`ifname`/`descr` и, если не найден, падает
  с понятной ошибкой (назначение VLAN интерфейсу на реальном pfSense через pfREST не гарантировано).
- DHCP: `{enabled, interface, range_from, range_to, gateway, domain, dnsserver[], defaultleasetime, maxleasetime}`;
  обновляет существующий сервер по `interface` или создаёт новый, затем `POST /services/dhcp_server/apply`.
- Правила: `baseline_rules` — встроенные (`allow_lan_icmp`, `allow_lan_dns` по умолчанию true;
  `block_wan_ssh`, `block_wan_web` по умолчанию false); `central_rule_ids`/`central_alias_ids` — выбранные
  существующие центральные политики (UI по умолчанию выбирает все). Алиасы синхронизируются через
  `central.sync_alias(..., prior_node_ids=set())`, правила через `central.sync_rule`; базовые создаются
  `client.create_rule` (block/reject наверх, pass вниз). Apply — `fw.apply_with_backup` (pre-change бэкап).
- **Таймер отката**: снимок берётся после `api_access` и ДО `rotate_admin`/`identity`/сети (mock — экспорт
  состояния `/mock/snapshot`, real — `config.xml`). После `dhcp` статус `awaiting_confirm`, deadline
  `utcnow()+rollback_seconds` (10..3600, default `PROVISIONING_ROLLBACK_SECONDS=300`). Подтверждение —
  `POST /confirm` (останавливает таймер, включает узел, раскатывает правила, приёмка). Истечение таймера
  проверяется scheduler-циклом (`provisioning.expire_overdue_sessions`) и при GET/list сессий. Откат mock:
  `POST /mock/restore` из зашифрованного снимка, созданный Node удаляется, статус `rolled_back`. Real:
  авто-восстановление невозможно → `rollback_failed` + снимок config.xml для ручного восстановления.
- Приёмка (`report.checks`): `node_registered`, `api`, `pfrest_package`, `restapi_settings`,
  `admin_password_rotated` (старый пароль отклонён через `/auth/jwt`), `admin_password_works`, `identity`,
  `system_dns`, `dns_resolver`, `interfaces_ip`, `mgmt_vlan`, `dhcp`, `firewall_rules`, `firewall_applied`,
  `policy_verification`. Итог `overall=passed/failed`; статусы сессии: created/discovered/running/
  awaiting_confirm/completed/acceptance_failed/rolled_back/rollback_failed/failed.
- Smoke локально: backend с `DATABASE_URL=sqlite+aiosqlite:///...`, `DEMO_MODE=true`, `MOCK_PFSENSE_URL=http://127.0.0.1:8100`,
  `PROVISIONING_ROLLBACK_SECONDS=180`; mock на 8100; `scripts/preview_gateway.py` на 9999. Mock-мастер
  сбрасывает `mock-bare-key` при каждой новой сессии — не запускать несколько mock-сессий одновременно.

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

- `SECRET_KEY` если не задан, генерируется один раз и сохраняется в `SECRET_KEY_FILE`
  (по умолчанию рядом с SQLite-БД; в Docker — `/data/.pfleet_keys.json` в томе `pfleet-data`),
  переживает рестарт. Если файл записать нельзя — приложение не стартует. В продакшене
  задавать `SECRET_KEY` и `FERNET_KEY` явно и хранить их резервную копию.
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

- `backend/tests` — 52 теста (pytest-asyncio, мок pfREST через `httpx.ASGITransport`),
  включая `test_verification.py`, `test_hardening.py`, `test_review_fixes.py` и `test_provisioning.py`.
  Версии Python-зависимостей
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

Сделано (Beta 0.0.8): мониторинг, бэкапы/diff, firewall/алиасы/NAT (ручной Apply), VPN,
обновления/пакеты, алерты и каналы, аудит (включая авторизации узлов), централизованные
правила/алиасы (dry-run, drift, синхронизация, URL-таблицы), статистика правил, пакеты/Zabbix-
профили, удалённое логирование, проверки best practices, read-only VLAN/маршруты, HTTPS/Caddy,
центр верификации политик, hardening по пентесту (в т.ч. привязка JWT к версии пароля,
доверенные прокси, запиненные зависимости), исправления по ревью 8256243 (P0/P1/P2), мастер
инициализации «голого» pfSense (SSH/bootstrap, pfREST, служебный API-доступ, смена пароля admin,
имя узла/hostname, DNS pfSense и Unbound, IP интерфейсов, management VLAN, DHCP, выбор базовых и
центральных правил/алиасов, таймер отката, приёмка с отчётом), mock только в профиле demo: демо-профиль
и сильный пароль в продакшене, персистентный ключ шифрования, безопасное переименование алиасов,
TOFU для SSH-ключей, повтор Apply после сбоя, конфликты правил, аудит частичных удалений,
случайные UID.

Идеи на будущее: запись VLAN/статических маршрутов через Pfleet с dry-run/drift/pre-change backup;
полноценный серверный отзыв JWT (сейчас токены привязаны к версии пароля); `pip-audit` в CI;
персистентный rate limit; вынести глобальные настройки в БД.

## Лицензия

Проект распространяется под **GNU General Public License v3.0** (`LICENSE`, SPDX: `GPL-3.0-only`).
