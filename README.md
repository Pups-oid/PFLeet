# Pfleet — централизованное управление парком pfSense

Pfleet — веб-сервис для управления несколькими межсетевыми экранами pfSense через REST API.
Он собирает инвентарь и метрики узлов, хранит резервные копии `config.xml` с diff,
управляет правилами фаервола, алиасами и NAT (port forwarding), показывает состояние VPN,
проверяет обновления и пакеты, присылает оповещения и ведёт журнал аудита.

**Стек:** Python 3.12 · FastAPI · SQLAlchemy (async) · SQLite/PostgreSQL · React 18 · Vite · TypeScript · Docker Compose.

---

## Возможности

| Модуль | Что умеет |
|---|---|
| **Инвентаризация и мониторинг** | Статус узла, версия pfSense, платформа, серийный номер, аптайм, CPU/RAM/диск/MBUF/swap/температура, интерфейсы, шлюзы, сервисы, CARP. Метрики с историей (24 ч / 7 дн.), настраиваемый период опроса (по умолчанию 60 с), до 20+ узлов. |
| **Централизованные правила и алиасы** | Правило создаётся один раз и распространяется на выбранные узлы (галочками) или на все узлы. У каждого правила уникальный UID (`CR-000001`) и общий числовой tracker на всех узлах. Алиас распространяется на узлы по имени. Есть dry-run предпросмотр, проверка дрейфа (drift), повторная синхронизация и удаление с узлов. |
| **URL-таблицы алиасов** | Как в pfSense: типы `urltable` (URL Table IPs) и `urltable_ports` (URL Table Ports) со ссылкой на файл и частотой обновления в днях, как для локальных, так и для централизованных алиасов. Применяются через config.xml (pfREST не поддерживает URL-алиасы). |
| **Автодополнение алиасов** | Поля source/destination/порты в форме правила (и централизованного правила) подсказывают доступные алиасы: начните вводить 2–3 символа или раскройте список. В централизованном правиле подсказки собираются из центральных алиасов и алиасов выбранных узлов. |
| **Сеть: VLAN и маршруты (read-only)** | Инвентарь VLAN (parent/tag/vlanif/PCP/описание) и статических маршрутов всех узлов, проверки: дубли VLAN, отсутствующий parent, расхождение описаний VLAN между узлами, отсутствие на части узлов; для маршрутов — неверная сеть, дубликаты, перекрытия с разными шлюзами, неизвестный шлюз, расхождение шлюзов между узлами. Без изменения конфигурации. |
| **Статистика правил** | Счётчики срабатываний (hits) и трафика (байты) по каждому правилу, с разбивкой по узлам и суммарно для централизованных правил. Собираются из журналов фаервола pfSense (filter.log) при опросе узлов. |
| **Централизованные пакеты** | Каталог пакетов по всем узлам, установка/удаление/обновление на выбранных узлах, профили настройки **Zabbix Agent** и **Zabbix Proxy**, статус применённых конфигураций. |
| **Best practices** | Автоматический аудит: широкие allow-правила any→any, административные порты на WAN, правила без логирования, дубликаты, пустые/неиспользуемые/слишком широкие алиасы, открытые NAT, отсутствие/устаревание бэкапов, отключённая проверка TLS, устаревшая версия, доступные обновления. Оценка гигиены и рекомендации. |
| **Удалённое логирование** | Централизованная настройка syslog-forwarding pfSense на до 3 удалённых серверов, выбор категорий (filter, auth, vpn, system, dhcp и др.), dry-run и применение на выбранных узлах. |
| **Бэкапы конфигураций** | Автоматические (по расписанию) и ручные бэкапы `config.xml`, шифрование в БД, дедупликация по SHA-256, хранение версий с retention, `unified diff` с любой предыдущей копией, скачивание XML. Транспорт: **API (command prompt)** и **SSH-фолбэк**. |
| **Firewall** | Просмотр/создание/изменение/удаление правил и алиасов, NAT port forwarding. Изменения накапливаются на узле и применяются **вручную кнопкой Apply** (индикатор неприменённых изменений). |
| **VPN** | IPsec SA и child SA (состояние, трафик), OpenVPN серверы и подключения, OpenVPN клиенты, WireGuard туннели и пиры (endpoint, handshake, transfer). |
| **Обновления и пакеты** | Версия pfSense, установленные пакеты, доступные обновления, установка/удаление/обновление пакетов, запуск обновления системы (только админ, с подтверждением). |
| **Оповещения** | Узел недоступен, шлюз down, доступны обновления пакетов, изменение версии pfSense, изменение конфигурации (с diff-сводкой), ошибка бэкапа. Автоматическое закрытие при восстановлении, дедупликация, ручное закрытие. |
| **Каналы уведомлений** | Webhook (JSON), Telegram (bot API), Email (SMTP/STARTTLS/SSL). Секреты шифруются и не возвращаются в API; тестовая отправка. |
| **Безопасность и аудит** | Локальные пользователи, JWT (HS256), роли **admin / operator / viewer**, PBKDF2-хэши паролей, шифрование секретов (Fernet), журнал аудита всех действий, защита последнего администратора, защита от перебора паролей, HTTPS с HSTS и security-заголовками. В журнал аудита также попадают **входы на узлы pfSense** (SSH/WebGUI): кто, когда, с какого IP, успешно/неуспешно. |
| **Интерфейс** | React SPA на русском и английском (переключатель RU/EN), тёмная тема, адаптивная вёрстка. |
| **Демо-режим** | Встроенный мок pfSense REST API v2 с двумя виртуальными узлами (2.7.2 и 2.7.1): правила, алиасы, NAT, VPN, пакеты, config.xml. |

---

## Быстрый старт (Docker Compose)

Требуется Docker с плагином Compose.

```bash
cp .env.example .env
# отредактируйте SECRET_KEY и ADMIN_PASSWORD
docker compose up -d --build
```

После запуска:

- Веб-интерфейс (HTTPS): **https://localhost** (Caddy автоматически выпускает сертификат; для `localhost` используется внутренний CA — один раз подтвердите исключение в браузере)
- HTTP `http://localhost` перенаправляет на HTTPS
- API и Swagger: **https://localhost/api/docs** (проксируется через Caddy)
- Backend (`8000`) и мок pfSense (`8100`) наружу не публикуются — доступны только внутри Docker-сети

Для публичного домена укажите в `.env`:

```dotenv
PFLEET_SITE_ADDRESS=pfleet.example.com
```

Порты `80/443` должны быть доступны извне — Caddy сам получит и будет обновлять сертификат Let's Encrypt.
Порты публикации на хосте настраиваются `PFLEET_HTTPS_PORT` / `PFLEET_HTTP_PORT` (по умолчанию `443`/`80`).
Для собственного/корпоративного сертификата можно смонтировать свой `Caddyfile` с директивой `tls`.

Учётные данные по умолчанию (из `.env`): `admin` / `admin`.
При `DEMO_MODE=true` дополнительно создаются пользователи `operator`/`operator` и `viewer`/`viewer`,
а также два демо-узла, направленных на мок-сервер.

Полезные команды:

```bash
docker compose logs -f backend
docker compose down            # остановить
docker compose down -v         # остановить и удалить данные (SQLite-том)
```

---

## Подключение реального pfSense

### 1. Установите пакет REST API

Pfleet работает с открытым пакетом **pfSense REST API (pfREST)** для pfSense CE / pfSense Plus
(`/api/v2`, заголовок `X-API-Key`). Установка и требования к версиям — см. https://pfrest.org.

### 2. Создайте API-ключ

В pfSense: **System → REST API → Keys** → создайте ключ для пользователя с достаточными привилегиями.
Для полного набора функций (включая чтение `config.xml` через command prompt) нужны права
`page-all` либо отдельные привилегии `api-v2-*` для используемых эндпоинтов.
Для безопасности лучше создать отдельного пользователя с минимально необходимым набором прав.

### 3. Добавьте узел в Pfleet

В интерфейсе: **Узлы → Добавить узел** — укажите имя, URL (например `https://192.168.1.1`),
API-ключ. Для самоподписанных сертификатов снимите «Проверять TLS-сертификат».

### Требуемые эндпоинты pfREST

| Назначение | Эндпоинты |
|---|---|
| Мониторинг | `GET /api/v2/status/system`, `/system/version`, `/status/interfaces`, `/status/gateways`, `/status/services`, `/status/carp`, `/system/packages` |
| VPN | `GET /api/v2/status/ipsec/sas`, `/status/openvpn/servers`, `/status/openvpn/clients`, `/status/wireguard/tunnels`, `/status/wireguard/peers` |
| Firewall | `/api/v2/firewall/rules`, `/firewall/rule`, `/firewall/aliases`, `/firewall/alias`, `/firewall/apply`, `/firewall/nat/port_forwards`, `/firewall/nat/port_forward` |
| Пакеты/обновления | `/api/v2/system/package`, `/system/packages`, `/system/package/available`, `/system/update` |
| Бэкап | `POST /api/v2/diagnostics/command_prompt` с фиксированной командой `cat /conf/config.xml` (либо SSH-фолбэк) |

---

## Резервные копии конфигураций

У узла есть поле **Транспорт бэкапов**:

- `api` — только pfREST command prompt (`cat /conf/config.xml`); требуется право `page-all` или `api-v2-diagnostics-command-prompt-post`.
- `ssh` — только SSH: подключение под указанным пользователем, выполнение `cat /conf/config.xml`. Пароль или приватный ключ (OpenSSH) хранятся в БД в зашифрованном виде.
- `auto` — сначала API, при ошибке и наличии SSH-настроек — SSH.

SSH-настройки узла: хост (по умолчанию берётся из URL), порт, пользователь, пароль и/или приватный ключ.
Для SSH-подключения проверка `known_hosts` отключена (учитывайте это в политике безопасности).

Поведение:

- Бэкап создаётся вручную (кнопка «Создать бэкап») или планировщиком с индивидуальным интервалом узла (поле `backup_interval_hours`, 0 — отключить).
- При неизменном `config.xml` новый бэкап не создаётся (дедупликация).
- Хранится `backup_retention` последних копий на узел (0 — без ограничения).
- Содержимое шифруется Fernet и в API возвращается только admin/operator (viewer видит только метаданные).
- Изменение конфигурации создаёт оповещение `config_changed` с числом добавленных/удалённых строк.

---

## Правила фаервола и NAT

Изменения правил, алиасов и NAT **не применяются автоматически**: после создания/изменения/удаления
вверху вкладки «Фаервол» появляется статус «Есть неприменённые изменения» и кнопка **«Применить»**.
Apply вызывает `/api/v2/firewall/apply`.

Доступно:

- правила: `type` (pass/block/reject), интерфейсы, IP-протокол, protocol, source/destination с портами, описание, disabled, log, floating;
- алиасы: host / network / port, список адресов и описаний;
- NAT port forwarding: интерфейс, протокол, source/destination, порты, target и local_port, описание, disabled.

---

## Оповещения

События: `alert.created` и `alert.resolved`.
Каналы (только администратор): webhook (POST JSON), Telegram, Email SMTP.
Секретные поля (`headers` у webhook, `bot_token`, `password`) шифруются, в API не возвращаются —
только список настроенных секретов (`secrets_configured`). При редактировании пустое секретное поле
сохраняет прежнее значение.

Формат webhook:

```json
{
  "event": "alert.created",
  "sent_at": "2026-12-15T21:00:00+00:00",
  "alert": { "id": 3, "type": "node_offline", "severity": "critical",
             "status": "active", "title": "Узел ... недоступен", "message": "...",
             "created_at": "...", "resolved_at": null },
  "node": { "id": 1, "name": "DC1 Core Firewall", "base_url": "https://..." }
}
```

---

---

## Централизованные правила и алиасы

Раздел **Центральные правила** в интерфейсе:

- создайте правило один раз, отметьте галочками нужные узлы (или «Все узлы»);
- кнопка «Предпросмотр (dry-run)» показывает `would_create` / `would_update` / `unchanged` по каждому узлу без изменений;
- при создании правилу присваивается UID вида `CR-000001` и числовой `tracker`, общий для всех узлов;
  на узлах описание получает префикс `[CR-000001]`, а tracker используется для сопоставления и статистики;
- «Синхронизировать» повторно применяет текущее определение ко всем целевым узлам, «Дрейф» показывает
  расхождения локальной конфигурации узла с центральной (missing / drifted / in_sync);
- изменения сохраняются на узлах, но **не применяются** автоматически: используйте кнопку «Применить»
  (она применяет фаервол на выбранных/всех узлах; перед применением делается best-effort бэкап конфигурации).

Алиасы работают так же, но сопоставляются по имени (имя алиаса уникально на узле). Конфликтующие локальные
значения с тем же именем перезаписываются центральной версией.

API:

| Метод | Путь | Назначение |
|---|---|---|
| GET/POST | `/api/central/rules` | список / создание (`target_node_ids`: список ID или `"all"`, `dry_run`, `apply`) |
| PATCH/DELETE | `/api/central/rules/{id}` | изменение / удаление с целевых узлов |
| POST | `/api/central/rules/{id}/sync` | синхронизация (`target_node_ids`, `dry_run`, `apply`) |
| GET | `/api/central/rules/{id}/drift` | проверка дрейфа |
| GET | `/api/central/rules/{id}/stats` | статистика по узлам |
| GET/POST/PATCH/DELETE | `/api/central/aliases...` | аналогично для алиасов |
| POST | `/api/central/firewall/apply` | применить фаервол на узлах (`node_ids`), с pre-change бэкапом |

### URL-таблицы алиасов

В форме алиаса выберите тип **URL-таблица (IPs)** (`urltable`) или **URL-таблица (порты)**
(`urltable_ports`), укажите http(s)-ссылку и частоту обновления (1–365 дней). Алиас получает поля
`url` и `updatefreq`. Поскольку pfREST-эндпоинты `/firewall/alias` поддерживают только host/network/port,
URL-алиасы читаются из `config.xml` и записываются туда же через фиксированный PHP-скрипт по
`diagnostics/command_prompt` (нужны права command prompt, максимальная длина команды ~1000 байт).
В списке алиасов узла такие записи имеют идентификатор `url:<ИМЯ>`. Центральные URL-алиасы
синхронизируются, показывают drift и удаляются так же, как обычные.

## Статистика правил

- Источник — `/api/v2/status/logs/firewall` (raw filter.log). При каждом опросе узла парсятся новые строки
  (курсор хранится в БД) и увеличиваются счётчики `rule_stats` по `(node_id, tracker)`.
- Параметры строки filterlog: tracker (`rule`), action, интерфейс, протокол, длина пакета.
  **Байты = сумма длин пакетов из логов**, поэтому учитывается только трафик правил с включённым логированием.
  Правила без галочки `log` показывают 0 — аудит best practices это подсвечивает.
- В карточке узла вкладка «Фаервол» показывает hits/bytes для каждого правила; раздел «Центральные правила → Статистика»
  агрегирует централизованные правила по узлам и суммарно, а также все правила по узлам.
- API: `GET /api/nodes/{id}/rule-stats`, `GET /api/stats/rules`.

## Централизованные пакеты и Zabbix

Раздел **Пакеты**:

- каталог: для каждого пакета видно, установлен ли он и какая версия на каждом узле;
- вручную: введите имя пакета (например `pfSense-pkg-Suricata`), отметьте узлы и нажмите «Установить»/«Удалить»;
- профили **Zabbix Agent** и **Zabbix Proxy**: укажите параметры (сервер, адрес активных проверок, hostname, порт, режим прокси)
  и нажмите «Установить и настроить» (пакет ставится автоматически, если ещё не установлен) или «Только применить настройки».
  Имя хоста по умолчанию берётся из имени узла Pfleet;
- имя пакета подбирается по шаблону (`*zabbix*agent*`, `*zabbix*proxy*`) из доступных пакетов конкретного узла,
  поэтому точное имя пакета может отличаться между версиями pfSense;
- применённые конфигурации и ошибки отображаются в таблице «Развёрнутые настройки».

Как применяется настройка: через pfREST `/api/v2/diagnostics/command_prompt` выполняется фиксированный
PHP-скрипт, который обновляет секцию `installedpackages.<package>.config[0]` в `config.xml` через `write_config()`
и перезапускает сервис пакета. Для этого API-ключу нужны права command prompt (`page-all` или соответствующая
привилегия). Настройки хранятся в БД в зашифрованном виде. Перед использованием на реальных узлах проверьте
профиль на тестовом pfSense — структура `config.xml` у пакета Zabbix может отличаться в зависимости от версии.

## Проверки best practices

Раздел **Проверки** (и вкладка в карточке узла) возвращает замечания с severity, объектом, сообщением и рекомендацией:

- правила: `pass any→any`, административные порты (22/23/3389/5900) с `any` на WAN, правила без описания,
  отключённые правила, разрешающие правила без логирования, дубликаты;
- алиасы: пустые, слишком широкие (`0.0.0.0/0`), неиспользуемые;
- NAT: проброс портов открыт для любого источника, отключённые правила;
- узел: отключённая проверка TLS API, старые версии pfSense, доступные обновления пакетов,
  отсутствие или устаревание бэкапа, недоступность узла.

Итог — оценка гигиены (0–100) и суммарные счётчики. API: `GET /api/hygiene/summary`, `GET /api/hygiene/nodes/{id}`.

## VLAN и маршрутизация (read-only)

Раздел **Сеть (VLAN / маршруты)** — только чтение:

- **VLAN**: по каждому узлу список VLAN (родительский интерфейс, tag, vlanif, PCP, описание), проверка
  дубликатов «parent + tag», некорректного tag, отсутствующего родительского интерфейса; сводная матрица
  по tag с эталонным описанием, расхождениями и отсутствующими узлами;
- **Маршруты**: статические маршруты по узлам, проверка некорректных сетей, дубликатов, перекрывающихся
  сетей с разными шлюзами, неизвестного шлюза (сверка со статусом шлюзов узла), отключённых маршрутов;
  сводная матрица по сети с эталонным шлюзом, расхождениями и отсутствующими узлами.

API: `GET /api/network/vlans`, `GET /api/network/routes`.

## Удалённое логирование

Раздел **Логирование** настраивает на выбранных узлах параметры `/api/v2/status/logs/settings`:
`enableremotelogging`, до трёх `remoteserver`, протокол IPv4/IPv6, исходный интерфейс, категории
(filter, auth, vpn, system, dhcp, resolver, ntpd и др.), `logconfigchanges`. Поддерживается dry-run
(предпросмотр без изменения настроек) и применение. Текущие настройки узлов отображаются в таблице.

## Аудит авторизаций на узлах

Фоновый опрос читает `/api/v2/status/logs/auth` каждого узла и записывает в журнал аудита события
`node.auth.login_success` и `node.auth.login_failed` с полями: пользователь, IP-адрес источника, узел,
время события pfSense и исходная строка лога (SSH и WebConfigurator). Повторно уже обработанные строки
не дублируются (курсор в БД). В журнале аудита это видно наряду с действиями пользователей Pfleet.

## Роли

| Действие | viewer | operator | admin |
|---|---|---|---|
| Просмотр дашборда, узлов, алертов, бэкапов, VPN, обновлений | ✅ | ✅ | ✅ |
| Проверка связи / опрос узла, создание/изменение узлов | — | ✅ | ✅ |
| Firewall правила/алиасы/NAT, Apply, ручной бэкап, скачивание/diff, закрытие алертов | — | ✅ | ✅ |
| Установка/удаление пакетов, системное обновление | — | — | ✅ |
| Удаление узлов, управление пользователями/каналами, аудит | — | — | ✅ |

---

## Разработка

### Backend

```bash
cd backend
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# мок pfSense
uvicorn app.mock_pfsense:app --port 8100

# backend с демо-режимом
set DATABASE_URL=sqlite+aiosqlite:///./data/pfleet.db
set DEMO_MODE=true
set MOCK_PFSENSE_URL=http://localhost:8100
uvicorn app.main:app --port 8000
```

### Frontend

```bash
cd frontend
pnpm install
pnpm dev        # http://localhost:5173, /api проксируется на localhost:8000
pnpm build      # tsc -b && vite build
```

Быстрый локальный просмотр production-сборки без Docker (HTTPS на порту 9999,
API проксируется на `127.0.0.1:8000`):

```bash
python scripts/preview_gateway.py   # https://127.0.0.1:9999, самоподписанный сертификат
# PFLEET_TLS=0 python scripts/preview_gateway.py  — отключить TLS
```

### Тесты

```bash
cd backend
pytest -q
```

Тесты используют реальный FastAPI-стек и мок pfSense через `httpx.ASGITransport` (без сети):
аутентификация и RBAC, мониторинг и алерты, firewall/NAT, бэкапы/diff/шифрование,
SSH-фолбэк, каналы уведомлений, обновления и пакеты, аудит.

---

## Конфигурация

Все параметры задаются переменными окружения (см. `.env.example`):

| Переменная | По умолчанию | Описание |
|---|---|---|
| `SECRET_KEY` | dev-значение | Ключ подписи JWT и производный ключ шифрования; **обязательно смените**. |
| `FERNET_KEY` | — | Отдельный ключ Fernet (base64, 32 байта). Если не задан, выводится из `SECRET_KEY`. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `admin` | Начальный администратор (создаётся при первом запуске). |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `720` | Время жизни JWT. |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/pfleet.db` | `sqlite+aiosqlite:///...` или `postgresql+asyncpg://...`. |
| `DEMO_MODE` | `false` | Создать демо-пользователей и два демо-узла. |
| `MOCK_PFSENSE_URL` | `http://localhost:8100` | Адрес мок-сервера pfSense для демо-узлов. |
| `SCHEDULER_ENABLED` | `true` | Включить фоновый опрос и планировщик бэкапов. |
| `POLL_INTERVAL_SECONDS` | `60` | Период опроса узлов. |
| `BACKUP_INTERVAL_HOURS` | `24` | Интервал бэкапов по умолчанию. |
| `BACKUP_RETENTION` | `30` | Число хранимых копий по умолчанию. |
| `METRICS_RETENTION_DAYS` | `7` | Хранение метрик. |
| `PFSENSE_TIMEOUT_SECONDS` | `15` | Таймаут запросов к pfSense. |
| `CORS_ORIGINS` | `https://localhost` | Разрешённые Origin через запятую (для локальной Vite-разработки добавьте `http://localhost:5173`). |

> Важно: `SECRET_KEY`/`FERNET_KEY` должны оставаться неизменными после первого запуска,
> иначе зашифрованные API-ключи, SSH-пароли, секреты каналов и бэкапы не расшифруются.

---

## Основные эндпоинты API

Полная документация — Swagger `/api/docs`.

| Группа | Эндпоинты |
|---|---|
| Auth | `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/change-password` |
| Nodes | `GET/POST /api/nodes`, `GET/PATCH/DELETE /api/nodes/{id}`, `POST /api/nodes/{id}/test`, `POST /api/nodes/{id}/poll`, `GET /api/nodes/{id}/metrics`, `GET/POST /api/nodes/{id}/backups` |
| Firewall | `GET/POST /api/nodes/{id}/firewall/rules`, `PATCH/DELETE .../rules/{rule_id}`, `GET/POST .../apply`, `GET/POST .../aliases`, `PATCH/DELETE .../aliases/{alias_id}`, `GET/POST .../nat/port_forwards`, `PATCH/DELETE .../nat/port_forwards/{pf_id}` |
| VPN | `GET /api/nodes/{id}/vpn` |
| Updates | `GET /api/nodes/{id}/updates`, `POST .../updates/refresh`, `POST .../updates/packages`, `DELETE .../updates/packages/{name}`, `POST .../updates/system` |
| Backups | `GET /api/backups`, `GET/DELETE /api/backups/{id}`, `GET /api/backups/{id}/diff?against=`, `GET /api/backups/{id}/content` |
| Alerts | `GET /api/alerts?status=&severity=&node_id=`, `POST /api/alerts/{id}/resolve` |
| Channels | `GET/POST /api/channels`, `PATCH/DELETE /api/channels/{id}`, `POST /api/channels/{id}/test` |
| Users | `GET/POST /api/users`, `PATCH/DELETE /api/users/{id}` (admin) |
| Audit | `GET /api/audit` (admin) |
| Dashboard | `GET /api/dashboard/summary` |
| Central rules | `GET/POST /api/central/rules`, `PATCH/DELETE /api/central/rules/{id}`, `POST .../sync`, `GET .../drift`, `GET .../stats`, `POST /api/central/firewall/apply` |
| Central aliases | `GET/POST /api/central/aliases`, `PATCH/DELETE /api/central/aliases/{id}`, `POST .../sync`, `GET .../drift` |
| Rule statistics | `GET /api/stats/rules`, `GET /api/nodes/{id}/rule-stats` |
| Packages | `GET /api/packages/profiles`, `/catalog`, `/deployments`; `POST /api/packages/install`, `/remove`, `/configure` |
| Hygiene | `GET /api/hygiene/summary`, `GET /api/hygiene/nodes/{id}` |
| Remote logging | `GET/POST /api/central/remote-logging` |
| Network | `GET /api/network/vlans`, `GET /api/network/routes` |

---

## Архитектура

```
┌─────────────┐   /api (JWT)   ┌─────────────────────────┐   /api/v2 (X-API-Key)   ┌──────────────┐
│  React SPA  │ ─────────────► │  FastAPI backend        │ ──────────────────────► │  pfSense     │
│  (Caddy)    │ ◄───────────── │  SQLAlchemy async       │ ◄────────────────────── │  pfREST v2   │
└─────────────┘                │  Scheduler (опрос,      │                         └──────────────┘
                               │   бэкапы, алерты)       │        SSH fallback ──────────────▲
                               └───────────┬─────────────┘         (config.xml)                │
                                           │                                                │
                                  SQLite / PostgreSQL   ──►  каналы: webhook / Telegram / SMTP
```

Каталоги:

```
pfleet/
├── backend/
│   ├── app/
│   │   ├── main.py            # приложение, lifespan, CORS
│   │   ├── config.py          # настройки (env)
│   │   ├── database.py        # Runtime: engine/session
│   │   ├── models.py          # ORM-модели
│   │   ├── security.py        # JWT, PBKDF2, Fernet
│   │   ├── mock_pfsense.py    # мок pfREST v2 (2 узла)
│   │   ├── pfsense/           # клиент pfREST, SSH-фолбэк
│   │   ├── services/          # мониторинг, бэкапы, firewall, алерты, планировщик
│   │   └── api/               # REST-роутеры
│   ├── tests/                 # pytest (27 тестов)
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/                  # React + Vite + TS (RU/EN), Caddy в Docker
├── docs/                      # OpenAPI pfREST и заметки
├── scripts/                   # security_audit.py, smoke_preview.py, preview_gateway.py
├── docker-compose.yml
└── .env.example
```

---

## Ограничения и заметки по безопасности

- pfREST — неофициальный пакет; проверяйте поддерживаемые версии pfSense перед установкой.
- Чтение `config.xml` через API требует привилегии command prompt (`page-all`); по возможности используйте SSH-фолбэк с отдельным пользователем.
- `config.xml` содержит чувствительные данные (хэши паролей, ключи VPN, PSK). Доступ к содержимому и diff ограничен ролями admin/operator; в БД содержимое зашифровано.
- SSH-фолбэк не проверяет `known_hosts`. Для продакшена рекомендуется ограничить сетевой доступ и использовать отдельного пользователя с ключом.
- JWT отзыва не имеет: смена пароля не инвалидирует ранее выданные токены (сократите срок жизни `ACCESS_TOKEN_EXPIRE_MINUTES` при необходимости).
- Автообновление pfSense и установка пакетов доступны только администратору и требуют подтверждения; после запуска узел может перезагрузиться.
- При первом запуске сервис создаёт администратора с паролем из `ADMIN_PASSWORD` — смените пароль сразу после входа.
- Веб-интерфейс работает по HTTPS; Caddy сам выпускает сертификаты. Для `localhost` это внутренний CA (браузер предупредит), для публичного домена — Let's Encrypt через `PFLEET_SITE_ADDRESS`.
- `SECRET_KEY` по умолчанию не задан: без него приложение генерирует эфемерный ключ на запуск (сессии и зашифрованные бэкапы/секреты не переживут рестарт). В продакшене обязательно задайте `SECRET_KEY` и `FERNET_KEY` до первого запуска.
- Логин защищён ограничением попыток (5 неудач за 5 минут на пару IP+пользователь, in-memory). При публикации через прокси учитывается `X-Forwarded-For` (backend не публикуется напрямую).
- `/api/docs` по умолчанию доступен; для продакшена задайте `EXPOSE_API_DOCS=false`.
- Добавление узла задаёт произвольный URL pfSense (оператор может направить backend на внутренний хост — SSRF по дизайну). Ограничьте egress-доступ backend контейнера сетями управления pfSense; при необходимости ограничьте регистрацию узлов ролью admin.
- Настройка пакетов через command prompt требует высоких привилегий API-ключа; проверяйте профили на тестовом pfSense.
- Статистика правил и аудит авторизаций зависят от наличия логов на узле и привилегий чтения `/status/logs/*`.
- VLAN и статические маршруты доступны в режиме read-only (инвентарь, конфликты, drift); создание и изменение VLAN/маршрутов через Pfleet пока не выполняются.
