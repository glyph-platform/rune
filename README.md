# Rune VPN ᚱ

> **Децентрализованный Peer-to-Peer (P2P) Mesh VPN на базе стека iroh и протокола QUIC**

Rune создает изолированную виртуальную L3 IP-сеть (по умолчанию `10.0.0.0/24`), связывая узлы в прямой P2P-меш с автоматическим пробитием NAT (STUN) и нулевой фрагментацией пакетов благодаря QUIC Datagrams (RFC 9221).

---

## Ключевые возможности

- **P2P Mesh Data Plane**: Прямой обмен пакетами между пирами без транзитных серверов. При строгом NAT используется автоматическая ретрансляция через iroh Relay/DERP.
- **QUIC Datagrams (RFC 9221)**: Передача L3 IP-пакетов без Head-of-Line blocking и без проблем TCP-over-TCP meltdown.
- **Cryptokey Routing (модель WireGuard)**: Маршрутизация на основе криптографических открытых ключей Ed25519 (`EndpointId`) с обязательной проверкой Ingress Filtering (Anti-Spoofing).
- **Сетевые тикеты (`rune-net:v1:...`)**: Подключение к сети по компактному Base32-тикету в одну команду.
- **Кроссплатформенный TUN**: Поддержка Windows (`wintun`), Linux (`/dev/net/tun`), macOS (`utun`), а также встроенный `MockTun` для тестирования без прав администратора.
- **Разделение привилегий**: Фоновый демон (`rune-daemon`) и консольная утилита (`rune-cli`), взаимодействующие через локальный IPC.

---

## Структура воркспейса

```text
rune/
├── crates/
│   ├── rune-protocol/     # Сетевые тикеты (Base32), кодеки Control Plane, формат датаграмм
│   ├── rune-tun/          # Драйвер TUN (tun-rs, wintun на Windows, mock для тестов)
│   ├── rune-net/          # iroh Endpoint, сессии, обмен QUIC Datagrams (использует iroh-p2p-core)
│   ├── rune-core/         # Cryptokey Router, Ingress Anti-spoofing, DHCP-пул (redb)
│   ├── rune-daemon/       # Фоновый сервис ОС, локальный IPC-сервер
│   └── rune-cli/          # CLI-бинарник (команды init, join, status, peers, down)
├── Cargo.toml
├── ARCHITECTURE.md
└── README.md
```

> **Общие P2P-примитивы**: Криптографическая идентичность (`Identity`, `EndpointId`), подписи (`WireSignature`), защита от повторов (`ReplayFilter`), каталог адресов (`PeerBook`) и фрейминг вынесены в общую библиотеку [`iroh-p2p-core`](https://github.com/glyph-platform/iroh-p2p-core), используемую также мессенджером Glyph.

---

## Сборка и запуск тестов

Сборка всех крейтов:
```bash
cargo build --workspace
```

Запуск полного тестового набора (все 17 сквозных и модульных тестов):
```bash
cargo test --workspace
```

---

## Использование CLI

> **Совместимость pre-release:** тикеты, созданные сборками до перехода на общий `iroh-p2p-core::SignedTicket`, не читаются текущей версией. После обновления создайте сеть и приглашение заново.

### 1. Создание новой сети (Хост)
```bash
# В foreground или через запущенный демон:
cargo run --bin rune -- net init --name "MyHomeMesh" --cidr "10.0.0.0/24"
```
Команда выведет ваш виртуальный IP (`10.0.0.1`) и тикет вида:
```text
rune-net:v1:a4k...
```

### 2. Подключение к сети (Пир)
На другом компьютере выполните:
```bash
cargo run --bin rune -- net join rune-net:v1:a4k... --hostname "laptop"
```
Узел автоматически подключится к хосту, получит свой виртуальный IP (`10.0.0.2`), обновит маршруты и установит прямое P2P-соединение с пирами.

### 3. Просмотр статуса и пиров
```bash
cargo run --bin rune -- status
cargo run --bin rune -- peers
```

### 4. Остановка VPN
```bash
cargo run --bin rune -- down
```

### 5. Запуск системного демона и IPC-авторизация
Для связи CLI и фонового сервиса используется кроссплатформенный защищенный IPC:
- **Транспорт по умолчанию**:
  - **Windows**: Нативный `\\.\pipe\rune-ipc` (Windows Named Pipe) с защитой `reject_remote_clients(true)`. Не открывает сетевой порт и не вызывает алертов Windows Defender Firewall.
  - **Linux / macOS**: Локальный TCP-сокет `127.0.0.1:48123`.
- **Авторизация токеном**:
  - Токен генерируется автоматически (256-битный CSPRNG) и сохраняется в `~/.rune/auth.token` с ограниченными правами (`0600` на Unix, защищенный NTFS DACL в профиле пользователя Windows).
  - Клиентские команды (`rune status`, `rune net init`, `rune peers`, `rune down`) автоматически читают токен из `~/.rune/auth.token`.
  - Также поддерживается флаг `--token <TOKEN>` / `--auth-file <PATH>` и переменная окружения `RUNE_AUTH_TOKEN`:

```bash
# Стандартный запуск демона (на Windows пайп \\.\pipe\rune-ipc, на Linux 127.0.0.1:48123)
cargo run --bin rune -- daemon run

# Явное указание TCP-адреса (на любой ОС):
cargo run --bin rune -- daemon run --bind 127.0.0.1:48123
cargo run --bin rune -- status --daemon 127.0.0.1:48123

# С указанием своего токена:
cargo run --bin rune -- daemon run --token "my-secret-token"
cargo run --bin rune -- status --token "my-secret-token"
```

---

## Релизы и автоматический деплой

Сборка и публикация исполняемых файлов автоматизированы через GitHub Actions (по аналогии со стеком Glyph):

- **CI (`.github/workflows/ci.yml`)**: Автоматическая проверка форматирования (`cargo fmt`), проверка линтером (`cargo clippy -D warnings`), запуск сквозных и модульных тестов (`cargo test`), верификация сборки бинарника.
- **Release (`.github/workflows/release.yml`)**:
  - Мультиплатформенная матрица сборки: Linux (`x86_64`), Windows (`x86_64` с автоматическим бандлингом `wintun.dll`), macOS (`arm64`).
  - **Pre-releases**: автоматически публикуются на каждый пуш в ветку `main`.
  - **Stable releases**: автоматически публикуются при пушах в релизные ветки (`release`, `release/*`) или создании тегов `v*`.
  - Формирование SHA-256 контрольных сумм и файла заметок к релизу (`RELEASE_NOTES.md`).

### Запуск через Docker

Для развертывания ноды на сервере или в облаке:
```bash
docker compose up -d
```
Или напрямую:
```bash
docker run -d --name rune \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --net=host \
  -v rune-data:/root/.rune \
  rune daemon run
```

---

## Лицензия

MIT OR Apache-2.0
