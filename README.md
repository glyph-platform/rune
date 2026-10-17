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
│   ├── rune-crypto/       # Идентичность Ed25519, подписи, ReplayFilter
│   ├── rune-protocol/     # Сетевые тикеты (Base32), кодеки Control Plane, формат датаграмм
│   ├── rune-tun/          # Драйвер TUN (tun-rs, wintun на Windows, mock для тестов)
│   ├── rune-net/          # iroh Endpoint, PeerBook, сессии, обмен QUIC Datagrams
│   ├── rune-core/         # Cryptokey Router, Ingress Anti-spoofing, DHCP-пул (redb)
│   ├── rune-daemon/       # Фоновый сервис ОС, локальный IPC-сервер
│   └── rune-cli/          # CLI-бинарник (команды init, join, status, peers, down)
├── Cargo.toml
├── ARCHITECTURE.md
└── README.md
```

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

### 5. Запуск системного демона
```bash
cargo run --bin rune -- daemon run --bind 127.0.0.1:48123
```

---

## Лицензия

MIT OR Apache-2.0
