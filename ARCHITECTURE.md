# Архитектура Rune VPN

**Rune** — это децентрализованный peer-to-peer (P2P) mesh-VPN, построенный на базе сетевого стека **iroh** и протокола **QUIC**.

Rune создает изолированную виртуальную L3 IP-сеть (по умолчанию `10.0.0.0/24`), связывая узлы в прямой P2P-меш с автоматическим пробитием NAT (STUN) и резервной ретрансляцией через Relay/DERP-серверы n0 без необходимости выделенного внешнего «белого» IP-адреса.

---

## 1. Общие принципы и ключевые цели

- **P2P Mesh Data Plane**: Трафик между узлами идет напрямую по кратчайшему пути без транзитных серверов (при невозможности прямого соединения — через zero-overhead DERP relay).
- **QUIC Datagrams для IP-пакетов**: Передача L3 пакетов исключительно через ненадежные (unreliable) QUIC-датаграммы (RFC 9221). Это предотвращает Head-of-Line blocking и проблему TCP-over-TCP meltdown.
- **Cryptokey Routing (модель WireGuard)**: Привязка виртуальных IP-адресов (`10.0.0.x`) к криптографическим идентификаторам (`EndpointId` / Ed25519 Public Key) с обязательной проверкой обратного пути (Ingress Filtering / Anti-Spoofing).
- **Гибридная координация**: Простое подключение узлов по компактному сетевому тикету (`rune-net:v1:...`). Хост сети координирует выделение IP и распространение маршрутов, но не участвует в передаче пользовательского трафика.
- **Кроссплатформенный TUN**: Поддержка Windows (`wintun.dll`), Linux (`/dev/net/tun`) и macOS (`utun`).
- **Разделение привилегий**: Фоновый демон (`rune-daemon`), работающий с правами суперпользователя (SYSTEM / root), и непривилегированный CLI/GUI, взаимодействующий через локальный IPC.

---

## 2. Диаграмма архитектуры

```mermaid
flowchart TD
    subgraph UserSpace["Пользовательские приложения"]
        App["Браузер / SSH / Ping\n(пакет на 10.0.0.2)"]
    end

    subgraph OSNetwork["ОС и Сетевой стек"]
        RoutingTable["Таблица маршрутизации ОС\n(10.0.0.0/24 -> rune0)"]
        TunDevice["Виртуальный адаптер TUN (rune0)\nIP: 10.0.0.1/24 | MTU: 1360"]
    end

    subgraph RuneDaemon["Rune Daemon (Фоновый сервис)"]
        subgraph TunEngine["rune-tun"]
            TunReader["Асинхронный читатель пакетов"]
            TunWriter["Асинхронный писатель пакетов"]
        end

        subgraph CoreRouter["rune-core (Cryptokey Router)"]
            RoutingMap["Таблица маршрутов\n10.0.0.2 -> EndpointId_B\n10.0.0.3 -> EndpointId_C"]
            AntiSpoof["Ingress Anti-Spoofing Filter"]
            Coord["Coordinator / IP Leaser"]
        end

        subgraph NetLayer["rune-net (iroh Endpoint)"]
            ControlHandler["Control Stream (rune/ctrl/1)\nHandshake, IP Lease, Route Sync"]
            DatagramHandler["Datagram Transport (rune/vpn/1)\nQUIC Unreliable Datagrams"]
            PeerBook["PeerBook\n(Direct IP + Relay URLs)"]
        end
    end

    subgraph RemotePeer["Удаленный пир B (10.0.0.2)"]
        PeerEndpoint["iroh Endpoint (Peer B)"]
        PeerTun["TUN (10.0.0.2)"]
    end

    App --> RoutingTable
    RoutingTable --> TunDevice
    TunDevice <--> TunEngine
    TunReader --> CoreRouter
    CoreRouter --> TunWriter

    CoreRouter <--> ControlHandler
    CoreRouter <--> DatagramHandler

    ControlHandler <--> NetLayer
    DatagramHandler <--> NetLayer

    NetLayer <== "QUIC Datagrams (P2P / Relay)" ==> PeerEndpoint
    PeerEndpoint <--> PeerTun
```

---

## 3. Разделение каналов: Data Plane vs Control Plane

Для обеспечения максимальной производительности и надежности сеть разделена на два независимых протокола (ALPN в iroh):

### 3.1. Data Plane (`rune/vpn/1`) — Датаграммы
- **Транспорт**: QUIC Unreliable Datagrams (`conn.send_datagram()`, `conn.read_datagram()`).
- **Формат кадра**:
  ```
  [1 байт: Protocol / Flag] || [N байт: Сырой IP-пакет (IPv4 / IPv6)]
  ```
  - `0x01`: Стандартный IPv4 пакет
  - `0x02`: Стандартный IPv6 пакет
  - `0x03`: OAM / Keepalive пинг туннеля
- **Особенности**:
  - Никаких очередей повторной отправки (retransmits) на уровне QUIC. Если пакет потерян в глобальной сети, стек TCP внутри виртуальной машины сам позаботится о ретрансмиссиях.
  - MTU интерфейса устанавливается в `1360` байт (1500 стандартный MTU минус IPv4/UDP/QUIC/Rune заголовки), что полностью исключает фрагментацию UDP в глобальной сети.

### 3.2. Control Plane (`rune/ctrl/1`) — Надежные стримы
- **Транспорт**: Двунаправленные QUIC-стримы (`open_bi` / `accept_bi`).
- **Формат сообщений**: Легковесные бинарные кадры с защитой от повторов (`ReplayFilter`):
  - `JoinRequest`: запрос на вступление в сеть с предъявлением `InviteTicket`.
  - `JoinResponse / LeaseOffer`: выдача виртуального IP (`10.0.0.x`), маски сети, DNS и списка активных пиров.
  - `PeerAnnouncement`: оповещение о появлении нового узла или изменении его адресов.
  - `LeaveNotification`: корректный выход узла из сети с освобождением IP.

---

## 4. Топология сети и распределение IP-адресов

Rune реализует модель **Hub-Coordinated Mesh**:

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Алиса (Хост: 10.0.0.1)
    actor Bob as Боб (Новый пир)

    Alice->>Alice: rune net init --cidr 10.0.0.0/24
    Note over Alice: Поднимает TUN 10.0.0.1<br/>Создает тикет rune-net:v1:...
    Alice->>Bob: Передает тикет (мессенджер, QR)
    Bob->>Alice: rune net join rune-net:v1:... (через iroh QUIC)
    Alice->>Bob: LeaseOffer: IP 10.0.0.2/24 + PeerList
    Bob->>Bob: Поднимает TUN 10.0.0.2<br/>Добавляет 10.0.0.1 -> Alice_EndpointId
    Note over Alice,Bob: Прямой обмен IP-пакетами (P2P Datagrams)
```

1. **Создание сети (Host Node)**:
   * Хост инициализирует сеть командой: `rune net init --cidr 10.0.0.0/24`.
   * Хост получает первый свободный адрес (`10.0.0.1`).
   * Генерируется **Сетевой тикет** (`rune-net:v1:...`), содержащий `EndpointId` хоста, список его локальных сокетов и URL iroh-релея.
2. **Вход в сеть (Joining Node)**:
   * Клиент выполняет: `rune net join rune-net:v1:...`.
   * Клиент подключается к хосту по ALPN `rune/ctrl/1`.
   * Хост резервирует свободный IP в пуле (`redb`) и возвращает клиенту его арендованный IP (`10.0.0.2`) и список текущих участников сети.
3. **P2P Mesh трафик**:
   * Получив список пиров, узел инициирует прямое P2P-соединение (hole punching через iroh) к каждому нужному пиру напрямую.
   * Данные **не идут через хост**; хост нужен только для раздачи IP и уведомлений о составе сети.

---

## 5. Модульная структура крейтов (Crate Layout)

Проект организован в виде Cargo-воркспейса с четким разделением обязанностей:

```
rune/
├── crates/
│   ├── rune-protocol/     # Тикеты (Base32), кодеки control-сообщений, wire-типы
│   ├── rune-tun/          # Драйвер TUN (wintun на Windows, tun на Linux/macOS)
│   ├── rune-net/          # iroh Endpoint, сессии, datagram worker
│   ├── rune-core/         # Маршрутизатор пакетов, контроллер сети, DHCP-пул (redb)
│   ├── rune-daemon/       # Фоновый сервис ОС (управляет TUN и маршрутами ОС)
│   └── rune-cli/          # Пользовательская консольная утилита
├── Cargo.toml
└── ARCHITECTURE.md
```

### Задачи крейтов:

| Крейт / Модуль | Обязанности | Источник |
|---|---|---|
| `iroh-p2p-core` | `Identity` (Ed25519), `EndpointId`, `WireSignature`, `ReplayFilter`, `PeerBook`, `SignedTicket`, потоковый фрейминг. | Общая библиотека `glyph-platform/iroh-p2p-core`. |
| `rune-protocol` | Структуры Handshake, Lease, RouteUpdate, сериализация пакетов Data Plane. | Разработка на базе `iroh-p2p-core`. |
| `rune-tun` | Абстракция над TUN-интерфейсом: `create_tun()`, `poll_recv()`, `poll_send()`, MockTun. | Новая разработка (Wintun / OS tun). |
| `rune-net` | Запуск `iroh::Endpoint`, неблокирующий `ConnectionManager`, прием/отправка QUIC Datagrams. | Основано на `iroh` и `iroh-p2p-core::PeerBook`. |
| `rune-core` | Cryptokey Routing (L3 таблица `IP <-> EndpointId`), Ingress Anti-spoofing, база данных `redb`. | VPN ядро и хранилище пула IP. |
| `rune-daemon` | Сервис ОС (Windows Service / systemd), настройка маршрутов, локальный IPC сокет. | Новая разработка. |
| `rune-cli` | Команды `rune net init`, `rune net join`, `rune status`, `rune peers`. | Новая разработка. |

---

## 6. Защита и безопасность

1. **Криптографическая изоляция каналов**:
   * Все соединения шифруются на транспортном уровне с помощью TLS 1.3 / QUIC, встроенного в iroh.
   * Узлы взаимно аутентифицируются своими открытыми ключами Ed25519.
2. **Ingress Filtering (Защита от спуфинга IP)**:
   * При получении датаграммы ядро проверяет:
     $$\text{Packet}.\text{src\_ip} \in \text{AllowedIPs}(\text{Sender}.\text{EndpointId})$$
   * Если узел с `EndpointId_B` пытается отправить пакет с исходным IP `10.0.0.1` (принадлежащим хосту), пакет немедленно отбрасывается.
3. **Защита от Replay-атак на Control Plane**:
   * Каждое сообщение рукопожатия и обновления маршрутов снабжается меткой времени (`timestamp_ms`) и 16-байтным `nonce`. Проверяется через `ReplayFilter`.
4. **Контроль доступа**:
   * Подключение к сети возможно только при наличии валидного тикета, подписанного хостом сети.
   * Подписанный `app_scope` тикета обязан равняться `rune-net:v1:`. Тикеты без области применения или с чужой областью отклоняются, включая программный вызов join без строкового декодирования.
5. **Безопасность локального IPC (Auth Token / Windows Named Pipe)**:
   * **Windows**: Используется нативный `\\.\pipe\rune-ipc` с флагом `reject_remote_clients(true)`, полностью блокирующим удаленные подключения по SMB/RPC на уровне ядра и исключающим открытие сетевых TCP-портов.
   * **Unix**: Используется локальный сокет с привязкой к `127.0.0.1:48123`.
   * **Двухфакторная авторизация IPC**: Взаимодействие CLI с демоном защищено 256-битным CSPRNG-токеном авторизации (`AuthToken`). Файл токена сохраняется в `~/.rune/auth.token` с правами `0600` на Unix (и защищенными NTFS DACL профиля пользователя в Windows). Сверка токена в `DaemonServer` осуществляется в константное время (constant-time XOR) для защиты от атак по времени (timing attacks).

---

## 7. Этапы реализации

- [x] **Этап 1: Скелет и криптография** — развертывание воркспейса, `rune-crypto`, `rune-protocol` с тикетами сетей.
- [x] **Этап 2: TUN-интерфейс** — крейт `rune-tun`, создание виртуального интерфейса на Windows (wintun) и Linux, назначение IP `10.0.0.x`.
- [x] **Этап 3: P2P Datagram Tunnel** — крейт `rune-net`, отправка IP-пакетов через `iroh::send_datagram` и сквозной `ping 10.0.0.2`.
- [x] **Этап 4: Сетевой координатор и маршрутизация** — `rune-core`, автоматическое выделение IP по тикету и таблица маршрутизации.
- [x] **Этап 5: Демон и CLI** — интеграция с ОС, сервис и удобный интерфейс командной строки.
