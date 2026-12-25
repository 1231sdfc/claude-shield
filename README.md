# claude-shield

![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4)
![Rust](https://img.shields.io/badge/built%20with-Rust-orange)
![Firewall](https://img.shields.io/badge/network-WFP%20Dynamic%20Kill--Switch-0A7E56)
![License](https://img.shields.io/badge/license-MIT-blue)

Лёгкий, открытый и полностью прозрачный **сетевой kill-switch и фоновый супервизор на Rust** для **Claude Desktop** (MSIX/Store и Squirrel) и **Claude Code CLI** на Windows.

Если вы работаете из СНГ через собственный **VPN / TUN / VLESS** (Happ, sing-box, Nekoray, v2rayN, Hiddify, WireGuard, AmneziaWG), знакомая боль — внезапный обрыв туннеля, утечки DNS/IPv6 мимо адаптера, QUIC (UDP/443) мимо прокси или случайные фоновые запросы до того, как успел подключиться VPN. **`claude-shield`** решает эту задачу на уровне **Windows Filtering Platform (WFP)**, причём умеет работать как через интерактивный TUI, так и **тихо в фоне без окна консоли**.

---

## Что умеет `claude-shield`

- **Жёсткая привязка к VPN / прокси через WFP (`FWPM_SESSION_FLAG_DYNAMIC`)**
  - **Mode A (`tun`, рекомендуется для Claude Desktop):** разрешает трафик строго через выбранный адаптер (`NET_LUID`) — подходит для **WireGuard, AmneziaWG, Happ (`happ-tun`), sing-box, Nekoray, v2rayN, Hiddify**. Весь трафик мимо туннеля (Ethernet/Wi-Fi) блокируется.
  - **Mode B (`proxy`):** разрешает трафик строго на локальный loopback-порт `SOCKS5`/`HTTP` с авто-апгрейдом `socks5://` → `socks5h://` (чтобы DNS не утекал локально). Для Claude Desktop есть флаг `--launch-desktop` с Electron-аргументами (`--proxy-server`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--host-resolver-rules`).
  - Динамическая сессия WFP: при выходе или падении супервизора Windows BFE автоматически убирает все правила, не ломая сеть.

- **Поддержка Claude Desktop (MSIX/Microsoft Store) + Claude Code CLI**
  - Автоматически находит MSIX-установку (`C:\Program Files\WindowsApps\Claude_*\app\claude.exe`), helper-бинарники (`cowork-svc.exe`, `github-mcp-server.exe`, `claude-ssh-*.exe`, `chrome-native-host.exe`), Squirrel (`%LOCALAPPDATA%\AnthropicClaude`), `%APPDATA%\Claude` и нативный CLI (`%USERPROFILE%\.local\bin\claude.exe`).
  - Защищает AppContainer-пакет Claude Desktop через **`FWPM_CONDITION_ALE_PACKAGE_ID` (`FWP_SID`)**.
  - Корректно пропускает пустые 0-байтовые App Execution Aliases (`\AppData\Local\Microsoft\WindowsApps\`).

- **Тихий фоновый демон (`claude-shield-daemon.exe`)**
  - Отдельный бинарник с `#![windows_subsystem = "windows"]` — **никаких чёрных окон консоли** и миганий при запуске.
  - **Fail-closed со старта:** пока VPN выключен или pre-flight не пройден, держит block-only правила (ничего не утекает до подключения туннеля); как только маршрут готов — без разрыва переключается на рабочие правила.
  - **Watchdog в реальном времени:** подписка на Win32 `NotifyIpInterfaceChange` и `NotifyAddrChange`. При обрыве адаптера или смене IP мгновенно отзывает все `PERMIT`-фильтры.
  - Прозрачная регистрация в Планировщике заданий Windows (`ClaudeShieldDaemon`, `RunLevel Highest`, без запросов UAC при каждом входе). Виден в Диспетчере задач, легко проверяется и удаляется одной командой.

- **Защита от типичных утечек Windows и Node.js**
  - Блокировка DNS на порту `53` кроме разрешённого DNS адаптера (или `socks5h://` в Proxy-режиме).
  - Блокировка **QUIC (`UDP/443`)**, **DoT (`853`)**, известных публичных **DoH IP (`443`)**, **STUN/WebRTC (`3478`, `5349`, `19302–19309`)**, **mDNS (`5353`)**, **LLMNR (`5355`)**, **NetBIOS (`137–139`)**, **SMB (`445`)**, **ICMPv4/v6**, **IPv6** (для IPv4-only туннелей) и **`TCP/22`** в Proxy-режиме.
  - Опциональная блокировка выбранных стран по CIDR-зонам (`blocked_countries = ["RU", "BY"]`, загрузка через `--update-geoip`).
  - Read-only аудит ОС (`SMHNR`, `DisableParallelAandAAAA`, `LLMNR`, `WPAD`, `Teredo/ISATAP/6to4`) — ничего сам не меняет в `HKLM`.

- **Pre-flight проверка до старта**
  - Запрашивает 3 независимых сервиса (`ip-api.com`, `ipinfo.io`, `icanhazip.com`) строго через ваш VPN/прокси (`.no_proxy()`).
  - Проверяет соответствие стране выбранного пресета (`Europe/Berlin`, `Europe/Amsterdam`, `America/New_York`, `Custom`), отсутствие в `blocked_countries` и предупреждает (или блокирует), если выходной IP относится к коммерческому datacenter/hosting ASN.

- **Изоляция дерева процессов и гигиена окружения (`--run`)**
  - Windows **Job Object** с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, запуск через `CREATE_SUSPENDED`, динамическая блокировка новых дочерних EXE через IOCP (`JOB_OBJECT_MSG_NEW_PROCESS`).
  - Очистка окружения (`.env_clear()`): нейтральные `GIT_AUTHOR_*` / `GIT_COMMITTER_*`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`, удаление `SSH_AUTH_SOCK`/`GIT_SSH_COMMAND`/`NODE_OPTIONS`, `NODE_USE_ENV_PROXY=1` в Proxy-режиме, опциональный `BROWSER` для OAuth в отдельном браузере.
  - Аккуратный бэкап и патч `~/.claude/settings.json` (`timeZone`, `timeFormat`, `skipWebFetchPreflight` и официальные privacy-флаги: `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`, `DISABLE_TELEMETRY`, `DO_NOT_TRACK`, `DISABLE_ERROR_REPORTING`, `DISABLE_FEEDBACK_COMMAND`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY`, `DISABLE_AUTOUPDATER`, `DISABLE_BUG_COMMAND`).

- **Интерактивный TUI (`ratatui`)**
  - Удобное переключение пресетов, режима `TUN`/`Proxy`, адаптера и всех hardening-флагов, просмотр адаптеров, live pre-flight, ОС-аудита и WFP-плана.

---

## Быстрый старт (готовый релиз)

1. Скачайте архив со страницы **Releases** (`claude-shield-v0.1.0-x86_64-pc-windows-gnu.zip`) и распакуйте в удобную папку (например, `C:\Tools\claude-shield`). Внутри два автономных файла без внешних DLL:
   - `claude-shield.exe` — CLI и интерактивный TUI
   - `claude-shield-daemon.exe` — скрытый фоновый страж (GUI subsystem, без окна)
2. Создайте конфиг и посмотрите ваши адаптеры и найденный Claude Desktop (права Админа ещё не нужны):
   ```powershell
   .\claude-shield.exe --init-config
   .\claude-shield.exe --list-adapters
   .\claude-shield.exe --discover-desktop
   ```
3. Откройте `config.toml` (или используйте `--tui` и сохраните клавишей `s`):
   - **Для VLESS в TUN-режиме (Happ / sing-box / Nekoray / v2rayN / Hiddify):**
     ```toml
     preset = "europe-berlin" # или "europe-amsterdam" / "america-new-york" / "custom"

     [network]
     mode = "tun"
     adapter_match = "happ-tun" # точное имя/часть имени из --list-adapters
     ```
   - **Для локального SOCKS5/HTTP прокси:**
     ```toml
     [network]
     mode = "proxy"
     proxy_url = "socks5h://127.0.0.1:10808"
     ```
4. Проверьте маршрут и план WFP-правил:
   ```powershell
   .\claude-shield.exe --dump-wfp-plan
   .\claude-shield.exe --check-only
   ```
   > **Важно:** `preset` (целевая страна) должен совпадать со страной выхода вашего VPN/VLESS-сервера — иначе fail-closed защита оставит Claude заблокированным. При желании можно выставить `require_country_match = false` в `[security]` (блокировка `blocked_countries` всё равно останется активна).

5. **Включите постоянную фоновую защиту** (один раз запустите терминал **от имени Администратора**):
   ```powershell
   .\claude-shield.exe --install-autostart
   ```
   После этого `claude-shield-daemon.exe` запустится сразу и будет автоматически стартовать при каждом входе в Windows без окон консоли и без UAC-запросов.

---

## Основные команды

| Команда | Назначение |
| --- | --- |
| `.\claude-shield.exe --tui` | Интерактивный терминальный интерфейс |
| `.\claude-shield.exe --status` | Статус фонового демона, кол-во WFP-фильтров и хвост `daemon.log` |
| `.\claude-shield.exe --stop-daemon` | Аккуратно остановить фоновый демон |
| `.\claude-shield.exe --install-autostart` | Зарегистрировать и запустить скрытую задачу `ClaudeShieldDaemon` |
| `.\claude-shield.exe --uninstall-autostart` | Остановить демон и удалить задачу из Планировщика |
| `.\claude-shield.exe --launch-desktop` | Запустить Claude Desktop с очищенным env и Electron-флагами (актуально для `mode = "proxy"`) |
| `.\claude-shield.exe --run -- <args>` | Запустить Claude Code CLI внутри Job Object + WFP-песочницы |
| `.\claude-shield.exe --update-geoip` | Скачать агрегированные IPv4/IPv6 CIDR-зоны (`ru`, `by`) в `geoip/` |
| `.\claude-shield.exe --check-only` | Read-only аудит ОС + план WFP + pre-flight проверка IP/ASN |

Логи и статус фонового процесса хранятся в `%LOCALAPPDATA%\claude-shield\daemon.log` (ротация на 2 МБ) и `daemon.status.json`.

---

## Сборка из исходников

```powershell
# С Visual Studio Build Tools (MSVC):
cargo build --release

# С MinGW-w64 (GNU, MSVC не требуется):
cargo +stable-x86_64-pc-windows-gnu build --release

# Тесты:
cargo +stable-x86_64-pc-windows-gnu test
```

На выходе: `target\release\claude-shield.exe` и `target\release\claude-shield-daemon.exe`.

---

## Поддержка VLESS-клиентов

`claude-shield` не зависит от протокола шифрования внутри туннеля:
- **Happ / sing-box / Nekoray / v2rayN / Hiddify (режим TUN):** просто включите TUN в клиенте и укажите имя адаптера в `adapter_match` — это самый надёжный вариант для Claude Desktop и всех его подпроцессов.
- **Те же клиенты (режим системного/локального прокси):** укажите `mode = "proxy"` и `proxy_url = "socks5h://127.0.0.1:<порт>"`, а Claude Desktop запускайте через `--launch-desktop`.

---

## Честные ограничения и границы проекта

- **Нет гарантий по аккаунтам:** `claude-shield` — это инструмент сетевой изоляции и kill-switch на вашей стороне Windows. Он **не гарантирует** защиту от блокировок аккаунта и не предназначен для обхода условий использования (ToS) сервисов. Статус аккаунта зависит от политики провайдера, репутации IP (например, коммерческие datacenter/WARP ASN) и серверных проверок.
- **Чего здесь сознательно нет:** инъекции DLL и хуков Win32 API времени, подмены/ротации device-fingerprint и любых механизмов обхода антифрод-систем.
- **Архитектурные пределы user-mode WFP:** подробно описаны в [SECURITY_AUDIT.md](SECURITY_AUDIT.md) (короткое окно до обнаружения нового неизвестного дочернего EXE при `daemon_scan_secs`, невозможность отозвать пакет, уже попавший в буфер сетевой карты до Win32-уведомления, и ограничения `ALE_AUTH_CONNECT` для raw-сокетов без драйвера ядра).
- **По умолчанию в режиме демона** (`lock_global_toolchain_in_daemon = false`) блокируются только процессы Claude Desktop, его MSIX Package SID, helper-бинарники и `claude.exe`, чтобы не мешать обычным `cmd`/`powershell`/`git`/`python` вне Claude.

## Лицензия

[MIT](LICENSE)
