# Развёртывание SW для Remnawave и INCY на Android

Эта схема проверена с INCY 4.0.3 на Android. В INCY появляется хост
`NL · SW` из подписки Remnawave. Сам INCY пока не содержит транспорт SW:
он соединяется по VLESS/TCP/TLS с **локальным** адаптером на телефоне,
а адаптер отправляет данные по SW на отдельный серверный порт.

```text
INCY → 127.0.0.1:19082 (VLESS/TLS) → sw-client → SW/TLS → sw-server
```

Подписка выдаёт обычный UUID VLESS пользователя панели. У SW-сервера
есть **другой UUID**. Поле `local_vless_uuid` в `client.yaml` позволяет
адаптеру проверить UUID панели и заменить его на SW UUID внутри туннеля.
Не публикуйте оба UUID, ключи сертификатов, ссылку подписки и API-токен.

## 1. Подготовить отдельный SW-сервис на сервере

Нужны Linux с systemd, Docker с Remnawave, Go версии из `go.mod`, Python 3
и PyYAML (`python3 -m pip install pyyaml` или пакет дистрибутива). Склонируйте
этот репозиторий и соберите сервер:

```bash
git clone https://github.com/ShadowStorm174/VLESS-SW.git
cd VLESS-SW
CGO_ENABLED=0 go build -o sw-server ./cmd/sw-server
```

Выберите свободный TCP-порт, например `38447`: `443` может уже занимать Caddy.
Для `h2-tunnel` нужен TCP; UDP на том же порту нужен только для QUIC-карриера.
Сертификат SW-сервера должен покрывать домен SNI. Сертификат сайта-заглушки
можно использовать, если сервер читает его ключ. Не меняйте рабочие порты
Remnawave и Caddy.

Создайте **отдельный** каталог и конфигурацию сервера. Пример; замените
пути, SNI и UUID своими значениями:

```yaml
listen: ":38447"
certs:
  - sni: "sw.example.com"
    cert: "/etc/vless-sw-samsung/server.pem"
    key: "/etc/vless-sw-samsung/server-key.pem"
users:
  - uuid: "SW_UUID"
decoy_root: "/var/www/decoy"
limits:
  handshakes_per_ip: 10/s
  max_streams_per_user: 128
shaping:
  cover: lite
```

Сохраните YAML как `/etc/vless-sw-samsung/server.yaml`, а сертификат и ключ
как указано в нём. Создайте системного пользователя `vless-sw`, выдайте ему
право читать сертификат, ключ и YAML, но не право записи. Установите бинарник
как `/usr/local/bin/sw-server` и проверьте:

```bash
sudo /usr/local/bin/sw-server -config /etc/vless-sw-samsung/server.yaml -check
```

Пример `/etc/systemd/system/vless-sw-samsung.service`:

```ini
[Unit]
Description=Isolated VLESS-SW endpoint for a Remnawave user
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
User=vless-sw
Group=vless-sw
ExecStart=/usr/local/bin/sw-server -config /etc/vless-sw-samsung/server.yaml
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=/etc/vless-sw-samsung /var/www/decoy
[Install]
WantedBy=multi-user.target
```

Выполните `sudo systemctl daemon-reload` и
`sudo systemctl enable --now vless-sw-samsung.service`. Откройте выбранный
TCP-порт в firewall сервера и у провайдера VPS. Этот сервис должен иметь
**собственную конфигурацию**: скрипт отзыва доступа ниже управляет всем
списком `users` в ней.

## 2. Создать клиентскую конфигурацию

В `client.yaml` на телефоне укажите публичный IP сервера, тот же порт и SNI,
отдельный SW UUID и VLESS UUID пользователя Remnawave:

```yaml
server: "203.0.113.10:38447"
sni: "sw.example.com"
uuid: "SW_UUID"
local_vless_uuid: "PANEL_VLESS_UUID"
mode: fast
carrier: h2-tunnel
shaping:
  session_rotate: off
```

IP в `server` избавляет адаптер от зависимости от DNS внутри VPN; SNI
остаётся доменом сертификата SW-сервера. Если сертификат сервера выпущен
частным УЦ, скопируйте на телефон PEM-файл этого УЦ и передайте его через
`-root-ca`. При публичном доверенном УЦ этот флаг обычно не нужен.

## 3. Создать TLS-сертификат для локального адаптера

INCY/Xray не запускает VLESS без TLS и шифрования к этому адресу. Создайте
отдельный сертификат **ECDSA P-256** для `localhost` и `127.0.0.1`:

```bash
go run ./cmd/sw-localcert -out ./private/local-vless
```

Команда создаёт `local-cert.pem`, `local-key.pem` и выводит значение
`pinnedPeerCertSha256`. Сохраните отпечаток для хоста Remnawave. Не кладите
ключ в GitHub. Не используйте `allowInsecure`: в новом Xray эта настройка
удалена. В нашем тесте сертификат Ed25519 также не подошёл клиентскому
TLS-отпечатку INCY, поэтому генератор создаёт ECDSA P-256.

## 4. Запустить адаптер на Android

Соберите ARM64-бинарник на ПК и скопируйте файлы через ADB. На Windows
используйте PowerShell и путь к `adb.exe` из Android SDK:

```powershell
$env:GOOS='android'; $env:GOARCH='arm64'; $env:CGO_ENABLED='0'
go build -o sw-client ./cmd/sw-client
adb shell mkdir -p /data/local/tmp/vless-sw
adb push sw-client /data/local/tmp/vless-sw/sw-client
adb push client.yaml /data/local/tmp/vless-sw/client.yaml
adb push server.pem /data/local/tmp/vless-sw/server.pem
adb push private/local-vless/local-cert.pem /data/local/tmp/vless-sw/local-cert.pem
adb push private/local-vless/local-key.pem /data/local/tmp/vless-sw/local-key.pem
adb shell chmod 700 /data/local/tmp/vless-sw/sw-client
adb shell chmod 600 /data/local/tmp/vless-sw/client.yaml /data/local/tmp/vless-sw/local-key.pem
```

Эти команды предполагают частный УЦ и файл `server.pem`. При публичном
доверенном сертификате не копируйте этот файл и уберите `-root-ca`.
Для Wi-Fi запустите:

```bash
adb shell 'cd /data/local/tmp/vless-sw; nohup ./sw-client -config client.yaml -root-ca server.pem -bind-interface wlan0 -vless-listen 127.0.0.1:19082 -vless-tls-cert local-cert.pem -vless-tls-key local-key.pem >client.log 2>&1 < /dev/null &'
```

Проверьте процесс и журнал:

```bash
adb shell 'pidof sw-client; tail -n 10 /data/local/tmp/vless-sw/client.log'
```

Для мобильной сети на проверенном
телефоне использовался `rmnet_data0`; имя интерфейса уточните через
`adb shell ip -o addr`. Флаг `-bind-interface` нужен, чтобы INCY не
захватывал исходящее SW-соединение собственным VPN. При смене сети,
перезагрузке телефона или восстановлении доступа пользователя тестовый
ADB-процесс нужно перезапускать. Это ещё не постоянно установленное Android
приложение.

## 5. Настроить хост в Remnawave

1. Создайте отдельный внутренний сквад для теста и добавьте в него VLESS/TCP
   inbound. Назначьте сквад только тестовому пользователю. Остальные сквады
   пользователя сохраните.
2. Создайте Host с именем `NL · SW`. Выберите этот inbound, адрес
   `127.0.0.1`, порт `19082`, Security Layer `TLS`, SNI `localhost`.
3. В поле **Pinned Peer Cert SHA256** вставьте отпечаток из шага 3.
4. Для Host установите Internal Squads = `ALLOW_ONLY` и выберите только
   тестовый сквад. Оставьте для него тип подписки `XRAY_JSON`; исключите
   `XRAY_BASE64`, `MIHOMO`, `STASH`, `CLASH`, `SINGBOX`.
5. В Xray JSON Mapper укажите операции:

```json
[
  {"op": "unset", "to": "settings.vnext.0.users.0.flow"},
  {"op": "unset", "to": "streamSettings.tlsSettings.fingerprint"}
]
```

Первая убирает `xtls-rprx-vision`, наследуемый от Reality inbound; локальный
VLESS/TLS его не использует. Вторая убирает uTLS-отпечаток для локального
TLS-соединения. Проверьте Xray JSON в подписке: `address` должен быть
`127.0.0.1`, `security` — `tls`, `serverName` — `localhost`,
`pinnedPeerCertSha256` — отпечаток текущего сертификата, `flow` отсутствует.

## 6. Обновить INCY и проверить

Если старый SW уже выбран, **сначала отключите VPN** в INCY. Затем обновите
подписку Remnawave на вкладке «Серверы». Иначе приложение может пытаться
скачать обновление через сломанный SW и показать `Network error: connection
closed`. После обновления выберите `NL · SW`, подключитесь и проверьте сайт.
На сервере можно проверить доступность через отдельный HTTP/UDP echo target.
В нашем тесте INCY через SW/TLS на Wi-Fi открыл YouTube с HTTP 200; полный
путь INCY через мобильную сеть нужно проверить отдельно.

Если INCY выдаёт ошибку:

- «VLESS без TLS» — проверьте Security Layer Host и локальный TLS listener.
- «allowInsecure removed» — удалите `allowInsecure`, используйте закреплённый
  SHA-256 отпечаток.
- `utls: expected plaintext ServerHello` — проверьте алгоритм локального
  сертификата; используйте ECDSA P-256 и обновите отпечаток.
- `tls: bad certificate` — сертификат на телефоне и закреплённый отпечаток
  в подписке расходятся. Обновляйте подписку при отключённом VPN.
- `n/a` у другого хоста при работающем VPN может означать сбой отдельного
  URL проверки задержки. Метод пинга и URL задаются в настройках подписки
  INCY; реальную доступность проверяйте запросом через выбранный хост.

## 7. Привязать SW-доступ к статусу пользователя

Это нужно для отзыва **сохранённого** хоста: отключение пользователя в
Remnawave само по себе не удаляет отдельный SW UUID. Скрипт
[remnawave-sw-sync.py](../scripts/remnawave-sw-sync.py) читает статус
пользователя из локальной PostgreSQL Remnawave. Для каждого отдельного
SW-сервиса создайте закрытый `state.json`:

```json
{"user":"NUMERIC_USER_ID","sw":"SW_UUID"}
```

Установите `chmod 600 state.json`, `chmod 640 server.yaml` и скрипт на
сервере. Пример `/etc/systemd/system/vless-sw-samsung-sync.service`:

```ini
[Unit]
Description=Sync Samsung Remnawave status to isolated SW endpoint
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/libexec/remnawave-sw-sync.py --state /etc/vless-sw-samsung/state.json --config /etc/vless-sw-samsung/server.yaml --service vless-sw-samsung.service
```

Пример `/etc/systemd/system/vless-sw-samsung-sync.timer`:

```ini
[Unit]
Description=Poll Remnawave access status every five seconds
[Timer]
OnBootSec=5s
OnUnitActiveSec=5s
AccuracySec=1s
Unit=vless-sw-samsung-sync.service
[Install]
WantedBy=timers.target
```

Установите скрипт в указанный путь, выполните `systemctl daemon-reload` и
`systemctl enable --now vless-sw-samsung-sync.timer`.
Скрипт рассчитан на отдельный сервис **одного** тестового пользователя:
при статусе не `ACTIVE` он удаляет SW UUID, останавливает сервис и рвёт
существующие сессии; при `ACTIVE` восстанавливает UUID и запускает сервис.
После проверки верните пользователя в `ACTIVE` и перезапустите адаптер
на телефоне.

Ни один API-токен панели не нужен в этом таймере. Название контейнера БД
по умолчанию `remnawave-db`, база и пользователь — `postgres`; для другой
схемы скорректируйте скрипт и параметры запуска.
