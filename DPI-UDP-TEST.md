# Инструкция: внешние SW и UDP тесты

## Установка на Windows

На этом ПК уже установлены Go, Git for Windows (Git Bash), MSYS2 UCRT64 и GCC/CGO. Runner использует установленный UCRT64 `curl.exe`; дополнительных пакетов для текущего набора ставить не нужно. Для ручного анализа DPI/pcap можно дополнительно поставить Wireshark или Nmap, но BAT их не вызывает.

## Запуск

Проверьте, что ПК подключён к нужной DPI-сети, и запустите:

```bat
scripts\run-tests.bat
```

По умолчанию выполняются TCP byte-stream ratchet и два UDP-прогона по 20 минут каждый (h2-tunnel и quic-datagram). Можно задать длительность длительных прогонов от 16 до 1440 минут:

```bat
scripts\run-tests.bat 20
```

BAT запускает `go test ./...`, `go test -race ./...`, `go vet ./...`, сборку команд под Linux/Windows/macOS (amd64/arm64), внешний SOCKS5/E2E smoke для всех четырёх carrier, 200-парный KS timing audit bad-auth 400 против decoy 400, длительный TCP byte-stream/record-ratchet тест, минутный параллельный UDP throughput sample и два UDP echo прогона через h2-tunnel и QUIC DATAGRAM. На сети, которая обрывает UDP до 15 минут, QUIC DATAGRAM этап завершится FAIL через 15 секунд без echo; это отражает сетевой маршрут. Конфиг и доверенный тестовый сертификат лежат в `%USERPROFILE%\.vless-sw-test\client.yaml` и `ca.pem`; полный текстовый лог будет рядом в `run-*.log`.

Перед запуском укажите свой тестовый адрес в `%USERPROFILE%\.vless-sw-test\client.yaml`. Пример ниже рассчитан на endpoint `SERVER_HOST:38443` по TCP и UDP. Порт 38443 выделен тестовому endpoint; target-сервисы 38444/TCP, 38445/UDP и TCP echo 38446 слушают только loopback на тестовом сервере. Тест может использовать self-signed сертификат; клиент доверяет ему через локальный `ca.pem`.

## TCP и UDP тесты

`sw-tcploadtest` открывает один SW TCP stream к локальному TCP echo target, отправляет 512-байтовые последовательности, читает точное число ответных байтов, проверяет sequence и выводит обмены/с, payload bytes и RTT. Длительность по умолчанию 20 минут проверяет reliable record time-ratchet на TCP byte-stream. Для полного прогона TCP echo target должен слушать 127.0.0.1:38446 на тестовом сервере.

## Что покрывает UDP-прогон и ratchet

UDP-клиент отправляет 512-байтовый пакет с возрастающим номером, ждёт echo, сверяет номер/размер и печатает скорость, количество пакетов и RTT раз в 30 секунд. Прогон 20 минут проверяет длительную доставку UDP из сети пользователя.

BAT запускает два независимых UDP echo прогона: через `h2-tunnel` и прямой `quic-datagram`. Оба идут непрерывно не менее 16 минут и пересекают 15-минутную time-ratchet границу. Для прямого QUIC DATAGRAM 8-байтовый заголовок кодирует epoch и sequence; epoch ratchet аутентифицируется первым пакетом новой эпохи, а replay-window предыдущей эпохи временно сохраняется для reordered пакетов. Тесты покрывают count/time ratchet, clock skew, reordered packets, replay и отказ на поддельном future epoch.

## Управление тестовым сервером

Сервисы: `vless-sw-test.service` и `vless-sw-test-target.service`. Просмотр логов:

```sh
sudo journalctl -u vless-sw-test -u vless-sw-test-target -f
```

Остановка после завершения проверки:

```sh
sudo systemctl disable --now vless-sw-test vless-sw-test-target
```

Пока тест нужен, оставьте службы включёнными. Удалять `/opt/vless-sw-test` и правила UFW следует только когда endpoint больше не нужен.




