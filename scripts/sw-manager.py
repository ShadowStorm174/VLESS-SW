#!/usr/bin/env python3
"""Interactive SW server beside Remnawave; Android builds stay on the PC."""

import argparse
import getpass
import hashlib
import ipaddress
import json
import os
import pathlib
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import uuid
import urllib.error
import urllib.parse
import urllib.request


REPO = pathlib.Path(__file__).resolve().parent.parent
BASE = pathlib.Path("/etc/vless-sw/instances")
BIN_BASE = pathlib.Path("/usr/local/libexec/vless-sw")
UNITS = pathlib.Path("/etc/systemd/system")
GO_IMAGE = "golang:1.26"
SLUG = re.compile(r"[a-z][a-z0-9-]{0,20}\Z")
DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\Z")


def run(*cmd, capture=False, check=True, env=None):
    result = subprocess.run(cmd, text=True, capture_output=capture, check=check, env=env)
    return result.stdout.strip() if capture else result.returncode


def require_root():
    if os.geteuid() != 0:
        raise ValueError("Запустите от root: sudo swctl")


def ask(label, default=None):
    suffix = f" [{default}]" if default is not None else ""
    answer = input(f"{label}{suffix}: ").strip()
    return answer or default or ""


def ask_uuid(label):
    return str(uuid.UUID(ask(label)))


def ask_path(label):
    path = pathlib.Path(ask(label)).expanduser().resolve()
    if not path.is_file() or not os.access(path, os.R_OK):
        raise ValueError(f"Файл недоступен: {path}")
    return path


def validate_domain(value):
    value = value.lower()
    if not DOMAIN.fullmatch(value) or "." not in value or ".." in value:
        raise ValueError(f"Неверный домен SNI: {value}")
    return value


def validate_address(value):
    if any(ch in value for ch in "/\\@: "):
        raise ValueError("Укажите публичный IPv4 или домен без порта")
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        validate_domain(value)
    return value


def instance_dir(name):
    if not SLUG.fullmatch(name):
        raise ValueError("Имя: латинские строчные буквы, цифры и дефис; до 21 символа")
    return BASE / name


def service(name):
    return f"vless-sw-{name}.service"


def read_manifest(name):
    path = instance_dir(name) / "install.json"
    if not path.is_file():
        raise ValueError(f"Инстанс {name} не найден")
    return json.loads(path.read_text(encoding="utf-8"))


def write_private(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                 prefix=".sw-", delete=False) as handle:
        temp = pathlib.Path(handle.name)
        handle.write(data)
    try:
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def write_unit(path, body):
    write_private(path, body, 0o644)


def go_arch():
    return {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())


def build(package, output, goos, goarch):
    output.parent.mkdir(parents=True, exist_ok=True)
    if shutil.which("go"):
        env = os.environ.copy()
        env.update(GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
        run("go", "build", "-trimpath", "-o", str(output), package, env=env)
    elif shutil.which("docker"):
        cache = pathlib.Path("/var/cache/vless-sw/go")
        build_cache = pathlib.Path("/var/cache/vless-sw/build")
        cache.mkdir(parents=True, exist_ok=True)
        build_cache.mkdir(parents=True, exist_ok=True)
        run("docker", "run", "--rm", "-v", f"{REPO}:/src:ro",
            "-v", f"{output.parent}:/out", "-v", f"{cache}:/go/pkg/mod",
            "-v", f"{build_cache}:/root/.cache/go-build",
            "-w", "/src", "-e", f"GOOS={goos}", "-e", f"GOARCH={goarch}",
            "-e", "CGO_ENABLED=0", GO_IMAGE, "go", "build", "-trimpath",
            "-o", f"/out/{output.name}", package)
    else:
        raise ValueError("Нужен Docker или Go 1.26 для сборки")
    os.chmod(output, 0o755)


def panel_user(username, container):
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", container):
        raise ValueError("Неверное имя контейнера PostgreSQL")
    if not username or len(username) > 100:
        raise ValueError("Укажите имя пользователя Remnawave")
    escaped = username.replace("'", "''")
    sql = ("SELECT id || '|' || vless_uuid || '|' || status "
           f"FROM users WHERE lower(username) = lower('{escaped}')")
    row = run("docker", "exec", container, "psql", "-U", "postgres",
              "-d", "postgres", "-Atc", sql, capture=True)
    fields = row.split("|")
    if len(fields) != 3:
        raise ValueError("Пользователь не найден в Remnawave")
    user_id, panel_uuid, status = fields
    user_id = int(user_id)
    panel_uuid = str(uuid.UUID(panel_uuid))
    if status not in {"ACTIVE", "DISABLED", "EXPIRED", "LIMITED"}:
        raise ValueError("Пользователь не найден или статус неизвестен")
    return user_id, panel_uuid, status


def verify_cert(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))


def self_signed(cert):
    if not shutil.which("openssl"):
        return False
    result = run("openssl", "x509", "-in", str(cert), "-noout", "-subject", "-issuer", capture=True)
    lines = result.splitlines()
    return len(lines) == 2 and lines[0].removeprefix("subject=").strip() == \
        lines[1].removeprefix("issuer=").strip()


def cert_hash(cert, key):
    return hashlib.sha256(cert.read_bytes() + key.read_bytes()).hexdigest()


def validate_server_binary(binary, config_path, sw_uuid):
    try:
        current = json.loads(config_path.read_text())
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as error:
            raise ValueError("Для проверки старого YAML нужен python3-yaml") from error
        current = yaml.safe_load(config_path.read_text())
    if current.get("users"):
        run(str(binary), "-config", str(config_path), "-check")
        return
    current["users"] = [{"uuid": sw_uuid}]
    with tempfile.NamedTemporaryFile(mode="w", dir=config_path.parent,
                                     prefix=".check-", suffix=".yaml", delete=False) as handle:
        temporary = pathlib.Path(handle.name)
        json.dump(current, handle)
    try:
        os.chmod(temporary, 0o600)
        run(str(binary), "-config", str(temporary), "-check")
    finally:
        temporary.unlink(missing_ok=True)


def copy_cert_pair(directory, cert, key, version):
    target = directory / "tls" / version
    target.mkdir(parents=True, mode=0o750)
    shutil.copyfile(cert, target / "fullchain.pem")
    shutil.copyfile(key, target / "privkey.pem")
    os.chmod(target / "fullchain.pem", 0o640)
    os.chmod(target / "privkey.pem", 0o640)
    shutil.chown(target, group="vless-sw")
    shutil.chown(target / "fullchain.pem", group="vless-sw")
    shutil.chown(target / "privkey.pem", group="vless-sw")
    link = directory / "tls" / "current"
    new_link = directory / "tls" / ".next"
    new_link.unlink(missing_ok=True)
    new_link.symlink_to(version, target_is_directory=True)
    os.replace(new_link, link)


def copy_decoy(source, target):
    for root, dirs, files in os.walk(source):
        for name in dirs + files:
            if (pathlib.Path(root) / name).is_symlink():
                raise ValueError("Каталог заглушки содержит символическую ссылку")
    shutil.copytree(source, target)
    for root, dirs, files in os.walk(target):
        for name in dirs:
            path = pathlib.Path(root) / name
            shutil.chown(path, group="vless-sw")
            os.chmod(path, 0o750)
        for name in files:
            path = pathlib.Path(root) / name
            shutil.chown(path, group="vless-sw")
            os.chmod(path, 0o640)
    shutil.chown(target, group="vless-sw")
    os.chmod(target, 0o750)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise ValueError("Панель перенаправила API-запрос; проверьте её URL")


def panel_api(base_url, token, method, path, body=None):
    payload = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        base_url + path, data=payload, method=method,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json",
                 "Content-Type": "application/json"},
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
            data = response.read(2 * 1024 * 1024 + 1)
            if len(data) > 2 * 1024 * 1024:
                raise ValueError("Ответ панели слишком велик")
            if not data:
                return None
            return json.loads(data).get("response")
    except urllib.error.HTTPError as error:
        raise ValueError(f"API Remnawave: HTTP {error.code} ({method} {path})") from error


def publish(name):
    """Clone a Host with the user's squad, then expose this native SW endpoint in Base64 only."""
    require_root()
    manifest = read_manifest(name)
    panel_url = ask("URL панели Remnawave", manifest.get("panel_url")).rstrip("/")
    parsed = urllib.parse.urlsplit(panel_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.path:
        raise ValueError("Нужен HTTPS URL панели без пути")
    token = getpass.getpass("API-токен Remnawave (не сохраняется): ").strip()
    if not token:
        raise ValueError("Нужен API-токен Remnawave")
    host_uuid = manifest.get("host_uuid")
    if not host_uuid:
        hosts = panel_api(panel_url, token, "GET", "/api/hosts")
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("Панель не вернула список хостов")
        print("Выберите Host, уже доступный пользователю в нужном скваде:")
        for index, host in enumerate(hosts, 1):
            print(f"{index}. {host['remark']}")
        chosen = int(ask("Номер Host-источника")) - 1
        if chosen not in range(len(hosts)):
            raise ValueError("Неверный номер Host")
        source_uuid = str(uuid.UUID(hosts[chosen]["uuid"]))
        clone = panel_api(panel_url, token, "POST", "/api/hosts/actions/clone",
                          {"cloneFromUuid": source_uuid})
        if not isinstance(clone, dict):
            raise ValueError("Панель не вернула созданный Host")
        clone_uuid = clone.get("uuid") or (clone.get("host") or {}).get("uuid")
        if not clone_uuid:
            raise ValueError("Панель не вернула UUID созданного Host")
        host_uuid = str(uuid.UUID(clone_uuid))
    changes = {
        "uuid": host_uuid, "remark": f"SW VPN · {name}",
        "address": manifest["public_address"], "port": manifest["port"],
        "sni": manifest["sni"], "securityLayer": "TLS", "isDisabled": False,
        "isHidden": False,
        "excludeFromSubscriptionTypes": ["XRAY_JSON", "MIHOMO", "STASH", "CLASH", "SINGBOX"],
        "pinnedPeerCertSha256": None,
        "verifyPeerCertByName": manifest["sni"],
    }
    try:
        panel_api(panel_url, token, "PATCH", "/api/hosts", changes)
    except Exception:
        if not manifest.get("host_uuid"):
            try:
                panel_api(panel_url, token, "DELETE", f"/api/hosts/{host_uuid}")
            except Exception:
                print("Не удалось удалить неготовый Host; проверьте панель", file=sys.stderr)
        raise
    manifest["host_uuid"] = host_uuid
    manifest["panel_url"] = panel_url
    write_private(instance_dir(name) / "install.json", json.dumps(manifest, indent=2) + "\n")
    print("SW-хост добавлен в формат Base64 подписки Remnawave.")
    print("В Android-приложении вставьте существующую ссылку подписки пользователя.")


def install(name=None):
    require_root()
    name = name or ask("Имя отдельной установки (например, phone)", "phone")
    directory = instance_dir(name)
    if directory.exists() or (UNITS / service(name)).exists():
        raise ValueError("Инстанс уже существует. Рабочие файлы не перезаписываются")
    sni = validate_domain(ask("SNI домен из сертификата"))
    address = validate_address(ask("Публичный IPv4 или домен сервера"))
    port = int(ask("Свободный TCP порт SW (не порт Caddy)", "38447"))
    if not 1024 <= port <= 65535:
        raise ValueError("Выберите порт от 1024 до 65535")
    if run("ss", "-H", "-ltn", f"sport = :{port}", capture=True):
        raise ValueError(f"TCP/{port} уже занят")
    cert = ask_path("Путь к существующему fullchain.pem")
    key = ask_path("Путь к существующему privkey.pem")
    verify_cert(cert, key)
    if self_signed(cert):
        raise ValueError("Для приложения по подписке нужен публично доверенный TLS-сертификат")
    decoy = pathlib.Path(ask("Каталог сайта-заглушки", "/var/www/decoy")).resolve()
    if not decoy.is_dir():
        raise ValueError(f"Каталог заглушки не найден: {decoy}")
    username = ask("Имя пользователя Remnawave")
    db_container = ask("Контейнер PostgreSQL Remnawave", "remnawave-db")
    user_id, panel_uuid, status = panel_user(username, db_container)
    sw_uuid = panel_uuid
    print(f"\nПроверено: {username} (ID {user_id}), статус {status}.")
    print(f"SW: TCP/{port}, SNI {sni}, UUID пользователя Remnawave.")
    if ask("Установить, не затрагивая Caddy и Remnawave? (да/нет)", "нет").lower() != "да":
        print("Отменено до записи файлов")
        return
    arch = go_arch()
    if not arch:
        raise ValueError(f"Неизвестная архитектура сервера: {platform.machine()}")
    with tempfile.TemporaryDirectory(prefix="sw-build-") as temporary:
        stage = pathlib.Path(temporary)
        build("./cmd/sw-server", stage / "sw-server", "linux", arch)
        if run("getent", "group", "vless-sw", check=False):
            run("groupadd", "--system", "vless-sw")
        if run("getent", "passwd", "vless-sw", check=False):
            run("useradd", "--system", "--gid", "vless-sw", "--home-dir", "/nonexistent",
                "--shell", "/usr/sbin/nologin", "vless-sw")
        directory.mkdir(mode=0o750, parents=True)
        shutil.chown(directory, group="vless-sw")
        copy_decoy(decoy, directory / "decoy")
        executable_dir = BIN_BASE / name
        executable_dir.mkdir(mode=0o755, parents=True)
        for binary in ("sw-server",):
            shutil.copy2(stage / binary, executable_dir / binary)
            os.chmod(executable_dir / binary, 0o755)
        shutil.copy2(REPO / "scripts" / "remnawave-sw-sync.py", executable_dir / "remnawave-sw-sync.py")
        copy_cert_pair(directory, cert, key, "initial")
        server_config = {
            "listen": f":{port}", "outbound": "freedom",
            "certs": [{"sni": sni, "cert": str(directory / "tls/current/fullchain.pem"),
                       "key": str(directory / "tls/current/privkey.pem")}],
            "users": [{"uuid": sw_uuid}], "decoy_root": str(directory / "decoy"),
            "limits": {"handshakes_per_ip": "10/s", "max_streams_per_user": 128},
            "shaping": {"cover": "lite"},
        }
        write_private(directory / "server.yaml", json.dumps(server_config, indent=2) + "\n", 0o640)
        shutil.chown(directory / "server.yaml", group="vless-sw")
        write_private(directory / "state.json", json.dumps({"user": user_id, "sw": sw_uuid}) + "\n")
        manifest = {"name": name, "username": username, "port": port, "sni": sni, "public_address": address,
                    "cert_source": str(cert), "key_source": str(key),
                    "db_container": db_container,
                    "sw_uuid": sw_uuid, "decoy": str(decoy)}
        write_private(directory / "install.json", json.dumps(manifest, indent=2) + "\n")
        validate_server_binary(executable_dir / "sw-server", directory / "server.yaml", sw_uuid)
    unit = f'''[Unit]
Description=Isolated SW endpoint {name}
After=network-online.target
Wants=network-online.target
[Service]
User=vless-sw
Group=vless-sw
ExecStart={BIN_BASE / name / 'sw-server'} -config {directory / 'server.yaml'}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=strict
ReadOnlyPaths={directory}
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
'''
    sync_unit = f'''[Unit]
Description=Sync Remnawave user for SW {name}
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {BIN_BASE / name / 'remnawave-sw-sync.py'} --state {directory / 'state.json'} --config {directory / 'server.yaml'} --service {service(name)} --database-container {db_container}
'''
    sync_timer = f'''[Unit]
Description=Poll Remnawave access for SW {name}
[Timer]
OnBootSec=5s
OnUnitActiveSec=5s
AccuracySec=1s
Unit=vless-sw-{name}-sync.service
[Install]
WantedBy=timers.target
'''
    cert_unit = f'''[Unit]
Description=Refresh SW certificate for {name}
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {REPO / 'scripts/sw-manager.py'} cert-sync {name}
'''
    cert_timer = f'''[Unit]
Description=Check SW certificate renewal for {name}
[Timer]
OnBootSec=10m
OnUnitActiveSec=1d
Unit=vless-sw-{name}-cert.service
[Install]
WantedBy=timers.target
'''
    write_unit(UNITS / service(name), unit)
    write_unit(UNITS / f"vless-sw-{name}-sync.service", sync_unit)
    write_unit(UNITS / f"vless-sw-{name}-sync.timer", sync_timer)
    write_unit(UNITS / f"vless-sw-{name}-cert.service", cert_unit)
    write_unit(UNITS / f"vless-sw-{name}-cert.timer", cert_timer)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", f"vless-sw-{name}-sync.timer")
    run("systemctl", "start", f"vless-sw-{name}-sync.service")
    run("systemctl", "enable", "--now", f"vless-sw-{name}-cert.timer")
    print(f"\nУстановлено: {service(name)}")
    print("Откройте TCP-порт в firewall; затем добавьте SW-хост в подписку.")
    if ask("Создать SW-хост в Remnawave сейчас? (да/нет)", "да").lower() == "да":
        try:
            publish(name)
        except (ValueError, OSError, urllib.error.URLError) as error:
            print(f"SW-сервер работает, хост не опубликован: {error}", file=sys.stderr)
            print(f"Повторите: swctl publish {name}")


def cert_sync(name):
    require_root()
    manifest = read_manifest(name)
    directory = instance_dir(name)
    cert = pathlib.Path(manifest["cert_source"])
    key = pathlib.Path(manifest["key_source"])
    current = directory / "tls/current"
    if cert_hash(cert, key) == cert_hash(current / "fullchain.pem", current / "privkey.pem"):
        return
    verify_cert(cert, key)
    previous = current.resolve().name
    version = uuid.uuid4().hex
    copy_cert_pair(directory, cert, key, version)
    try:
        validate_server_binary(BIN_BASE / name / "sw-server", directory / "server.yaml", manifest["sw_uuid"])
        if run("systemctl", "is-active", "--quiet", service(name), check=False) == 0:
            run("systemctl", "restart", service(name))
    except subprocess.CalledProcessError:
        fallback = directory / "tls/.rollback"
        fallback.symlink_to(previous, target_is_directory=True)
        os.replace(fallback, current)
        raise
    print(f"Сертификат SW {name} обновлён")


def update(name):
    require_root()
    manifest = read_manifest(name)
    if not (REPO / ".git").is_dir():
        raise ValueError("Обновление требует постоянный клон Git в /opt/vless-sw")
    if run("git", "-C", str(REPO), "status", "--porcelain", capture=True):
        raise ValueError("В клоне есть локальные изменения; обновление отменено")
    run("git", "-C", str(REPO), "pull", "--ff-only")
    arch = go_arch()
    if not arch:
        raise ValueError("Неподдерживаемая архитектура сервера")
    with tempfile.TemporaryDirectory(prefix="sw-update-") as temporary:
        stage = pathlib.Path(temporary)
        build("./cmd/sw-server", stage / "sw-server", "linux", arch)
        validate_server_binary(stage / "sw-server", instance_dir(name) / "server.yaml", manifest["sw_uuid"])
        target = BIN_BASE / name
        replacements = {
            "sw-server": stage / "sw-server",
            "remnawave-sw-sync.py": REPO / "scripts/remnawave-sw-sync.py",
        }
        was_active = run("systemctl", "is-active", "--quiet", service(name), check=False) == 0
        try:
            for filename, source in replacements.items():
                shutil.copy2(target / filename, target / f"{filename}.previous")
                shutil.copy2(source, target / f"{filename}.next")
            for filename in replacements:
                os.replace(target / f"{filename}.next", target / filename)
            if was_active:
                run("systemctl", "restart", service(name))
                if run("systemctl", "is-active", "--quiet", service(name), check=False):
                    raise RuntimeError("Служба не запустилась после обновления")
        except Exception:
            for filename in replacements:
                backup = target / f"{filename}.previous"
                if backup.exists():
                    os.replace(backup, target / filename)
            if was_active:
                run("systemctl", "restart", service(name), check=False)
            raise
        finally:
            for filename in replacements:
                (target / f"{filename}.previous").unlink(missing_ok=True)
                (target / f"{filename}.next").unlink(missing_ok=True)
        (target / "sw-client-android-arm64").unlink(missing_ok=True)
    print(f"Обновлено: {name}; ссылка подписки Remnawave остаётся прежней")


def show(name):
    manifest = read_manifest(name)
    print(f"SW {name}: {manifest['public_address']}:{manifest['port']}, SNI {manifest['sni']}")
    run("systemctl", "--no-pager", "--full", "status", service(name), check=False)
    run("systemctl", "--no-pager", "--full", "status", f"vless-sw-{name}-sync.timer", check=False)


def uninstall(name):
    require_root()
    manifest = read_manifest(name)
    directory = instance_dir(name)
    executable_dir = BIN_BASE / name
    if directory.is_symlink() or executable_dir.is_symlink():
        raise ValueError("Каталог установки является ссылкой; удаление отменено")
    if directory.resolve().parent != BASE.resolve() or executable_dir.resolve().parent != BIN_BASE.resolve():
        raise ValueError("Путь выходит за пределы управляемых каталогов")
    print(f"Будут удалены служба SW {name} и её файлы.")
    print(f"Пользователь {manifest['username']} и Caddy не затрагиваются.")
    if manifest.get("host_uuid"):
        print("Host подписки можно удалить через API панели при удалении SW.")
    if ask("Для удаления введите имя установки") != name:
        print("Отменено")
        return
    if manifest.get("host_uuid") and manifest.get("panel_url"):
        token = getpass.getpass("API-токен Remnawave для удаления Host (Enter — оставить Host): ").strip()
        if token:
            panel_api(manifest["panel_url"], token, "DELETE", f"/api/hosts/{manifest['host_uuid']}")
            print("Host удалён из Remnawave")
        else:
            print("Host остаётся в Remnawave; удалите его вручную")
    for timer in (f"vless-sw-{name}-sync.timer", f"vless-sw-{name}-cert.timer"):
        run("systemctl", "disable", "--now", timer)
    run("systemctl", "stop", service(name), check=False)
    for unit in (service(name), f"vless-sw-{name}-sync.service",
                 f"vless-sw-{name}-sync.timer", f"vless-sw-{name}-cert.service",
                 f"vless-sw-{name}-cert.timer"):
        (UNITS / unit).unlink(missing_ok=True)
    run("systemctl", "daemon-reload")
    shutil.rmtree(directory)
    shutil.rmtree(executable_dir)
    print(f"Удалён инстанс {name}.")


def menu():
    require_root()
    while True:
        names = sorted(p.name for p in BASE.iterdir() if (p / "install.json").is_file()) if BASE.exists() else []
        print("\nSW + Remnawave | установки: " + (", ".join(names) or "нет"))
        print("1. Установить отдельный SW\n2. Статус\n3. Журнал\n4. Перезапуск\n5. Обновить из Git\n6. Добавить SW-хост в подписку\n7. Удалить инстанс SW\n0. Выход")
        choice = ask("Выбор")
        if choice == "0":
            return
        try:
            if choice == "1":
                install()
                continue
            name = ask("Имя установки", names[0] if len(names) == 1 else None)
            if choice == "2": show(name)
            elif choice == "3": run("journalctl", "-u", service(name), "-n", "80", "--no-pager")
            elif choice == "4":
                read_manifest(name)
                run("systemctl", "restart", service(name))
            elif choice == "5": update(name)
            elif choice == "6": publish(name)
            elif choice == "7": uninstall(name)
            else: print("Неизвестный пункт")
        except (ValueError, OSError, subprocess.CalledProcessError, RuntimeError) as error:
            print(f"Ошибка: {error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="Управление SW рядом с Remnawave")
    parser.add_argument("command", nargs="?", choices=["install", "status", "logs", "restart", "update", "publish", "uninstall", "cert-sync"])
    parser.add_argument("name", nargs="?")
    args = parser.parse_args()
    if not args.command:
        menu()
        return
    if args.command == "install":
        install(args.name)
        return
    if not args.name:
        parser.error("укажите имя установки")
    if args.command == "status": show(args.name)
    elif args.command == "logs": run("journalctl", "-u", service(args.name), "-n", "80", "--no-pager")
    elif args.command == "restart":
        require_root()
        read_manifest(args.name)
        run("systemctl", "restart", service(args.name))
    elif args.command == "update": update(args.name)
    elif args.command == "publish": publish(args.name)
    elif args.command == "uninstall": uninstall(args.name)
    elif args.command == "cert-sync": cert_sync(args.name)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        sys.exit(1)

