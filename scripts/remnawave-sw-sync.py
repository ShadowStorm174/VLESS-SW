#!/usr/bin/env python3
"""Mirror one Remnawave user's status into an isolated SW server config.

Run from a systemd timer on the Remnawave host. A restart closes existing SW
sessions when access is revoked, including sessions saved in a client app.
"""

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import uuid

try:
    import yaml
except ImportError:
    yaml = None


def load_config(path):
    data = path.read_text()
    if yaml is None:
        return json.loads(data)
    return yaml.safe_load(data)


def dump_config(data, handle, json_style=False):
    if yaml is None or json_style:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    else:
        yaml.safe_dump(data, handle, sort_keys=False)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True, type=pathlib.Path)
    parser.add_argument("--config", required=True, type=pathlib.Path)
    parser.add_argument("--service", required=True)
    parser.add_argument("--database-container", default="remnawave-db")
    args = parser.parse_args()

    state = json.loads(args.state.read_text())
    user_id = int(state["user"])
    sw_uuid = str(uuid.UUID(state["sw"]))
    sql = f"SELECT status FROM users WHERE id = '{user_id}'"
    try:
        result = subprocess.run(
            ["docker", "exec", args.database_container, "psql", "-U", "postgres",
             "-d", "postgres", "-Atc", sql],
            check=True, capture_output=True, text=True,
        )
        status = result.stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        status = ""
    if status not in {"ACTIVE", "DISABLED", "EXPIRED", "LIMITED"}:
        print("Remnawave status unavailable; revoking SW access", file=sys.stderr)
        status = "DISABLED"

    json_style = args.config.read_text().lstrip().startswith("{")
    current = load_config(args.config)
    wanted = [{"uuid": sw_uuid}] if status == "ACTIVE" else []
    same = current.get("users") == wanted
    if same:
        active = subprocess.run(
            ["systemctl", "is-active", "--quiet", args.service],
            check=False,
        ).returncode == 0
        if active == bool(wanted):
            return
    if not wanted:
        subprocess.run(["systemctl", "stop", args.service], check=True)
    if same:
        if wanted:
            subprocess.run(["systemctl", "start", args.service], check=True)
        return
    current["users"] = wanted
    stat = args.config.stat()
    with tempfile.NamedTemporaryFile(
        mode="w", dir=args.config.parent, prefix=".server-", suffix=".yaml",
        delete=False,
    ) as handle:
        temp_path = pathlib.Path(handle.name)
        dump_config(current, handle, json_style)
    try:
        os.chown(temp_path, stat.st_uid, stat.st_gid)
        os.chmod(temp_path, stat.st_mode & 0o777)
        os.replace(temp_path, args.config)
    finally:
        temp_path.unlink(missing_ok=True)
    if wanted:
        subprocess.run(["systemctl", "restart", args.service], check=True)
    print(f"SW access {'enabled' if wanted else 'revoked'}; server {'started' if wanted else 'stopped'}")


if __name__ == "__main__":
    main()
