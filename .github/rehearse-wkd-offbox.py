#!/usr/bin/env python3
"""Run the rehearsal's inventory collector on the Actions runner, not the VM."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer


CONTROL_PORT = 41666
SSH_PORT = 41667
COLLECTOR = Path(__file__).resolve().parent.parent / "scripts/collect-key-inventory.sh"


class Coordinator(BaseHTTPRequestHandler):
    def reply(self, body, content_type="text/plain"):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/ready":
            self.reply(b"ready\n")
        else:
            self.send_error(404)

    def do_POST(self):
        state = self.server.state
        known_hosts = state / "known_hosts"
        if self.path == "/register":
            if known_hosts.exists():
                self.send_error(409, "Host key already pinned")
                return
            length = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[1-9][0-9]{0,2}", length) or int(length) > 256:
                self.send_error(400, "Invalid host key length")
                return
            key = self.rfile.read(int(length)).strip().split(maxsplit=2)
            if len(key) < 2 or key[0] != b"ssh-ed25519" or not re.fullmatch(
                rb"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", key[1]
            ):
                self.send_error(400, "Invalid Ed25519 host key")
                return
            known_hosts.write_bytes(f"[127.0.0.1]:{SSH_PORT} ".encode() + b" ".join(key[:2]) + b"\n")
            self.reply((state / "client.pub").read_bytes())
            return

        if self.path not in ("/collect/alert-up", "/collect/alert-down"):
            self.send_error(404)
            return
        if not known_hosts.exists():
            self.send_error(409, "No pinned host key")
            return
        store = state / "store"
        args = (
            f"-F /dev/null -p {SSH_PORT} -i client -o IdentitiesOnly=yes "
            "-o UserKnownHostsFile=known_hosts -o GlobalKnownHostsFile=/dev/null"
        )
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(state),
            "TMPDIR": str(state),
            "LC_ALL": "C",
            "TZ": "UTC",
            "KYRIAKON_ENV": "/dev/null",
            "INVENTORY_HOST": "wkdcollector@127.0.0.1",
            "INVENTORY_SSH_ARGS": args,
            "INVENTORY_STORE": str(store),
            "INVENTORY_ALERT_CMD": "cat >> alerts" if self.path.endswith("/alert-up") else "cat >/dev/null; exit 1",
        }
        try:
            result = subprocess.run(
                ["ksh", COLLECTOR], cwd=state, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=55,
            )
        except subprocess.TimeoutExpired:
            self.send_error(504, "Inventory collector timed out")
            return
        files = {
            entry.name: entry.read_text(encoding="utf-8") if entry.is_file() else None
            for entry in (store / "last-good.json", store / "history.jsonl", state / "alerts")
        }
        self.reply(json.dumps({
            "exit": result.returncode,
            "output": result.stdout.decode("utf-8", errors="replace"),
            "files": files,
        }).encode(), "application/json")


def stop(_signum, _frame):
    raise SystemExit


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    with tempfile.TemporaryDirectory(prefix="wkd-offbox.", dir=os.environ["RUNNER_TEMP"]) as directory:
        state = Path(directory)
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wkd-rehearsal", "-f", state / "client"],
            check=True,
        )
        # QEMU user networking exposes the runner's loopback as 10.0.2.2 in the guest.
        with HTTPServer(("127.0.0.1", CONTROL_PORT), Coordinator) as server:
            server.state = state
            server.serve_forever()


if __name__ == "__main__":
    main()
