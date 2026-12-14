#!/usr/bin/env python3
"""Inject build-time config into the agent's Config.kt.

    # provision first (mints the twin key the server will accept):
    python c2/server.py --provision DEV-001

    # then bake it in:
    python pack.py --device DEV-001 --server https://1.2.3.4:8443 --ca c2/cert.pem
    python pack.py --lab                    # localhost + emulator allowed

Idempotent: re-running overwrites the previous values in place.
"""
from __future__ import annotations

import argparse
import os
import re
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(
    BASE, "app", "src", "main", "java", "com", "system", "update", "Config.kt"
)


def field(text: str, name: str, value: str) -> str:
    """Replace const val <name> = "..." in place."""
    pattern = re.compile(rf'(const val {name} = ")([^"]*)(")')
    if not pattern.search(text):
        sys.exit(f"[pack] field not found: {name}")
    return pattern.sub(lambda m: m.group(1) + value + m.group(3), text, count=1)


def field_bool(text: str, name: str, value: bool) -> str:
    pattern = re.compile(rf"(const val {name} = )(true|false)")
    if not pattern.search(text):
        sys.exit(f"[pack] field not found: {name}")
    return pattern.sub(lambda m: m.group(1) + ("true" if value else "false"), text, count=1)


def main() -> None:
    ap = argparse.ArgumentParser(description="bake agent config")
    ap.add_argument("--device", default="DEV-DEFAULT")
    ap.add_argument("--server", default="http://127.0.0.1:8443")
    ap.add_argument("--key", help="64-hex device key (default: c2/device_keys/<id>.key)")
    ap.add_argument("--ca", help="path to cert.pem for TLS pinning")
    ap.add_argument("--lab", action="store_true", help="allow emulator/root for lab runs")
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="path to Config.kt")
    args = ap.parse_args()

    if not os.path.isfile(args.config):
        sys.exit(f"[pack] no Config.kt at {args.config}")

    key = args.key
    if not key:
        guess = os.path.join(BASE, "c2", "device_keys", f"{args.device}.key")
        if args.device == "DEV-DEFAULT":
            key = "0" * 64
        elif os.path.isfile(guess):
            with open(guess) as fh:
                key = fh.read().strip()
        else:
            sys.exit(
                f"[pack] no key for {args.device} — run: "
                f"python c2/server.py --provision {args.device}"
            )
    if len(key) != 64 or any(c not in "0123456789abcdefABCDEF" for c in key):
        sys.exit("[pack] --key must be 64 hex chars")
    key = key.lower()

    ca_pem = ""
    if args.ca:
        if not os.path.isfile(args.ca):
            sys.exit(f"[pack] no cert at {args.ca}")
        with open(args.ca) as fh:
            ca_pem = fh.read().strip()
    ca_literal = ca_pem.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    with open(args.config) as fh:
        text = fh.read()

    text = field(text, "SERVER", args.server)
    text = field(text, "DEVICE_ID", args.device)
    text = field(text, "DEVICE_KEY_HEX", key)
    text = field(text, "CA_CERT_PEM", ca_literal)
    text = field_bool(text, "ALLOW_EMULATOR", args.lab)

    with open(args.config, "w") as fh:
        fh.write(text)

    print(f"[pack] device={args.device} server={args.server} lab={args.lab}")
    print(f"[pack] key={'baked (' + key[:8] + '…)' if key != '0' * 64 else 'lab-default'}")
    print(f"[pack] ca={'pinned' if ca_pem else 'system-roots'}")
    print(f"[pack] wrote {args.config}")


if __name__ == "__main__":
    main()
