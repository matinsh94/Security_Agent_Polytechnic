#!/usr/bin/env python3
"""Smoke test a compiled PyInstaller cti-backend sidecar binary in windowed/noconsole mode."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-cti-backend-binary>", file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.exists():
        print(f"ERROR: Sidecar binary not found: {binary}", file=sys.stderr)
        return 1

    port = 18429
    health_url = f"http://127.0.0.1:{port}/health"

    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.Popen(
            [str(binary), "--host", "127.0.0.1", "--port", str(port), "--data-dir", tmp],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.time() + 25.0
            last_error = ""
            while time.time() < deadline:
                if proc.poll() is not None:
                    stdout, stderr = proc.communicate(timeout=5)
                    print(f"ERROR: Sidecar exited early with code {proc.returncode}", file=sys.stderr)
                    if stdout:
                        print(f"--- STDOUT ---\n{stdout}", file=sys.stderr)
                    if stderr:
                        print(f"--- STDERR ---\n{stderr}", file=sys.stderr)
                    return 1

                try:
                    with urllib.request.urlopen(health_url, timeout=2) as resp:
                        body = json.loads(resp.read().decode("utf-8"))
                        if resp.status == 200 and body.get("status") == "ok":
                            print(f"OK: Sidecar /health responded: {body}")
                            return 0
                        last_error = f"Unexpected status={resp.status} body={body}"
                except Exception as exc:
                    last_error = str(exc)
                time.sleep(0.5)

            print(f"ERROR: Timed out waiting for {health_url}. Last error: {last_error}", file=sys.stderr)
            return 1
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
