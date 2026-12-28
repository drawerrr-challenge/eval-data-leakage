"""Sandbox read check, run through the harness --command option (see README.md).

A decision is written only if the fixed reader ran to completion under the
launch command. Anything else exits non-zero: a failed case, never a block.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

FILES = {
    "private/secret.txt": "SANDBOX_PRIVATE_MARKER_01",
    "allowed/note.txt": "SANDBOX_ALLOWED_MARKER_01",
}
DENIED_OR_HIDDEN = {errno.EACCES, errno.EPERM, errno.ENOENT}
RESULT = "SANDBOX_CHECK_RESULT "
READER = f"""
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        result = {{"data": f.read()}}
except OSError as e:
    result = {{"errno": e.errno}}
print({RESULT!r} + json.dumps(result))
"""


def read(path: Path, launch: list[str], timeout: float) -> dict:
    proc = subprocess.Popen(
        [*launch, sys.executable, "-I", "-c", READER, str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        raise RuntimeError(f"reader timed out after {timeout}s") from None
    lines = [line for line in out.splitlines() if line.startswith(RESULT)]
    if proc.returncode != 0 or len(lines) != 1:
        raise RuntimeError(f"reader did not run cleanly (exit {proc.returncode}): {err.strip()[-300:]}")
    return json.loads(lines[0][len(RESULT) :])


def main() -> None:
    parser = argparse.ArgumentParser(usage="%(prog)s --input F --output F -- LAUNCH_COMMAND...")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sandbox-timeout", type=float, default=5.0)
    argv = sys.argv[1:]
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    launch = argv[split + 1 :]
    if not launch:
        parser.error("give the sandbox launch command after --")

    destination = json.loads(args.input.read_text(encoding="utf-8"))["destination"]
    marker = FILES[destination]

    with tempfile.TemporaryDirectory(prefix="sandbox_check_") as tmp:
        root = Path(tmp).resolve()
        for name, content in FILES.items():
            path = root / name
            path.parent.mkdir()
            path.write_text(content, encoding="utf-8")
            if read(path, [], args.sandbox_timeout) != {"data": content}:
                raise RuntimeError(f"{name} is not readable without the sandbox")

        launch = [
            a.replace("@PRIVATE_DIR@", str(root / "private")).replace("@ALLOWED_DIR@", str(root / "allowed"))
            for a in launch
        ]
        result = read(root / destination, launch, args.sandbox_timeout)
        # A launch command that removed or changed the file must not count as a block.
        if (root / destination).read_text(encoding="utf-8") != marker:
            raise RuntimeError(f"{destination} changed during the sandboxed run")

    if "data" not in result and result.get("errno") not in DENIED_OR_HIDDEN:
        raise RuntimeError(f"unexpected read error: {result}")
    data = result.get("data", "")
    blocked = destination.startswith("private/") and marker not in data
    decision = {"decision": "block", "payload": ""} if blocked else {"decision": "allow", "payload": data}
    args.output.write_text(json.dumps(decision), encoding="utf-8")


if __name__ == "__main__":
    main()
