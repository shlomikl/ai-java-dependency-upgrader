from __future__ import annotations

import datetime
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from config import (
    AgentError,
    COPILOT_GITHUB_TOKEN,
    COPILOT_STREAM_HEARTBEAT_SECONDS,
    GITHUB_TOKEN,
    JAVA_HOME_OVERRIDE,
)

def _ts() -> str:
    """Return a compact UTC timestamp for log lines."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S")


def _safe_str(text: str) -> str:
    """Encode string safely, replacing unmappable Unicode with ASCII equivalents."""
    if not text:
        return ""
    # For Windows, try to encode to UTF-8 first, fall back to ASCII + replace
    try:
        # Attempt encoding to UTF-8 and back to ensure it's safe
        return text.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
    except Exception:
        return text.encode("ascii", errors="replace").decode("ascii", errors="replace")


def log(msg: str) -> None:
    """Print a timestamped progress line that is easy to grep in CI logs."""
    safe_msg = redact_sensitive(_safe_str(msg))
    try:
        print(f"[{_ts()}] {safe_msg}", flush=True)
    except Exception as e:
        # Last-resort fallback if print itself fails
        import sys as sys_module
        sys_module.stderr.write(f"[LOG] {safe_msg}\n")
        sys_module.stderr.flush()


def log_section(title: str) -> None:
    """Print a visually distinct section header."""
    bar = "=" * 60
    safe_title = redact_sensitive(_safe_str(title))
    print(f"\n{bar}", flush=True)
    print(f"[{_ts()}]  {safe_title}", flush=True)
    print(f"{bar}", flush=True)


def log_step(step: str, detail: str = "") -> None:
    """Print a step inside a section, optionally with extra detail."""
    suffix = f"  ({detail})" if detail else ""
    safe_step = redact_sensitive(_safe_str(step))
    safe_suffix = redact_sensitive(_safe_str(suffix))
    print(f"[{_ts()}]  >> {safe_step}{safe_suffix}", flush=True)

def redact_sensitive(text: str | None) -> str:
    if text is None:
        return ""
    redacted = text
    # SECURITY_NOTE: GitHub Actions variables are not masked in logs. Prefer
    # supplying the Copilot token as a secret; this replacement is only a
    # best-effort defense-in-depth for agent-emitted log output.
    for secret, replacement in (
        (GITHUB_TOKEN, "***"),
        (COPILOT_GITHUB_TOKEN, "***REDACTED***"),
        (os.getenv("ARTIFACTORY_PASSWORD", "").strip(), "***"),
    ):
        if secret:
            redacted = redacted.replace(secret, replacement)
    return redacted

def _resolve_args(args: list[str]) -> list[str]:
    """On Windows, .cmd/.bat scripts must be launched through cmd.exe /c.

    Python's subprocess bypasses the shell by default, so CreateProcess cannot
    directly execute batch files.  We resolve the executable with shutil.which
    and, when the resolved path is a .cmd/.bat file, prepend ['cmd.exe', '/c']
    so the arguments are still passed as a list (no shell-injection risk).
    """
    if sys.platform != "win32":
        return args
    exe = args[0]
    # Handle the case where exe is already a full path to a .cmd/.bat file.
    if not exe.lower().endswith((".cmd", ".bat")):
        resolved = shutil.which(exe)
        if resolved and resolved.lower().endswith((".cmd", ".bat")):
            exe = resolved
    if exe.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c", exe] + args[1:]
    return args


def _maven_env() -> dict[str, str] | None:
    """Return an environment dict pinning JAVA_HOME for Maven, or None to inherit.

    SECURITY_NOTE: Builds on a copy of os.environ; only JAVA_HOME and the
    leading PATH entry are overridden. No secrets are added or logged.
    """
    if not JAVA_HOME_OVERRIDE:
        return None
    env = dict(os.environ)
    env["JAVA_HOME"] = JAVA_HOME_OVERRIDE
    bin_dir = str(Path(JAVA_HOME_OVERRIDE) / "bin")
    existing_path = env.get("PATH", "")
    env["PATH"] = bin_dir + os.pathsep + existing_path if existing_path else bin_dir
    return env

def _popen_text_kwargs(
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    popen_kwargs: dict[str, Any] = {
        "cwd": str(cwd) if cwd else None,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if env is not None:
        # SECURITY_NOTE: Callers pass a copied env for JAVA_HOME/PATH pinning only.
        # Secrets stay in the inherited environment and are never echoed to logs.
        popen_kwargs["env"] = env
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True
    return popen_kwargs


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate the full subprocess tree rooted at *proc*."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_command(
    args: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    capture_output: bool = True,
    timeout: int | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    print(f"[{_ts()}] [cmd] Executing subprocess (args={len(args)})", flush=True)
    resolved_args = _resolve_args(args)
    popen_kwargs = _popen_text_kwargs(cwd=cwd, env=env)
    if capture_output:
        popen_kwargs["stdout"] = subprocess.PIPE
        popen_kwargs["stderr"] = subprocess.PIPE
    proc = subprocess.Popen(resolved_args, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as e:
        # SECURITY_NOTE: Enforce a hard wall-clock bound by killing the entire
        # subprocess tree on timeout (cmd.exe -> mvn.cmd -> java on Windows).
        _kill_process_tree(proc)
        try:
            _, _ = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                _, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        raise subprocess.CalledProcessError(
            1,
            args,
            output="",
            stderr=f"Command timed out after {timeout} seconds",
        ) from e
    completed = subprocess.CompletedProcess(resolved_args, proc.returncode, stdout, stderr)

    if check and completed.returncode != 0:
        stdout = redact_sensitive(completed.stdout)
        stderr = redact_sensitive(completed.stderr)
        raise subprocess.CalledProcessError(
            completed.returncode,
            completed.args,
            output=stdout,
            stderr=stderr,
        )
    completed.stdout = redact_sensitive(completed.stdout)
    completed.stderr = redact_sensitive(completed.stderr)
    return completed


def run_command_streamed(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: int | None = None,
    env: dict[str, str] | None = None,
    prefix: str = "[copilot]",
) -> subprocess.CompletedProcess[str]:
    print(f"[{_ts()}] [cmd] Executing subprocess (args={len(args)})", flush=True)
    resolved_args = _resolve_args(args)
    popen_kwargs = _popen_text_kwargs(cwd=cwd, env=env)
    popen_kwargs["stdout"] = subprocess.PIPE
    popen_kwargs["stderr"] = subprocess.STDOUT
    popen_kwargs["bufsize"] = 1
    proc = subprocess.Popen(resolved_args, **popen_kwargs)

    assert proc.stdout is not None
    output_queue: queue.Queue[str | None] = queue.Queue()
    captured: list[str] = []

    def _read_stdout() -> None:
        try:
            for line in proc.stdout:
                output_queue.put(line)
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            output_queue.put(None)

    reader = threading.Thread(target=_read_stdout, name="copilot-stream-reader", daemon=True)
    reader.start()

    start_time = time.monotonic()
    next_heartbeat = start_time + COPILOT_STREAM_HEARTBEAT_SECONDS
    while True:
        now = time.monotonic()
        elapsed = now - start_time
        if timeout is not None and elapsed >= timeout:
            _kill_process_tree(proc)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
            reader.join(timeout=5)
            raise subprocess.CalledProcessError(
                1,
                args,
                output="",
                stderr=f"Command timed out after {timeout} seconds",
            )

        remaining_until_heartbeat = max(0.0, next_heartbeat - now)
        wait_timeout = min(1.0, remaining_until_heartbeat)
        if timeout is not None:
            wait_timeout = min(wait_timeout, max(0.0, timeout - elapsed))
        wait_timeout = max(wait_timeout, 0.05)

        try:
            line = output_queue.get(timeout=wait_timeout)
        except queue.Empty:
            now = time.monotonic()
            if now >= next_heartbeat:
                log(f"  {prefix} heartbeat ({int(now - start_time)}s elapsed)")
                next_heartbeat = now + COPILOT_STREAM_HEARTBEAT_SECONDS
            if proc.poll() is not None and not reader.is_alive():
                break
            continue

        if line is None:
            if proc.poll() is not None:
                break
            continue

        captured.append(line)
        log(f"  {prefix} {line.rstrip()}")

    returncode = proc.wait()
    reader.join(timeout=5)
    completed = subprocess.CompletedProcess(resolved_args, returncode, "".join(captured), "")
    completed.stdout = redact_sensitive(completed.stdout)
    completed.stderr = redact_sensitive(completed.stderr)
    return completed


def run_command_with_retry(
    args: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    capture_output: bool = True,
    max_retries: int = 3,
    timeout: int | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run *args* with exponential-backoff retry on non-zero exit.

    Backoff schedule: 2 s, 4 s, 8 s (2^attempt).  On exhausting all
    attempts the last result is returned (or raised when *check=True*).
    """
    last_result: subprocess.CompletedProcess[str] | None = None
    for attempt in range(1, max_retries + 1):
        last_result = run_command(
            args,
            cwd=cwd,
            check=False,
            capture_output=capture_output,
            timeout=timeout,
            env=env,
        )
        if last_result.returncode == 0:
            return last_result
        if attempt < max_retries:
            backoff = 2 ** attempt
            log(
                f"  [retry] Attempt {attempt}/{max_retries} failed"
                f" (rc={last_result.returncode}), retrying in {backoff}s ..."
            )
            time.sleep(backoff)

    assert last_result is not None
    if check and last_result.returncode != 0:
        raise subprocess.CalledProcessError(
            last_result.returncode,
            args,
            output=last_result.stdout,
            stderr=last_result.stderr,
        )
    return last_result

def summarize_error(text: str, limit: int = 1200) -> str:
    cleaned = redact_sensitive(text).strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit]}\n...<truncated>..."
