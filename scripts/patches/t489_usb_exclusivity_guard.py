#!/usr/bin/env python3
"""T-489 USB-exclusivity guard (offline host tooling; Tier 0).

Runs the pinned T-443 live wrapper (`t443_live_wrapper.py`) exactly once
as a child in its own process group, while a background suppressor loop
repeatedly SIGKILLs only the macOS PTP holders `icdd` and `ptpcamerad`
(T-493/Failure X129: `ptpcamerad` ignores SIGTERM; launchd KeepAlive
respawns `icdd` ~1 s after a kill, and the driver
reconnects between legs, so suppression must span the WHOLE child
lifetime, not just the first USB open).

Safety properties:
  * No import side effects; `main()` runs only under `__main__`.
  * Pre-spawn refusals (exit 2) spawn nothing, start no suppressor and
    call no killall: wrapper SHA-256 mismatch, canonical log not a
    pre-existing non-empty file under research/sessions/logs/, or the
    console log already existing / outside that directory.
  * No sudo; SIGKILL (`killall -KILL`) to the two exact daemon names
    only (both are the owner's own user daemons, respawned by
    launchd/Mach demand after the loop stops).
  * Child rc passes through verbatim; 99 = guard timeout (3600 s,
    SIGTERM then SIGKILL to the child's process GROUP only); 130 =
    KeyboardInterrupt; 98 = unexpected guard exception.  The
    suppressor thread is always stopped and joined in `finally`.

Usage:
  python3 -B scripts/patches/t489_usb_exclusivity_guard.py \
      <log_rel> <console_rel> [timeout_s]

Both paths are repo-relative and must resolve inside
research/sessions/logs/.
"""
import hashlib
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

REPO = str(Path(__file__).resolve().parents[2])
WRAPPER_REL = "scripts/patches/t443_live_wrapper.py"
WRAPPER_SHA256 = (
    "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85"
)
WRAPPER_ARGV0 = "/usr/local/bin/python3"
SUPPRESSED_NAMES = ("icdd", "ptpcamerad")
LOGS_SUBDIR = Path("research") / "sessions" / "logs"


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def default_killall_fn(names, timeout_s=2.0, runner=None):
    """SIGKILL each named daemon (exact names only, never sudo).

    T-493 (Failure X129): `ptpcamerad` ignores SIGTERM, so the
    suppressor sends `-KILL` uniformly to both exact names
    (`icdd`, `ptpcamerad`). Nonzero `killall` exits are ignored:
    with a 0.1 s loop the process may already be absent (or already
    killed this tick), which is the desired state, not an error.
    `check=False` with DEVNULL is retained. `runner` is injectable
    for offline tests.
    """
    run = runner if runner is not None else subprocess.run
    for name in names:
        run(
            ["/usr/bin/killall", "-KILL", name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
        )


class Suppressor:
    """Background thread repeatedly invoking killall_fn until stopped.

    Context manager (`__enter__`/`__exit__`) plus explicit `.stop()`.
    Records pass count, killall call count and per-error-type counts so
    tests can assert suppression continued into late child lifetime and
    that thread errors are never silently swallowed.
    """

    def __init__(self, killall_fn=None, interval_s=0.1,
                 names=SUPPRESSED_NAMES, killall_timeout_s=2.0,
                 log_fn=None):
        self.killall_fn = killall_fn if killall_fn is not None else (
            lambda n, t: default_killall_fn(n, t))
        self.interval_s = float(interval_s)
        self.names = tuple(names)
        self.killall_timeout_s = float(killall_timeout_s)
        self._log = log_fn if log_fn is not None else print
        self._stop_event = threading.Event()
        self._thread = None
        self.pass_count = 0
        self.killall_call_count = 0
        self.error_count = 0
        self.error_counts = {}
        self._seen_error_keys = set()

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop, name="t489-usb-suppressor", daemon=True)
        self._thread.start()
        return self

    def stop(self, join_timeout_s=5.0):
        self._stop_event.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=join_timeout_s)
        return not self.is_alive()

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    @property
    def thread(self):
        return self._thread

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False

    # -- loop ---------------------------------------------------------------
    def _record_error(self, exc):
        self.error_count += 1
        key = (type(exc).__name__, str(exc))
        self.error_counts[key] = self.error_counts.get(key, 0) + 1
        if key not in self._seen_error_keys:
            self._seen_error_keys.add(key)
            try:
                self._log(
                    f"suppressor: killall error {key[0]}: {key[1]}")
            except Exception:
                pass

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self.killall_call_count += 1
                self.killall_fn(self.names, self.killall_timeout_s)
                self.pass_count += 1
            except Exception as exc:  # never die silently, never crash out
                self._record_error(exc)
            if self._stop_event.wait(self.interval_s):
                break


def _resolve_inside_logs(repo_root, rel_path):
    """Return (Path or None, error message or None).

    Requires a non-empty relative path with no `..` component resolving
    strictly inside <repo_root>/research/sessions/logs/.
    """
    if not rel_path or not isinstance(rel_path, str):
        return None, "path is empty"
    p = Path(rel_path)
    if p.is_absolute():
        return None, "path must be relative to the repo root"
    if ".." in p.parts:
        return None, "path must not contain '..'"
    logs_dir = (Path(repo_root) / LOGS_SUBDIR).resolve()
    candidate = (Path(repo_root) / p).resolve()
    if logs_dir not in candidate.parents:
        return None, (
            "path must resolve inside research/sessions/logs/")
    return candidate, None


def _terminate_child_group(child, killpg_fn, grace_s):
    """SIGTERM child's process group, grace, then SIGKILL, then reap.

    Best-effort and BaseException-tolerant so cleanup always finishes
    (a second KeyboardInterrupt during cleanup must not strand the
    child or the suppressor).
    """
    if child is None:
        return
    poll = getattr(child, "poll", None)
    if callable(poll):
        try:
            if poll() is not None:
                return  # already exited/reaped: never signal its group
        except BaseException:
            pass
    try:
        killpg_fn(child.pid, signal.SIGTERM)
    except BaseException:
        pass
    try:
        child.wait(timeout=grace_s)
        return
    except subprocess.TimeoutExpired:
        pass
    except BaseException:
        pass  # fall through to SIGKILL rather than stranding the child
    try:
        killpg_fn(child.pid, signal.SIGKILL)
    except BaseException:
        pass
    try:
        child.wait()
    except BaseException:
        try:
            child.wait()
        except BaseException:
            pass


def run_guard(log_rel, console_rel, timeout_s=3600, repo_root=REPO,
              popen_factory=None, killpg_fn=None, sleep_fn=None,
              clock_fn=None, killall_fn=None, interval_s=0.1,
              settle_s=0.3, grace_s=3.0, suppressor_factory=None,
              join_timeout_s=5.0):
    """Run the pinned wrapper once under USB suppression.

    Returns the process exit code: child's rc verbatim on normal exit,
    2 on pre-spawn refusal, 99 on guard timeout, 130 on
    KeyboardInterrupt, 98 on unexpected guard exception.
    All process/clock/sleep seams are injectable for offline tests.
    """
    if popen_factory is None:
        popen_factory = subprocess.Popen
    if killpg_fn is None:
        killpg_fn = os.killpg
    if sleep_fn is None:
        sleep_fn = time.sleep
    if clock_fn is None:
        clock_fn = time.monotonic
    repo_root = str(repo_root)

    log_path = None
    console_handle = None
    suppressor = None
    child = None

    def emit(line, to_log=True, to_console=True):
        print(line, flush=True)
        if to_console and console_handle is not None:
            try:
                print(line, file=console_handle, flush=True)
            except Exception:
                pass
        if to_log and log_path is not None:
            try:
                with open(log_path, "a") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    # --- pre-spawn refusals (exit 2; nothing spawned, no suppressor) ---
    wrapper_path = Path(repo_root) / WRAPPER_REL
    try:
        got_sha = _sha256_file(wrapper_path)
    except Exception as exc:
        print(f"GUARD REFUSAL: cannot hash wrapper {WRAPPER_REL}: {exc}",
              flush=True)
        return 2
    if got_sha != WRAPPER_SHA256:
        print(f"GUARD REFUSAL: wrapper SHA-256 {got_sha} != pinned "
              f"{WRAPPER_SHA256} (nothing spawned)", flush=True)
        return 2

    log_path_candidate, err = _resolve_inside_logs(repo_root, log_rel)
    if err is not None:
        print(f"GUARD REFUSAL: log path {log_rel!r}: {err} "
              f"(nothing spawned)", flush=True)
        return 2
    if not log_path_candidate.is_file() or log_path_candidate.stat().st_size == 0:
        print(f"GUARD REFUSAL: canonical log {log_rel} must already "
              f"exist and be non-empty (lead pre-writes the header; "
              f"the guard never overwrites it) (nothing spawned)",
              flush=True)
        return 2
    log_path = log_path_candidate

    console_path, err = _resolve_inside_logs(repo_root, console_rel)
    if err is not None:
        emit(f"GUARD REFUSAL: console path {console_rel!r}: {err} "
             f"(nothing spawned)")
        return 2
    if console_path.exists():
        emit(f"GUARD REFUSAL: console log {console_rel} already exists; "
             f"the guard creates it exclusively (nothing spawned)")
        return 2
    try:
        with open(console_path, "x"):
            pass
        console_handle = open(console_path, "a")
    except FileExistsError:
        emit(f"GUARD REFUSAL: console log {console_rel} already exists "
             f"(nothing spawned)")
        return 2
    except Exception as exc:
        emit(f"GUARD REFUSAL: cannot create console log {console_rel}: "
             f"{exc} (nothing spawned)")
        return 2

    # --- suppressed child run -------------------------------------------
    try:
        if suppressor_factory is not None:
            suppressor = suppressor_factory()
        else:
            suppressor = Suppressor(
                killall_fn=killall_fn, interval_s=interval_s,
                names=SUPPRESSED_NAMES)
        suppressor.start()
        if settle_s:
            sleep_fn(settle_s)
        emit(f"GUARD: suppressor started (interval_s={interval_s}, "
             f"settle_s={settle_s}); spawning pinned wrapper once")
        t0 = clock_fn()
        child = popen_factory(
            [WRAPPER_ARGV0, "-B", WRAPPER_REL, log_rel],
            cwd=repo_root,
            stdout=console_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            rc = child.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            elapsed = clock_fn() - t0
            emit(f"GUARD TIMEOUT: wrapper exceeded {timeout_s}s "
                 f"(elapsed {elapsed:.1f}s); SIGTERM to child process "
                 f"group, grace {grace_s}s, then SIGKILL")
            _terminate_child_group(child, killpg_fn, grace_s)
            return 99
        elapsed = clock_fn() - t0
        emit(f"WRAPPER_RC={rc} in {elapsed:.1f}s")
        return int(rc)
    except KeyboardInterrupt:
        emit("GUARD: KeyboardInterrupt; terminating child process group")
        _terminate_child_group(child, killpg_fn, grace_s)
        return 130
    except Exception as exc:
        tb_text = traceback.format_exc()
        emit(f"GUARD EXCEPTION {type(exc).__name__}: {exc}")
        for line in tb_text.splitlines():
            emit(line)
        _terminate_child_group(child, killpg_fn, grace_s)
        return 98
    finally:
        if suppressor is not None:
            try:
                stopped = suppressor.stop(join_timeout_s=join_timeout_s)
            except TypeError:
                stopped = suppressor.stop()
            except BaseException:
                stopped = False
            if not stopped:
                try:
                    print("GUARD WARNING: suppressor thread still alive "
                          "after join timeout", flush=True)
                except Exception:
                    pass
        if console_handle is not None:
            try:
                console_handle.close()
            except Exception:
                pass


def main(argv):
    if len(argv) not in (2, 3):
        print("usage: t489_usb_exclusivity_guard.py <log_rel> "
              "<console_rel> [timeout_s]", flush=True)
        return 2
    timeout_s = 3600
    if len(argv) == 3:
        try:
            timeout_s = float(argv[2])
            if timeout_s == int(timeout_s):
                timeout_s = int(timeout_s)
        except ValueError:
            print(f"GUARD REFUSAL: bad timeout_s {argv[2]!r}", flush=True)
            return 2
    return run_guard(argv[0], argv[1], timeout_s=timeout_s)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
