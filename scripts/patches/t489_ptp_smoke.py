#!/usr/bin/env python3
"""T-489 pre-A0 read-only USB smoke test (offline host tooling).

Proves the macOS EACCES exclusivity failure (Failure X128) is dead
BEFORE the owner presses OK in the Firmware Update menu: with the
exact same suppressor loop running, open one read-only PTP session
(OpenSession only, retries=1 so at most one port reset / one factory
call / one session open), run the standing card check through the
driver's guard (standard GetObjectHandles / GetObjectInfo ops only),
then CloseSession + USB dispose.  Nothing else is sent.

Pin gates (wrapper, driver, transport modules, plus an AST check that
the driver is still fail-closed) run BEFORE the suppressor starts and
before any driver import or USB touch; a pin failure exits 2.

Usage:
  python3 -B scripts/patches/t489_ptp_smoke.py \
      --log research/sessions/logs/<file>.log [--timeout 120]

The log path must be repo-relative inside research/sessions/logs/
and must already exist non-empty (lead pre-creates the header).
"""
import ast
import contextlib
import hashlib
import math
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from t489_usb_exclusivity_guard import Suppressor  # noqa: E402

REPO = str(Path(__file__).resolve().parents[2])

PINNED_SHA256 = {
    "scripts/patches/t443_live_wrapper.py":
        "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85",
    "scripts/patches/t443_session_driver.py":
        "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    "tools/h12/sidc-payload.py":
        "5cc2c9b599256aa93c65bc50e3587faffae1132a6a37db01336ac8a4da8e2dc3",
    "tools/h12/sidc-write.py":
        "136fb9a98b2e10e7b46180f30d4cc833420340c62de2f62625fbdd7d5a6d2e0c",
}
DRIVER_REL = "scripts/patches/t443_session_driver.py"
DRIVER_GO_REQUIRED = "OWNER-GO-T443-DRYRUN"
LOGS_SUBDIR = Path("research") / "sessions" / "logs"
SMOKE_PASS_LINE = (
    "SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean"
)
DEFAULT_TIMEOUT_S = 120
DEFAULT_SETTLE_S = 0.3
DAEMON_NAMES = ("icdd", "ptpcamerad")
PGREP_PATH = "/usr/bin/pgrep"  # verified with `command -v pgrep` (T-493)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_inside_logs(repo_root, rel_path):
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
        return None, "path must resolve inside research/sessions/logs/"
    return candidate, None


def check_driver_ast(repo_root):
    """Return a failure string or None.

    Reads the driver TEXT and AST-parses it (no import): the
    SESSION_APPROVED assignment must be constant False and
    GO_REQUIRED must equal the pinned literal.
    """
    driver_path = Path(repo_root) / DRIVER_REL
    try:
        text = driver_path.read_text()
    except Exception as exc:
        return f"cannot read driver {DRIVER_REL}: {exc}"
    try:
        tree = ast.parse(text, filename=DRIVER_REL)
    except SyntaxError as exc:
        return f"driver AST parse failed: {exc}"
    found = {"SESSION_APPROVED": [], "GO_REQUIRED": []}

    def _record(name, value):
        # SESSION_APPROVED accepts ONLY the constant False by identity
        # (`SESSION_APPROVED = 0` must fail: 0 == False but 0 is not False);
        # anything else records a non-matching marker so the failure
        # message format is preserved.
        if name == "SESSION_APPROVED":
            found[name].append(value if value is False else "<non-False>")
        else:
            found[name].append(value)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in found:
                    if isinstance(node.value, ast.Constant):
                        _record(target.id, node.value.value)
                    else:
                        _record(target.id, "<non-constant>")
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) \
                    and node.target.id in found:
                _record(node.target.id, "<annassign>")
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name) \
                    and node.target.id in found:
                _record(node.target.id, "<augassign>")
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in found:
                    _record(target.id, "<delete>")
    if found["SESSION_APPROVED"] != [False]:
        return (f"SESSION_APPROVED assignments are "
                f"{found['SESSION_APPROVED']!r}, expected exactly [False]")
    if found["GO_REQUIRED"] != [DRIVER_GO_REQUIRED]:
        return (f"GO_REQUIRED assignments are {found['GO_REQUIRED']!r}, "
                f"expected exactly [{DRIVER_GO_REQUIRED!r}]")
    return None


def check_pins(repo_root=REPO, hash_map=None):
    """Return a list of pin failure strings (empty = all pass).

    `hash_map` optionally overrides expected SHA-256 values by repo-
    relative path (injectable for offline tests).
    """
    expected = dict(PINNED_SHA256)
    if hash_map:
        expected.update(hash_map)
    failures = []
    for rel, want in sorted(expected.items()):
        path = Path(repo_root) / rel
        try:
            got = _sha256_file(path)
        except Exception as exc:
            failures.append(f"cannot hash {rel}: {exc}")
            continue
        if got != want:
            failures.append(f"{rel} SHA-256 {got} != pinned {want}")
    ast_failure = check_driver_ast(repo_root)
    if ast_failure is not None:
        failures.append(f"driver AST: {ast_failure}")
    return failures


def _valid_timeout(timeout_s):
    """True iff timeout_s is None (internal no-timer test seam) or a
    finite positive int/float (bool rejected)."""
    if timeout_s is None:
        return True
    if isinstance(timeout_s, bool) \
            or not isinstance(timeout_s, (int, float)):
        return False
    return math.isfinite(timeout_s) and timeout_s > 0


@contextlib.contextmanager
def _time_limit(timeout_s):
    """Raise TimeoutError if the body runs past timeout_s seconds.

    Yields a mutable state dict; the SIGALRM handler sets
    state["expired"] = True BEFORE raising, so a TimeoutError that a
    callee swallows internally (pinned PtpUsb.close_session catches
    Exception) is still observable by the caller afterwards.

    Uses signal.setitimer(ITIMER_REAL) on the main thread; a no-op
    when timeout_s is None (internal/test seam) or signals are
    unavailable (non-main thread). Invalid (non-finite / <= 0 /
    non-numeric) budgets raise ValueError BEFORE anything is
    installed. The previous SIGALRM handler is restored whenever
    OUR handler was successfully installed, even if arming the
    timer itself failed, so no handler is ever left behind.
    """
    state = {"expired": False}
    if timeout_s is None:
        yield state
        return
    if not _valid_timeout(timeout_s):
        raise ValueError(f"invalid timeout_s {timeout_s!r}: must be a "
                         f"finite positive number")
    try:
        previous_handler = signal.getsignal(signal.SIGALRM)
    except Exception:
        previous_handler = None

    def _handler(signum, frame):
        state["expired"] = True
        raise TimeoutError(f"smoke exceeded {timeout_s}s budget")

    handler_installed = False
    try:
        signal.signal(signal.SIGALRM, _handler)
        handler_installed = True
        signal.setitimer(signal.ITIMER_REAL, float(timeout_s))
    except (ValueError, OSError, OverflowError, AttributeError):
        pass
    try:
        yield state
    finally:
        if handler_installed:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
            except Exception:
                pass
            if previous_handler is not None:
                try:
                    signal.signal(signal.SIGALRM, previous_handler)
                except Exception:
                    pass


def _valid_settle(settle_s):
    """True iff settle_s is a finite numeric >= 0 (bool/str rejected).

    Unlike the timeout budget there is no None seam: 0 is the
    explicit no-wait value used by offline tests.
    """
    if isinstance(settle_s, bool) \
            or not isinstance(settle_s, (int, float)):
        return False
    return math.isfinite(settle_s) and settle_s >= 0


def _default_daemon_check(names=DAEMON_NAMES, runner=None):
    """Return the subset of exact daemon names currently alive.

    Uses `/usr/bin/pgrep -x <name>` (exact-name match); pgrep exit 0
    means alive. Runner failures propagate (fail-closed: the caller
    turns them into SMOKE FAIL rather than a false "quiet").
    """
    run = runner if runner is not None else subprocess.run
    alive = []
    for name in names:
        res = run([PGREP_PATH, "-x", name],
                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                  timeout=2.0, check=False)
        if res.returncode == 0:
            alive.append(name)
    return alive


def _default_load_driver(driver_module_dir):
    def _load():
        if driver_module_dir not in sys.path:
            sys.path.insert(0, driver_module_dir)
        import t443_session_driver as driver_module
        return driver_module
    return _load


def run_smoke(log_rel, repo_root=REPO, timeout_s=DEFAULT_TIMEOUT_S,
              load_driver_fn=None, suppressor_factory=None,
              hash_map=None, settle_s=DEFAULT_SETTLE_S, sleep_fn=None,
              daemon_check_fn=None):
    """Run the read-only smoke test; return 0 pass / 1 fail / 2 pin fail.

    `load_driver_fn` and `suppressor_factory` are injectable so offline
    tests never import the real driver and never touch USB.
    `timeout_s=None` is an internal no-timer seam for offline tests
    (the CLI rejects it); any other value must be finite and > 0,
    validated here before the suppressor starts or any driver loads.
    `settle_s` (default 0.3) is how long the suppressor runs before
    the pre-link daemon-quiet check; it must be finite and >= 0
    (0 is allowed for offline tests). `sleep_fn`/`daemon_check_fn`
    default to `time.sleep` and a real `pgrep -x` check and are
    injectable so offline tests signal nothing.
    """
    if not _valid_timeout(timeout_s):
        print(f"SMOKE PIN FAIL: invalid timeout_s {timeout_s!r} (must "
              f"be finite and > 0)", flush=True)
        return 2
    if not _valid_settle(settle_s):
        print(f"SMOKE PIN FAIL: invalid settle_s {settle_s!r} (must "
              f"be finite and >= 0)", flush=True)
        return 2
    repo_root = str(repo_root)
    log_path, err = _resolve_inside_logs(repo_root, log_rel)
    if err is not None:
        print(f"SMOKE PIN FAIL: log path {log_rel!r}: {err}", flush=True)
        return 2
    if not log_path.is_file() or log_path.stat().st_size == 0:
        print(f"SMOKE PIN FAIL: log {log_rel} must already exist and be "
              f"non-empty (lead pre-creates the header)", flush=True)
        return 2

    def log(line):
        print(line, flush=True)
        with open(log_path, "a") as fh:
            print(line, file=fh, flush=True)

    # --- pre-USB pin gates: no suppressor, no driver import, no USB ---
    failures = check_pins(repo_root, hash_map=hash_map)
    if failures:
        for failure in failures:
            log(f"SMOKE PIN FAIL: {failure}")
        return 2
    log("SMOKE PINS PASS: wrapper/driver/sidc-payload/sidc-write SHA-256 "
        "+ driver fail-closed AST check")

    if load_driver_fn is None:
        load_driver_fn = _default_load_driver(
            str(Path(repo_root) / "scripts" / "patches"))
    if suppressor_factory is None:
        suppressor_factory = lambda: Suppressor()
    if sleep_fn is None:
        sleep_fn = time.sleep
    if daemon_check_fn is None:
        daemon_check_fn = _default_daemon_check

    passed = False
    close_errs = []
    try:
        with _time_limit(timeout_s) as tstate:
            with suppressor_factory():
                # T-493 pre-link quiet check: give the SIGKILL
                # suppressor a settle beat, then verify BOTH daemons
                # are actually absent BEFORE loading the driver or
                # touching USB. A busy refusal returns 1 directly
                # inside the suppressor context (clean teardown, no
                # SMOKE FAIL line, zero USB touched).
                sleep_fn(settle_s)
                busy = list(daemon_check_fn())
                if busy:
                    log(f"SMOKE PRE-LINK REFUSAL: daemons still present "
                        f"after {settle_s} s SIGKILL settle: "
                        f"{', '.join(busy)} (zero USB touched)")
                    return 1
                log("SMOKE PRE-LINK DAEMONS QUIET: icdd and ptpcamerad "
                    "absent after SIGKILL settle")
                driver = load_driver_fn()
                mod = driver._load_module()
                writer = mod._load_writer()
                link = mod.Link(
                    factory=writer.PtpUsb,
                    port_reset=mod._usb_port_reset,
                    log_fn=log,
                    retries=1,
                )
                io = mod._ZpLinkIO(link)
                try:
                    link.reconnect("pre-A0 read-only smoke test")
                    ok = driver.guard(mod, io, print_fn=log)
                    if not ok:
                        raise RuntimeError(
                            "brn_guard returned False (card state not "
                            "verified clean)")
                finally:
                    # Both closes are always attempted, even if the
                    # first raises. Errors are recorded AND logged with
                    # the historical SMOKE NOTE wording.
                    try:
                        link.close_session()
                    except Exception as exc:
                        close_errs.append(
                            ("close_session", type(exc).__name__, str(exc)))
                        log(f"SMOKE NOTE: close_session raised "
                            f"{type(exc).__name__}: {exc} (logged; "
                            f"best-effort close)")
                    try:
                        link.close()
                    except Exception as exc:
                        close_errs.append(
                            ("close", type(exc).__name__, str(exc)))
                        log(f"SMOKE NOTE: close raised "
                            f"{type(exc).__name__}: {exc} (logged; "
                            f"best-effort close)")
                # Teardown gate (T-491/F1): a pass requires a clean
                # teardown AND an unexpired budget. The expired flag
                # is set by the SIGALRM handler BEFORE it raises, so
                # it also catches a TimeoutError that the pinned
                # transport swallowed internally during close. Fatal
                # close errors: any close() exception, and any
                # TimeoutError from either close. A non-timeout
                # close_session exception alone stays NOTE-only: the
                # pinned transport documents CloseSession as
                # best-effort/informational (0x200A refusal), and the
                # frozen T-489 self-test pins that semantics.
                fatal_close_errs = [
                    e for e in close_errs
                    if e[0] == "close" or e[1] == "TimeoutError"]
                if fatal_close_errs or tstate["expired"]:
                    raise RuntimeError(
                        f"smoke teardown not clean: "
                        f"budget_expired={tstate['expired']} "
                        f"fatal_close_errors={fatal_close_errs!r} "
                        f"all_close_errors={close_errs!r}")
                passed = True
    except Exception as exc:
        log(f"SMOKE FAIL: {type(exc).__name__}: {exc}")
        return 1
    if passed:
        log(SMOKE_PASS_LINE)
        return 0
    log("SMOKE FAIL: RuntimeError: smoke did not complete")
    return 1


def main(argv):
    log_rel = None
    timeout_s = DEFAULT_TIMEOUT_S
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--log" and i + 1 < len(argv):
            log_rel = argv[i + 1]
            i += 2
        elif arg == "--timeout" and i + 1 < len(argv):
            try:
                timeout_s = float(argv[i + 1])
            except ValueError:
                print(f"SMOKE PIN FAIL: bad --timeout {argv[i+1]!r}",
                      flush=True)
                return 2
            if not math.isfinite(timeout_s) or timeout_s <= 0:
                print(f"SMOKE PIN FAIL: bad --timeout {argv[i+1]!r} "
                      f"(must be finite and > 0)", flush=True)
                return 2
            i += 2
        else:
            print("usage: t489_ptp_smoke.py --log <repo-relative path> "
                  "[--timeout 120]", flush=True)
            return 2
    if log_rel is None:
        print("usage: t489_ptp_smoke.py --log <repo-relative path> "
              "[--timeout 120]", flush=True)
        return 2
    return run_smoke(log_rel, timeout_s=timeout_s)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
