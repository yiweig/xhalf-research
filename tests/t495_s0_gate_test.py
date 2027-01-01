#!/usr/bin/env python3
"""Offline tests for T-495 S0 gate clause-3 allowlist (0x2001 or 0x200a).

Zero USB, zero camera, zero real smoke/wrapper execution, zero repo writes.
- Main checker snippet is exec'd directly on temp log/console files.
- Combined R-SMOKE-PRELINK retry runner+checker snippet is exec'd with its
  `subprocess.run` mocked (in try/finally) to emulate smoke's dual-write log()
  and console stdout — never invoking real smoke or USB.
- `checks` AST lists of both snippets are verified identical.

Run: /usr/local/bin/python3 -B tests/t495_s0_gate_test.py
"""
import ast
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types

REPO = Path(__file__).resolve().parents[1]
PLAN_REL = "research/plans/2026-12-31-v1v3-proving-session-plan-rev2.md"
X130_COMMIT = "7e1c9c8409d0c7e1d05d5662f5128a98a7a16e43"
X130_LOG_REL = "research/sessions/logs/t494-s0-smoke-20261231-155755.log"
X130_CON_REL = "research/sessions/logs/t494-s0-console-20261231-155755.log"

EXPECTED_SHAS = {
    "scripts/patches/t489_usb_exclusivity_guard.py":
        "1376573ba814dd8c2d671447aeba2caa57f90011e153a4a1b3cddca8d35f0811",
    "scripts/patches/t489_ptp_smoke.py":
        "a4ff8fc0c15dfc2642a6d56db0eefed18a90d46b7b1ead65a21385bfe5a57ff3",
    "scripts/patches/t443_live_wrapper.py":
        "93afa3ba517624656469bdb627d633f6124e99e2e5d8f7b316d61197e2a0cc85",
    "scripts/patches/t443_session_driver.py":
        "b8075dd1b40c6b2c350d3c981dea3a7d7fda3810a370c054e59975ee010251f8",
    "build/images/t482-v1v3-proving-signed.dat":
        "579872bb751d41cce93f1fbad4713e1ac354bb3935a712b0c2ccc49e50a2a9a4",
    "firmware/original/2.00/FPUPDATE.DAT":
        "3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68",
    "tests/t489-selftest.py":
        "92980bd50dafcda92ed16ff17af699214396bf06d0032878095a4f125a412335",
    "tests/t490_revalidate_t491.py":
        "c9b0cdfbd1cf128e45570c56e583bd0fed17c93e0929a5055fbc85b041fb2bfa",
}

PASS_COUNT = 0
FAIL_COUNT = 0


def check(name, cond, detail=""):
    global PASS_COUNT, FAIL_COUNT
    if cond:
        PASS_COUNT += 1
        print(f"PASS {PASS_COUNT:03d}: {name}")
    else:
        FAIL_COUNT += 1
        print(f"FAIL: {name} {detail}")


def sha_file(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def check_tuples_ast(src):
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "checks" for t in node.targets
        ):
            out = []
            for elt in node.value.elts:
                assert isinstance(elt, ast.Tuple) and len(elt.elts) == 2
                d = (ast.dump(elt)
                     .replace("log_s_text", "log_s")
                     .replace("con_s_text", "con_s"))
                out.append(d)
            return out
    raise AssertionError("checks assignment not found in snippet")


def run_main_checker(code, log_path, con_path):
    buf = io.StringIO()
    old_argv = sys.argv
    try:
        sys.argv = ["s0-gate-checker", str(log_path), str(con_path)]
        with contextlib.redirect_stdout(buf):
            try:
                exec(compile(code, "<main-gate>", "exec"), {})
            except SystemExit as e:
                rc = 0 if e.code is None else int(e.code)
            else:
                rc = 0
    finally:
        sys.argv = old_argv
    out_lines = [l for l in buf.getvalue().splitlines() if l]
    return rc, out_lines


def run_retry_runner_mocked(code, log_path, con_path, smoke_log_body, con_txt, smoke_rc, mock_timeout=False, extra_log_only=""):
    """Execute FULL retry runner snippet with subprocess.run mocked (never real smoke)."""
    real_run = subprocess.run
    buf = io.StringIO()
    old_env = {k: os.environ.get(k) for k in ("LOGS0", "CONS0")}
    os.environ["LOGS0"] = str(log_path)
    os.environ["CONS0"] = str(con_path)

    def fake_run(cmd, stdout=None, stderr=None, timeout=None):
        # Strict guard: if any command other than expected smoke argv is passed, fail loudly
        assert cmd == ["/usr/local/bin/python3", "-B", "scripts/patches/t489_ptp_smoke.py", "--log", str(log_path)], cmd
        assert timeout == 180 and stderr == subprocess.STDOUT
        if mock_timeout:
            raise subprocess.TimeoutExpired(cmd, timeout)
        # Emulate smoke log(): writes lines to stdout AND appends to --log file
        for line in smoke_log_body.splitlines():
            stdout.write(line + "\n")
            with open(log_path, "a") as f:
                f.write(line + "\n")
        # Console-only lines (like CloseSession timestamped print from sidc-write.log)
        extra_console = con_txt
        for line in smoke_log_body.splitlines():
            extra_console = extra_console.replace(line + "\n", "", 1)
        stdout.write(extra_console)
        if extra_log_only:
            with open(log_path, "a") as f:
                f.write(extra_log_only)
        return types.SimpleNamespace(returncode=smoke_rc)

    try:
        subprocess.run = fake_run
        with contextlib.redirect_stdout(buf):
            try:
                exec(compile(code, "<retry-runner>", "exec"), {})
            except SystemExit as e:
                # sys.exit(2) on pre-existing console refusal is a valid tested branch
                rc_script = 0 if e.code is None else int(e.code)
            else:
                rc_script = 0
    finally:
        subprocess.run = real_run
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    out_text = buf.getvalue()
    if os.path.exists(con_path):
        # Read console file if runner created it (smoke_rc path)
        pass
    log_after = Path(log_path).read_text()
    gate_lines_in_log = [l for l in log_after.splitlines() if l.startswith("S0-GATE ")]
    post_run = [l for l in log_after.splitlines() if l.startswith("OPERATOR POST-RUN ")]
    retry_summary = [l for l in out_text.splitlines() if l.startswith("RETRY_SUMMARY ")]
    rc_m = None
    if post_run:
        m = re.search(r"s0_gate_checker_rc=(\d+)", post_run[-1])
        if m:
            rc_m = int(m.group(1))
    return rc_script, rc_m, gate_lines_in_log, retry_summary, log_after, out_text


def main():
    plan_text = (REPO / PLAN_REL).read_text()
    all_c = re.findall(r"-c '\n(.*?)\n'", plan_text, flags=re.S)
    for sn in all_c:
        ast.parse(sn)
    check(f"all {len(all_c)} multiline Python -c snippets in plan AST-parse", True)
    blocks = re.findall(r"```sh\n(.*?)```", plan_text, flags=re.S)
    sh_ok = True
    for b in blocks:
        r = subprocess.run(["bash", "-n"], input=b.encode(), capture_output=True)
        if r.returncode != 0:
            sh_ok = False
    check(f"all {len(blocks)} sh blocks pass bash -n", sh_ok)

    # Main checker is pure file check (no os.environ / subprocess); retry runner reads os.environ["LOGS0"]
    main_checkers = [c for c in all_c if '"exact SMOKE PASS line in canonical log"' in c and 'os.environ["LOGS0"]' not in c]
    retry_runners = [c for c in all_c if '"exact SMOKE PASS line in canonical log"' in c and 'os.environ["LOGS0"]' in c]
    check("exactly 1 main S0 checker snippet and 1 combined retry runner snippet found",
          len(main_checkers) == 1 and len(retry_runners) == 1)
    main_c = main_checkers[0]
    retry_c = retry_runners[0]
    t0, t1 = check_tuples_ast(main_c), check_tuples_ast(retry_c)
    check("main and retry `checks` lists are AST-identical (labels + all 4 expressions)",
          len(t0) == 4 and t0 == t1)

    for rel, expected in EXPECTED_SHAS.items():
        actual = sha_file(REPO / rel)
        check(f"SHA-256 unchanged on disk: {rel} ({expected[:12]}…)",
              actual == expected, f"got {actual}")

    sw = (REPO / "tools/h12/sidc-write.py").read_text()
    check("sidc-write.py formats CloseSession via {code:#06x} (4 lowercase hex digits)",
          'log(f"CloseSession -> {code:#06x}")' in sw
          and "{code:#06x}".format(code=0x200A) == "0x200a"
          and len(f"{0x2001:#06x}") == 6 and len(f"{0x200A:#06x}") == 6)

    xlog_full = subprocess.check_output(
        ["git", "show", f"{X130_COMMIT}:{X130_LOG_REL}"], cwd=str(REPO)
    ).decode()
    xcon = subprocess.check_output(
        ["git", "show", f"{X130_COMMIT}:{X130_CON_REL}"], cwd=str(REPO)
    ).decode()
    post_hdr = xlog_full.split("=== end header ===\n", 1)[1]
    smoke_log_body = post_hdr.split("S0-GATE ", 1)[0].strip("\n") + "\n"
    check("X130 smoke log/console bodies verified from immutable commit 7e1c9c8",
          "OpenSession OK (tid 1)" in smoke_log_body
          and "BRN GUARD: PASS" in smoke_log_body
          and "SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean" in smoke_log_body
          and "S0-GATE" not in smoke_log_body
          and "CloseSession -> 0x200a" in xcon
          and "CloseSession -> 0x2001" not in xcon)

    hdr = "=== end header ===\n"

    def sub_con(old, new):
        assert old in xcon
        return xcon.replace(old, new)

    # Each case: (name, smoke_log_body, console_txt, smoke_rc, expected_gate_rc, extra_main_log_suffix)
    cases = [
        ("exact X130 replay (0x200a on console, smoke rc 0)", smoke_log_body, xcon, 0, 0, ""),
        ("0x2001 on console (clean) also passes",
         smoke_log_body, sub_con("CloseSession -> 0x200a", "CloseSession -> 0x2001"), 0, 0, ""),
        ("both 0x2001 and 0x200a lines present passes",
         smoke_log_body, xcon + "CloseSession -> 0x2001\n", 0, 0, ""),
        ("uppercase 0x200A rejected (exact lowercase format required)", smoke_log_body,
         sub_con("CloseSession -> 0x200a", "CloseSession -> 0x200A"), 0, 1, ""),
        ("0x2002 GeneralError rejected (narrow two-value allowlist)", smoke_log_body,
         sub_con("CloseSession -> 0x200a", "CloseSession -> 0x2002"), 0, 1, ""),
        ("0x2003 rejected", smoke_log_body,
         sub_con("CloseSession -> 0x200a", "CloseSession -> 0x2003"), 0, 1, ""),
        ("missing CloseSession reply line (timeout class) rejected", smoke_log_body,
         xcon.replace("[15:59:13] CloseSession -> 0x200a\n", ""), 0, 1, ""),
        ("CloseSession reply ONLY in canonical log (not console) rejected",
         smoke_log_body,
         xcon.replace("[15:59:13] CloseSession -> 0x200a\n", ""), 0, 1, "CloseSession -> 0x200a\n"),
        ("0x2001 present BUT SMOKE NOTE in console still rejected (clause 4)", smoke_log_body,
         sub_con("CloseSession -> 0x200a", "CloseSession -> 0x2001\nSMOKE NOTE: close_session x"), 0, 1, ""),
        ("0x200a present BUT SMOKE FAIL in console still rejected (clause 4)", smoke_log_body,
         xcon + "SMOKE FAIL: LinkLost x\n", 1, 1, ""),
        ("0x200a present BUT CloseSession best-effort failed in console rejected", smoke_log_body,
         xcon + "CloseSession best-effort failed (ignored): x\n", 0, 1, ""),
        ("missing SMOKE PASS in canonical log rejected even with 0x200a",
         smoke_log_body.replace("SMOKE PASS: OpenSession + BRN GUARD PASS + CloseSession/USB close clean\n", ""),
         xcon, 1, 1, ""),
        ("missing BRN GUARD: PASS in canonical log rejected even with 0x200a",
         smoke_log_body.replace("BRN GUARD: PASS -- no '.brn' (UTF-16) among the 27 enumerated card objects (best-effort: the PTP listing is format-filtered)\n", ""),
         xcon, 1, 1, ""),
        ("empty console rejected", smoke_log_body, "", 1, 1, ""),
    ]

    for name, slog, ctxt, src_smoke_rc, exp_g, extra_log in cases:
        with tempfile.TemporaryDirectory() as d:
            lp_main = Path(d) / "main.log"
            cp_main = Path(d) / "main.con"
            lp_main.write_text(hdr + slog + extra_log)
            cp_main.write_text(ctxt)
            m_rc, m_out = run_main_checker(main_c, lp_main, cp_main)

            lp_ret = Path(d) / "retry.log"
            cp_ret = Path(d) / "retry.con"  # must NOT pre-exist for retry runner!
            lp_ret.write_text(hdr)
            r_script_rc, r_m, r_gate_lines, r_summary, r_log_after, r_out = run_retry_runner_mocked(
                retry_c, lp_ret, cp_ret, slog, ctxt, src_smoke_rc, extra_log_only=extra_log
            )
            all_pass = all(l.startswith("S0-GATE PASS ") for l in m_out)
            any_fail = any(l.startswith("S0-GATE FAIL ") for l in m_out)
            exp_summary = f"RETRY_SUMMARY SMOKE_RC={src_smoke_rc} GATE_RC={exp_g}"
            ok = (
                m_rc == exp_g and r_m == exp_g and r_script_rc == 0
                and m_out == r_gate_lines and len(m_out) == 4
                and ((exp_g == 0 and all_pass and not any_fail) or (exp_g != 0 and any_fail and not all_pass))
                and exp_summary in r_summary
                and Path(cp_ret).read_text() != ""  # console file created by runner
                and not any(l.startswith("SMOKE FAIL:") for l in r_gate_lines)
            )
            check(f"[{name}] main rc={m_rc}, retry GATE_RC={r_m}, outputs agree (exp {exp_g})", ok,
                  f"m_out={m_out} r_sum={r_summary}")

    # Outer timeout scenario on retry runner -> smoke_outer_rc=99 and GATE_RC=1, no exception escapes
    with tempfile.TemporaryDirectory() as d:
        lp_ret = Path(d) / "r99.log"
        cp_ret = Path(d) / "r99.con"
        lp_ret.write_text(hdr)
        r_script_rc, r_m, r_gate_lines, r_summary, r_log_after, r_out = run_retry_runner_mocked(
            retry_c, lp_ret, cp_ret, smoke_log_body, xcon, 1, mock_timeout=True
        )
        check("retry runner outer timeout (TimeoutExpired) -> smoke_outer_rc=99, GATE_RC=1, checker still appended",
              r_script_rc == 0 and r_m == 1
              and "OPERATOR POST-RUN smoke_outer_rc=99 s0_gate_checker_rc=1" in r_log_after
              and "RETRY_SUMMARY SMOKE_RC=99 GATE_RC=1" in r_summary
              and len(r_gate_lines) == 4 and any("FAIL" in l for l in r_gate_lines))

    # Pre-existing console refusal on retry runner -> exit 2 before smoke called
    with tempfile.TemporaryDirectory() as d:
        lp_ret = Path(d) / "rpre.log"
        cp_ret = Path(d) / "rpre.con"
        lp_ret.write_text(hdr)
        cp_ret.write_text("DO NOT OVERWRITE")
        real_run = subprocess.run
        def forbidden_run(*a, **k):
            raise AssertionError("smoke must NOT be called when console pre-exists")
        try:
            subprocess.run = forbidden_run
            buf = io.StringIO()
            old_env = dict(os.environ)
            os.environ["LOGS0"] = str(lp_ret)
            os.environ["CONS0"] = str(cp_ret)
            try:
                with contextlib.redirect_stdout(buf):
                    try:
                        exec(compile(retry_c, "<retry>", "exec"), {})
                    except SystemExit as e:
                        rc_pre = int(e.code)
            finally:
                subprocess.run = real_run
                os.environ.clear()
                os.environ.update(old_env)
        finally:
            subprocess.run = real_run
        check("retry runner refuses pre-existing console with exit 2 and never calls subprocess.run",
              rc_pre == 2 and cp_ret.read_text() == "DO NOT OVERWRITE")

    check("old strict 0x2001-only clause label absent from pre-§13.6 plan body",
          '"CloseSession 0x2001 reply in console stdout capture"' not in plan_text.split("### 13.6")[0])

    print(f"SUMMARY: {PASS_COUNT} PASS, {FAIL_COUNT} FAIL")
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
