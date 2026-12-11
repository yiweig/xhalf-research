#!/usr/bin/env python3
"""T-109 unified discovery CLI over the T-107 library and T-108 function index.

Read-only.  Three evidence sources are combined per query:

* the slice's printable-string census (``xhalf.Slice.strings``),
* function names in ``research/tooling/firmware-2.00-app-index.json``,
* the string values each index record's literal pools reference.

Nothing here decodes instructions, disassembles bytes or writes any file.  The
slice hash is verified through ``xhalf.load_slice`` before the first query; a
missing/mismatched artifact or index is a hard error (exit 1), never an empty
success.  Usage errors exit 2.  Zero matches is a successful query (exit 0) and
says so explicitly.

Usage::

    python3 scripts/analysis/locate.py locate RAW --limit 10
    python3 scripts/analysis/locate.py locate 'FilmSimu' --json
    python3 scripts/analysis/locate.py func snapBufAlloc
    python3 scripts/analysis/locate.py callers 0x40169F14
    python3 scripts/analysis/locate.py refs 0x40B08DD3

Address convention: ``va = 0x40000000 + file_offset``, **PROVISIONAL**
(``xhalf.VA_BASE``); the physical load address is UNKNOWN.  See
``scripts/analysis/README.md`` for interpretation and limits.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import xhalf  # noqa: E402

EXIT_OK = 0
EXIT_ERROR = 1

DEFAULT_LIMIT = 20
DEFAULT_FUNC_LIMIT = 5
MAX_LIMIT = 1000

#: Minimum printable-run length of the slice string census.  Kept equal to
#: ``build_index.py`` (4) so text comparisons against index strings are exact.
CENSUS_MIN_LEN = 4

_ADDR_HEX = re.compile(r"^0[xX][0-9a-fA-F]{1,8}$")
_ADDR_DEC = re.compile(r"^[0-9]{1,10}$")


class CliFailure(RuntimeError):
    """A verified-input or lookup failure (exit 1), not a usage error."""


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _fmt_va(value: int) -> str:
    return "0x%08X" % value


def _fmt_off(value: int) -> str:
    return "0x%08X" % value


def _fmt_bytes(value: int) -> str:
    return "%d B (0x%X)" % (value, value)


def _short(text: object, width: int = 84) -> str:
    """Single-line, quoted, bounded rendering of an untrusted string value."""
    flat = " ".join(str(text).split())
    flat = flat.replace("\\", "\\\\").replace('"', '\\"')
    if len(flat) > width:
        flat = flat[: width - 3] + "..."
    return '"' + flat + '"'


def _plain(text: object, width: int = 160) -> str:
    flat = " ".join(str(text).split())
    if len(flat) > width:
        flat = flat[: width - 3] + "..."
    return flat


def _layer(record: dict) -> str:
    source = record.get("source") or "unknown"
    subsystem = record.get("subsystem")
    if subsystem:
        return "%s/%s" % (source, subsystem)
    return str(source)


def _func_ref(record: dict | None) -> dict | None:
    """Stable-shape JSON view of an index record used inside other results."""
    if record is None:
        return None
    return {
        "va": record["va"],
        "name": record.get("name") or "",
        "source": record.get("source"),
        "confidence": record.get("confidence"),
        "subsystem": record.get("subsystem"),
        "size": record["size"],
        "end_va": record["end_va"],
    }


def _func_label(record: dict | None) -> str:
    if record is None:
        return "(not inside an indexed function)"
    return "%s %s [%s]" % (_fmt_va(record["va"]), record.get("name") or "", _layer(record))


def _func_name_label(record: dict) -> str:
    return "%s [%s] %s" % (
        record.get("name") or "",
        _layer(record),
        _fmt_bytes(record.get("size") or 0),
    )


def _hit_line(kind: str, va: int, off: int, subject: str, detail: str) -> str:
    return "%-10s %s  %s  %-46s %s" % (kind, _fmt_va(va), _fmt_off(off), subject, detail)


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


def _load_slice(name: str) -> "xhalf.Slice":
    try:
        return xhalf.load_slice(name)
    except xhalf.ArtifactError as exc:
        raise CliFailure(str(exc)) from None


def _load_index() -> "xhalf.FunctionIndex":
    try:
        return xhalf.FunctionIndex()
    except xhalf.ArtifactError as exc:
        raise CliFailure(str(exc)) from None


def _slice_relpath(slice_: "xhalf.Slice") -> str:
    spec = xhalf.SLICES.get(slice_.name)
    return spec.relpath if spec is not None else slice_.path


def _metadata(slice_: "xhalf.Slice", index: "xhalf.FunctionIndex | None") -> dict:
    return {
        "artifact": {
            "slice": slice_.name,
            "path": _slice_relpath(slice_),
            "size": slice_.size,
            "sha256": slice_.sha256,
            "hash_verified": bool(slice_.is_verified),
        },
        "address_convention": {
            "va_base": slice_.va_base,
            "formula": "va = 0x%08X + file_offset" % slice_.va_base,
            "status": "PROVISIONAL",
            "note": "VA base is PROVISIONAL (strong); the physical load "
            "address is UNKNOWN.",
        },
        "index": (
            {"path": index.relpath, "records": len(index)}
            if index is not None
            else None
        ),
    }


def _print_header(slice_: "xhalf.Slice", index: "xhalf.FunctionIndex | None") -> None:
    print(
        "# slice %s  %s  %s  sha256 %s VERIFIED"
        % (
            slice_.name,
            _slice_relpath(slice_),
            _fmt_bytes(slice_.size),
            slice_.sha256[:16] + "..." + slice_.sha256[-8:],
        )
    )
    print(
        "# VA = 0x%08X + file_offset (PROVISIONAL; physical load address UNKNOWN)"
        % slice_.va_base
    )
    if index is None:
        print("# index none (only slice 'app' has an index)")
    else:
        print("# index %s  %d records" % (index.relpath, len(index)))


def _emit_json(payload: dict) -> int:
    json.dump(payload, sys.stdout, indent=2, sort_keys=False)
    sys.stdout.write("\n")
    return EXIT_OK


def _parse_va(text: str, parser: argparse.ArgumentParser, label: str = "address") -> int:
    raw = (text or "").strip()
    if _ADDR_HEX.match(raw):
        value = int(raw, 16)
    elif _ADDR_DEC.match(raw):
        value = int(raw, 10)
    else:
        parser.error(
            "malformed %s %r: use 0x-prefixed 32-bit hex (e.g. 0x40169F14) or decimal"
            % (label, text)
        )
        raise AssertionError("unreachable")  # pragma: no cover
    if not 0 <= value <= 0xFFFFFFFF:
        parser.error("%s %r does not fit in 32 bits" % (label, text))
    return value


def _limit_type(text: str) -> int:
    try:
        value = int(text, 10)
    except ValueError:
        raise argparse.ArgumentTypeError("limit must be a decimal integer") from None
    if not 1 <= value <= MAX_LIMIT:
        raise argparse.ArgumentTypeError("limit must be in [1, %d]" % MAX_LIMIT)
    return value


# ---------------------------------------------------------------------------
# locate
# ---------------------------------------------------------------------------


def _compile_term(
    term: str, regex: bool, parser: argparse.ArgumentParser
) -> "re.Pattern | None":
    if not regex:
        return None
    try:
        return re.compile(term)
    except re.error as exc:
        parser.error("invalid regex %r: %s" % (term, exc))
        raise AssertionError("unreachable")  # pragma: no cover


def cmd_locate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    term = (args.term or "").strip()
    if not term:
        parser.error("term must not be empty")
    pattern = _compile_term(term, args.regex, parser)
    needle = term.lower()

    def matches(text: str) -> bool:
        if pattern is not None:
            return pattern.search(text) is not None
        return needle in text.lower()

    slice_ = _load_slice(args.slice)
    index = _load_index() if args.slice == "app" else None

    notes: list[str] = []
    if index is None:
        notes.append(
            "slice %r has no function index; name and string-reference search "
            "skipped (the index covers slice 'app' only)" % args.slice
        )
    if len(term) < CENSUS_MIN_LEN:
        notes.append(
            "string census floor is %d printable bytes; shorter standalone "
            "strings are not enumerated (matches inside longer runs are still found)"
            % CENSUS_MIN_LEN
        )

    records = index.all() if index is not None else []

    # (b) index function names
    if index is not None:
        if pattern is not None:
            name_hits = [rec for rec in records if pattern.search(rec.get("name") or "")]
        else:
            name_hits = index.by_name(term)
    else:
        name_hits = []

    # (c) strings referenced by index records (literal-pool values only)
    strref_hits: list[tuple[dict, list[str]]] = []
    for rec in records:
        matched = sorted({value for value in rec["strings"] if matches(str(value))})
        if matched:
            strref_hits.append((rec, matched))

    # (a) slice string census
    census = slice_.strings(CENSUS_MIN_LEN)
    occurrences: dict[str, int] = {}
    for _off, text in census:
        occurrences[text] = occurrences.get(text, 0) + 1
    unique_va = {
        text: slice_.va_base + off for off, text in census if occurrences.get(text) == 1
    }
    string_hits = [(slice_.va_base + off, off, text) for off, text in census if matches(text)]

    results: list[dict] = []
    for rec in sorted(name_hits, key=lambda r: r["va"]):
        results.append(
            {
                "kind": "function",
                "artifact": slice_.name,
                "va": rec["va"],
                "file_offset": rec["file_offset"],
                "function": _func_ref(rec),
                "text": None,
                "text_va": None,
                "text_occurrences": None,
                "matched_strings": [],
                "detail": "function name contains %r" % term,
            }
        )
    for rec, matched in sorted(strref_hits, key=lambda item: item[0]["va"]):
        first = matched[0]
        results.append(
            {
                "kind": "string_ref",
                "artifact": slice_.name,
                "va": rec["va"],
                "file_offset": rec["file_offset"],
                "function": _func_ref(rec),
                "text": first,
                "text_va": unique_va.get(first),
                "text_occurrences": occurrences.get(first, 0),
                "matched_strings": matched,
                "detail": "%d referenced string(s) contain %r" % (len(matched), term),
            }
        )
    for va, off, text in sorted(string_hits, key=lambda item: item[0]):
        containing = index.by_addr(va) if index is not None else None
        results.append(
            {
                "kind": "string",
                "artifact": slice_.name,
                "va": va,
                "file_offset": off,
                "function": _func_ref(containing),
                "text": text,
                "text_va": va,
                "text_occurrences": occurrences.get(text, 0),
                "matched_strings": [],
                "detail": "printable-run census hit",
            }
        )

    total = len(results)
    shown = results[: args.limit]
    truncated = total > len(shown)

    if args.json:
        return _emit_json(
            {
                "command": "locate",
                "query": term,
                "options": {
                    "regex": bool(args.regex),
                    "limit": args.limit,
                    "slice": args.slice,
                },
                **_metadata(slice_, index),
                "notes": notes,
                "total": total,
                "shown": len(shown),
                "truncated": truncated,
                "counts": {
                    "function": len(name_hits),
                    "string_ref": len(strref_hits),
                    "string": len(string_hits),
                },
                "results": shown,
            }
        )

    _print_header(slice_, index)
    for note in notes:
        print("# note: %s" % note)
    mode = "regex" if args.regex else "case-insensitive substring"
    print(
        "# query %r (%s) | %d name | %d string-ref | %d string hit(s)"
        % (term, mode, len(name_hits), len(strref_hits), len(string_hits))
    )
    if total == 0:
        print("# no matches for %r in slice %s" % (term, slice_.name))
        return EXIT_OK

    for item in shown:
        if item["kind"] == "function":
            rec = item["function"] or {}
            print(
                _hit_line(
                    "function",
                    item["va"],
                    item["file_offset"],
                    _func_name_label(rec),
                    'name="%s"' % (rec.get("name") or ""),
                )
            )
        elif item["kind"] == "string_ref":
            rec = item["function"] or {}
            extra = len(item["matched_strings"]) - 1
            detail = _short(item["text"])
            if extra > 0:
                detail += " (+%d more)" % extra
            if item["text_va"] is not None:
                detail += " str@%s" % _fmt_va(item["text_va"])
            else:
                detail += " str@ambiguous(%d occurrences)" % (item["text_occurrences"] or 0)
            print(
                _hit_line(
                    "string-ref",
                    item["va"],
                    item["file_offset"],
                    _func_name_label(rec),
                    detail,
                )
            )
        else:
            containing = item["function"]
            subject = (
                "in " + _func_label(containing) if containing else "no indexed function"
            )
            print(
                _hit_line(
                    "string",
                    item["va"],
                    item["file_offset"],
                    subject,
                    _short(item["text"]),
                )
            )
    if truncated:
        print(
            "# showing %d of %d; raise --limit (max %d) or use a longer term to narrow"
            % (len(shown), total, MAX_LIMIT)
        )
    return EXIT_OK


# ---------------------------------------------------------------------------
# func
# ---------------------------------------------------------------------------


def _print_func_record(rec: dict, matched_va: int) -> None:
    print(
        "function  %s..%s  size %s  file_off %s"
        % (
            _fmt_va(rec["va"]),
            _fmt_va(rec["end_va"]),
            _fmt_bytes(rec["size"]),
            _fmt_off(rec["file_offset"] if rec["file_offset"] is not None else 0),
        )
    )
    ranges = rec.get("ranges") or [[rec["va"], rec["end_va"]]]
    if len(ranges) > 1:
        print("  ranges      %d (va/end_va above describe the entry range)"
              % len(ranges))
        for start, end in ranges:
            print("    [%s, %s)" % (_fmt_va(start), _fmt_va(end)))
    print("  name        %s" % (rec.get("name") or ""))
    print("  layer       %s  subsystem=%s" % (rec.get("source"), rec.get("subsystem")))
    if rec.get("name_source"):
        print("  name_source %s" % _plain(rec["name_source"], 200))
    strings = rec["strings"]
    print("  strings     %d (literal-pool attributions; not a call graph)" % len(strings))
    for text in strings:
        print("    %s" % _short(text))
    print(
        "  edges       callers %d | callees %d  (direct BL / BLX(imm) only)"
        % (len(rec["callers"]), len(rec["callees"]))
    )
    print("              list edges: locate.py callers %s" % _fmt_va(rec["va"]))
    limitations = rec["limitations"]
    if limitations:
        for text in limitations:
            print("  limitation  %s" % _plain(text, 200))
    else:
        print("  limitation  none recorded")
    if matched_va != rec["va"]:
        inside = None
        for position, (start, end) in enumerate(
            rec.get("ranges") or [[rec["va"], rec["end_va"]]]
        ):
            if start <= matched_va < end:
                inside = position
                break
        print(
            "  note        requested VA %s is +0x%X inside the record entry "
            "(range %s)"
            % (_fmt_va(matched_va), matched_va - rec["va"],
               inside if inside is not None else "?")
        )


def cmd_func(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    target = (args.target or "").strip()
    if not target:
        parser.error("target must be a 0x-prefixed address or a name substring")
    slice_ = _load_slice("app")
    index = _load_index()

    looks_hex = target[:2].lower() == "0x"
    if looks_hex and not _ADDR_HEX.match(target):
        parser.error(
            "malformed address %r: after 0x expected 1-8 hex digits "
            "(e.g. 0x40169F14)" % target
        )
    is_address = bool(looks_hex or _ADDR_DEC.match(target))
    results: list[dict] = []
    matched_va = 0

    if is_address:
        matched_va = _parse_va(target, parser)
        record = index.by_addr(matched_va)
        if record is None:
            cov_meta = (index.meta.get("header") or {}).get("coverage") or {}
            fraction = cov_meta.get("code_fraction")
            coverage_text = (
                "%.2f%% of the image" % (100.0 * fraction)
                if isinstance(fraction, float)
                else "an unstated fraction of the image"
            )
            raise CliFailure(
                "no indexed function contains VA %s in %s (the VA is inside the "
                "slice but outside every indexed extent; coverage is %s -- try "
                "'locate' or 'refs')"
                % (_fmt_va(matched_va), index.relpath, coverage_text)
            )
        total = 1
        shown = [record]
    else:
        name_matches = index.by_name(target)
        total = len(name_matches)
        shown = name_matches[: args.limit]

    definition = {
        "artifact": slice_.name,
        "va": None,
        "file_offset": None,
        "end_va": None,
        "size": None,
        "ranges": [],
        "name": None,
        "name_source": None,
        "source": None,
        "confidence": None,
        "subsystem": None,
        "strings": [],
        "callers": [],
        "callees": [],
        "caller_count": 0,
        "callee_count": 0,
        "limitations": [],
        "matched_va": None,
        "entry_offset": 0,
    }

    for rec in shown:
        item = dict(definition)
        item.update(
            {
                "artifact": slice_.name,
                "va": rec["va"],
                "file_offset": rec["file_offset"],
                "end_va": rec["end_va"],
                "size": rec["size"],
                "ranges": [list(r) for r in (rec.get("ranges") or [])],
                "name": rec.get("name") or "",
                "name_source": rec.get("name_source"),
                "source": rec.get("source"),
                "confidence": rec.get("confidence"),
                "subsystem": rec.get("subsystem"),
                "strings": list(rec["strings"]),
                "callers": list(rec["callers"]),
                "callees": list(rec["callees"]),
                "caller_count": len(rec["callers"]),
                "callee_count": len(rec["callees"]),
                "limitations": list(rec["limitations"]),
                "matched_va": matched_va or rec["va"],
                "entry_offset": (matched_va - rec["va"]) if is_address else 0,
            }
        )
        results.append(item)

    if args.json:
        return _emit_json(
            {
                "command": "func",
                "query": target,
                "options": {
                    "limit": args.limit,
                    "resolved_as": "address" if is_address else "name",
                },
                **_metadata(slice_, index),
                "notes": [],
                "total": total,
                "shown": len(results),
                "truncated": total > len(results),
                "results": results,
            }
        )

    _print_header(slice_, index)
    if is_address:
        print("# func %s (address lookup, innermost indexed record)" % _fmt_va(matched_va))
    else:
        print(
            "# func %r (name substring, case-insensitive) | %d match(es), showing %d"
            % (target, total, len(results))
        )
        if total == 0:
            print("# no matches for %r" % target)
            return EXIT_OK
    for position, rec in enumerate(shown):
        if position:
            print()
        _print_func_record(rec, matched_va if is_address else rec["va"])
    return EXIT_OK


# ---------------------------------------------------------------------------
# callers / callees
# ---------------------------------------------------------------------------


def _cmd_edges(args: argparse.Namespace, parser: argparse.ArgumentParser, direction: str) -> int:
    va = _parse_va(args.addr, parser)
    slice_ = _load_slice("app")
    index = _load_index()

    record = index.by_addr(va)
    if record is None:
        raise CliFailure(
            "no indexed function contains VA %s; cannot list %s"
            % (_fmt_va(va), direction)
        )
    raw = index.callers(va) if direction == "callers" else index.callees(va)
    unique = sorted(set(raw))

    results = []
    for target in unique:
        resolved = index.by_addr(target)
        results.append(
            {
                "artifact": slice_.name,
                "va": target,
                "file_offset": (target - slice_.va_base)
                if slice_.va_base <= target < slice_.va_base + slice_.size
                else None,
                "function": _func_ref(resolved),
            }
        )
    shown = results[: args.limit]
    total = len(results)

    if args.json:
        return _emit_json(
            {
                "command": direction,
                "query": _fmt_va(va),
                "options": {"limit": args.limit},
                **_metadata(slice_, index),
                "subject": _func_ref(record),
                "requested_va": va,
                "notes": [],
                "total": total,
                "shown": len(shown),
                "truncated": total > len(shown),
                "results": shown,
            }
        )

    _print_header(slice_, index)
    print(
        "# %s of %s  (innermost record containing the requested VA)"
        % (direction, _func_label(record))
    )
    if va != record["va"]:
        print(
            "# note: requested VA %s is +0x%X inside that entry"
            % (_fmt_va(va), va - record["va"])
        )
    if total == 0:
        print(
            "# 0 direct %s recorded. Direct BL / BLX(immediate) edges only; "
            "computed, table and literal-loaded targets are not resolved, so "
            "absence is not proof." % direction
        )
        return EXIT_OK
    for item in shown:
        resolved = item["function"]
        name = resolved["name"] if resolved else "(not an indexed entry)"
        layer = _layer(resolved) if resolved else "unindexed target"
        print(
            "%s  %s  %-38s [%s]"
            % (_fmt_va(item["va"]), _fmt_off(item["file_offset"] or 0), name, layer)
        )
    if total > len(shown):
        print("# showing %d of %d direct %s" % (len(shown), total, direction))
    return EXIT_OK


def cmd_callers(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    return _cmd_edges(args, parser, "callers")


def cmd_callees(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    return _cmd_edges(args, parser, "callees")


# ---------------------------------------------------------------------------
# refs
# ---------------------------------------------------------------------------


def cmd_refs(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    value = _parse_va(args.addr, parser)
    slice_ = _load_slice("app")
    index = _load_index()

    hits = slice_.literal_refs(value)
    results = []
    for hit in hits:
        resolved = index.by_addr(hit["va"])
        results.append(
            {
                "artifact": slice_.name,
                "va": hit["va"],
                "file_offset": hit["file_offset"],
                "rt": hit["rt"],
                "pool_va": hit["pool_va"],
                "pool_file_offset": hit["pool_file_offset"],
                "pool_value": hit["pool_value"],
                "function": _func_ref(resolved),
            }
        )
    shown = results[: args.limit]
    total = len(results)
    in_slice = slice_.va_base <= value < slice_.va_base + slice_.size
    notes = []
    if not in_slice:
        notes.append(
            "value %s is outside the slice address range; all pool words were "
            "searched anyway" % _fmt_va(value)
        )

    if args.json:
        return _emit_json(
            {
                "command": "refs",
                "query": _fmt_va(value),
                "options": {"limit": args.limit},
                **_metadata(slice_, index),
                "value": value,
                "value_in_slice": in_slice,
                "notes": notes,
                "total": total,
                "shown": len(shown),
                "truncated": total > len(shown),
                "results": shown,
            }
        )

    _print_header(slice_, index)
    print(
        "# literal references to value %s  (LDR-literal pool words equal to it, "
        "both U directions)" % _fmt_va(value)
    )
    for note in notes:
        print("# note: %s" % note)
    if total == 0:
        print(
            "# no matches: no LDR-literal pool word equals %s. MOVW/MOVT pairs "
            "and computed addresses are not covered; this is a lexical census, "
            "not proof of non-use." % _fmt_va(value)
        )
        return EXIT_OK
    for item in shown:
        resolved = item["function"]
        subject = _func_label(resolved) if resolved else "no indexed function"
        print(
            "%-10s %s  %s  %-46s rt=r%-2d pool %s (%s)"
            % (
                "literal",
                _fmt_va(item["va"]),
                _fmt_off(item["file_offset"]),
                subject,
                item["rt"],
                _fmt_va(item["pool_va"]),
                _fmt_off(item["pool_file_offset"]),
            )
        )
    if total > len(shown):
        print("# showing %d of %d reference sites" % (len(shown), total))
    return EXIT_OK


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _add_edge_subcommand(
    sub: "argparse._SubParsersAction", name: str, help_text: str
) -> argparse.ArgumentParser:
    parser = sub.add_parser(
        name,
        help=help_text,
        description=(
            "Resolve %s to indexed function records. Only direct BL / "
            "BLX(immediate) edges are recorded; computed, table-dispatched and "
            "literal-loaded targets are missing by construction." % help_text
        ),
    )
    parser.add_argument("addr", help="0x-prefixed VA inside an indexed function")
    parser.add_argument(
        "--limit", type=_limit_type, default=DEFAULT_LIMIT, metavar="N",
        help="maximum entries to print (default %d)" % DEFAULT_LIMIT,
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    return parser


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="locate.py",
        description=(
            "Read-only discovery over the verified 2.00 firmware slice and the "
            "T-108 function index. VA = 0x40000000 + file_offset (PROVISIONAL)."
        ),
        epilog=(
            "exit codes: 0 = query ran (zero matches is still 0), 1 = artifact, "
            "hash, index or lookup failure, 2 = usage error"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    locate = sub.add_parser(
        "locate",
        help="search string census, function names and referenced strings",
        description=(
            "Search (a) the slice string census, (b) index function names and "
            "(c) strings referenced by index records. Substring matching is "
            "case-insensitive; --regex is used as written."
        ),
    )
    locate.add_argument("term", help="substring (or regex with --regex) to find")
    locate.add_argument("--regex", action="store_true", help="treat term as a regular expression")
    locate.add_argument(
        "--limit", type=_limit_type, default=DEFAULT_LIMIT, metavar="N",
        help="maximum results to print (default %d)" % DEFAULT_LIMIT,
    )
    locate.add_argument(
        "--slice", choices=sorted(xhalf.SLICES), default="app",
        help="verified slice to search (default app; 'upd' has no function index)",
    )
    locate.add_argument("--json", action="store_true", help="machine-readable output")
    locate.set_defaults(func=cmd_locate)

    func = sub.add_parser(
        "func",
        help="function record by address or name substring",
        description=(
            "Show extent, name/source, strings, edge counts, subsystem and "
            "limitations. Addresses must start with 0x (or be decimal); "
            "anything else is a case-insensitive name substring."
        ),
    )
    func.add_argument("target", help="0x-prefixed address or name substring")
    func.add_argument(
        "--limit", type=_limit_type, default=DEFAULT_FUNC_LIMIT, metavar="N",
        help="maximum records for a name query (default %d)" % DEFAULT_FUNC_LIMIT,
    )
    func.add_argument("--json", action="store_true", help="machine-readable output")
    func.set_defaults(func=cmd_func)

    _add_edge_subcommand(sub, "callers", "resolved direct callers of a function").set_defaults(
        func=cmd_callers
    )
    _add_edge_subcommand(sub, "callees", "resolved direct callees of a function").set_defaults(
        func=cmd_callees
    )

    refs = sub.add_parser(
        "refs",
        help="LDR-literal reference sites for a 32-bit value/VA",
        description=(
            "Literal-pool sites whose 32-bit word equals the given value "
            "(xhalf.Slice.literal_refs). Covers both U directions; MOVW/MOVT "
            "and computed addresses are not covered."
        ),
    )
    refs.add_argument("addr", help="0x-prefixed 32-bit value (e.g. a string VA)")
    refs.add_argument(
        "--limit", type=_limit_type, default=DEFAULT_LIMIT, metavar="N",
        help="maximum sites to print (default %d)" % DEFAULT_LIMIT,
    )
    refs.add_argument("--json", action="store_true", help="machine-readable output")
    refs.set_defaults(func=cmd_refs)

    return parser


def main(argv: "list[str] | None" = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args, parser)
    except CliFailure as exc:
        print("locate.py: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except xhalf.FunctionNotFound as exc:
        print("locate.py: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except xhalf.ArtifactError as exc:
        print("locate.py: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:  # e.g. `locate.py locate RAW | head`
        try:
            sys.stdout.close()
        except Exception:
            pass
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
