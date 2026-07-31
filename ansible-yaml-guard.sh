#!/usr/bin/env bash
#
# ansible-yaml-guard.sh
# ---------------------
# Drop-in gate between `ansible-galaxy install` and `ansible-playbook`.
#
# Parses EVERY yaml file under the given paths (including galaxy-installed
# roles), repairs mechanical defects, and aborts before the playbook runs if
# anything is structurally broken.
#
# Why this is needed: --syntax-check only follows STATIC includes. Files
# resolved at runtime (vars/Debian.yml, include_vars, with_first_found) and
# freshly-cloned galaxy roles are never parsed until they explode mid-run.
#
# USAGE
#   ./ansible-yaml-guard.sh [options] [paths...]      # default path: .
#
#   --fix           apply mechanical repairs in place (default: report only)
#   --backup        with --fix, keep .bak copies
#   --strict        treat duplicate keys / warnings as failure
#   --quiet         only print failures
#   --no-color
#
# TYPICAL INSERTION
#   ansible-galaxy install -r requirements.yml -p roles/
#   ./ansible-yaml-guard.sh --fix roles/ || exit 1     # roles are ephemeral
#   ./ansible-yaml-guard.sh . || exit 1                # your code: report only
#   ansible-playbook site.yml -i inventories/ubuntu
#
# EXIT CODES
#   0  clean
#   1  structurally broken yaml (or warnings under --strict)
#   2  bad usage / missing dependency
#
set -Eeuo pipefail

command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found" >&2; exit 2; }
python3 -c 'import yaml' 2>/dev/null || {
    echo "ERROR: PyYAML not importable by $(command -v python3)" >&2
    echo "       If ansible lives in a venv, run this with that venv's python." >&2
    exit 2
}

exec python3 - "$@" <<'PYEOF'
import argparse
import os
import pathlib
import re
import shutil
import sys

import yaml

# ---------------------------------------------------------------------------
# Directories that must never be parsed as YAML.
#   templates/ and files/  -> jinja source, not valid YAML by design
#   collections/ .git/     -> vendored or VCS noise
# ---------------------------------------------------------------------------
SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".cache", ".pytest_cache", "collections", "templates", "files",
}
SKIP_SUFFIX = (".j2", ".jinja", ".jinja2", ".tmpl", ".bak")

BARE_JINJA = re.compile(r"^(\s*(?:-\s+)?[\w.\-/]+:[ \t]+)(\{[{%].*)$")
BARE_JINJA_ITEM = re.compile(r"^(\s*-[ \t]+)(\{[{%].*)$")
BLOCK_HEADER = re.compile(r"(?:^|\s)[|>][+-]?\d*\s*(?:#.*)?$")

C = {"red": "\033[31m", "grn": "\033[32m", "yel": "\033[33m",
     "bold": "\033[1m", "off": "\033[0m"}


def paint(text, key, on):
    return f"{C[key]}{text}{C['off']}" if on else text


# ---------------------------------------------------------------------------
# Loader: ignores ansible's custom tags (!vault, !unsafe) so encrypted vars
# do not register as false failures, but still rejects duplicate keys.
# ---------------------------------------------------------------------------
class DuplicateKey(yaml.MarkedYAMLError):
    pass


# Ansible uses LibYAML (CSafeLoader) when available. Its wording differs from
# the pure-python parser for identical defects -- e.g. "did not find expected
# key" (C) vs "expected <block end>" (python). Match ansible so the message you
# see here is the message ansible gives you.
try:
    _BASE = yaml.CSafeLoader
    BACKEND = "libyaml (C) - same parser ansible uses"
except AttributeError:
    _BASE = yaml.SafeLoader
    BACKEND = "pure-python - ansible may word errors differently"


class Loader(_BASE):
    pass


def _no_dupes(loader, node, deep=False):
    out = {}
    for k_node, v_node in node.value:
        key = loader.construct_object(k_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            continue
        if key in out:
            raise DuplicateKey(
                context="while constructing a mapping",
                context_mark=node.start_mark,
                problem=f"found duplicate key {key!r}",
                problem_mark=k_node.start_mark,
            )
        out[key] = loader.construct_object(v_node, deep=deep)
    return out


Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dupes)
Loader.add_multi_constructor("!", lambda l, suffix, node: None)


class LooseLoader(_BASE):
    pass


LooseLoader.add_multi_constructor("!", lambda l, suffix, node: None)


# ---------------------------------------------------------------------------
def iter_yaml(paths):
    seen = set()
    for base in paths:
        root = pathlib.Path(base)
        if root.is_file():
            candidates = [root]
        else:
            candidates = sorted(root.rglob("*"))
        for p in candidates:
            if p.suffix not in (".yml", ".yaml"):
                continue
            if p.name.endswith(SKIP_SUFFIX) or not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            real = p.resolve()
            if real in seen:
                continue
            seen.add(real)
            yield p


def block_lines(lines):
    """1-based line numbers whose content lives inside a | or > block."""
    inside, indent_of_block = set(), None
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if indent_of_block is not None:
            if not stripped:
                inside.add(i)
                continue
            if len(line) - len(line.lstrip(" \t")) > indent_of_block:
                inside.add(i)
                continue
            indent_of_block = None
        if stripped and not stripped.startswith("#") and BLOCK_HEADER.search(line):
            indent_of_block = len(line) - len(line.lstrip(" \t"))
    return inside


def context_block(lines, lineno, col, radius=2):
    out = []
    lo, hi = max(1, lineno - radius), min(len(lines), lineno + radius)
    w = len(str(hi))
    for n in range(lo, hi + 1):
        mark = ">>" if n == lineno else "  "
        out.append(f"   {mark} {n:>{w}} | {lines[n-1].replace(chr(9), '--->')}")
        if n == lineno and col is not None:
            pad = "".join("    " if ch == "\t" else " " for ch in lines[n-1][:col])
            out.append(f"      {' ' * w} | {pad}^ here")
    return out


def describe(exc):
    pmark = getattr(exc, "problem_mark", None)
    cmark = getattr(exc, "context_mark", None)
    problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
    ctx = getattr(exc, "context", None)
    mark = pmark or cmark
    origin = cmark if (cmark and pmark and
                       (cmark.line, cmark.column) != (pmark.line, pmark.column)) else None
    return mark, origin, f"{problem}" + (f" ({ctx})" if ctx else "")


HINTS = (
    ("found unexpected end of stream",
     "a quoted string was opened and never closed - add the missing \" or '"),
    ("expected <block end>",
     "usually an unclosed quote on an EARLIER line swallowing this one, "
     "or an over-indented key"),
    ("did not find expected key",
     "TWO possible causes: (a) an unclosed quote on an EARLIER line swallowed "
     "everything down to here, or (b) this key's indentation does not line up "
     "with its siblings. Check the 'STARTED here' line above first."),
    ("did not find expected '-' indicator",
     "a key is at the wrong indent level inside a list item"),
    ("mapping values are not allowed here",
     "unquoted ': ' inside a value, or a key indented one space too far"),
    ("cannot start any token",
     "a TAB is being used for indentation"),
    ("while parsing a flow mapping",
     "a bare {{ jinja }} value - wrap the whole value in quotes"),
    ("found duplicate key",
     "the same key appears twice in one mapping; delete the wrong one"),
)


def hint_for(detail, origin=None, mark=None):
    extra = ""
    if origin and mark and origin.line != mark.line:
        extra = (f" >> The construct starting at line {origin.line+1} is the "
                 f"prime suspect, NOT line {mark.line+1}.")
    for needle, text in HINTS:
        if needle in detail:
            return text + extra
    return extra.strip() or None


def repair(text, rel, notes):
    lines = text.split("\n")
    skip = block_lines(lines)
    out = []
    for n, line in enumerate(lines, 1):
        if n in skip:
            out.append(line)
            continue
        body = line.lstrip(" \t")
        indent = line[: len(line) - len(body)]
        if "\t" in indent:
            indent = indent.replace("\t", "  ")
            notes.append(f"{rel}:{n}: tab indentation -> spaces")
        line = indent + body
        if not body.startswith("#"):
            m = BARE_JINJA.match(line) or BARE_JINJA_ITEM.match(line)
            if m and '"' not in m.group(2):
                line = f'{m.group(1)}"{m.group(2).rstrip()}"'
                notes.append(f"{rel}:{n}: quoted bare jinja")
        out.append(line.rstrip())
    return "\n".join(out).rstrip("\n") + "\n"


def galaxy_sanity(paths, colour):
    """Catch roles that ansible-galaxy left half-installed."""
    problems = []
    for base in paths:
        root = pathlib.Path(base)
        if not root.is_dir():
            continue
        rolesdirs = [root] if root.name == "roles" else list(root.glob("**/roles"))
        for rd in rolesdirs:
            if any(part in SKIP_DIRS for part in rd.parts):
                continue
            for role in sorted(p for p in rd.iterdir() if p.is_dir()):
                if role.name.startswith("."):
                    continue
                has_content = any(
                    (role / sub).exists()
                    for sub in ("tasks", "defaults", "meta", "handlers", "vars", "library")
                )
                if not has_content:
                    problems.append(f"{role}: role directory has no standard subdirs "
                                    f"(galaxy install may have failed)")
    return problems


def main():
    ap = argparse.ArgumentParser(prog="ansible-yaml-guard", add_help=True)
    ap.add_argument("paths", nargs="*", default=["."])
    ap.add_argument("--fix", action="store_true")
    ap.add_argument("--backup", action="store_true")
    ap.add_argument("--strict", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    paths = args.paths or ["."]
    for p in paths:
        if not pathlib.Path(p).exists():
            print(f"ERROR: no such path: {p}", file=sys.stderr)
            return 2

    colour = sys.stdout.isatty() and not args.no_color and os.environ.get("TERM") != "dumb"

    broken, warned, fixed, total = [], [], [], 0
    notes = []

    for path in iter_yaml(paths):
        total += 1
        rel = str(path)
        raw = path.read_bytes()
        if not raw.strip():
            continue

        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            broken.append((rel, f"not valid UTF-8: {exc}", None, None))
            continue

        if raw.startswith(b"\xef\xbb\xbf"):
            notes.append(f"{rel}:1: removed UTF-8 BOM")
        if b"\r\n" in raw or b"\r" in raw:
            notes.append(f"{rel}: CRLF -> LF")

        text = text.replace("\r\n", "\n").replace("\r", "\n")

        local_notes = []
        new = repair(text, rel, local_notes)
        notes.extend(local_notes)

        if new.encode("utf-8") != raw:
            fixed.append(path)
            if args.fix:
                if args.backup:
                    shutil.copy2(path, str(path) + ".bak")
                path.write_text(new, encoding="utf-8")

        candidate = new if args.fix else new  # repaired text is what we validate

        # hard parse
        try:
            list(yaml.load_all(candidate, Loader=LooseLoader))
        except yaml.YAMLError as exc:
            mark, origin, detail = describe(exc)
            broken.append((rel, detail, mark, origin, candidate.split("\n")))
            continue

        # duplicate keys: separate severity
        try:
            list(yaml.load_all(candidate, Loader=Loader))
        except DuplicateKey as exc:
            mark, origin, detail = describe(exc)
            warned.append((rel, detail, mark, origin, candidate.split("\n")))
        except yaml.YAMLError:
            pass

    galaxy_problems = galaxy_sanity(paths, colour)

    # ---------------- output ----------------
    if notes and not args.quiet:
        verb = "fixed" if args.fix else "fixable"
        for n in notes:
            print(paint(f"  {verb}  ", "grn", colour) + n)

    if galaxy_problems:
        print()
        for g in galaxy_problems:
            print(paint("  WARN  ", "yel", colour) + g)

    def report(bucket, label, tone):
        for rel, detail, mark, origin, lines in bucket:
            print()
            loc = f"{rel}:{mark.line+1}:{mark.column+1}" if mark else rel
            print(paint(label, tone, colour) + f"{loc}: {detail}")
            if mark and lines:
                print("\n".join(context_block(lines, mark.line + 1, mark.column)))
            if origin and lines:
                print(paint("        ...the construct that failed STARTED here:",
                            "yel", colour))
                print(f"        {rel}:{origin.line+1}:{origin.column+1}")
                print("\n".join(context_block(lines, origin.line + 1, origin.column,
                                              radius=1)))
            tip = hint_for(detail, origin, mark)
            if tip:
                print(paint("        HINT: ", "yel", colour) + tip)

    report(warned, "  WARN  ", "yel")
    report(broken, " BROKEN ", "red")

    print()
    print("-" * 68)
    print(f"parser: {BACKEND}")
    summary = (f"scanned {total} yaml file(s)  |  "
               f"{len(fixed)} {'repaired' if args.fix else 'repairable'}  |  "
               f"{len(warned)} warning(s)  |  {len(broken)} broken")
    print(summary)
    if fixed and not args.fix:
        print("re-run with --fix to apply mechanical repairs")
    if broken:
        print()
        print(paint("These need a human — auto-repair would have to GUESS at the", "bold", colour))
        print(paint("intended structure, and guessing wrong silently changes config.", "bold", colour))
    print("-" * 68)

    if broken:
        return 1
    if args.strict and (warned or galaxy_problems):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
PYEOF
