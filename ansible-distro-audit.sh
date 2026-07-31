#!/usr/bin/env bash
#
# ansible-distro-audit.sh
# -----------------------
# Finds tasks that will explode when a RedHat-era playbook is pointed at
# Ubuntu (or vice versa):
#
#   * package-manager modules used WITHOUT an os_family guard
#     (dnf/yum on Ubuntu -> "Could not detect which major revision of dnf")
#   * include/import of *-RedHat.yml style files with no guard
#   * with_first_found lists that fall back to a RedHat file on Debian
#   * old key=value inline module syntax  (dnf: name=x state=present)
#   * become_user: root that is redundant with become: true
#
# This is a READ-ONLY reporter. It never edits your files.
#
# USAGE
#   ./ansible-distro-audit.sh [paths...]        # default: .
#     --target debian|redhat|both   which OS you now deploy to (default debian)
#     --quiet                       findings only, no summary of clean files
#     --no-color
#
# EXIT CODES
#   0  nothing that would break on the target OS
#   1  findings that will break
#   2  usage / dependency error
#
set -Eeuo pipefail

command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found" >&2; exit 2; }
python3 -c 'import yaml' 2>/dev/null || {
    echo "ERROR: PyYAML not importable by $(command -v python3)" >&2; exit 2; }

exec python3 - "$@" <<'PYEOF'
import argparse
import os
import pathlib
import re
import sys

import yaml

SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", "venv",
    ".tox", ".cache", "collections", "templates", "files", "molecule",
}
SKIP_SUFFIX = (".j2", ".jinja", ".jinja2", ".tmpl", ".bak")

# module -> (family it belongs to, portable replacement)
REDHAT_MODULES = {
    "dnf": "package", "dnf5": "package", "yum": "package",
    "yum_repository": "(no portable equivalent - guard it)",
    "rpm_key": "(no portable equivalent - guard it)",
    "dnf_config_manager": "(no portable equivalent - guard it)",
    "seboolean": "(SELinux: RedHat only - guard it)",
    "selinux": "(SELinux: RedHat only - guard it)",
    "sefcontext": "(SELinux: RedHat only - guard it)",
    "firewalld": "(use a firewall role, or guard it)",
}
DEBIAN_MODULES = {
    "apt": "package", "apt_key": "(deprecated - use deb822_repository)",
    "apt_repository": "(no portable equivalent - guard it)",
    "deb822_repository": "(no portable equivalent - guard it)",
    "dpkg_selections": "(no portable equivalent - guard it)",
    "ufw": "(use a firewall role, or guard it)",
}
OTHER_MODULES = {
    "zypper": "package", "zypper_repository": "(SUSE only - guard it)",
    "pacman": "package", "portage": "package", "pkgng": "package",
    "homebrew": "package",
}

GUARD_TOKENS = (
    "ansible_os_family", "ansible_distribution", "ansible_pkg_mgr",
    "ansible_facts", "os_family", "pkg_mgr", "ansible_system",
)

TASK_CHILD_KEYS = ("block", "rescue", "always")
INCLUDE_KEYS = (
    "include_tasks", "import_tasks", "include", "include_role", "import_role",
    "include_vars", "ansible.builtin.include_tasks", "ansible.builtin.import_tasks",
    "ansible.builtin.include_vars", "ansible.builtin.include_role",
    "ansible.builtin.import_role",
)

DISTRO_FILE_RE = re.compile(
    r"(redhat|centos|rocky|almalinux|fedora|rhel|debian|ubuntu|suse|sles)",
    re.I)

C = {"red": "\033[31m", "grn": "\033[32m", "yel": "\033[33m",
     "cyan": "\033[36m", "bold": "\033[1m", "off": "\033[0m"}


def paint(t, k, on):
    return f"{C[k]}{t}{C['off']}" if on else t


# ---------------------------------------------------------------------------
# Loader that records the source line of every mapping.
# ---------------------------------------------------------------------------
class LineLoader(yaml.SafeLoader):
    pass


def _mapping_with_lines(loader, node, deep=False):
    mapping = {}
    for k_node, v_node in node.value:
        key = loader.construct_object(k_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            continue
        mapping[key] = loader.construct_object(v_node, deep=deep)
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


LineLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping_with_lines)
LineLoader.add_multi_constructor("!", lambda l, s, n: None)


def iter_yaml(paths):
    seen = set()
    for base in paths:
        root = pathlib.Path(base)
        cands = [root] if root.is_file() else sorted(root.rglob("*"))
        for p in cands:
            if p.suffix not in (".yml", ".yaml") or not p.is_file():
                continue
            if p.name.endswith(SKIP_SUFFIX):
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            r = p.resolve()
            if r in seen:
                continue
            seen.add(r)
            yield p


def has_guard(when_stack):
    """True if any inherited or local when: mentions an OS fact."""
    for w in when_stack:
        items = w if isinstance(w, list) else [w]
        for item in items:
            if any(tok in str(item) for tok in GUARD_TOKENS):
                return True
    return False


def module_of(task, target):
    """Return (module_name, table) for the first distro-specific module key."""
    for key in task:
        if key == "__line__":
            continue
        short = key.split(".")[-1]
        for table in (REDHAT_MODULES, DEBIAN_MODULES, OTHER_MODULES):
            if short in table:
                return short, table
    return None, None


def walk_tasks(node, path, when_stack, findings, target, filename):
    """Recursively walk a task list."""
    if isinstance(node, list):
        for item in node:
            walk_tasks(item, path, when_stack, findings, target, filename)
        return
    if not isinstance(node, dict):
        return

    line = node.get("__line__", 0)
    local_when = node.get("when")
    stack = when_stack + ([local_when] if local_when is not None else [])

    # nested block/rescue/always
    child_found = False
    for ck in TASK_CHILD_KEYS:
        if ck in node:
            child_found = True
            walk_tasks(node[ck], path, stack, findings, target, filename)
    if child_found:
        return

    name = node.get("name", "")

    # --- distro-specific module ---
    mod, table = module_of(node, target)
    if mod:
        fam = ("redhat" if table is REDHAT_MODULES
               else "debian" if table is DEBIAN_MODULES else "other")
        breaks_here = (
            (target in ("debian", "both") and fam == "redhat") or
            (target in ("redhat", "both") and fam == "debian") or
            fam == "other"
        )
        if breaks_here and not has_guard(stack):
            findings.append({
                "sev": "BREAK", "file": filename, "line": line,
                "task": name, "what": f"module '{mod}' is {fam}-only and has no OS guard",
                "fix": f"use '{table[mod]}' or add: when: ansible_os_family == "
                       f"\"{'RedHat' if fam=='redhat' else 'Debian'}\"",
            })
        elif breaks_here:
            findings.append({
                "sev": "ok", "file": filename, "line": line, "task": name,
                "what": f"module '{mod}' is guarded", "fix": "",
            })

        # old key=value inline syntax
        for key in node:
            if key.split(".")[-1] == mod:
                val = node[key]
                if isinstance(val, str) and re.search(r"\w+=", val):
                    findings.append({
                        "sev": "STYLE", "file": filename, "line": line,
                        "task": name,
                        "what": f"'{mod}: {str(val)[:40]}' uses deprecated key=value syntax",
                        "fix": "rewrite as a YAML mapping with FQCN",
                    })

    # --- includes of distro-named files ---
    for ik in INCLUDE_KEYS:
        if ik in node:
            val = node[ik]
            target_name = val if isinstance(val, str) else (
                val.get("file") or val.get("name") or "" if isinstance(val, dict) else "")
            m = DISTRO_FILE_RE.search(str(target_name))
            if m and "{{" not in str(target_name) and not has_guard(stack):
                findings.append({
                    "sev": "BREAK", "file": filename, "line": line, "task": name,
                    "what": f"{ik} of distro-specific '{target_name}' with no OS guard",
                    "fix": "guard it, or use {{ ansible_os_family }}.yml with "
                           "with_first_found",
                })

    # --- with_first_found fallback that can land on a RedHat file ---
    wff = node.get("with_first_found") or node.get("loop")
    if wff:
        blob = str(wff)
        if DISTRO_FILE_RE.search(blob) and "default" not in blob.lower():
            findings.append({
                "sev": "WARN", "file": filename, "line": line, "task": name,
                "what": "with_first_found over distro files with no default.yml fallback",
                "fix": "add a default.yml at the end of the list",
            })

    # --- redundant become_user ---
    if node.get("become") in (True, "yes") and node.get("become_user") == "root":
        findings.append({
            "sev": "STYLE", "file": filename, "line": line, "task": name,
            "what": "become_user: root is redundant (root is the default)",
            "fix": "drop become_user",
        })


def extract_task_lists(doc):
    """Yield task lists from a playbook or a bare task file."""
    if isinstance(doc, list):
        if doc and isinstance(doc[0], dict) and any(
                k in doc[0] for k in ("hosts", "import_playbook")):
            for play in doc:
                if not isinstance(play, dict):
                    continue
                for sect in ("pre_tasks", "tasks", "post_tasks", "handlers"):
                    if sect in play:
                        yield play[sect], play.get("when")
        else:
            yield doc, None


def main():
    ap = argparse.ArgumentParser(prog="ansible-distro-audit")
    ap.add_argument("paths", nargs="*", default=["."])
    ap.add_argument("--target", choices=("debian", "redhat", "both"),
                    default="debian")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    paths = args.paths or ["."]
    for p in paths:
        if not pathlib.Path(p).exists():
            print(f"ERROR: no such path: {p}", file=sys.stderr)
            return 2

    colour = (sys.stdout.isatty() and not args.no_color
              and os.environ.get("TERM") != "dumb")

    findings, unparsed, scanned = [], [], 0

    for path in iter_yaml(paths):
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8-sig")
            docs = list(yaml.load_all(text, Loader=LineLoader))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            unparsed.append((str(path), str(exc).splitlines()[0]))
            continue
        for doc in docs:
            for tasks, play_when in extract_task_lists(doc):
                stack = [play_when] if play_when is not None else []
                walk_tasks(tasks, path, stack, findings, args.target, str(path))

    breaks = [f for f in findings if f["sev"] == "BREAK"]
    warns = [f for f in findings if f["sev"] == "WARN"]
    styles = [f for f in findings if f["sev"] == "STYLE"]
    oks = [f for f in findings if f["sev"] == "ok"]

    def emit(bucket, label, tone):
        for f in bucket:
            print()
            print(paint(f" {label} ", tone, colour) +
                  f" {f['file']}:{f['line']}")
            if f["task"]:
                print(f"          task: {f['task']}")
            print(f"          {f['what']}")
            if f["fix"]:
                print(paint(f"          FIX:  {f['fix']}", "cyan", colour))

    emit(breaks, "BREAKS", "red")
    emit(warns, " WARN ", "yel")
    if not args.quiet:
        emit(styles, "STYLE ", "yel")

    if unparsed:
        print()
        print(paint("Files that would not parse (run ansible-yaml-guard.sh):",
                    "bold", colour))
        for f, e in unparsed:
            print(f"  {f}: {e[:70]}")

    print()
    print("-" * 70)
    print(f"target OS: {args.target}   |   scanned {scanned} file(s)")
    print(f"{len(breaks)} will break   |   {len(warns)} warning(s)   |   "
          f"{len(styles)} style   |   {len(oks)} correctly guarded")
    print("-" * 70)

    return 1 if breaks else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
PYEOF
