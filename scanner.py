#!/usr/bin/env python3
"""
WordPress scanner - JSON-first rewrite of cleaner.py.
Read-only check suite (cleaner.py `-t check`): -c NAMES
Clean actions (cleaner.py `-t clean`): --clean NAMES, dry run unless --apply
Exit code: 0 all ok, 1 a check found a mismatch, 2 a check or action had an error.
"""

import argparse
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
from datetime import datetime


def _text(value):
    """TimeoutExpired can carry bytes even with text=True."""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value or ""


def run_command(command, timeout=600):
    """Run a command given as an argument list (no shell, so names cannot inject).
    Returns structured result, does no logging/printing."""
    display = shlex.join(command)
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return {
            "command": display,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }
    except subprocess.TimeoutExpired as e:
        return {
            "command": display,
            "returncode": None,
            "stdout": _text(e.stdout),
            "stderr": _text(e.stderr) + f"\nTIMEOUT after {timeout}s",
        }
    except OSError as e:
        return {
            "command": display,
            "returncode": 127,
            "stdout": "",
            "stderr": f"Could not run command: {e}",
        }


def _wp_command(wp_bin, wp_path, *args):
    """Build a wp-cli argument list. wp_bin may contain arguments, e.g. "php wp-cli.phar".
    Plugins and themes of the inspected site are never loaded."""
    return shlex.split(wp_bin) + list(args) + ["--skip-plugins", "--skip-themes", f"--path={wp_path}"]


def _list_plugins(wp_path, wp_bin):
    """Return (regular plugin names, must-use/drop-in names, run_command result).
    `plugin list` includes must-use plugins, but verify-checksums and
    `plugin install` only handle wp-content/plugins."""
    result = run_command(_wp_command(
        wp_bin, wp_path, "plugin", "list", "--fields=name,status", "--format=json"))
    regular, special = [], []
    try:
        for item in json.loads(result["stdout"] or "[]"):
            (special if item["status"] in ("must-use", "dropin") else regular).append(item["name"])
    except (json.JSONDecodeError, KeyError, TypeError):
        result = {**result, "returncode": result["returncode"] or 1,
                  "stderr": result["stderr"] + "\nCould not parse plugin list JSON"}
    return regular, special, result


# --- plugin verification -------------------------------------------------
#
# Confirmed against two real runs (`wp plugin verify-checksums --all --format=json`):
#
# 1) Nothing wrong, some plugins not on wp.org (skip case):
#   Warning: Couldn't fetch response from https://downloads.wordpress.org/plugin-checksums/<slug>/<version>.json (HTTP code 404).
#   Warning: Could not retrieve the checksums for version <version> of plugin <slug>, skipping.
#   ...
#   Success: Verified 8 of 17 plugins (9 skipped).
#
# 2) A modified/added file found (failure case):
#   stdout: [{"plugin_name":"multimanager-wp","file":"test.php","message":"File was added"}]
#   stderr: Error: Only verified 11 of 12 plugins (1 failed)
#
# CORRECTION: an earlier version of this comment claimed the Warning:/
# Success:/Error: lines are confirmed on stderr. That was never actually
# verified, it was guessed from a plain terminal paste where both streams
# land in the same place and cannot be told apart. A real `2>/dev/null` test
# proved it wrong: the "Success: ..." summary line survived stderr being
# discarded, so it is on stdout. WP-CLI does not keep this consistent
# (success/log tend to go to stdout, warning/error tend to go to stderr), so
# splitting by file descriptor is the wrong approach. Instead: capture
# everything, clean it, and find the JSON array by its shape (starts with
# `[`), not by which stream it arrived on.
#
# Still unconfirmed: whether "File was added" is the only mismatch message
# string, or whether e.g. "File doesn't match" / "File is missing" also
# occur. The code below does not depend on the message text, it passes
# whatever WP-CLI reports straight through, so new message strings will show
# up fine without a code change.

SKIP_RE = re.compile(
    r"Could not retrieve the checksums for version (?P<version>\S+) of plugin (?P<plugin>\S+), skipping"
)
# Two known summary shapes:
#   "Success: Verified 8 of 17 plugins (9 skipped)."
#   "Error: Only verified 11 of 12 plugins (1 failed)"
SUMMARY_RE = re.compile(
    r"(?:Success:\s+|Error:\s+(?:Only\s+)?)"
    r"[Vv]erified (?P<checked>\d+) of (?P<total>\d+) plugins"
    r"(?:\s*\((?P<count>\d+)\s*(?P<label>skipped|failed)\))?"
)
ERROR_RE = re.compile(r"^Error: (?P<message>.+)$", re.MULTILINE)
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


def _clean_cli_text(text):
    """Strip stray ANSI color codes / carriage returns (e.g. from a progress
    indicator or colorized error text) that can land in wp-cli output."""
    return ANSI_RE.sub("", text).replace("\r", "").strip()


def _find_json_array(text):
    """Find the first valid JSON array of objects in text.
    Returns (value, raw_text, parse_failed). Stray "[" in warnings are skipped."""
    decoder = json.JSONDecoder()
    pos = text.find("[")
    while pos != -1:
        try:
            value, end = decoder.raw_decode(text, pos)
        except json.JSONDecodeError:
            pass
        else:
            if isinstance(value, list) and all(isinstance(v, dict) for v in value):
                return value, text[pos:end], False
        pos = text.find("[", pos + 1)
    return [], None, "[{" in text


def _verify_checksums(wp_path, wp_bin, *targets):
    """Run `plugin verify-checksums` for --all or for named plugins and parse the output."""
    result = run_command(_wp_command(wp_bin, wp_path, "plugin", "verify-checksums", *targets, "--format=json"))
    combined = _clean_cli_text(result["stdout"] + result["stderr"])

    skipped_plugins = [
        {
            "plugin": m.group("plugin"),
            "version": m.group("version"),
            "reason": "checksums not found on wp.org (404)",
        }
        for m in SKIP_RE.finditer(combined)
    ]

    summary = SUMMARY_RE.search(combined)
    failed_count = 0
    if summary and summary.group("label") == "failed":
        failed_count = int(summary.group("count"))
        skipped_count = len(skipped_plugins)
    elif summary and summary.group("label") == "skipped":
        skipped_count = int(summary.group("count"))
    else:
        skipped_count = len(skipped_plugins)

    mismatches, json_raw, parse_failed = _find_json_array(combined)

    # Don't let the summary line itself (which starts with "Error:" in the
    # failure case), or the JSON blob, get counted as a generic script error.
    remaining = combined
    if summary:
        remaining = remaining[: summary.start()] + remaining[summary.end() :]
    if json_raw:
        remaining = remaining.replace(json_raw, "")
    errors = ERROR_RE.findall(remaining)

    # Without a summary line (or mismatches) wp-cli did not really verify
    # anything, e.g. a PHP fatal error or a missing binary. Never report "ok".
    if result["returncode"] is None:
        errors.append("wp-cli timed out")
    elif summary is None and not mismatches:
        errors.append(f"No verification summary in wp-cli output (exit code {result['returncode']})")

    return {
        "result": result, "summary": summary, "errors": errors, "parse_failed": parse_failed,
        "skipped_plugins": skipped_plugins, "skipped_count": skipped_count,
        "failed_count": failed_count, "mismatches": mismatches,
    }


def _verify_each(wp_path, wp_bin, plugins):
    """Fallback when --all aborts (for instance an unreadable directory inside one plugin):
    verify plugin by plugin, so one broken plugin does not hide the others.
    Returns (merged run, verified names, unverifiable [{plugin, reason}])."""
    merged = {"skipped_plugins": [], "mismatches": [], "errors": [], "parse_failed": False}
    verified, unverifiable = [], []
    for name in plugins:
        if name.startswith("-"):
            unverifiable.append({"plugin": name, "reason": "name starts with a dash"})
            continue
        run = _verify_checksums(wp_path, wp_bin, name)
        if run["summary"] is None and not run["mismatches"]:
            unverifiable.append({"plugin": name, "reason": "; ".join(run["errors"])})
            continue
        merged["skipped_plugins"] += run["skipped_plugins"]
        merged["mismatches"] += run["mismatches"]
        merged["parse_failed"] = merged["parse_failed"] or run["parse_failed"]
        if not (run["mismatches"] or run["skipped_plugins"] or run["failed_count"]):
            verified.append(name)
    return merged, verified, unverifiable


def verify_plugins(wp_path, wp_bin="wp"):
    """Run `wp plugin verify-checksums --all` and return a structured result."""
    run = _verify_checksums(wp_path, wp_bin, "--all")
    result, summary = run["result"], run["summary"]
    all_plugins, must_use_plugins, list_result = _list_plugins(wp_path, wp_bin)

    note, verified_each, unverifiable = None, None, []
    aborted = summary is None and not run["mismatches"] and result["returncode"] is not None
    if aborted and list_result["returncode"] == 0 and all_plugins:
        merged, verified, unverifiable = _verify_each(wp_path, wp_bin, all_plugins)
        if len(unverifiable) < len(all_plugins):  # at least one plugin gave a result
            note = f"wp-cli aborted with --all ({'; '.join(run['errors'])}). Plugins were verified one by one."
            run = {**run, **merged, "errors": [], "failed_count": 0, "summary": None}
            verified_each = verified

    skipped_plugins, mismatches, errors = run["skipped_plugins"], run["mismatches"], list(run["errors"])
    failed_plugins = sorted({m["plugin_name"] for m in mismatches if m.get("plugin_name")})
    skipped_names = {p["plugin"] for p in skipped_plugins}
    if list_result["returncode"] != 0:
        errors.append(f"plugin list failed: {_clean_cli_text(list_result['stderr'])}")

    if verified_each is not None:
        verified_plugins = verified_each
        checked, total, skipped_count, failed_count = len(verified_each), len(all_plugins), len(skipped_plugins), len(failed_plugins)
    else:
        # verify-checksums never names the plugins that passed, only counts and
        # the names of skipped/failed ones. Get the full list separately and
        # subtract. Only when wp-cli finished (summary line printed): after an
        # abort nothing is known to be verified.
        verified_plugins = [p for p in all_plugins if p not in skipped_names and p not in failed_plugins] if summary else []
        checked = int(summary.group("checked")) if summary else None
        total = int(summary.group("total")) if summary else None
        skipped_count, failed_count = run["skipped_count"], run["failed_count"]

    if errors or run["parse_failed"]:
        status = "error"
    elif mismatches or failed_count or unverifiable:
        status = "mismatch"
    else:
        status = "ok"

    record = {
        "name": "verify_plugins",
        "command": result["command"],
        "status": status,
        "checked": checked,
        "total": total,
        "skipped": skipped_count,
        "skipped_plugins": skipped_plugins,
        "failed": failed_count,
        "failed_plugins": failed_plugins,
        "verified_plugins": verified_plugins,
        # wp-cli could not verify these (for instance an unreadable directory). Investigate.
        "unverifiable_plugins": unverifiable,
        # Not covered by verify-checksums, so not verified. Check them by hand.
        "unverified_must_use_plugins": must_use_plugins,
        "mismatches": mismatches,
        "errors": errors,
    }
    if note:
        record["note"] = note
    if run["parse_failed"]:
        # Keep the raw text only when something needs debugging, not on every run.
        record["raw_stdout"] = result["stdout"]
    return record


# --- check suite ----------------------------------------------------------
#
# Ports of cleaner.py's `-t check` functions. Statuses: "ok", "mismatch"
# (something to review) and "error" (the check itself failed). Purely
# informational checks (versions, lists) are "ok" unless they fail.
#
# NOT confirmed against a real site yet (written from memory of WP-CLI, please
# compare with a real run): the "Warning:/Success:/Error:" texts of
# `core verify-checksums`, the output of `config path` and `plugin path`, and
# the output of `user session list` for a user without sessions.

def _failure(result):
    return (f"{result['command']} failed (exit {result['returncode']}): "
            f"{_clean_cli_text(result['stderr'])}")


def _record(name, errors=None, mismatch=False, **data):
    errors = errors or []
    status = "error" if errors else "mismatch" if mismatch else "ok"
    return {"name": name, "status": status, **data, "errors": errors}


def _wp_json(wp_bin, wp_path, *args):
    """Run a wp-cli list command with --format=json. Returns (list of dicts, error)."""
    result = run_command(_wp_command(wp_bin, wp_path, *args, "--format=json"))
    if result["returncode"] != 0:
        return None, _failure(result)
    data, raw, parse_failed = _find_json_array(result["stdout"])
    if raw is None and (parse_failed or result["stdout"].strip()):
        return None, f"Could not parse JSON output of: {result['command']}"
    return data, None


def _wp_path_output(wp_bin, wp_path, *args):
    """Run a wp-cli command that prints one path. Returns (path, error)."""
    result = run_command(_wp_command(wp_bin, wp_path, *args))
    lines = result["stdout"].strip().splitlines()
    if result["returncode"] != 0 or not lines:
        return None, _failure(result)
    return lines[-1].strip(), None


def _describe_entries(directory, names):
    """Name, type, ctime and size of directory entries, oldest ctime first."""
    entries = []
    for name in names:
        try:
            st = os.lstat(os.path.join(directory, name))
        except OSError:
            continue  # vanished while scanning
        kind = "dir" if stat.S_ISDIR(st.st_mode) else "link" if stat.S_ISLNK(st.st_mode) else "file"
        entries.append({
            "name": name,
            "type": kind,
            "ctime": datetime.fromtimestamp(st.st_ctime).isoformat(timespec="seconds"),
            "size": st.st_size,
        })
    return sorted(entries, key=lambda e: (e["ctime"], e["name"]))


def _grep_file(path, regex):
    """Matching lines of a text file: [{"file", "line", "text"}]."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return [{"file": path, "line": n, "text": line.strip()}
                for n, line in enumerate(f, 1) if regex.search(line)]


MAX_SCAN_BYTES = 5 * 1024 * 1024


def _grep_php_tree(root, regex):
    """Matching lines in *.php files below root (bytes regex): [{"file", "line", "text"}]."""
    hits = []
    for folder, _dirs, files in os.walk(root):
        for filename in files:
            if not filename.endswith(".php"):
                continue
            path = os.path.join(folder, filename)
            try:
                if os.path.getsize(path) > MAX_SCAN_BYTES:
                    continue
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            hits += [{"file": os.path.relpath(path, root), "line": n,
                      "text": line.decode("utf-8", "replace").strip()[:200]}
                     for n, line in enumerate(data.splitlines(), 1) if regex.search(line)]
    return hits


def _core_details(wp_path, wp_bin):
    """Parse `wp core version --extra` into a dict. Returns (details, error)."""
    result = run_command(_wp_command(wp_bin, wp_path, "core", "version", "--extra"))
    if result["returncode"] != 0:
        return None, _failure(result)
    details = {}
    for line in result["stdout"].splitlines():
        key, sep, value = line.partition(":")
        if sep:
            details[key.strip()] = value.strip()
    return details, None


def check_wp_version(wp_path, wp_bin="wp"):
    details, err = _core_details(wp_path, wp_bin)
    if err:
        return _record("wp_version", [err])
    version = details.get("WordPress version")
    return _record("wp_version", [] if version else ["Could not find the WordPress version in the output"],
                   version=version, language=details.get("Package language"))


CONFIG_AUTO_UPDATE_RE = re.compile(r"^\s*define\s*\(.*WP_AUTO_UPDATE_")
# cleaner.py used the pattern "add_filter-*auto_update_plugin", which does not
# match real code. This matches add_filter('auto_update_plugin' / theme / core.
AUTO_UPDATE_FILTER_RE = re.compile(rb"add_filter\s*\(\s*['\"]auto_update_(plugin|theme|core)")


def check_auto_updates(wp_path, wp_bin="wp"):
    """Informational: where automatic updates are configured or overridden."""
    errors = []
    options, err = _wp_json(wp_bin, wp_path, "option", "list", "--search=auto_update_core*")
    errors += [err] if err else []

    config_path, err = _wp_path_output(wp_bin, wp_path, "config", "path")
    config_defines = []
    if err:
        errors.append(err)
    else:
        config_defines = _grep_file(config_path, CONFIG_AUTO_UPDATE_RE)

    plugins_dir, err = _wp_path_output(wp_bin, wp_path, "plugin", "path")
    overrides = []
    if err:
        errors.append(err)
    else:
        overrides = _grep_php_tree(os.path.dirname(plugins_dir), AUTO_UPDATE_FILTER_RE)

    return _record("auto_updates", errors,
                   note="Informational. config_defines: WP_AUTO_UPDATE_* in wp-config.php. "
                        "auto_update_overrides: PHP code under wp-content that turns automatic "
                        "updates on or off (add_filter auto_update_*). Check what each line returns.",
                   options=options or [], config_defines=config_defines, auto_update_overrides=overrides)


CORE_FILE_WARNING_RE = re.compile(r"^Warning: (?P<message>File [^:]+): (?P<file>.+)$", re.MULTILINE)


def verify_core(wp_path, wp_bin="wp"):
    result = run_command(_wp_command(wp_bin, wp_path, "core", "verify-checksums"))
    combined = _clean_cli_text(result["stdout"] + result["stderr"])

    files = [m.groupdict() for m in CORE_FILE_WARNING_RE.finditer(combined)]
    success = "verifies against checksums" in combined
    failed = "doesn't verify against checksums" in combined
    errors = [e for e in ERROR_RE.findall(combined) if "doesn't verify against checksums" not in e]

    if result["returncode"] is None:
        errors.append("wp-cli timed out")
    elif not (success or failed or files or errors):
        errors.append(f"No verification result in wp-cli output (exit code {result['returncode']})")

    return _record("verify_core", errors, mismatch=bool(files) or failed, files=files)


def check_plugins(wp_path, wp_bin="wp"):
    data, err = _wp_json(wp_bin, wp_path, "plugin", "list", "--fields=name,status,update,version")
    return _record("plugins", [err] if err else [], plugins=data or [])


def check_themes(wp_path, wp_bin="wp"):
    data, err = _wp_json(wp_bin, wp_path, "theme", "list", "--fields=name,status,update,version")
    return _record("themes", [err] if err else [], themes=data or [])


def check_users(wp_path, wp_bin="wp"):
    data, err = _wp_json(wp_bin, wp_path, "user", "list", "--role=administrator",
                         "--fields=ID,user_login,user_email,user_registered")
    return _record("users", [err] if err else [], administrators=data or [])


def _admin_sessions(wp_path, wp_bin):
    """Returns (administrators, sessions, error). administrators: one row per administrator with
    a session count. sessions: one row per active session (the token is left out, it is not needed)."""
    admins, err = _wp_json(wp_bin, wp_path, "user", "list", "--role=administrator", "--fields=ID,user_login")
    if err:
        return [], [], err
    administrators, sessions = [], []
    for admin in sorted(admins, key=lambda a: int(a["ID"])):
        who = {"ID": admin["ID"], "user_login": admin.get("user_login")}
        user_sessions, err = _wp_json(wp_bin, wp_path, "user", "session", "list", str(admin["ID"]))
        administrators.append({**who, "sessions": len(user_sessions or []), **({"error": err} if err else {})})
        for session in user_sessions or []:
            sessions.append({**who, **{k: v for k, v in session.items() if k != "token"}})
    return administrators, sessions, None


def check_admin_sessions(wp_path, wp_bin="wp"):
    """administrators: one row per administrator with a session count.
    sessions: one row per active session (empty when nobody is logged in)."""
    administrators, sessions, err = _admin_sessions(wp_path, wp_bin)
    if err:
        return _record("admin_sessions", [err])
    return _record("admin_sessions", administrators=administrators, sessions=sessions)


DISALLOW_FILE_MODS_RE = re.compile(
    r"^\s*define\s*\(\s*['\"]DISALLOW_FILE_MODS['\"]\s*,\s*(?P<value>[^)]+?)\s*\)", re.MULTILINE)


def check_disallow_file_mods(wp_path, wp_bin="wp"):
    """DISALLOW_FILE_MODS=true disables updates and installs in the Dashboard."""
    config_path, err = _wp_path_output(wp_bin, wp_path, "config", "path")
    if err:
        return _record("disallow_file_mods", [err])
    with open(config_path, encoding="utf-8", errors="replace") as f:
        match = DISALLOW_FILE_MODS_RE.search(f.read())  # PHP: the first define wins
    value = match.group("value") if match else None
    return _record("disallow_file_mods", mismatch=value is not None and value.lower() in ("true", "1"),
                   defined=match is not None, value=value, config_path=config_path)


def check_non_plugins(wp_path, wp_bin="wp"):
    """Files and directories in the plugins directory that `wp plugin list` does not know."""
    plugins_dir, err = _wp_path_output(wp_bin, wp_path, "plugin", "path")
    if err:
        return _record("non_plugins", [err])
    registered, _must_use, list_result = _list_plugins(wp_path, wp_bin)
    if list_result["returncode"] != 0:
        return _record("non_plugins", [_failure(list_result)])
    known = set(registered)
    # A single-file plugin "hello.php" is listed by wp-cli as "hello".
    unknown = [n for n in os.listdir(plugins_dir)
               if n != "index.php" and n not in known and (n[:-4] if n.endswith(".php") else n) not in known]
    return _record("non_plugins", mismatch=bool(unknown), plugins_dir=plugins_dir,
                   items=_describe_entries(plugins_dir, unknown))


WP_STANDARD_ROOT_FILES = {
    "index.php", "license.txt", "readme.html", "wp-activate.php",
    "wp-admin", "wp-blog-header.php", "wp-comments-post.php",
    "wp-config-sample.php", "wp-content", "wp-cron.php",
    "wp-includes", "wp-links-opml.php", "wp-load.php",
    "wp-login.php", "wp-mail.php", "wp-settings.php",
    "wp-signup.php", "wp-trackback.php", "xmlrpc.php",
    "php.ini", ".htaccess", ".htpasswd", "missing.html",
    "favicon.ico", "cgi-bin", "wp-config.php", ".user.ini", ".ftpaccess",
}


def check_non_wp_files(wp_path, wp_bin="wp"):
    """Files and directories in the site root that are not part of WordPress."""
    unknown = [n for n in os.listdir(wp_path) if n not in WP_STANDARD_ROOT_FILES]
    return _record("non_wp_files", mismatch=bool(unknown), items=_describe_entries(wp_path, unknown))


def check_unreadable_paths(wp_path, wp_bin="wp"):
    """Files and directories that nobody (or the current user) can read, for instance mode 0111.
    wp-cli and scanners cannot look inside them, and attackers use this to hide things."""
    found = []
    for folder, dirs, files in os.walk(wp_path):
        for name in dirs + files:
            path = os.path.join(folder, name)
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                continue
            is_dir = stat.S_ISDIR(st.st_mode)
            access = os.R_OK | os.X_OK if is_dir else os.R_OK
            if st.st_mode & 0o444 and os.access(path, access):
                continue
            try:
                owner = pwd.getpwuid(st.st_uid).pw_name
            except KeyError:
                owner = str(st.st_uid)
            found.append({
                "path": os.path.relpath(path, wp_path),
                "type": "dir" if is_dir else "file",
                "mode": f"{st.st_mode & 0o7777:04o}",
                "owner": owner,
                "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
            })
    return _record("unreadable_paths", mismatch=bool(found), items=sorted(found, key=lambda e: e["path"]))


# Same order as cleaner.py's `-t check`.
CHECKS = {
    "wp_version": check_wp_version,
    "auto_updates": check_auto_updates,
    "verify_core": verify_core,
    "verify_plugins": verify_plugins,
    "plugins": check_plugins,
    "themes": check_themes,
    "users": check_users,
    "admin_sessions": check_admin_sessions,
    "disallow_file_mods": check_disallow_file_mods,
    "non_plugins": check_non_plugins,
    "non_wp_files": check_non_wp_files,
    "unreadable_paths": check_unreadable_paths,
}
EXIT_CODES = {"ok": 0, "mismatch": 1, "error": 2}


def run_steps(registry, names, wp_path, wp_bin, *extra):
    """Run checks (extra = ()) or clean actions (extra = (apply,)). One crash does not stop the others."""
    results = []
    for name in names:
        try:
            results.append(registry[name](wp_path, wp_bin, *extra))
        except Exception as e:
            results.append(_record(name, [f"{type(e).__name__}: {e}"]))
    return results


# --- clean actions -------------------------------------------------------
#
# Ports of cleaner.py's `-t clean`. Every action is a function
# (wp_path, wp_bin, apply) that returns one record with an `actions` table.
# Without apply nothing is changed, the actions are only "planned".
# Row status: planned, done, skipped, failed. A failed row makes the record an error.
#
# Confirmed against a real run: `wp plugin install _patchstack --force` (a
# must-use plugin, not a wp.org slug) produced:
#   Warning: _patchstack: Plugin not found.
#   Warning: The '_patchstack' plugin could not be found.
#   Error: No plugins installed.
# The theme wording is NOT confirmed, it is assumed to be the same.
# Narrow on purpose: a bare "not found" also matches "wp: command not found".
NOT_ON_WPORG_RE = re.compile(r"(Plugin|Theme) not found|(plugin|theme) could not be found", re.IGNORECASE)
OLD_PLUGIN_MINUTES = 15
COMMENT_BATCH = 100


def _action(target, action, status, detail=""):
    return {"target": target, "action": action, "status": status, "detail": detail}


def _clean_record(name, actions, errors=None, **data):
    errors = list(errors or []) + [f"{a['target']}: {a['detail']}" for a in actions if a["status"] == "failed"]
    if not actions:
        data.setdefault("note", "Nothing to do")
    return _record(name, errors, actions=actions, **data)


def _wp_action(wp_path, wp_bin, apply, target, action, *args):
    """Run (apply) or plan (dry run) one wp-cli command. Returns an action row."""
    if target.startswith("-"):  # a hostile name must not become an option
        return _action(target, action, "skipped", "name starts with a dash")
    if not apply:
        return _action(target, action, "planned")
    result = run_command(_wp_command(wp_bin, wp_path, *args))
    if result["returncode"] == 0:
        return _action(target, action, "done")
    return _action(target, action, "failed", _clean_cli_text(result["stderr"] or result["stdout"]) or "unknown error")


def _remove_path(path, label, apply):
    """Remove a file or directory. Returns an action row, or None when it does not exist."""
    if not os.path.lexists(path):
        return None
    if not apply:
        return _action(label, "remove", "planned")
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.remove(path)
    except OSError as e:
        return _action(label, "remove", "failed", str(e))
    return _action(label, "remove", "done")


def reinstall_core(wp_path, wp_bin="wp", apply=False):
    """Replace wp-admin, wp-includes and the root core files with a fresh download (latest version)."""
    details, err = _core_details(wp_path, wp_bin)
    plugins_dir, err2 = _wp_path_output(wp_bin, wp_path, "plugin", "path")  # needs core, so ask before removing it
    if err or err2:
        return _record("reinstall_core", [e for e in (err, err2) if e])
    locale = details.get("Package language") or "en_US"
    download = ["core", "download", "--force", "--skip-content", "--version=latest", f"--locale={locale}"]
    actions = []

    if apply:
        # Prove that the download works before anything is removed.
        with tempfile.TemporaryDirectory(prefix="wp-core-") as tmp:
            preflight = run_command(_wp_command(wp_bin, tmp, *download))
        if preflight["returncode"] != 0:
            return _clean_record("reinstall_core", [_action("core download", "preflight", "failed",
                                 _clean_cli_text(preflight["stderr"] or preflight["stdout"]))])

    actions += [_remove_path(os.path.join(wp_path, d), d, apply) for d in ("wp-admin", "wp-includes")]
    actions.append(_wp_action(wp_path, wp_bin, apply, f"core (latest, {locale})", "download", *download))
    actions += [_remove_path(os.path.join(plugins_dir, d), f"plugins/{d}", apply) for d in ("hello.php", "hello-dolly")]
    return _clean_record("reinstall_core", [a for a in actions if a])


def _remove_inactive(kind, wp_path, wp_bin, apply):
    items, err = _wp_json(wp_bin, wp_path, kind, "list", "--status=inactive", "--fields=name")
    if err:
        return _record(f"remove_inactive_{kind}s", [err])
    actions = [_wp_action(wp_path, wp_bin, apply, item["name"], "delete", kind, "delete", item["name"])
               for item in items]
    return _clean_record(f"remove_inactive_{kind}s", actions)


def remove_inactive_plugins(wp_path, wp_bin="wp", apply=False):
    return _remove_inactive("plugin", wp_path, wp_bin, apply)


def remove_inactive_themes(wp_path, wp_bin="wp", apply=False):
    return _remove_inactive("theme", wp_path, wp_bin, apply)


def _reinstall_item(wp_path, kind, name, wp_bin):
    """Reinstall one plugin or theme with --force. Returns an action row."""
    if name.startswith("-"):
        return _action(name, "reinstall", "skipped", "name starts with a dash")
    result = run_command(_wp_command(wp_bin, wp_path, kind, "install", name, "--force"))
    combined = _clean_cli_text(result["stdout"] + result["stderr"])
    if result["returncode"] == 0:
        version = run_command(_wp_command(wp_bin, wp_path, kind, "get", name, "--field=version"))["stdout"].strip()
        return _action(name, "reinstall", "done", f"version {version or 'unknown'}")
    if NOT_ON_WPORG_RE.search(combined):
        return _action(name, "reinstall", "skipped", "not on wp.org")
    return _action(name, "reinstall", "failed", combined or "unknown error")


def reinstall_plugins(wp_path, wp_bin="wp", apply=False):
    """Reinstall only plugins that verify-checksums could compare with wp.org (verified or modified).
    Plugins without wp.org checksums (premium, renamed) are never reinstalled, so a plugin
    cannot be replaced by a different wp.org plugin with the same slug."""
    report = verify_plugins(wp_path, wp_bin)
    if report["status"] == "error":
        return _record("reinstall_plugins", ["verify_plugins failed: " + "; ".join(report["errors"])])
    actions = []
    for name in report["verified_plugins"] + report["failed_plugins"]:
        actions.append(_reinstall_item(wp_path, "plugin", name, wp_bin) if apply
                       else _action(name, "reinstall", "planned"))
    actions += [_action(p["plugin"], "reinstall", "skipped", "no checksums on wp.org") for p in report["skipped_plugins"]]
    dry_run_note = {} if apply else {"note": "Plugins removed by remove_inactive_plugins are not excluded in a dry run."}
    return _clean_record("reinstall_plugins", actions, **dry_run_note)


def reinstall_themes(wp_path, wp_bin="wp", apply=False):
    """Reinstall every theme. WP-CLI cannot verify themes, so a custom theme with a wp.org slug
    would be replaced. Check the dry run first."""
    themes, err = _wp_json(wp_bin, wp_path, "theme", "list", "--fields=name")
    if err:
        return _record("reinstall_themes", [err])
    actions = [_reinstall_item(wp_path, "theme", t["name"], wp_bin) if apply
               else _action(t["name"], "reinstall", "planned") for t in themes]
    return _clean_record("reinstall_themes", actions)


def destroy_admin_sessions(wp_path, wp_bin="wp", apply=False):
    """Destroy all sessions of all administrators. The detail column shows the IP address
    and login time of every session that is (or would be) destroyed."""
    administrators, sessions, err = _admin_sessions(wp_path, wp_bin)
    if err:
        return _record("destroy_admin_sessions", [err])
    actions = []
    for admin in administrators:
        own = [s for s in sessions if s["ID"] == admin["ID"]]
        if not own and "error" not in admin:
            actions.append(_action(admin["user_login"], "destroy sessions", "skipped", "no active sessions"))
            continue
        row = _wp_action(wp_path, wp_bin, apply, admin["user_login"], "destroy sessions",
                         "user", "session", "destroy", str(admin["ID"]), "--all")
        if own and row["status"] != "failed":
            row["detail"] = f"{len(own)} session(s): " + ", ".join(
                f"{s.get('ip', '?')} ({s.get('login_time', '?')})" for s in own)
        actions.append(row)
    return _clean_record("destroy_admin_sessions", actions)


def disable_comments(wp_path, wp_bin="wp", apply=False):
    """Close comments on all posts that have them open (post type post, like cleaner.py)."""
    posts, err = _wp_json(wp_bin, wp_path, "post", "list", "--post_status=any", "--fields=ID,comment_status")
    if err:
        return _record("disable_comments", [err])
    ids = [str(p["ID"]) for p in posts if p.get("comment_status") == "open"]
    actions = [_wp_action(wp_path, wp_bin, apply, f"{len(chunk)} posts", "close comments",
                          "post", "update", *chunk, "--comment_status=closed")
               for chunk in (ids[i:i + COMMENT_BATCH] for i in range(0, len(ids), COMMENT_BATCH))]
    return _clean_record("disable_comments", actions, posts_with_open_comments=len(ids))


def old_plugins(wp_path, wp_bin="wp", apply=False):
    """After a reinstall: plugin directories that were not written in the last minutes."""
    if not apply:
        return _record("old_plugins", note="Only meaningful after --apply (a dry run changes nothing).")
    plugins_dir, err = _wp_path_output(wp_bin, wp_path, "plugin", "path")
    if err:
        return _record("old_plugins", [err])
    cutoff = time.time() - OLD_PLUGIN_MINUTES * 60
    old = [e.name for e in os.scandir(plugins_dir)
           if e.is_dir(follow_symlinks=False) and e.stat(follow_symlinks=False).st_mtime < cutoff]
    return _record("old_plugins", items=_describe_entries(plugins_dir, old),
                   note=f"Plugins not installed or updated in the last {OLD_PLUGIN_MINUTES} minutes "
                        "(expected for plugins that are not on wp.org).")


# Same order as cleaner.py's `-t clean`.
CLEAN = {
    "reinstall_core": reinstall_core,
    "remove_inactive_plugins": remove_inactive_plugins,
    "remove_inactive_themes": remove_inactive_themes,
    "reinstall_plugins": reinstall_plugins,
    "reinstall_themes": reinstall_themes,
    "destroy_admin_sessions": destroy_admin_sessions,
    "disable_comments": disable_comments,
    "old_plugins": old_plugins,
    "non_plugins": lambda wp_path, wp_bin, apply: check_non_plugins(wp_path, wp_bin),
}


# --- text output ----------------------------------------------------------
#
# One generic renderer for all records: lists of objects become tables,
# lists of strings become one wrapped line, everything else key: value.
# Empty values are left out, the JSON output has them all.

def _cell(value):
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(map(str, value))
    if isinstance(value, dict):
        return json.dumps(value)
    return str(value)


def _table_lines(rows, pad):
    columns = list(dict.fromkeys(key for row in rows for key in row))
    cells = [[_cell(row.get(c)) for c in columns] for row in rows]
    widths = [max(len(c), *(len(row[i]) for row in cells)) for i, c in enumerate(columns)]
    return [pad + "  ".join(v.ljust(w) for v, w in zip(line, widths)).rstrip()
            for line in [columns] + cells]


def _record_lines(record):
    lines = [f"[{record['status'].upper()}] {record['name']}"]
    for key, value in record.items():
        if key in ("name", "status", "errors") or value in (None, "", [], {}):
            continue
        if isinstance(value, list) and all(isinstance(v, dict) for v in value):
            lines.append(f"  {key} ({len(value)}):")
            lines += _table_lines(value, "    ")
        elif isinstance(value, list):
            lines += textwrap.wrap(f"{key} ({len(value)}): {_cell(value)}", width=100,
                                   initial_indent="  ", subsequent_indent="    ")
        else:
            lines.append(f"  {key}: {_cell(value)}")
    lines += [f"  ERROR: {error}" for error in record["errors"]]
    return lines


def format_text(report):
    counts = {status: sum(r["status"] == status for r in report["results"]) for status in EXIT_CODES}
    mode = f" [{report['mode'].upper()}]" if "mode" in report else ""
    lines = [f"{report['path']}{mode}: {report['status'].upper()} "
             f"({', '.join(f'{n} {status}' for status, n in counts.items())})"]
    for record in report["results"]:
        lines += [""] + _record_lines(record)
    if report.get("mode") == "dry-run":
        lines += ["", "Dry run: nothing was changed. Add --apply to execute."]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="WordPress scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  scanner.py -c all -p /path/to/wp                  run all checks
  scanner.py -c verify_core,non_plugins             run some checks
  scanner.py --clean all                            dry run of all clean actions
  scanner.py --clean reinstall_core --apply         execute one clean action
  scanner.py -c all -f json | jq .                  JSON output""")
    parser.add_argument("-p", "--path", default=os.getcwd(), help="Path to the WordPress installation")
    parser.add_argument("--wp-bin", default="wp", help="wp-cli binary/command to use")
    parser.add_argument("-f", "--format", choices=["text", "json"], default="text", help="Output format (default: text)")
    parser.add_argument("-c", "--check", help="Comma separated checks to run, or all (default). Available: " + ", ".join(CHECKS))
    parser.add_argument("--clean", help="Comma separated clean actions to run, or all. Dry run unless --apply. Available: " + ", ".join(CLEAN))
    parser.add_argument("--apply", action="store_true", help="Execute the --clean actions (default: dry run)")
    if len(sys.argv) == 1:
        parser.print_help()
        return 0
    args = parser.parse_args()

    if args.check and args.clean:
        parser.error("use either --check or --clean")
    if args.apply and not args.clean:
        parser.error("--apply needs --clean")
    registry, selection = (CLEAN, args.clean) if args.clean else (CHECKS, args.check or "all")
    names = list(registry) if selection == "all" else [n.strip() for n in selection.split(",") if n.strip()]
    unknown = [n for n in names if n not in registry]
    if unknown:
        parser.error(f"unknown name(s): {', '.join(unknown)}. Available: {', '.join(registry)}")
    wp_path = os.path.abspath(args.path)
    if not os.path.isdir(wp_path):
        parser.error(f"not a directory: {wp_path}")

    results = run_steps(registry, names, wp_path, args.wp_bin, *((args.apply,) if args.clean else ()))
    status = max((r["status"] for r in results), key=EXIT_CODES.get, default="ok")
    report = {"path": wp_path, "status": status, "results": results}
    if args.clean:
        report["mode"] = "apply" if args.apply else "dry-run"
    print(format_text(report) if args.format == "text" else json.dumps(report, indent=2))
    return EXIT_CODES[status]


if __name__ == "__main__":
    sys.exit(main())
