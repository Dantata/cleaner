#!/usr/bin/env python3
"""
WordPress scanner - JSON-first rewrite of cleaner.py.
Built incrementally, one check at a time. Currently implemented: plugin verification.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys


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
    """Build a wp-cli argument list. wp_bin may contain arguments, e.g. "php wp-cli.phar"."""
    return shlex.split(wp_bin) + list(args) + [f"--path={wp_path}"]


def _list_plugins(wp_path, wp_bin):
    """Return (regular plugin names, must-use/drop-in names, run_command result).
    `plugin list` includes must-use plugins, but verify-checksums and
    `plugin install` only handle wp-content/plugins."""
    result = run_command(_wp_command(
        wp_bin, wp_path, "plugin", "list", "--fields=name,status", "--format=json",
        "--skip-plugins", "--skip-themes"))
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


def verify_plugins(wp_path, wp_bin="wp"):
    """Run `wp plugin verify-checksums --all` and return a structured result."""
    command = _wp_command(
        wp_bin, wp_path, "plugin", "verify-checksums", "--all",
        "--skip-plugins", "--skip-themes", "--format=json")
    result = run_command(command)
    combined = _clean_cli_text(result["stdout"] + result["stderr"])

    skipped_plugins = [
        {
            "plugin": m.group("plugin"),
            "version": m.group("version"),
            "reason": "checksums not found on wp.org (404)",
        }
        for m in SKIP_RE.finditer(combined)
    ]

    summary_match = SUMMARY_RE.search(combined)
    checked = int(summary_match.group("checked")) if summary_match else None
    total = int(summary_match.group("total")) if summary_match else None

    failed_count = 0
    if summary_match and summary_match.group("label") == "failed":
        failed_count = int(summary_match.group("count"))
        skipped_count = len(skipped_plugins)
    elif summary_match and summary_match.group("label") == "skipped":
        skipped_count = int(summary_match.group("count"))
    else:
        skipped_count = len(skipped_plugins)

    mismatches, json_raw, parse_failed = _find_json_array(combined)

    # Don't let the summary line itself (which starts with "Error:" in the
    # failure case), or the JSON blob, get counted as a generic script error.
    remaining = combined
    if summary_match:
        remaining = remaining[: summary_match.start()] + remaining[summary_match.end() :]
    if json_raw:
        remaining = remaining.replace(json_raw, "")
    errors = ERROR_RE.findall(remaining)

    # Without a summary line (or mismatches) wp-cli did not really verify
    # anything, e.g. a PHP fatal error or a missing binary. Never report "ok".
    if result["returncode"] is None:
        errors.append("wp-cli timed out")
    elif summary_match is None and not mismatches:
        errors.append(f"No verification summary in wp-cli output (exit code {result['returncode']})")

    # verify-checksums never names the plugins that passed, only counts and
    # the names of skipped/failed ones. Get the full list separately and
    # subtract, to produce actual OK plugin names.
    failed_plugins = sorted({m["plugin_name"] for m in mismatches if m.get("plugin_name")})
    skipped_names = {p["plugin"] for p in skipped_plugins}

    all_plugins, must_use_plugins, list_result = _list_plugins(wp_path, wp_bin)
    if list_result["returncode"] != 0:
        errors.append(f"plugin list failed: {_clean_cli_text(list_result['stderr'])}")
    verified_plugins = [p for p in all_plugins if p not in skipped_names and p not in failed_plugins]

    if errors or parse_failed:
        status = "error"
    elif mismatches or failed_count:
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
        # Not covered by verify-checksums, so not verified. Check them by hand.
        "unverified_must_use_plugins": must_use_plugins,
        "mismatches": mismatches,
        "errors": errors,
    }
    if parse_failed:
        # Keep the raw text only when something needs debugging, not on every run.
        record["raw_stdout"] = result["stdout"]
    return record


# --- plugin reinstall -----------------------------------------------------
#
# Ports cleaner.py's reinstall_plugins()/reinstall_plugin(), reformatted to
# three outcomes instead of the original's "updated to X (was Y)" text.
#
# Confirmed against a real run: `wp plugin install _patchstack --force` on a
# plugin that is not a wp.org slug (likely a must-use plugin, see _list_plugins) produced:
#   Warning: _patchstack: Plugin not found.
#   Warning: The '_patchstack' plugin could not be found.
#   Error: No plugins installed.
# Narrow on purpose: a bare "not found" also matches "wp: command not found".
NOT_ON_WPORG_RE = re.compile(r"Plugin not found|plugin could not be found", re.IGNORECASE)


def reinstall_plugin(wp_path, plugin_name, wp_bin="wp"):
    """Reinstall one plugin with --force. Returns a structured result."""
    result = run_command(_wp_command(
        wp_bin, wp_path, "plugin", "install", plugin_name, "--force",
        "--skip-plugins", "--skip-themes"))
    combined = _clean_cli_text(result["stdout"] + result["stderr"])

    if result["returncode"] == 0:
        version_result = run_command(_wp_command(
            wp_bin, wp_path, "plugin", "get", plugin_name, "--field=version",
            "--skip-plugins", "--skip-themes"))
        version = version_result["stdout"].strip() or "unknown"
        return {"plugin": plugin_name, "status": "success", "version": version}

    if NOT_ON_WPORG_RE.search(combined):
        return {"plugin": plugin_name, "status": "skipped", "reason": "not on wp.org"}

    return {"plugin": plugin_name, "status": "failed", "reason": combined.strip() or "unknown error"}


def reinstall_plugins(wp_path, wp_bin="wp"):
    """Reinstall every installed plugin, one wp-cli call each."""
    plugin_list, _must_use, list_result = _list_plugins(wp_path, wp_bin)
    if list_result["returncode"] != 0:
        return {
            "name": "reinstall_plugins",
            "command": list_result["command"],
            "error": f"plugin list failed: {_clean_cli_text(list_result['stderr'])}",
            "total": 0, "success": 0, "skipped": 0, "failed": 0, "results": [],
        }

    results = [reinstall_plugin(wp_path, plugin, wp_bin) for plugin in plugin_list]
    # Good news first, bad news last, same convention as the bash version's
    # _sort_by_status. Stable sort, order within each status is preserved.
    status_order = {"success": 0, "skipped": 1, "failed": 2}
    results.sort(key=lambda r: status_order.get(r["status"], 3))

    return {
        "name": "reinstall_plugins",
        "command": list_result["command"],
        "total": len(plugin_list),
        "success": sum(1 for r in results if r["status"] == "success"),
        "skipped": sum(1 for r in results if r["status"] == "skipped"),
        "failed": sum(1 for r in results if r["status"] == "failed"),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description="WordPress scanner - JSON output")
    parser.add_argument("-p", "--path", default=os.getcwd(), help="Path to the WordPress installation")
    parser.add_argument("--wp-bin", default="wp", help="wp-cli binary/command to use")
    args = parser.parse_args()

    report = {
        "path": args.path,
        "results": [verify_plugins(args.path, args.wp_bin)],
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
