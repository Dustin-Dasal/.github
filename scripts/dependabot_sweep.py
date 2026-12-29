#!/usr/bin/env python3
"""Sweep open Dependabot pull requests and merge only those that pass every gate."""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable, Sequence
from zoneinfo import ZoneInfo

CT = ZoneInfo("America/Chicago")
DEPENDABOT_PR_AUTHOR = "dependabot[bot]"
APP_BOT_SUFFIX = "[bot]"
TRUSTED_COMMIT_AUTHORS = frozenset({DEPENDABOT_PR_AUTHOR})
TRUSTED_COMMIT_COMMITTERS = frozenset({DEPENDABOT_PR_AUTHOR, "web-flow"})
MAJOR_LABEL = "dependabot-major"
WINDOW_START_HOUR = 6
WINDOW_END_HOUR = 23
WINDOW_START_MINUTE = 20
WINDOW_END_MINUTE = 50
MAX_WINDOW_WAIT_SECONDS = 35 * 60
UPDATE_BRANCH_MERGE_RE = re.compile(
    r"^Merge branch ['\"]?main['\"]? into .+",
    re.IGNORECASE,
)
TIER_A_ONLY_REPOS = frozenset(
    {
        "dustin-dasal/axiaos",
        "dustin-dasal/thewatchbill",
    }
)
BLOCKING_CHECK_CONCLUSIONS = frozenset(
    {
        "FAILURE",
        "FAILED",
        "ERROR",
        "ERRORED",
        "TIMED_OUT",
        "CANCELLED",
        "ACTION_REQUIRED",
        "PENDING",
        "STARTUP_FAILURE",
        "STALE",
    }
)

BLOCKED_PATH_MARKERS = (
    ".github/workflows/",
    "migrations/",
    "drizzle/",
    "prisma/",
    "archive/",
    "checker/",
    ".do/",
)
BLOCKED_PATH_SUBSTRINGS = (
    "auth",
    "session",
    "stripe",
    "billing",
    "payment",
    "privacy",
    "terms",
    "pricing",
    "checkout",
    "consent",
    "secret",
)
SENSITIVE_PACKAGE_MARKERS = (
    "auth",
    "oauth",
    "session",
    "passport",
    "jwt",
    "crypto",
    "bcrypt",
    "argon",
    "secret",
    "stripe",
    "paypal",
    "braintree",
    "payment",
    "billing",
    "twilio",
    "sendgrid",
    "resend",
    "nodemailer",
    "mailgun",
    "postmark",
    "smtp",
    "sms",
    "consent",
)
KNOWN_SENSITIVE_PACKAGES = frozenset(
    {
        "@auth/core",
        "@noble/curves",
        "@noble/hashes",
        "@sendgrid/mail",
        "@stripe/stripe-js",
        "argon2",
        "bcrypt",
        "cookie-session",
        "cryptography",
        "django-allauth",
        "express-session",
        "iron-session",
        "jose",
        "jsonwebtoken",
        "lucia",
        "next-auth",
        "nodemailer",
        "passport",
        "pycryptodome",
        "pyjwt",
        "pynacl",
        "resend",
        "sendgrid",
        "stripe",
        "twilio",
    }
)

VERSION_TOKEN = r"v?\d+(?:\.\d+)*(?:[A-Za-z0-9.+_-]*)"
FROM_TO_RE = re.compile(
    r"(?:bumps?|updates?)\s+"
    r"(?:\[(?P<pkg_link>[^\]]+)\]\([^)]+\)|"
    r"`(?P<pkg_tick>[^`]+)`|"
    r"(?P<pkg_bare>[A-Za-z0-9_@./-]+))"
    rf"\s+from\s+`?(?P<frm>{VERSION_TOKEN})`?\s+to\s+`?(?P<to>{VERSION_TOKEN})`?",
    re.IGNORECASE,
)
TITLE_BUMP_RE = re.compile(
    rf"bump\s+(?P<pkg>.+?)\s+from\s+(?P<frm>{VERSION_TOKEN})\s+to\s+(?P<to>{VERSION_TOKEN})",
    re.IGNORECASE,
)
METADATA_NAME_RE = re.compile(
    r"dependency-name:\s*[\"']?(?P<pkg>[^\"'\n]+)[\"']?",
    re.IGNORECASE,
)
METADATA_TYPE_RE = re.compile(
    r"update-type:\s*[\"']?(?P<kind>version-update:semver-[a-z]+)[\"']?",
    re.IGNORECASE,
)
TABLE_ROW_RE = re.compile(
    rf"^\|\s*`?(?P<pkg>[^|]+?)`?\s*\|\s*`?(?P<frm>{VERSION_TOKEN})`?\s*\|\s*`?(?P<to>{VERSION_TOKEN})`?\s*\|",
    re.MULTILINE,
)
GROUP_COUNT_RE = re.compile(r"\bwith\s+(?P<count>\d+)\s+updates?\b", re.IGNORECASE)
LOCKFILE_BASENAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "pipfile.lock",
        "go.sum",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
    }
)
LOCKFILE_FIELD_NAMES = frozenset(
    {
        "",
        "packages",
        "dependencies",
        "devdependencies",
        "optionaldependencies",
        "peerdependencies",
        "requires",
        "version",
        "resolved",
        "integrity",
        "dev",
        "optional",
        "peer",
        "engines",
        "license",
        "funding",
        "bin",
        "os",
        "cpu",
        "libc",
        "deprecated",
        "hasinstallscript",
        "workspaces",
        "name",
        "lockfileversion",
        "requirespython",
        "metadata",
        "checksum",
        "dependencies",
    }
)
NPM_LOCK_HEADER_RE = re.compile(
    r"""^\s*"(?P<key>[^"]+)"\s*:\s*\{\s*$"""
)
YARN_HEADER_RE = re.compile(
    r"""^"?((?:@[^/"'\s]+/)?[^@"'\s,]+)@"""
)
PNPM_HEADER_RE = re.compile(
    r"""^'?/?((?:@[^/'@\s]+/)?[^@/'\s]+)@"""
)
GO_SUM_RE = re.compile(r"^([^\s]+)\s+v[^\s]+")
TOML_NAME_RE = re.compile(r"""^name\s*=\s*["']([^"']+)["']""")
MANIFEST_PACKAGE_RES = (
    re.compile(r"""^\+\s*["']((?:@[^"']+/)?[^"']+)["']\s*:""", re.MULTILINE),
    re.compile(r"""^\+([A-Za-z0-9_.-]+)==""", re.MULTILINE),
)
MARKDOWN_LINK_RE = re.compile(r"^\[(?P<label>[^\]]+)\]\([^)]+\)$")
DETAILS_BLOCK_RE = re.compile(r"<details\b[^>]*>.*?</details>", re.IGNORECASE | re.DOTALL)
DEPENDABOT_CONFIG_PATHS = frozenset(
    {
        ".github/dependabot.yml",
        ".github/dependabot.yaml",
    }
)
VERSION_RE = re.compile(
    r"^v?(?P<major>\d+)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PackageUpdate:
    package: str
    from_version: str
    to_version: str
    update_type: str = ""


@dataclass
class CheckResult:
    name: str
    sha: str
    conclusion: str
    completed: bool
    source: str
    completed_at: str = ""
    started_at: str = ""
    check_id: int = 0


@dataclass
class SweepConfig:
    repo: str
    tier: str
    required_checks: list[str]
    max_merges: int = 1
    dry_run: bool = False
    block_major_version_bump_to: str = ""
    extra_sensitive_packages: str = ""
    merge_token: str = ""
    github_token: str = ""
    merge_actor: str = ""
    now: datetime | None = None
    clock: Callable[[], datetime | None] | None = None
    sleeper: Callable[[float], None] | None = None


@dataclass
class SweepOutcome:
    merged: list[int] = field(default_factory=list)
    skipped: list[tuple[int, str]] = field(default_factory=list)
    would_merge: list[int] = field(default_factory=list)
    labeled: list[int] = field(default_factory=list)
    updated: list[int] = field(default_factory=list)
    would_update: list[int] = field(default_factory=list)
    exit_code: int = 0


GhRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def log(message: str) -> None:
    print(message, flush=True)


def write_github_output(name: str, value: str) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as handle:
        handle.write(f"{name}={value}\n")


def parse_csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def resolve_now(config: SweepConfig) -> datetime | None:
    if config.clock is not None:
        return config.clock()
    return config.now


def now_in_chicago(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(CT)
    if now.tzinfo is None:
        return now.replace(tzinfo=CT)
    return now.astimezone(CT)


def is_within_merge_window(now: datetime | None = None) -> bool:
    current = now_in_chicago(now)
    if current.hour < WINDOW_START_HOUR or current.hour >= WINDOW_END_HOUR:
        return False
    if current.minute < WINDOW_START_MINUTE or current.minute > WINDOW_END_MINUTE:
        return False
    return True


def next_merge_window_open(now: datetime | None = None) -> datetime | None:
    current = now_in_chicago(now)
    if is_within_merge_window(current):
        return current
    candidate = current.replace(second=0, microsecond=0)
    if current.minute < WINDOW_START_MINUTE:
        candidate = candidate.replace(minute=WINDOW_START_MINUTE)
    else:
        candidate = (candidate.replace(minute=WINDOW_START_MINUTE) + timedelta(hours=1))
    if candidate <= current:
        candidate = candidate + timedelta(hours=1)
    if candidate.hour < WINDOW_START_HOUR or candidate.hour >= WINDOW_END_HOUR:
        return None
    if candidate.date() != current.date() and current.hour >= WINDOW_END_HOUR:
        return None
    return candidate


def seconds_until_merge_window(
    now: datetime | None = None,
    max_wait_seconds: int = MAX_WINDOW_WAIT_SECONDS,
) -> int | None:
    current = now_in_chicago(now)
    if is_within_merge_window(current):
        return 0
    opening = next_merge_window_open(current)
    if opening is None:
        return None
    wait_seconds = math.ceil((opening - current).total_seconds())
    if wait_seconds <= 0:
        wait_seconds = 1
    if wait_seconds > max_wait_seconds:
        return None
    return wait_seconds


def parse_dry_run_flag(cli_value: bool | None = None) -> bool:
    if cli_value is not None:
        return bool(cli_value)
    raw = os.environ.get("DRY_RUN")
    if raw is None or str(raw).strip() == "":
        return True
    return str(raw).strip().lower() not in {"0", "false", "no"}


def live_merge_token_problem(merge_token: str, github_token: str) -> str | None:
    token = (merge_token or "").strip()
    workflow_token = (github_token or "").strip()
    if not token:
        return (
            "Live merges need merge_token, a GitHub App installation token or "
            "personal access token that can trigger push workflows. The default "
            "GITHUB_TOKEN cannot start shopboard-cf CI and deploy after a merge. "
            "Refusing to merge."
        )
    if workflow_token and token == workflow_token:
        return (
            "merge_token matches GITHUB_TOKEN. A merge made with GITHUB_TOKEN "
            "does not trigger push-to-main CI. Refusing to merge."
        )
    return None


def time_window_decision(
    now: datetime | None = None, dry_run: bool = False
) -> tuple[bool, str]:
    current = now_in_chicago(now)
    stamp = current.strftime("%Y-%m-%d %H:%M %Z")
    inside = is_within_merge_window(current)
    if inside:
        return True, f"Inside the America/Chicago merge window at {stamp}."
    reason = (
        f"Outside the America/Chicago merge window at {stamp}. "
        "Merges run only from 06:20 through 22:50 CT, and only when the "
        "minute is between :20 and :50."
    )
    if dry_run:
        return True, reason + " dry_run is true, so the sweep will continue without merging."
    return False, reason + " Exiting cleanly and merging nothing."


def parse_version(value: str) -> tuple[int, int, int] | None:
    match = VERSION_RE.match(value.strip())
    if not match:
        return None
    return (
        int(match.group("major")),
        int(match.group("minor") or 0),
        int(match.group("patch") or 0),
    )


def is_semver_major(from_version: str, to_version: str) -> bool:
    start = parse_version(from_version)
    end = parse_version(to_version)
    if start is None or end is None:
        return False
    return end[0] > start[0]


def is_zero_x_minor_bump(from_version: str, to_version: str) -> bool:
    start = parse_version(from_version)
    end = parse_version(to_version)
    if start is None or end is None:
        return False
    return start[0] == 0 and end[0] == 0 and end[1] > start[1]


def versions_are_parseable(from_version: str, to_version: str) -> bool:
    return parse_version(from_version) is not None and parse_version(to_version) is not None


def compare_versions(left: str, right: str) -> int | None:
    parsed_left = parse_version(left)
    parsed_right = parse_version(right)
    if parsed_left is None or parsed_right is None:
        return None
    if parsed_left < parsed_right:
        return -1
    if parsed_left > parsed_right:
        return 1
    return 0


def strip_markdown_link(value: str) -> str:
    text = value.strip().strip("`").strip()
    match = MARKDOWN_LINK_RE.match(text)
    if match:
        return match.group("label").strip().strip("`").strip()
    return text


def normalize_package(name: str) -> str:
    return strip_markdown_link(name).lower()


def normalize_repo(name: str) -> str:
    return name.strip().lower()


def _clean_version(value: str) -> str:
    return value.strip().strip("`").rstrip(".,;:)")


def extract_updates(title: str, body: str, commit_messages: Iterable[str] = ()) -> list[PackageUpdate]:
    found: dict[tuple[str, str, str], PackageUpdate] = {}

    def add(package: str, from_version: str, to_version: str, update_type: str = "") -> None:
        package = strip_markdown_link(package)
        from_version = _clean_version(from_version)
        to_version = _clean_version(to_version)
        if not package or not from_version or not to_version:
            return
        if package.lower() in {"package", "from", "to", "dependency"}:
            return
        key = (normalize_package(package), from_version, to_version)
        existing = found.get(key)
        if existing and existing.update_type and not update_type:
            return
        found[key] = PackageUpdate(package, from_version, to_version, update_type)

    title_match = TITLE_BUMP_RE.search(title or "")
    if title_match and "group" not in title_match.group("pkg").lower():
        add(title_match.group("pkg"), title_match.group("frm"), title_match.group("to"))

    haystacks = [DETAILS_BLOCK_RE.sub("", body or ""), *(commit_messages or ())]
    for text in haystacks:
        for match in FROM_TO_RE.finditer(text):
            package = match.group("pkg_link") or match.group("pkg_tick") or match.group("pkg_bare")
            add(package, match.group("frm"), match.group("to"))
        for match in TABLE_ROW_RE.finditer(text):
            add(match.group("pkg"), match.group("frm"), match.group("to"))

        names = [m.group("pkg").strip() for m in METADATA_NAME_RE.finditer(text)]
        kinds = [m.group("kind").strip().lower() for m in METADATA_TYPE_RE.finditer(text)]
        if names and kinds and len(names) == len(kinds):
            for package, kind in zip(names, kinds):
                matched = False
                for key, update in list(found.items()):
                    if normalize_package(update.package) == normalize_package(package):
                        found[key] = PackageUpdate(
                            update.package,
                            update.from_version,
                            update.to_version,
                            kind,
                        )
                        matched = True
                if not matched:
                    add(package, "0.0.0", "0.0.0", kind)
        for package in names:
            if not any(
                normalize_package(update.package) == normalize_package(package)
                for update in found.values()
            ):
                add(package, "0.0.0", "0.0.0")

    return list(found.values())


def updates_include_major(updates: Sequence[PackageUpdate], title: str = "", body: str = "") -> bool:
    blob = f"{title}\n{body}".lower()
    if "version-update:semver-major" in blob or "semver-major" in blob:
        return True
    for update in updates:
        if update.update_type.endswith("semver-major"):
            return True
        if is_semver_major(update.from_version, update.to_version):
            return True
    return False


def conservative_version_block(updates: Sequence[PackageUpdate]) -> str | None:
    if not updates:
        return "Could not identify the packages this Dependabot pull request updates."
    for update in updates:
        if update.from_version == "0.0.0" and update.to_version == "0.0.0" and update.update_type:
            continue
        if not versions_are_parseable(update.from_version, update.to_version):
            return (
                f"{update.package} has unparseable versions "
                f"{update.from_version!r} -> {update.to_version!r}."
            )
        if is_zero_x_minor_bump(update.from_version, update.to_version):
            return (
                f"{update.package} is a 0.x minor bump "
                f"({update.from_version} -> {update.to_version}), which is treated as unsafe."
            )
    return None


def blocked_by_version_guard(updates: Sequence[PackageUpdate], guard: str) -> str | None:
    tokens = parse_csv(guard)
    if not tokens:
        return None
    for token in tokens:
        package_filter = ""
        prefix = token
        if ":" in token:
            package_filter, prefix = token.split(":", 1)
            package_filter = normalize_package(package_filter)
            prefix = prefix.strip()
        prefix = prefix.lstrip("v")
        if not prefix:
            continue
        for update in updates:
            if package_filter and normalize_package(update.package) != package_filter:
                continue
            target = update.to_version.lstrip("v")
            if target.startswith(prefix):
                return (
                    f"{update.package} would move to {update.to_version}, "
                    f"which matches the blocked version guard {token!r}."
                )
    return None


def path_is_blocked(path: str) -> bool:
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    lowered = normalized.lower()
    basename = lowered.rsplit("/", 1)[-1]
    if lowered.endswith(".sql"):
        return True
    if basename.startswith("wrangler") or basename.startswith("dockerfile") or basename == "fly.toml":
        return True
    if lowered in DEPENDABOT_CONFIG_PATHS or any(
        lowered.endswith(f"/{path}") for path in DEPENDABOT_CONFIG_PATHS
    ):
        return True
    padded = f"/{lowered}"
    for marker in BLOCKED_PATH_MARKERS:
        if lowered == marker.rstrip("/") or lowered.startswith(marker) or f"/{marker}" in padded:
            return True
    for needle in BLOCKED_PATH_SUBSTRINGS:
        if needle in lowered:
            return True
    return False


def blocked_paths(paths: Iterable[str]) -> list[str]:
    return [path for path in paths if path_is_blocked(path)]


def package_tokens(name: str) -> list[str]:
    return [token for token in re.split(r"[^a-z0-9]+", normalize_package(name)) if token]


def package_is_sensitive(name: str, extra_markers: Sequence[str] = ()) -> bool:
    normalized = normalize_package(name)
    if not normalized:
        return False
    if normalized in KNOWN_SENSITIVE_PACKAGES:
        return True
    tokens = set(package_tokens(normalized))
    markers = [normalize_package(marker) for marker in (*SENSITIVE_PACKAGE_MARKERS, *extra_markers)]
    for marker in markers:
        if not marker:
            continue
        if marker == normalized or marker in tokens:
            return True
        if len(marker) >= 4 and marker in normalized:
            return True
    return False


def sensitive_updates(
    updates: Sequence[PackageUpdate], extra_markers: Sequence[str] = ()
) -> list[str]:
    held: list[str] = []
    seen: set[str] = set()
    for update in updates:
        key = normalize_package(update.package)
        if key in seen:
            continue
        if package_is_sensitive(update.package, extra_markers):
            held.append(update.package)
            seen.add(key)
    return held


def changed_file_records(files: Sequence[Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for item in files:
        if isinstance(item, str):
            records.append({"filename": item, "patch": None, "previous_filename": ""})
        elif isinstance(item, dict) and item.get("filename"):
            records.append(
                {
                    "filename": str(item.get("filename") or ""),
                    "patch": item.get("patch"),
                    "previous_filename": str(item.get("previous_filename") or ""),
                }
            )
    return records


def changed_file_paths(files: Sequence[Any]) -> list[str]:
    paths: list[str] = []
    for record in changed_file_records(files):
        paths.append(record["filename"])
        if record.get("previous_filename"):
            paths.append(str(record["previous_filename"]))
    return paths


def is_lockfile_path(path: str) -> bool:
    basename = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return basename in LOCKFILE_BASENAMES


def _unique_packages(names: Iterable[str]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for name in names:
        key = normalize_package(name)
        if not key or key in seen or key in {"package", "from", "to", "dependency"}:
            continue
        if key in LOCKFILE_FIELD_NAMES:
            continue
        seen.add(key)
        found.append(name)
    return found


def package_name_from_npm_lock_key(key: str) -> str:
    text = (key or "").strip()
    if not text:
        return ""
    if "node_modules/" in text:
        return text.rsplit("node_modules/", 1)[-1].strip("/")
    if text.lower() in LOCKFILE_FIELD_NAMES:
        return ""
    return text


def _diff_payload(line: str) -> tuple[str, str]:
    if line.startswith(("+", "-", " ")):
        return line[0], line[1:]
    return " ", line


def packages_from_npm_lock_patch(patch: str) -> tuple[list[str], bool]:
    current = ""
    found: list[str] = []
    saw_change = False
    unidentified_change = False
    for raw in (patch or "").splitlines():
        if raw.startswith("@@"):
            current = ""
            continue
        marker, payload = _diff_payload(raw)
        header = NPM_LOCK_HEADER_RE.match(payload)
        if header:
            name = package_name_from_npm_lock_key(header.group("key"))
            if name:
                current = name
            continue
        if marker in {"+", "-"}:
            saw_change = True
            if current:
                found.append(current)
            else:
                unidentified_change = True
    return _unique_packages(found), bool(saw_change and unidentified_change)


def packages_from_line_lock_patch(
    patch: str, header_re: re.Pattern[str]
) -> tuple[list[str], bool]:
    current = ""
    found: list[str] = []
    saw_change = False
    unidentified_change = False
    for raw in (patch or "").splitlines():
        if raw.startswith("@@"):
            current = ""
            continue
        marker, payload = _diff_payload(raw)
        header = header_re.match(payload.strip())
        if header:
            current = header.group(1)
            if marker in {"+", "-"}:
                found.append(current)
            continue
        if marker in {"+", "-"}:
            saw_change = True
            if current:
                found.append(current)
            else:
                unidentified_change = True
    return _unique_packages(found), bool(saw_change and unidentified_change)


def npm_lock_package_map(text: str) -> dict[str, tuple[str, str, str, str]]:
    data = json.loads(text)
    mapped: dict[str, tuple[str, str, str, str]] = {}

    def absorb_v1(deps: Any, prefix: str = "") -> None:
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = str(meta.get("version") or "")
            key = f"{prefix}{name}@{version}"
            mapped[key] = (
                str(name),
                version,
                str(meta.get("resolved") or ""),
                str(meta.get("integrity") or ""),
            )
            absorb_v1(meta.get("dependencies"), prefix=f"{key}/")

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        for key, meta in packages.items():
            name = package_name_from_npm_lock_key(str(key))
            if not name or not isinstance(meta, dict):
                continue
            mapped[str(key)] = (
                name,
                str(meta.get("version") or ""),
                str(meta.get("resolved") or ""),
                str(meta.get("integrity") or ""),
            )
        return mapped
    absorb_v1(data.get("dependencies"))
    return mapped


def changed_names_from_maps(
    base_map: dict[str, Any], head_map: dict[str, Any]
) -> list[str]:
    names = []
    for key in sorted(set(base_map) | set(head_map)):
        if base_map.get(key) == head_map.get(key):
            continue
        entry = head_map.get(key) or base_map.get(key)
        if isinstance(entry, tuple) and entry:
            names.append(str(entry[0]))
        else:
            names.append(str(key).split("@", 1)[0] if "@" in str(key) and not str(key).startswith("@") else str(key))
    return _unique_packages(names)


def packages_from_lockfile_contents(path: str, base: str, head: str) -> list[str]:
    basename = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if basename == "package-lock.json":
        return changed_names_from_maps(npm_lock_package_map(base), npm_lock_package_map(head))
    if basename in {"composer.lock"}:
        def composer_map(text: str) -> dict[str, tuple[str, str]]:
            data = json.loads(text)
            mapped: dict[str, tuple[str, str]] = {}
            for section in ("packages", "packages-dev"):
                for item in data.get(section) or []:
                    if isinstance(item, dict) and item.get("name"):
                        name = str(item["name"])
                        version = str(item.get("version") or "")
                        mapped[f"{name}@{version}"] = (name, version)
            return mapped
        return changed_names_from_maps(composer_map(base), composer_map(head))
    if basename == "go.sum":
        def go_map(text: str) -> dict[str, tuple[str, str]]:
            mapped: dict[str, tuple[str, str]] = {}
            for line in text.splitlines():
                stripped = line.strip()
                match = GO_SUM_RE.match(stripped)
                if not match:
                    continue
                parts = stripped.split()
                module = match.group(1)
                version = parts[1] if len(parts) > 1 else ""
                mapped[f"{module} {version}"] = (module, stripped)
            return mapped
        return changed_names_from_maps(go_map(base), go_map(head))
    if basename in {"poetry.lock", "pipfile.lock", "cargo.lock", "gemfile.lock"}:
        def toml_map(text: str) -> dict[str, tuple[str, str]]:
            mapped: dict[str, tuple[str, str]] = {}
            current = ""
            version = ""
            body = ""
            def flush() -> None:
                if current:
                    mapped[f"{current}@{version or body}"] = (current, body)
            for line in text.splitlines():
                match = TOML_NAME_RE.match(line.strip())
                if match:
                    flush()
                    current = match.group(1)
                    version = ""
                    body = ""
                    continue
                if current:
                    body += line.strip() + "\n"
                    if line.strip().startswith("version"):
                        version = line.strip()
            flush()
            if basename == "pipfile.lock":
                data = json.loads(text)
                mapped = {}
                for section in ("default", "develop"):
                    for name, meta in (data.get(section) or {}).items():
                        version = ""
                        if isinstance(meta, dict):
                            version = str(meta.get("version") or "")
                        mapped[f"{name}@{version}"] = (str(name), json.dumps(meta, sort_keys=True))
            return mapped
        return changed_names_from_maps(toml_map(base), toml_map(head))
    if basename == "yarn.lock":
        def yarn_map(text: str) -> dict[str, tuple[str, str]]:
            mapped: dict[str, tuple[str, str]] = {}
            current_key = ""
            current_name = ""
            body = ""
            def flush() -> None:
                if current_key:
                    mapped[current_key] = (current_name, body)
            for line in text.splitlines():
                header = YARN_HEADER_RE.match(line.strip())
                if header and not line.startswith(" "):
                    flush()
                    current_key = line.strip()
                    current_name = header.group(1)
                    body = ""
                    continue
                if current_key:
                    body += line.strip() + "\n"
            flush()
            return mapped
        return changed_names_from_maps(yarn_map(base), yarn_map(head))
    if basename == "pnpm-lock.yaml":
        def pnpm_map(text: str) -> dict[str, tuple[str, str]]:
            mapped: dict[str, tuple[str, str]] = {}
            current_key = ""
            current_name = ""
            body = ""
            def flush() -> None:
                if current_key:
                    mapped[current_key] = (current_name, body)
            for line in text.splitlines():
                header = PNPM_HEADER_RE.match(line.strip())
                if header:
                    flush()
                    current_key = line.strip()
                    current_name = header.group(1)
                    body = ""
                    continue
                if current_key:
                    body += line.strip() + "\n"
            flush()
            return mapped
        return changed_names_from_maps(pnpm_map(base), pnpm_map(head))
    raise ValueError(f"Unsupported lockfile type {basename}")


def packages_from_lockfile_record(record: dict[str, Any]) -> tuple[list[str], str | None]:
    path = str(record.get("filename") or "")
    basename = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if basename not in LOCKFILE_BASENAMES:
        return [], f"Lockfile type {basename} cannot be inspected."
    base = record.get("base_content")
    head = record.get("head_content")
    if base is None or head is None or str(base).strip() == "" or str(head).strip() == "":
        return [], f"Could not read both sides of lockfile {path}."
    try:
        compared = packages_from_lockfile_contents(path, str(base), str(head))
    except Exception as exc:  # noqa: BLE001 - fail closed if contents cannot be compared
        return [], f"Could not compare lockfile {path} ({exc})."
    return compared, None


def packages_from_patch(patch: str) -> list[str]:
    found: list[str] = []
    for pattern in MANIFEST_PACKAGE_RES:
        for match in pattern.finditer(patch or ""):
            found.append(match.group(1).strip())
    return _unique_packages(found)


def grouped_update_count_problem(title: str, updates: Sequence[PackageUpdate]) -> str | None:
    match = GROUP_COUNT_RE.search(title or "")
    if not match:
        return None
    expected = int(match.group("count"))
    actual = len({normalize_package(update.package) for update in updates})
    if actual != expected:
        return (
            f"Grouped update count is {expected}, but {actual} package(s) could be identified."
        )
    return None


def lockfile_inspection_problem(files: Sequence[Any]) -> str | None:
    if files and all(isinstance(item, str) for item in files):
        return None
    for record in changed_file_records(files):
        path = record["filename"]
        if not is_lockfile_path(path):
            continue
        patch = record.get("patch")
        if patch is None or str(patch).strip() == "":
            return f"Lockfile {path} changed but its patch is missing."
    return None


def enrich_lockfile_records(
    files: Sequence[Any],
    details: dict[str, Any],
    client: Any,
) -> list[Any]:
    if not hasattr(client, "file_contents"):
        return list(files)
    base_sha = str(details.get("baseRefOid") or "")
    head_sha = str(details.get("headRefOid") or "")
    enriched: list[Any] = []
    for item in files:
        if not isinstance(item, dict) or not is_lockfile_path(str(item.get("filename") or "")):
            enriched.append(item)
            continue
        record = dict(item)
        path = str(record.get("filename") or "")
        if base_sha and head_sha:
            try:
                record["base_content"] = client.file_contents(path, base_sha)
                record["head_content"] = client.file_contents(path, head_sha)
            except Exception:  # noqa: BLE001 - evaluation will fail closed
                record["base_content"] = None
                record["head_content"] = None
        enriched.append(record)
    return enriched


def packages_from_changed_files(files: Sequence[Any]) -> tuple[list[str], str | None]:
    names: list[str] = []
    seen: set[str] = set()
    originals = {
        str(item.get("filename") or ""): item
        for item in files
        if isinstance(item, dict) and item.get("filename")
    }
    string_only = bool(files) and all(isinstance(item, str) for item in files)
    for record in changed_file_records(files):
        path = record["filename"]
        source = originals.get(path, record)
        if is_lockfile_path(path) and not string_only:
            extracted, problem = packages_from_lockfile_record(source)
            if problem:
                return [], problem
            for name in extracted:
                key = normalize_package(name)
                if key in seen:
                    continue
                seen.add(key)
                names.append(name)
            continue
        patch = record.get("patch")
        if not patch:
            continue
        for name in packages_from_patch(str(patch)):
            key = normalize_package(name)
            if key in seen:
                continue
            seen.add(key)
            names.append(name)
    return names, None


def is_github_app_bot(login: str) -> bool:
    value = (login or "").strip()
    return value.endswith(APP_BOT_SUFFIX) and value != DEPENDABOT_PR_AUTHOR


def is_dependabot_author(login: str | None) -> bool:
    return (login or "").strip() == DEPENDABOT_PR_AUTHOR


def commit_login(commit: dict[str, Any], field: str) -> str:
    actor = commit.get(field) or {}
    if isinstance(actor, dict):
        return str(actor.get("login") or "")
    return ""


def commit_message(commit: dict[str, Any]) -> str:
    nested = commit.get("commit") or {}
    return str(
        commit.get("messageHeadline")
        or nested.get("message")
        or commit.get("message")
        or ""
    )


def commit_parent_count(commit: dict[str, Any]) -> int:
    parents = commit.get("parents") or []
    if isinstance(parents, list):
        return len(parents)
    return 0


def commit_parent_sha(commit: dict[str, Any], index: int) -> str:
    parents = commit.get("parents") or []
    if not isinstance(parents, list) or index >= len(parents):
        return ""
    parent = parents[index]
    if isinstance(parent, dict):
        return str(parent.get("sha") or parent.get("oid") or "")
    return str(parent or "")


def commit_is_github_verified(commit: dict[str, Any]) -> bool:
    nested = commit.get("commit") or {}
    verification = nested.get("verification") or commit.get("verification") or {}
    if not isinstance(verification, dict):
        return False
    return verification.get("verified") is True


def looks_like_base_update_merge_commit(commit: dict[str, Any]) -> bool:
    if commit_parent_count(commit) != 2:
        return False
    first_line = commit_message(commit).splitlines()[0] if commit_message(commit) else ""
    return bool(UPDATE_BRANCH_MERGE_RE.match(first_line.strip()))


def is_base_update_merge_commit(
    commit: dict[str, Any],
    merge_actor: str = "",
    commit_on_main: Callable[[str], bool] | None = None,
) -> bool:
    if not looks_like_base_update_merge_commit(commit):
        return False
    actor = (merge_actor or "").strip()
    if not actor or not is_github_app_bot(actor):
        return False
    author = commit_login(commit, "author")
    committer = commit_login(commit, "committer")
    if author != actor or not is_github_app_bot(author) or committer != "web-flow":
        return False
    if not commit_is_github_verified(commit):
        return False
    second_parent = commit_parent_sha(commit, 1)
    if not second_parent or commit_on_main is None:
        return False
    try:
        return bool(commit_on_main(second_parent))
    except Exception:  # noqa: BLE001 - fail closed if main membership cannot be checked
        return False


def commits_are_trusted(
    commits: Sequence[dict[str, Any]],
    merge_actor: str = "",
    commit_on_main: Callable[[str], bool] | None = None,
) -> tuple[bool, str]:
    if not commits:
        return False, "The pull request commit list is empty."
    saw_dependabot_commit = False
    for commit in commits:
        sha = str(commit.get("sha") or commit.get("oid") or "unknown")
        author = commit_login(commit, "author")
        committer = commit_login(commit, "committer")
        if looks_like_base_update_merge_commit(commit):
            if is_base_update_merge_commit(commit, merge_actor, commit_on_main):
                continue
            return False, (
                f"Commit {sha} looks like a main update merge, but it was not created by "
                f"the merge_token identity {merge_actor or 'unknown'!r} with a GitHub-verified "
                "web-flow commit whose second parent is on main."
            )
        if author not in TRUSTED_COMMIT_AUTHORS or committer not in TRUSTED_COMMIT_COMMITTERS:
            return False, (
                f"Commit {sha} is authored by {author or 'unknown'!r} and committed by "
                f"{committer or 'unknown'!r}; every commit must be authored by dependabot[bot] "
                "and committed by dependabot[bot] or web-flow."
            )
        saw_dependabot_commit = True
    if not saw_dependabot_commit:
        return False, "The pull request has no trusted Dependabot commit."
    return True, (
        "Every non-merge commit is authored by dependabot[bot] and committed by "
        "dependabot[bot] or web-flow."
    )


def pull_request_is_cross_repository(details: dict[str, Any]) -> bool:
    if details.get("isCrossRepository") is True:
        return True
    head = str(details.get("headRepoFullName") or "")
    base = str(details.get("baseRepoFullName") or "")
    if not head or not base:
        return True
    return normalize_repo(head) != normalize_repo(base)


def alert_package_name(alert: dict[str, Any]) -> str:
    dependency = alert.get("dependency") or {}
    package = dependency.get("package") or {}
    return str(package.get("name") or "")


def alert_patched_version(alert: dict[str, Any]) -> str:
    vulnerability = alert.get("security_vulnerability") or {}
    patched = vulnerability.get("first_patched_version")
    if patched is None:
        return ""
    if isinstance(patched, dict):
        return str(patched.get("identifier") or "")
    return str(patched or "")


def package_addresses_open_alert(
    update: PackageUpdate, alerts: Sequence[dict[str, Any]]
) -> bool:
    matches = [
        alert
        for alert in alerts
        if normalize_package(alert_package_name(alert)) == normalize_package(update.package)
        and str(alert.get("state") or "open").lower() == "open"
    ]
    if not matches:
        return False
    known = [alert_patched_version(alert) for alert in matches if alert_patched_version(alert)]
    if not known:
        return False
    if not versions_are_parseable(update.to_version, known[0]):
        return False
    for patched in known:
        comparison = compare_versions(update.to_version, patched)
        if comparison is None:
            continue
        if comparison >= 0:
            return True
    return False


def tier_allows_updates(
    tier: str,
    updates: Sequence[PackageUpdate],
    alerts: Sequence[dict[str, Any]],
) -> tuple[bool, str]:
    normalized_tier = tier.strip().upper()
    conservative = conservative_version_block(updates)
    if conservative:
        return False, conservative
    if normalized_tier == "B":
        return True, "Tier B allows non-major security, minor, and patch updates."
    if normalized_tier != "A":
        return False, f"Unknown tier {tier!r}."
    missing = [
        update.package
        for update in updates
        if not package_addresses_open_alert(update, alerts)
    ]
    if missing:
        names = ", ".join(missing)
        return False, (
            "Tier A requires every updated package to address an open Dependabot "
            f"security alert with a patched version the target release satisfies. "
            f"These packages do not: {names}."
        )
    return True, "Tier A confirmed that every updated package addresses an open security alert."


def check_sort_key(check: CheckResult) -> tuple[str, int]:
    return (check.completed_at or check.started_at or "", check.check_id)


def latest_checks_by_name(
    checks: Sequence[CheckResult], head_sha: str
) -> dict[str, CheckResult]:
    latest: dict[str, CheckResult] = {}
    for check in checks:
        if check.sha.lower() != head_sha.lower() or not check.name:
            continue
        current = latest.get(check.name)
        if current is None or check_sort_key(check) >= check_sort_key(current):
            latest[check.name] = check
    return latest


def latest_check_for_name(
    name: str, checks: Sequence[CheckResult], head_sha: str
) -> CheckResult | None:
    return latest_checks_by_name(checks, head_sha).get(name)


def check_is_blocking(check: CheckResult) -> bool:
    if not check.completed:
        return True
    conclusion = (check.conclusion or "").upper()
    if conclusion in BLOCKING_CHECK_CONCLUSIONS:
        return True
    return conclusion not in {"SUCCESS", "NEUTRAL", "SKIPPED"}


def all_latest_checks_are_clean(
    checks: Sequence[CheckResult], head_sha: str
) -> tuple[bool, str]:
    latest = latest_checks_by_name(checks, head_sha)
    for name, check in latest.items():
        if check_is_blocking(check):
            state = check.conclusion or ("pending" if not check.completed else "unknown")
            return False, f"Check {name!r} is {state!r} on {head_sha}."
    return True, f"No failing or pending checks on {head_sha}."


def required_checks_are_green(
    required_checks: Sequence[str],
    checks: Sequence[CheckResult],
    head_sha: str,
) -> tuple[bool, str]:
    if not required_checks:
        return False, "required_checks is empty, so the sweep will not merge."
    if not head_sha:
        return False, "The pull request head SHA is missing."
    for name in required_checks:
        check = latest_check_for_name(name, checks, head_sha)
        if check is None:
            return False, f"Required check {name!r} is missing on {head_sha}."
        if not check.completed:
            return False, f"Required check {name!r} has not completed on {head_sha}."
        if check.conclusion.upper() != "SUCCESS":
            return False, (
                f"Required check {name!r} concluded {check.conclusion!r} on {head_sha}."
            )
    clean, clean_reason = all_latest_checks_are_clean(checks, head_sha)
    if not clean:
        return False, clean_reason
    return True, f"Every required check is SUCCESS on {head_sha}."


def merge_state_allows_merge(mergeable: str, merge_state_status: str) -> tuple[bool, str]:
    mergeable_value = (mergeable or "").upper()
    state_value = (merge_state_status or "").upper()
    if mergeable_value != "MERGEABLE":
        return False, f"mergeable is {mergeable_value or 'UNKNOWN'}, not MERGEABLE."
    if state_value != "CLEAN":
        return False, f"mergeStateStatus is {state_value or 'UNKNOWN'}, not CLEAN."
    return True, f"mergeable={mergeable_value}, mergeStateStatus={state_value}."


def merge_state_is_behind(mergeable: str, merge_state_status: str) -> bool:
    mergeable_value = (mergeable or "").upper()
    state_value = (merge_state_status or "").upper()
    return mergeable_value in {"MERGEABLE", "UNKNOWN", ""} and state_value == "BEHIND"


def latest_commit_is_pending_base_update(
    commits: Sequence[dict[str, Any]],
    checks: Sequence[CheckResult],
    head_sha: str,
    required_checks: Sequence[str],
    merge_actor: str = "",
    commit_on_main: Callable[[str], bool] | None = None,
) -> bool:
    if not commits:
        return False
    latest = commits[-1]
    if not is_base_update_merge_commit(latest, merge_actor, commit_on_main):
        return False
    checks_ok, _reason = required_checks_are_green(required_checks, checks, head_sha)
    return not checks_ok


def build_merge_command(pr_number: int, head_sha: str) -> list[str]:
    command = [
        "gh",
        "pr",
        "merge",
        str(pr_number),
        "--squash",
        "--delete-branch",
        "--match-head-commit",
        head_sha,
    ]
    if "--auto" in command or "--admin" in command:
        raise RuntimeError("Merge command must never include --auto or --admin.")
    return command


def _gh_env(token: str) -> dict[str, str]:
    env = os.environ.copy()
    env.pop("MERGE_TOKEN", None)
    env["GH_TOKEN"] = token
    env["GITHUB_TOKEN"] = token
    return env


def default_gh_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    token = os.environ.get("GITHUB_TOKEN", "") or os.environ.get("GH_TOKEN", "")
    return subprocess.run(
        list(args),
        check=False,
        capture_output=True,
        text=True,
        env=_gh_env(token),
    )


def merge_gh_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    token = os.environ.get("MERGE_TOKEN", "")
    return subprocess.run(
        list(args),
        check=False,
        capture_output=True,
        text=True,
        env=_gh_env(token),
    )


def flatten_paginated(data: Any) -> list[Any]:
    if isinstance(data, list) and data and isinstance(data[0], list):
        flattened: list[Any] = []
        for page in data:
            flattened.extend(page)
        return flattened
    if isinstance(data, list) and data and isinstance(data[0], dict):
        if all("check_runs" in page for page in data):
            runs: list[Any] = []
            for page in data:
                runs.extend(page.get("check_runs") or [])
            return runs
        if all("statuses" in page for page in data):
            statuses: list[Any] = []
            for page in data:
                statuses.extend(page.get("statuses") or [])
            return statuses
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if "check_runs" in data:
            return list(data.get("check_runs") or [])
        if "statuses" in data:
            return list(data.get("statuses") or [])
    return []


class GitHubClient:
    def __init__(
        self,
        repo: str,
        runner: GhRunner | None = None,
        merge_runner: GhRunner | None = None,
    ) -> None:
        self.repo = repo
        self.runner = runner or default_gh_runner
        self.merge_runner = merge_runner or merge_gh_runner

    def run(
        self,
        args: Sequence[str],
        allow_fail: bool = False,
        use_merge_token: bool = False,
    ) -> str:
        runner = self.merge_runner if use_merge_token else self.runner
        result = runner(args)
        if result.returncode != 0 and not allow_fail:
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(f"{' '.join(args)} failed: {detail}")
        return result.stdout

    def api_json(self, path: str, paginate: bool = False) -> Any:
        args = ["gh", "api", path]
        if paginate:
            args[2:2] = ["--paginate", "--slurp"]
        raw = self.run(args)
        if not raw.strip():
            return [] if paginate else {}
        data = json.loads(raw)
        if paginate:
            return flatten_paginated(data)
        return data

    def repo_default_branch(self) -> str:
        data = self.api_json(f"repos/{self.repo}")
        return str(data.get("default_branch") or "")

    def authenticated_login(self) -> str:
        try:
            raw = self.run(["gh", "api", "user"], use_merge_token=True)
            data = json.loads(raw or "{}")
        except Exception:  # noqa: BLE001 - installation tokens cannot call /user
            return ""
        if isinstance(data, dict):
            return str(data.get("login") or "")
        return ""

    def commit_is_on_main(self, sha: str) -> bool:
        if not sha:
            return False
        try:
            data = self.api_json(f"repos/{self.repo}/compare/{sha}...main")
        except Exception:  # noqa: BLE001 - fail closed if compare fails
            return False
        if not isinstance(data, dict):
            return False
        return str(data.get("status") or "") in {"ahead", "identical"}

    def list_open_prs(self) -> list[dict[str, Any]]:
        data = self.api_json(
            f"repos/{self.repo}/pulls?state=open&per_page=100",
            paginate=True,
        )
        pulls = data if isinstance(data, list) else []
        summaries: list[dict[str, Any]] = []
        for item in pulls:
            if not isinstance(item, dict):
                continue
            head = item.get("head") or {}
            base = item.get("base") or {}
            summaries.append(
                {
                    "number": item.get("number"),
                    "title": item.get("title"),
                    "isDraft": bool(item.get("draft")),
                    "author": {"login": ((item.get("user") or {}).get("login")) or ""},
                    "baseRefName": (base.get("ref") if isinstance(base, dict) else "") or "",
                    "headRefOid": (head.get("sha") if isinstance(head, dict) else "") or "",
                    "isCrossRepository": (
                        ((head.get("repo") or {}).get("full_name") or "")
                        != ((base.get("repo") or {}).get("full_name") or "")
                    ),
                    "headRepoFullName": ((head.get("repo") or {}).get("full_name")) or "",
                    "baseRepoFullName": ((base.get("repo") or {}).get("full_name")) or "",
                }
            )
        return summaries

    def pr_commits(self, number: int) -> list[dict[str, Any]]:
        data = self.api_json(
            f"repos/{self.repo}/pulls/{number}/commits?per_page=100",
            paginate=True,
        )
        return data if isinstance(data, list) else []

    def pr_details(self, number: int) -> dict[str, Any]:
        rest = self.api_json(f"repos/{self.repo}/pulls/{number}")
        view_raw = self.run(
            [
                "gh",
                "pr",
                "view",
                str(number),
                "--repo",
                self.repo,
                "--json",
                "mergeable,mergeStateStatus,isCrossRepository,headRepository,headRepositoryOwner",
            ]
        )
        view = json.loads(view_raw or "{}")
        head = rest.get("head") or {}
        base = rest.get("base") or {}
        head_repo = ((head.get("repo") or {}).get("full_name")) or ""
        base_repo = ((base.get("repo") or {}).get("full_name")) or self.repo
        commits = self.pr_commits(number)
        return {
            "number": rest.get("number") or number,
            "title": rest.get("title") or "",
            "body": rest.get("body") or "",
            "isDraft": bool(rest.get("draft")),
            "author": {"login": ((rest.get("user") or {}).get("login")) or ""},
            "baseRefName": (base.get("ref") if isinstance(base, dict) else "") or "",
            "baseRefOid": (base.get("sha") if isinstance(base, dict) else "") or "",
            "headRefOid": (head.get("sha") if isinstance(head, dict) else "") or "",
            "mergeable": view.get("mergeable") or "",
            "mergeStateStatus": view.get("mergeStateStatus") or "",
            "isCrossRepository": bool(view.get("isCrossRepository"))
            or (head_repo.lower() != base_repo.lower() if head_repo and base_repo else True),
            "headRepoFullName": head_repo,
            "baseRepoFullName": base_repo,
            "commits": commits,
        }

    def file_contents(self, path: str, ref: str) -> str:
        raw = self.run(
            [
                "gh",
                "api",
                "-H",
                "Accept: application/vnd.github.raw",
                f"repos/{self.repo}/contents/{path}?ref={ref}",
            ],
            allow_fail=True,
        )
        if raw.strip() and not raw.lstrip().startswith("{"):
            return raw
        meta = self.api_json(f"repos/{self.repo}/contents/{path}?ref={ref}")
        if not isinstance(meta, dict):
            raise RuntimeError(f"Could not read {path} at {ref}.")
        content = str(meta.get("content") or "")
        if content.strip():
            if str(meta.get("encoding") or "") == "base64":
                return base64.b64decode(content).decode("utf-8")
            return content
        blob_sha = str(meta.get("sha") or "")
        if not blob_sha:
            raise RuntimeError(f"Could not read {path} at {ref}: contents API returned no blob SHA.")
        blob = self.api_json(f"repos/{self.repo}/git/blobs/{blob_sha}")
        if not isinstance(blob, dict):
            raise RuntimeError(f"Could not read blob for {path} at {ref}.")
        blob_content = str(blob.get("content") or "")
        if not blob_content.strip():
            raise RuntimeError(f"Could not read blob for {path} at {ref}: empty content.")
        if str(blob.get("encoding") or "") == "base64":
            return base64.b64decode(blob_content).decode("utf-8")
        return blob_content

    def pr_files(self, number: int) -> list[dict[str, Any]]:
        data = self.api_json(
            f"repos/{self.repo}/pulls/{number}/files?per_page=100",
            paginate=True,
        )
        files = data if isinstance(data, list) else []
        records: list[dict[str, Any]] = []
        for item in files:
            if isinstance(item, dict) and item.get("filename"):
                records.append(
                    {
                        "filename": str(item["filename"]),
                        "previous_filename": str(item.get("previous_filename") or ""),
                        "patch": item.get("patch"),
                    }
                )
        return records

    def open_dependabot_alerts(self) -> list[dict[str, Any]]:
        data = self.api_json(
            f"repos/{self.repo}/dependabot/alerts?state=open&per_page=100",
            paginate=True,
        )
        return data if isinstance(data, list) else []

    def checks_for_sha(self, sha: str) -> list[CheckResult]:
        results: list[CheckResult] = []
        runs = self.api_json(
            f"repos/{self.repo}/commits/{sha}/check-runs?per_page=100",
            paginate=True,
        )
        if isinstance(runs, dict):
            runs = runs.get("check_runs") or []
        for run in runs or []:
            conclusion = str(run.get("conclusion") or run.get("status") or "")
            status = str(run.get("status") or "")
            results.append(
                CheckResult(
                    name=str(run.get("name") or ""),
                    sha=str(run.get("head_sha") or sha),
                    conclusion=conclusion,
                    completed=status.lower() == "completed",
                    source="check-run",
                    completed_at=str(run.get("completed_at") or ""),
                    started_at=str(run.get("started_at") or ""),
                    check_id=int(run.get("id") or 0),
                )
            )
        statuses = self.api_json(
            f"repos/{self.repo}/commits/{sha}/statuses?per_page=100",
            paginate=True,
        )
        if isinstance(statuses, dict):
            statuses = statuses.get("statuses") or []
        for status in statuses or []:
            context = str(status.get("context") or "")
            if not context:
                continue
            state = str(status.get("state") or "")
            results.append(
                CheckResult(
                    name=context,
                    sha=sha,
                    conclusion=state,
                    completed=state.lower() != "pending",
                    source="status",
                    completed_at=str(status.get("updated_at") or status.get("created_at") or ""),
                    started_at=str(status.get("created_at") or ""),
                    check_id=int(status.get("id") or 0),
                )
            )
        return results

    def ensure_major_label(self) -> None:
        listed = self.run(
            ["gh", "label", "list", "--repo", self.repo, "--json", "name"],
            allow_fail=True,
        )
        names = []
        if listed.strip():
            try:
                names = [item.get("name") for item in json.loads(listed)]
            except json.JSONDecodeError:
                names = []
        if MAJOR_LABEL in names:
            return
        created = self.runner(
            [
                "gh",
                "label",
                "create",
                MAJOR_LABEL,
                "--repo",
                self.repo,
                "--color",
                "B60205",
                "--description",
                "Dependabot semver-major update; do not auto-merge",
            ]
        )
        if created.returncode != 0:
            log(
                f"Could not create label {MAJOR_LABEL}: "
                f"{(created.stderr or created.stdout).strip()}"
            )

    def add_major_label(self, number: int) -> None:
        self.ensure_major_label()
        result = self.runner(
            [
                "gh",
                "pr",
                "edit",
                str(number),
                "--repo",
                self.repo,
                "--add-label",
                MAJOR_LABEL,
            ]
        )
        if result.returncode != 0:
            log(
                f"Could not add {MAJOR_LABEL} to PR #{number}: "
                f"{(result.stderr or result.stdout).strip()}"
            )

    def merge_pr(self, number: int, head_sha: str) -> None:
        command = build_merge_command(number, head_sha)
        command.extend(["--repo", self.repo])
        self.run(command, use_merge_token=True)

    def update_pr_branch(self, number: int, head_sha: str) -> None:
        self.run(
            [
                "gh",
                "api",
                "--method",
                "PUT",
                f"repos/{self.repo}/pulls/{number}/update-branch",
                "-f",
                f"expected_head_sha={head_sha}",
            ],
            use_merge_token=True,
        )


def commit_messages_from_pr(details: dict[str, Any]) -> list[str]:
    messages: list[str] = []
    for commit in details.get("commits") or []:
        nested = commit.get("commit") or {}
        message = (
            commit.get("messageHeadline")
            or nested.get("message")
            or commit.get("message")
            or ""
        )
        body = commit.get("messageBody") or ""
        combined = f"{message}\n{body}".strip()
        if combined:
            messages.append(combined)
    return messages


def evaluate_pull_request(
    details: dict[str, Any],
    files: Sequence[Any],
    checks: Sequence[CheckResult],
    alerts: Sequence[dict[str, Any]],
    config: SweepConfig,
    default_branch: str,
    allow_behind: bool = False,
    merge_actor: str = "",
    commit_on_main: Callable[[str], bool] | None = None,
) -> tuple[bool, str, bool]:
    number = int(details["number"])
    author = ((details.get("author") or {}).get("login")) or ""
    if details.get("isDraft"):
        return False, f"PR #{number} is a draft.", False
    if not is_dependabot_author(author):
        return False, f"PR #{number} author is {author!r}, not dependabot[bot].", False
    if pull_request_is_cross_repository(details):
        return False, f"PR #{number} is a cross-repository or fork pull request.", False
    commits_ok, commits_reason = commits_are_trusted(
        details.get("commits") or [],
        merge_actor=merge_actor or config.merge_actor,
        commit_on_main=commit_on_main,
    )
    if not commits_ok:
        return False, f"PR #{number} skipped: {commits_reason}", False
    base = str(details.get("baseRefName") or "")
    if base != "main" or default_branch != "main":
        return False, (
            f"PR #{number} targets {base!r}; the default branch is {default_branch!r}. "
            "Only pull requests targeting main are eligible."
        ), False

    updates = extract_updates(
        str(details.get("title") or ""),
        str(details.get("body") or ""),
        commit_messages_from_pr(details),
    )
    group_problem = grouped_update_count_problem(str(details.get("title") or ""), updates)
    if group_problem:
        return False, f"PR #{number} skipped: {group_problem}", False
    file_packages, file_problem = packages_from_changed_files(files)
    if file_problem:
        return False, f"PR #{number} skipped: {file_problem}", False
    lockfile_problem = lockfile_inspection_problem(files)
    if lockfile_problem:
        return False, f"PR #{number} skipped: {lockfile_problem}", False
    is_major = updates_include_major(
        updates,
        str(details.get("title") or ""),
        str(details.get("body") or ""),
    )
    if is_major:
        return False, f"PR #{number} is a semver-major update.", True

    conservative = conservative_version_block(updates)
    if conservative:
        return False, f"PR #{number} skipped: {conservative}", False

    guard_reason = blocked_by_version_guard(updates, config.block_major_version_bump_to)
    if guard_reason:
        return False, f"PR #{number} skipped: {guard_reason}", False

    paths = changed_file_paths(files)
    if not paths:
        return False, f"PR #{number} skipped: changed-file list is empty or could not be fetched.", False

    denied = blocked_paths(paths)
    if denied:
        shown = ", ".join(denied[:8])
        extra = "" if len(denied) <= 8 else f" (+{len(denied) - 8} more)"
        return False, f"PR #{number} touches blocked paths: {shown}{extra}.", False

    held = sensitive_updates(updates, parse_csv(config.extra_sensitive_packages))
    extra_held = [
        name
        for name in file_packages
        if package_is_sensitive(name, parse_csv(config.extra_sensitive_packages))
        and name not in held
    ]
    held.extend(extra_held)
    if held:
        names = ", ".join(held)
        return False, (
            f"PR #{number} updates sensitive dependencies that need human review: {names}."
        ), False

    allowed, tier_reason = tier_allows_updates(config.tier, updates, alerts)
    if not allowed:
        return False, f"PR #{number} skipped: {tier_reason}", False

    mergeable_value = str(details.get("mergeable") or "")
    merge_state = str(details.get("mergeStateStatus") or "")
    behind = merge_state_is_behind(mergeable_value, merge_state)
    if not (allow_behind and behind):
        mergeable_ok, mergeable_reason = merge_state_allows_merge(
            mergeable_value,
            merge_state,
        )
        if not mergeable_ok:
            return False, f"PR #{number} skipped: {mergeable_reason}", False

    head_sha = str(details.get("headRefOid") or "")
    checks_ok, checks_reason = required_checks_are_green(
        config.required_checks, checks, head_sha
    )
    if not checks_ok:
        return False, f"PR #{number} skipped: {checks_reason}", False

    if behind:
        return True, (
            f"PR #{number} is otherwise eligible on {head_sha} but is behind main. "
            f"{tier_reason} {checks_reason}"
        ), False
    return True, (
        f"PR #{number} passed every gate on {head_sha}. {tier_reason} {checks_reason}"
    ), False


def tier_allowed_for_repo(repo: str, tier: str) -> tuple[bool, str]:
    if normalize_repo(repo) in TIER_A_ONLY_REPOS and tier.strip().upper() != "A":
        return False, (
            f"{repo} is a live-customer repository and only accepts tier A. "
            f"Refusing tier {tier!r}."
        )
    return True, ""


def wait_for_merge_window(config: SweepConfig) -> tuple[bool, str]:
    now = resolve_now(config)
    proceed, window_message = time_window_decision(now, config.dry_run)
    if proceed:
        return True, window_message
    wait_seconds = seconds_until_merge_window(now)
    if wait_seconds is None:
        return False, window_message
    opening = next_merge_window_open(now)
    stamp = opening.strftime("%Y-%m-%d %H:%M %Z") if opening else "the next window"
    log(
        f"{window_message} Waiting {wait_seconds} second(s) until {stamp} "
        "so this live run can merge inside the existing window."
    )
    sleeper = config.sleeper or time.sleep
    sleeper(wait_seconds)
    if config.clock is None and config.now is not None:
        config.now = now_in_chicago(config.now) + timedelta(seconds=wait_seconds)
    proceed, window_message = time_window_decision(resolve_now(config), dry_run=False)
    if not proceed:
        # A truncated or early wake can land just before :20. Sleep one more
        # second and re-check so the run continues only inside the window.
        sleeper(1)
        if config.clock is None and config.now is not None:
            config.now = now_in_chicago(config.now) + timedelta(seconds=1)
        proceed, window_message = time_window_decision(resolve_now(config), dry_run=False)
    return proceed, window_message


def resolve_merge_actor(config: SweepConfig, client: GitHubClient) -> str:
    actor = (config.merge_actor or "").strip()
    if actor:
        return actor
    login = ""
    if hasattr(client, "authenticated_login"):
        login = str(client.authenticated_login() or "")
    return login.strip()


def inspect_open_dependabot_prs(
    gh: GitHubClient,
    config: SweepConfig,
    default_branch: str,
    alerts: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    pull_requests = sorted(gh.list_open_prs(), key=lambda item: int(item["number"]))
    inspected: list[dict[str, Any]] = []
    commit_on_main = getattr(gh, "commit_is_on_main", None)
    for summary in pull_requests:
        number = int(summary["number"])
        author = ((summary.get("author") or {}).get("login")) or ""
        if summary.get("isDraft") or not is_dependabot_author(author):
            continue
        if str(summary.get("baseRefName") or "") != "main":
            continue
        details = gh.pr_details(number)
        try:
            files = enrich_lockfile_records(gh.pr_files(number), details, gh)
        except Exception as exc:  # noqa: BLE001 - fail closed on file fetch errors
            inspected.append(
                {
                    "number": number,
                    "eligible": False,
                    "reason": f"PR #{number} skipped: could not fetch changed files ({exc}).",
                    "is_major": False,
                    "behind": False,
                    "head_sha": "",
                    "details": details,
                    "files": [],
                    "checks": [],
                }
            )
            continue
        head_sha = str(details.get("headRefOid") or "")
        checks = gh.checks_for_sha(head_sha) if head_sha else []
        eligible, reason, is_major = evaluate_pull_request(
            details,
            files,
            checks,
            alerts,
            config,
            default_branch,
            allow_behind=True,
            merge_actor=config.merge_actor,
            commit_on_main=commit_on_main,
        )
        behind = merge_state_is_behind(
            str(details.get("mergeable") or ""),
            str(details.get("mergeStateStatus") or ""),
        )
        inspected.append(
            {
                "number": number,
                "eligible": eligible,
                "reason": reason,
                "is_major": is_major,
                "behind": behind,
                "head_sha": head_sha,
                "details": details,
                "files": files,
                "checks": checks,
            }
        )
    return inspected


def candidate_needs_live_action(
    item: dict[str, Any],
    config: SweepConfig,
    commit_on_main: Callable[[str], bool] | None = None,
) -> bool:
    if not item.get("eligible"):
        return False
    if item.get("behind"):
        if not config.dry_run and not is_github_app_bot(config.merge_actor):
            return False
        commits = (item.get("details") or {}).get("commits") or []
        return not latest_commit_is_pending_base_update(
            commits,
            item.get("checks") or [],
            str(item.get("head_sha") or ""),
            config.required_checks,
            merge_actor=config.merge_actor,
            commit_on_main=commit_on_main,
        )
    return True


def run_sweep(config: SweepConfig, client: GitHubClient | None = None) -> SweepOutcome:
    outcome = SweepOutcome()
    if config.dry_run:
        proceed, window_message = time_window_decision(resolve_now(config), dry_run=True)
        log(window_message)
    else:
        token_problem = live_merge_token_problem(config.merge_token, config.github_token)
        if token_problem:
            log(token_problem)
            outcome.exit_code = 1
            write_github_output("merged_count", "0")
            return outcome

    if config.tier.strip().upper() not in {"A", "B"}:
        log(f"tier must be A or B, got {config.tier!r}.")
        outcome.exit_code = 1
        write_github_output("merged_count", "0")
        return outcome
    repo_ok, repo_reason = tier_allowed_for_repo(config.repo, config.tier)
    if not repo_ok:
        log(repo_reason)
        outcome.exit_code = 1
        write_github_output("merged_count", "0")
        return outcome
    if not config.required_checks:
        log("required_checks is empty. Refusing to merge anything.")
        outcome.exit_code = 1
        write_github_output("merged_count", "0")
        return outcome
    if config.max_merges < 1:
        log("max_merges is less than 1, so the sweep will merge nothing.")
        write_github_output("merged_count", "0")
        return outcome

    gh = client or GitHubClient(config.repo)
    if not config.dry_run:
        config.merge_actor = resolve_merge_actor(config, gh)
        if not config.merge_actor:
            log(
                "Live merges need the merge_token identity so base-update commits "
                "can be verified. Refusing to merge."
            )
            outcome.exit_code = 1
            write_github_output("merged_count", "0")
            return outcome

    default_branch = gh.repo_default_branch()
    alerts: list[dict[str, Any]] = []
    if config.tier.strip().upper() == "A":
        alerts = gh.open_dependabot_alerts()
        log(f"Loaded {len(alerts)} open Dependabot alert(s) for Tier A.")

    if not config.dry_run:
        proceed, window_message = time_window_decision(resolve_now(config), dry_run=False)
        if not proceed:
            wait_seconds = seconds_until_merge_window(resolve_now(config))
            if wait_seconds is None:
                log(window_message)
                write_github_output("merged_count", "0")
                return outcome
            preview = inspect_open_dependabot_prs(gh, config, default_branch, alerts)
            log(f"Found {len(preview)} Dependabot pull request(s) in {config.repo}.")
            commit_on_main = getattr(gh, "commit_is_on_main", None)
            if not any(
                candidate_needs_live_action(item, config, commit_on_main) for item in preview
            ):
                log(
                    window_message
                    + " No eligible pull request to merge or update, so this run will not wait."
                )
                write_github_output("merged_count", "0")
                return outcome
            proceed, window_message = wait_for_merge_window(config)
            log(window_message)
            if not proceed:
                write_github_output("merged_count", "0")
                return outcome

    pull_requests = inspect_open_dependabot_prs(gh, config, default_branch, alerts)
    log(f"Found {len(pull_requests)} Dependabot pull request(s) in {config.repo}.")

    merges_done = 0
    updated_this_run: set[int] = set()
    commit_on_main = getattr(gh, "commit_is_on_main", None)
    for item in pull_requests:
        if merges_done >= config.max_merges:
            log(f"Reached max_merges={config.max_merges}. Stopping.")
            break
        number = int(item["number"])
        details = gh.pr_details(number)
        try:
            files = enrich_lockfile_records(gh.pr_files(number), details, gh)
        except Exception as exc:  # noqa: BLE001 - fail closed on file fetch errors
            reason = f"PR #{number} skipped: could not fetch changed files ({exc})."
            log(reason)
            outcome.skipped.append((number, reason))
            continue
        head_sha = str(details.get("headRefOid") or "")
        previous_head = str(item.get("head_sha") or "")
        if previous_head and head_sha and previous_head != head_sha:
            log(
                f"PR #{number} head moved from {previous_head} to {head_sha} "
                "after the first eligibility check. Re-evaluating the new head."
            )
        checks = gh.checks_for_sha(head_sha) if head_sha else []
        eligible, reason, is_major = evaluate_pull_request(
            details,
            files,
            checks,
            alerts,
            config,
            default_branch,
            allow_behind=True,
            merge_actor=config.merge_actor,
            commit_on_main=commit_on_main,
        )
        if is_major and not config.dry_run:
            gh.add_major_label(number)
            outcome.labeled.append(number)
        elif is_major and config.dry_run:
            log(f"DRY RUN: would label PR #{number} as {MAJOR_LABEL}, but dry_run forbids writes.")
        if not eligible:
            log(reason)
            outcome.skipped.append((number, reason))
            continue

        behind = merge_state_is_behind(
            str(details.get("mergeable") or ""),
            str(details.get("mergeStateStatus") or ""),
        )
        if behind:
            commits = details.get("commits") or []
            if number in updated_this_run:
                reason = (
                    f"PR #{number} already received a branch update in this sweep. "
                    "Waiting for CI on the new head."
                )
                log(reason)
                outcome.skipped.append((number, reason))
                continue
            if latest_commit_is_pending_base_update(
                commits,
                checks,
                head_sha,
                config.required_checks,
                merge_actor=config.merge_actor,
                commit_on_main=commit_on_main,
            ):
                reason = (
                    f"PR #{number} already has a main update on {head_sha} and CI "
                    "has not passed on that head yet. Skipping another update."
                )
                log(reason)
                outcome.skipped.append((number, reason))
                continue
            if outcome.updated or outcome.would_update:
                reason = (
                    f"PR #{number} skipped: this sweep already updated one behind-main "
                    "pull request."
                )
                log(reason)
                outcome.skipped.append((number, reason))
                continue
            if not config.dry_run and not is_github_app_bot(config.merge_actor):
                reason = (
                    f"PR #{number} is behind main. The PAT fallback can merge clean "
                    "pull requests, but it cannot create a trusted base-update commit. "
                    "Behind-main updates need the dedicated GitHub App."
                )
                log(reason)
                outcome.skipped.append((number, reason))
                continue
            if config.dry_run:
                log(
                    f"DRY RUN: would update PR #{number} from main at {head_sha}, "
                    "but dry_run forbids writes."
                )
                outcome.would_update.append(number)
                continue
            proceed, window_message = time_window_decision(resolve_now(config), dry_run=False)
            if not proceed:
                log(window_message)
                log(f"Time window closed before updating PR #{number}. Stopping.")
                break
            log(
                f"Updating PR #{number} from main at {head_sha}. "
                "A later sweep can merge after CI passes on the new head."
            )
            gh.update_pr_branch(number, head_sha)
            updated_this_run.add(number)
            outcome.updated.append(number)
            continue

        command = build_merge_command(number, head_sha)
        if config.dry_run:
            log(f"DRY RUN: would merge PR #{number} with: {' '.join(command)}")
            outcome.would_merge.append(number)
            merges_done += 1
            continue

        proceed, window_message = time_window_decision(resolve_now(config), dry_run=False)
        if not proceed:
            log(window_message)
            log(f"Time window closed before merging PR #{number}. Stopping.")
            break

        log(f"Merging PR #{number} with: {' '.join(command)}")
        gh.merge_pr(number, head_sha)
        outcome.merged.append(number)
        merges_done += 1
        log(f"Merged PR #{number} at {head_sha}.")

    if config.dry_run:
        log(
            f"Dry run finished. Would merge {len(outcome.would_merge)} pull request(s); "
            f"would update {len(outcome.would_update)} behind-main pull request(s); "
            "merged none."
        )
    else:
        log(
            f"Sweep finished. Merged {len(outcome.merged)} pull request(s); "
            f"updated {len(outcome.updated)} behind-main pull request(s)."
        )
    write_github_output("merged_count", "0" if config.dry_run else str(len(outcome.merged)))
    return outcome


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--tier", default=os.environ.get("TIER", ""))
    parser.add_argument(
        "--required-checks", default=os.environ.get("REQUIRED_CHECKS", "")
    )
    parser.add_argument(
        "--max-merges",
        type=int,
        default=int(os.environ.get("MAX_MERGES", "1") or "1"),
    )
    parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        default=None,
    )
    parser.add_argument(
        "--no-dry-run",
        dest="dry_run",
        action="store_false",
    )
    parser.add_argument(
        "--block-major-version-bump-to",
        default=os.environ.get("BLOCK_MAJOR_VERSION_BUMP_TO", ""),
    )
    parser.add_argument(
        "--extra-sensitive-packages",
        default=os.environ.get("EXTRA_SENSITIVE_PACKAGES", ""),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.repo:
        log("GITHUB_REPOSITORY or --repo is required.")
        return 1
    config = SweepConfig(
        repo=args.repo,
        tier=args.tier,
        required_checks=parse_csv(args.required_checks),
        max_merges=args.max_merges,
        dry_run=parse_dry_run_flag(args.dry_run),
        block_major_version_bump_to=args.block_major_version_bump_to,
        extra_sensitive_packages=args.extra_sensitive_packages,
        merge_token="" if parse_dry_run_flag(args.dry_run) else os.environ.get("MERGE_TOKEN", ""),
        github_token=os.environ.get("GITHUB_TOKEN", "") or os.environ.get("GH_TOKEN", ""),
        merge_actor="" if parse_dry_run_flag(args.dry_run) else os.environ.get("MERGE_ACTOR", ""),
    )
    try:
        outcome = run_sweep(config)
    except Exception as exc:  # noqa: BLE001 - fail closed with a clear log line
        log(f"Sweep failed closed: {exc}")
        write_github_output("merged_count", "0")
        return 1
    return outcome.exit_code


if __name__ == "__main__":
    sys.exit(main())
