#!/usr/bin/env python3
"""Validate GitHub Actions workflow YAML and SHA pinning."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
USES_RE = re.compile(r"^\s*uses:\s*([^\s#]+)", re.MULTILINE)
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
REQUIRED_INPUTS = {
    "tier",
    "required_checks",
    "deploy_dispatch",
    "max_merges",
    "dry_run",
    "block_major_version_bump_to",
}


class ValidationError(Exception):
    pass


def load_workflow(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValidationError(f"{path} is not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{path} must contain a mapping at the top level.")
    return data


def assert_sha_pins(path: Path, text: str) -> None:
    for match in USES_RE.finditer(text):
        target = match.group(1).strip().strip("\"'")
        if target.startswith("./"):
            continue
        if not SHA_PIN_RE.match(target):
            raise ValidationError(
                f"{path} uses {target!r}, which is not pinned to a 40-character commit SHA."
            )


def validate_reusable(path: Path, data: dict, text: str) -> None:
    trigger = data.get("on") or data.get(True)
    if not isinstance(trigger, dict) or "workflow_call" not in trigger:
        raise ValidationError(f"{path} must trigger on workflow_call.")
    inputs = ((trigger.get("workflow_call") or {}).get("inputs")) or {}
    missing = REQUIRED_INPUTS - set(inputs)
    if missing:
        raise ValidationError(f"{path} is missing workflow_call inputs: {sorted(missing)}")
    if inputs["tier"].get("required") is not True:
        raise ValidationError("tier must be a required input.")
    if inputs["required_checks"].get("required") is not True:
        raise ValidationError("required_checks must be a required input.")
    if "--auto" in text or "--admin" in text:
        raise ValidationError(f"{path} must never pass --auto or --admin.")
    jobs = data.get("jobs") or {}
    if "sweep" not in jobs:
        raise ValidationError(f"{path} must define a sweep job.")
    sweep_permissions = (jobs["sweep"].get("permissions")) or data.get("permissions") or {}
    for needed in ("contents", "pull-requests", "security-events"):
        if needed not in sweep_permissions:
            raise ValidationError(f"sweep job is missing permission {needed}.")


def validate_all() -> list[str]:
    if not WORKFLOW_DIR.is_dir():
        raise ValidationError(f"Missing workflow directory {WORKFLOW_DIR}")
    checked: list[str] = []
    reusable = WORKFLOW_DIR / "dependabot-sweep-reusable.yml"
    ci = WORKFLOW_DIR / "ci.yml"
    for path in (reusable, ci):
        if not path.is_file():
            raise ValidationError(f"Missing required workflow {path}")
        text = path.read_text(encoding="utf-8")
        data = load_workflow(path)
        assert_sha_pins(path, text)
        if path == reusable:
            validate_reusable(path, data, text)
        checked.append(str(path.relative_to(ROOT)))
    for path in sorted(WORKFLOW_DIR.glob("*.yml")):
        if path in {reusable, ci}:
            continue
        text = path.read_text(encoding="utf-8")
        load_workflow(path)
        assert_sha_pins(path, text)
        checked.append(str(path.relative_to(ROOT)))
    return checked


def main() -> int:
    try:
        checked = validate_all()
    except ValidationError as exc:
        print(f"YAML validation failed: {exc}", file=sys.stderr)
        return 1
    print("YAML validation passed for:")
    for item in checked:
        print(f"  {item}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
