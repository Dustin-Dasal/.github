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
    "max_merges",
    "dry_run",
    "block_major_version_bump_to",
    "extra_sensitive_packages",
}


def workflow_trigger(data: dict) -> dict:
    trigger = data.get("on") or data.get(True)
    if not isinstance(trigger, dict):
        return {}
    return trigger


def permission_blocks(data: dict) -> list[dict]:
    blocks: list[dict] = []
    top = data.get("permissions")
    if isinstance(top, dict):
        blocks.append(top)
    jobs = data.get("jobs") or {}
    if isinstance(jobs, dict):
        for job in jobs.values():
            if isinstance(job, dict) and isinstance(job.get("permissions"), dict):
                blocks.append(job["permissions"])
    return blocks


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
    trigger = workflow_trigger(data)
    if "workflow_call" not in trigger:
        raise ValidationError(f"{path} must trigger on workflow_call.")
    workflow_call = trigger.get("workflow_call") or {}
    inputs = workflow_call.get("inputs") or {}
    if "deploy_dispatch" in inputs:
        raise ValidationError(f"{path} must not declare the deploy_dispatch input.")
    missing = REQUIRED_INPUTS - set(inputs)
    if missing:
        raise ValidationError(f"{path} is missing workflow_call inputs: {sorted(missing)}")
    if inputs["tier"].get("required") is not True:
        raise ValidationError("tier must be a required input.")
    if inputs["required_checks"].get("required") is not True:
        raise ValidationError("required_checks must be a required input.")
    if inputs["dry_run"].get("default") is not True:
        raise ValidationError("dry_run must default to true so an omitted input cannot enable live merges.")
    secrets = workflow_call.get("secrets") or {}
    merge_token = secrets.get("merge_token") or {}
    if not isinstance(merge_token, dict):
        raise ValidationError(f"{path} must declare optional workflow_call secret merge_token.")
    if merge_token.get("required") is True:
        raise ValidationError("merge_token must stay optional so dry-run callers can omit it.")
    for secret_name in ("app_client_id", "app_private_key"):
        secret = secrets.get(secret_name) or {}
        if not isinstance(secret, dict):
            raise ValidationError(f"{path} must declare optional workflow_call secret {secret_name}.")
        if secret.get("required") is True:
            raise ValidationError(f"{secret_name} must stay optional so dry-run callers can omit it.")
    outputs = workflow_call.get("outputs") or {}
    merged_count = outputs.get("merged_count") or {}
    if not isinstance(merged_count, dict):
        raise ValidationError(f"{path} must declare on.workflow_call.outputs.merged_count.")
    if "jobs.sweep.outputs.merged_count" not in str(merged_count.get("value") or ""):
        raise ValidationError(
            f"{path} must map on.workflow_call.outputs.merged_count to jobs.sweep.outputs.merged_count."
        )
    if "--auto" in text or "--admin" in text:
        raise ValidationError(f"{path} must never pass --auto or --admin.")
    if "github.job_workflow_sha" in text:
        raise ValidationError(
            f"{path} uses github.job_workflow_sha, which is not a valid github context property."
        )
    if "job.workflow_sha" not in text or "job.workflow_repository" not in text:
        raise ValidationError(
            f"{path} must check out scripts with job.workflow_sha and job.workflow_repository."
        )
    if "git -C .dependabot-sweep rev-parse HEAD" not in text:
        raise ValidationError(f"{path} must verify the checked-out workflow SHA.")
    concurrency = data.get("concurrency") or {}
    if not concurrency or concurrency.get("cancel-in-progress") is not False:
        raise ValidationError(f"{path} must set concurrency.cancel-in-progress to false.")
    jobs = data.get("jobs") or {}
    if "sweep" not in jobs:
        raise ValidationError(f"{path} must define the sweep job.")
    if "deploy" in jobs:
        raise ValidationError(f"{path} must not define a deploy job.")
    if jobs["sweep"].get("timeout-minutes") != 50:
        raise ValidationError("sweep must set timeout-minutes: 50 so a late live run can wait into the merge window.")
    sweep_permissions = (jobs["sweep"].get("permissions")) or data.get("permissions") or {}
    for needed, level in (
        ("contents", "write"),
        ("pull-requests", "write"),
        ("issues", "write"),
        ("checks", "read"),
        ("statuses", "read"),
        ("vulnerability-alerts", "read"),
    ):
        if sweep_permissions.get(needed) != level:
            raise ValidationError(
                f"sweep job must declare {needed}: {level}."
            )
    if "security-events" in sweep_permissions:
        raise ValidationError(
            "sweep job must not request unused security-events permission."
        )
    for block in permission_blocks(data):
        if "actions" in block:
            raise ValidationError(f"{path} must not request actions permission.")
    if "gh workflow run" in text:
        raise ValidationError(f"{path} must not dispatch workflows.")
    if "secrets.merge_token" not in text:
        raise ValidationError(f"{path} must use secrets.merge_token for live merges.")
    if "MERGE_TOKEN:" not in text:
        raise ValidationError(f"{path} must pass MERGE_TOKEN into the sweep step.")
    if "actions/create-github-app-token@acaece7d8da19e4b5d04e168913c70a76932682e" not in text:
        raise ValidationError(
            f"{path} must mint GitHub App tokens with a SHA-pinned create-github-app-token action."
        )
    if "!inputs.dry_run && steps.app-creds.outputs.present" not in text:
        raise ValidationError(f"{path} must skip App token minting during dry-run.")
    if "if: ${{ !inputs.dry_run }}" not in text:
        raise ValidationError(f"{path} must skip App credential detection during dry-run.")
    if "client-id:" not in text:
        raise ValidationError(f"{path} must mint App tokens with the client-id input.")
    if re.search(r"^\s*app-id:", text, re.MULTILINE):
        raise ValidationError(f"{path} must not use the deprecated app-id input.")
    mint_block = text.split("Mint a GitHub App installation token", 1)[-1].split(
        "Sweep eligible Dependabot pull requests", 1
    )[0]
    if re.search(r"^\s*owner:", mint_block, re.MULTILINE) or re.search(
        r"^\s*repositories:", mint_block, re.MULTILINE
    ):
        raise ValidationError(
            f"{path} must leave owner and repositories unset so the minted token stays scoped to the caller repository."
        )
    if "!inputs.dry_run && (steps.app-token.outputs.token || secrets.merge_token) || ''" not in text:
        raise ValidationError(f"{path} must pass an empty MERGE_TOKEN during dry-run.")
    if "!inputs.dry_run && (steps.app-token.outputs.app-slug" not in text:
        raise ValidationError(f"{path} must pass an empty MERGE_ACTOR during dry-run.")
    if "inputs.dry_run && '' ||" in text:
        raise ValidationError(
            f"{path} must not use a falsy empty-string dry-run expression for merge credentials."
        )
    if "GH_TOKEN: ${{ github.token }}" not in text:
        raise ValidationError(f"{path} must use the workflow token for gh reads.")


def validate_ci(path: Path, text: str) -> None:
    if "actionlint" not in text:
        raise ValidationError(f"{path} must run actionlint.")
    if "sha256sum -c" not in text:
        raise ValidationError(f"{path} must verify the actionlint download checksum.")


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
        if path == ci:
            validate_ci(path, text)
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
