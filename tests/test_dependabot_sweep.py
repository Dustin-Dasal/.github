#!/usr/bin/env python3
"""Unit tests for the Dependabot sweep gates."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import dependabot_sweep as sweep  # noqa: E402
import validate_workflows  # noqa: E402

CT = ZoneInfo("America/Chicago")


def ct(year: int, month: int, day: int, hour: int, minute: int) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=CT)


def trusted_commit(sha: str = "abc123") -> dict:
    return {
        "sha": sha,
        "author": {"login": "dependabot[bot]"},
        "committer": {"login": "web-flow"},
        "commit": {"message": "Bump requests from 2.31.0 to 2.32.0"},
    }


MAIN_PARENT_SHA = "cccccccccccccccccccccccccccccccccccccccc"
APP_MERGE_ACTOR = "dependabot-sweep[bot]"


def update_merge_commit(
    sha: str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    author: str = APP_MERGE_ACTOR,
    committer: str = "web-flow",
    second_parent: str = MAIN_PARENT_SHA,
    verified: bool = True,
) -> dict:
    return {
        "sha": sha,
        "author": {"login": author},
        "committer": {"login": committer},
        "parents": [
            {"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
            {"sha": second_parent},
        ],
        "commit": {
            "message": "Merge branch 'main' into dependabot/pip/requests",
            "verification": {
                "verified": verified,
                "reason": "valid" if verified else "unsigned",
            },
        },
    }


def eligible_details(**overrides) -> dict:
    details = {
        "number": 12,
        "title": "Bump requests from 2.31.0 to 2.32.0",
        "body": "Bumps [requests](https://github.com/psf/requests) from 2.31.0 to 2.32.0.",
        "isDraft": False,
        "author": {"login": "dependabot[bot]"},
        "baseRefName": "main",
        "headRefOid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "isCrossRepository": False,
        "headRepoFullName": "Dustin-Dasal/example",
        "baseRepoFullName": "Dustin-Dasal/example",
        "commits": [trusted_commit()],
    }
    details.update(overrides)
    return details


class TimeWindowGateTests(unittest.TestCase):
    def test_time_window_allows_0620_ct(self) -> None:
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 6, 20)))

    def test_time_window_allows_2250_ct(self) -> None:
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 22, 50)))

    def test_time_window_blocks_hour_before_6(self) -> None:
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 5, 30)))

    def test_time_window_blocks_hour_23_or_later(self) -> None:
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 23, 20)))

    def test_time_window_blocks_minute_before_20(self) -> None:
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 10, 19)))

    def test_time_window_blocks_minute_after_50(self) -> None:
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 10, 51)))

    def test_time_window_allows_minute_20_and_50(self) -> None:
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 14, 20)))
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 14, 50)))

    def test_outside_window_exits_without_merging(self) -> None:
        proceed, message = sweep.time_window_decision(ct(2026, 12, 23, 23, 10), dry_run=False)
        self.assertFalse(proceed)
        self.assertIn("merging nothing", message)

    def test_dry_run_bypasses_time_window_without_merging(self) -> None:
        proceed, message = sweep.time_window_decision(ct(2026, 12, 23, 2, 5), dry_run=True)
        self.assertTrue(proceed)
        self.assertIn("dry_run is true", message)
        self.assertIn("without merging", message)


class SemverMajorDetectionTests(unittest.TestCase):
    def test_semver_major_detects_first_component_bump(self) -> None:
        self.assertTrue(sweep.is_semver_major("1.2.3", "2.0.0"))
        self.assertTrue(sweep.is_semver_major("0.9.1", "1.0.0"))

    def test_semver_minor_and_patch_are_not_major(self) -> None:
        self.assertFalse(sweep.is_semver_major("1.2.3", "1.3.0"))
        self.assertFalse(sweep.is_semver_major("1.2.3", "1.2.4"))

    def test_semver_major_detected_from_dependabot_title(self) -> None:
        updates = sweep.extract_updates("Bump lodash from 4.17.21 to 5.0.0", "")
        self.assertTrue(sweep.updates_include_major(updates, "Bump lodash from 4.17.21 to 5.0.0"))

    def test_semver_major_detected_from_pr_body_metadata(self) -> None:
        body = """
Bumps [django](https://github.com/django/django) from 4.2.16 to 5.0.1.
updated-dependencies:
- dependency-name: django
  update-type: version-update:semver-major
"""
        updates = sweep.extract_updates("Bump django from 4.2.16 to 5.0.1", body)
        self.assertTrue(
            sweep.updates_include_major(updates, "Bump django from 4.2.16 to 5.0.1", body)
        )

    def test_grouped_pr_with_any_major_is_major(self) -> None:
        title = "Bump the npm group with 2 updates"
        body = """
Bumps [lodash](https://github.com/lodash/lodash) from 4.17.20 to 4.17.21.
Bumps [react](https://github.com/facebook/react) from 17.0.2 to 18.2.0.
"""
        updates = sweep.extract_updates(title, body)
        packages = {update.package for update in updates}
        self.assertEqual(packages, {"lodash", "react"})
        self.assertTrue(sweep.updates_include_major(updates, title, body))

    def test_block_major_version_bump_to_guard(self) -> None:
        updates = [sweep.PackageUpdate("seedlabtools", "1.4.2", "2.0.0")]
        reason = sweep.blocked_by_version_guard(updates, "2.")
        self.assertIsNotNone(reason)
        self.assertIsNone(
            sweep.blocked_by_version_guard(
                [sweep.PackageUpdate("seedlabtools", "1.4.2", "1.4.3")],
                "seedlabtools:2.",
            )
        )


class TierFilteringTests(unittest.TestCase):
    def test_tier_a_allows_only_packages_with_open_alerts(self) -> None:
        updates = [sweep.PackageUpdate("lodash", "4.17.20", "4.17.21")]
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "lodash"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "4.17.21"}
                },
            }
        ]
        allowed, reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertTrue(allowed, reason)

    def test_tier_a_skips_when_any_package_lacks_open_alert(self) -> None:
        updates = [
            sweep.PackageUpdate("lodash", "4.17.20", "4.17.21"),
            sweep.PackageUpdate("chalk", "4.1.0", "4.1.2"),
        ]
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "lodash"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "4.17.21"}
                },
            }
        ]
        allowed, reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertFalse(allowed)
        self.assertIn("chalk", reason)

    def test_tier_a_skips_when_bump_does_not_reach_patched_version(self) -> None:
        updates = [sweep.PackageUpdate("lodash", "4.17.19", "4.17.20")]
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "lodash"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "4.17.21"}
                },
            }
        ]
        allowed, _reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertFalse(allowed)

    def test_tier_b_allows_non_major_minor_and_patch(self) -> None:
        updates = [sweep.PackageUpdate("requests", "2.31.0", "2.32.0")]
        allowed, reason = sweep.tier_allows_updates("B", updates, [])
        self.assertTrue(allowed, reason)

    def test_tier_b_still_blocks_major_during_pr_evaluation(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = eligible_details(
            title="Bump django from 4.2.16 to 5.1.0",
            body="Bumps django from 4.2.16 to 5.1.0.",
        )
        eligible, reason, is_major = sweep.evaluate_pull_request(
            details, ["requirements.txt"], [], [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertTrue(is_major)
        self.assertIn("semver-major", reason)


class PathDenylistTests(unittest.TestCase):
    def test_denylist_blocks_github_workflows(self) -> None:
        self.assertTrue(sweep.path_is_blocked(".github/workflows/ci.yml"))
        self.assertTrue(sweep.path_is_blocked("nested/.github/workflows/deploy.yml"))

    def test_denylist_blocks_migrations_drizzle_prisma_sql(self) -> None:
        self.assertTrue(sweep.path_is_blocked("app/migrations/0002_add_table.py"))
        self.assertTrue(sweep.path_is_blocked("drizzle/0001_init.sql"))
        self.assertTrue(sweep.path_is_blocked("prisma/schema.prisma"))
        self.assertTrue(sweep.path_is_blocked("db/schema.sql"))

    def test_denylist_blocks_auth_session_stripe_billing_payment(self) -> None:
        self.assertTrue(sweep.path_is_blocked("src/auth/login.py"))
        self.assertTrue(sweep.path_is_blocked("lib/session_store.ts"))
        self.assertTrue(sweep.path_is_blocked("payments/stripe_client.py"))
        self.assertTrue(sweep.path_is_blocked("billing/invoice.py"))
        self.assertTrue(sweep.path_is_blocked("app/payment_intent.py"))

    def test_denylist_blocks_privacy_terms_pricing_checkout_consent_secret(self) -> None:
        self.assertTrue(sweep.path_is_blocked("docs/privacy.md"))
        self.assertTrue(sweep.path_is_blocked("docs/terms.md"))
        self.assertTrue(sweep.path_is_blocked("web/pricing.tsx"))
        self.assertTrue(sweep.path_is_blocked("web/checkout.ts"))
        self.assertTrue(sweep.path_is_blocked("web/consent.ts"))
        self.assertTrue(sweep.path_is_blocked("config/secret_store.py"))

    def test_denylist_allows_ordinary_lockfile_and_manifest(self) -> None:
        self.assertFalse(sweep.path_is_blocked("package-lock.json"))
        self.assertFalse(sweep.path_is_blocked("requirements.txt"))
        self.assertFalse(sweep.path_is_blocked("go.mod"))
        self.assertEqual(sweep.blocked_paths(["package.json", "package-lock.json"]), [])


class RequiredCheckVerificationTests(unittest.TestCase):
    head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    def _check(self, name: str, conclusion: str, sha: str | None = None, completed: bool = True):
        return sweep.CheckResult(
            name=name,
            sha=sha or self.head,
            conclusion=conclusion,
            completed=completed,
            source="check-run",
        )

    def test_required_checks_all_success_on_exact_head_sha(self) -> None:
        checks = [
            self._check("CI", "SUCCESS"),
            self._check("lint", "success"),
        ]
        ok, reason = sweep.required_checks_are_green(["CI", "lint"], checks, self.head)
        self.assertTrue(ok, reason)

    def test_required_checks_fail_when_any_check_missing(self) -> None:
        checks = [self._check("CI", "SUCCESS")]
        ok, reason = sweep.required_checks_are_green(["CI", "lint"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("missing", reason)

    def test_required_checks_fail_when_check_not_success(self) -> None:
        checks = [self._check("CI", "FAILURE")]
        ok, reason = sweep.required_checks_are_green(["CI"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("FAILURE", reason)

    def test_required_checks_fail_when_sha_does_not_match(self) -> None:
        other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        checks = [self._check("CI", "SUCCESS", sha=other)]
        ok, reason = sweep.required_checks_are_green(["CI"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("missing", reason)

    def test_required_checks_fail_when_check_is_pending(self) -> None:
        checks = [self._check("CI", "pending", completed=False)]
        ok, reason = sweep.required_checks_are_green(["CI"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("not completed", reason)

    def test_mergeable_dirty_or_behind_is_rejected(self) -> None:
        ok, reason = sweep.merge_state_allows_merge("MERGEABLE", "DIRTY")
        self.assertFalse(ok)
        self.assertIn("DIRTY", reason)
        ok, reason = sweep.merge_state_allows_merge("MERGEABLE", "BEHIND")
        self.assertFalse(ok)
        self.assertIn("BEHIND", reason)
        ok, reason = sweep.merge_state_allows_merge("CONFLICTING", "CLEAN")
        self.assertFalse(ok)
        ok, reason = sweep.merge_state_allows_merge("MERGEABLE", "CLEAN")
        self.assertTrue(ok, reason)
        for blocked in ("BLOCKED", "UNSTABLE", "DRAFT", "UNKNOWN", "HAS_HOOKS"):
            ok, reason = sweep.merge_state_allows_merge("MERGEABLE", blocked)
            self.assertFalse(ok, blocked)
            self.assertIn(blocked, reason)

    def test_empty_required_checks_fail_closed(self) -> None:
        ok, reason = sweep.required_checks_are_green([], [self._check("CI", "SUCCESS")], self.head)
        self.assertFalse(ok)
        self.assertIn("empty", reason)


class MergeCommandConstructionTests(unittest.TestCase):
    def test_merge_command_uses_squash_delete_branch_and_match_head_commit(self) -> None:
        sha = "cccccccccccccccccccccccccccccccccccccccc"
        command = sweep.build_merge_command(42, sha)
        self.assertEqual(
            command,
            [
                "gh",
                "pr",
                "merge",
                "42",
                "--squash",
                "--delete-branch",
                "--match-head-commit",
                sha,
            ],
        )

    def test_merge_command_never_includes_auto_or_admin(self) -> None:
        command = sweep.build_merge_command(7, "dddddddddddddddddddddddddddddddddddddddd")
        self.assertNotIn("--auto", command)
        self.assertNotIn("--admin", command)


class AuthorAndDraftGateTests(unittest.TestCase):
    def test_author_must_be_dependabot_bot(self) -> None:
        self.assertTrue(sweep.is_dependabot_author("dependabot[bot]"))
        self.assertFalse(sweep.is_dependabot_author("app/dependabot"))
        self.assertFalse(sweep.is_dependabot_author("dependabot"))
        self.assertFalse(sweep.is_dependabot_author("ddasal"))

    def test_draft_dependabot_pr_is_skipped(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = eligible_details(number=3, isDraft=True)
        eligible, reason, _is_major = sweep.evaluate_pull_request(
            details, ["requirements.txt"], [], [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("draft", reason)


LIVE_MERGE_TOKEN = "live-merge-token-not-github"
WORKFLOW_GITHUB_TOKEN = "github-actions-workflow-token"


def live_config(**overrides) -> sweep.SweepConfig:
    values = {
        "repo": "Dustin-Dasal/example",
        "tier": "B",
        "required_checks": ["CI"],
        "now": ct(2026, 12, 23, 14, 30),
        "merge_token": LIVE_MERGE_TOKEN,
        "github_token": WORKFLOW_GITHUB_TOKEN,
        "merge_actor": APP_MERGE_ACTOR,
    }
    values.update(overrides)
    return sweep.SweepConfig(**values)


class FakeGitHubClient:
    def __init__(self) -> None:
        self.labeled: list[int] = []
        self.merged: list[tuple[int, str]] = []
        self.updated: list[tuple[int, str]] = []
        self.comments: list[str] = []
        self.dispatched: list[str] = []
        self.details = eligible_details()
        self.files = ["requirements.txt"]
        self.checks = [
            sweep.CheckResult(
                name="CI",
                sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                conclusion="SUCCESS",
                completed=True,
                source="check-run",
                completed_at="2026-12-23T16:30:00Z",
                check_id=2,
            )
        ]

    def repo_default_branch(self) -> str:
        return "main"

    def authenticated_login(self) -> str:
        return "ddasal"

    def commit_is_on_main(self, sha: str) -> bool:
        return sha == MAIN_PARENT_SHA

    def open_dependabot_alerts(self) -> list:
        return []

    def list_open_prs(self) -> list[dict]:
        return [
            {
                "number": 12,
                "isDraft": False,
                "author": {"login": "dependabot[bot]"},
                "baseRefName": "main",
            }
        ]

    def pr_details(self, number: int) -> dict:
        return self.details

    def pr_files(self, number: int) -> list[str]:
        return self.files

    def checks_for_sha(self, sha: str) -> list:
        return self.checks

    def add_major_label(self, number: int) -> None:
        self.labeled.append(number)

    def merge_pr(self, number: int, head_sha: str) -> None:
        self.merged.append((number, head_sha))

    def update_pr_branch(self, number: int, head_sha: str) -> None:
        self.updated.append((number, head_sha))

    def dispatch_workflow(self, workflow: str) -> None:
        self.dispatched.append(workflow)


class Round1CheckoutAndWorkflowTests(unittest.TestCase):
    def test_item1_reusable_workflow_uses_job_workflow_sha(self) -> None:
        text = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(encoding="utf-8")
        self.assertIn("ref: ${{ job.workflow_sha }}", text)
        self.assertIn("repository: ${{ job.workflow_repository }}", text)
        self.assertNotIn("github.job_workflow_sha", text)
        self.assertIn("git -C .dependabot-sweep rev-parse HEAD", text)
        self.assertIn("job.workflow_sha is empty", text)

    def test_item1_ci_installs_and_runs_actionlint(self) -> None:
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("actionlint", text)
        self.assertIn("sha256sum -c", text)
        self.assertIn("./actionlint -color", text)


class Round1AuthorForkCommitTests(unittest.TestCase):
    def test_item2_rejects_bare_dependabot_and_fork_prs(self) -> None:
        config = sweep.SweepConfig(repo="Dustin-Dasal/example", tier="B", required_checks=["CI"])
        bare = eligible_details(author={"login": "dependabot"})
        eligible, reason, _ = sweep.evaluate_pull_request(
            bare, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("dependabot[bot]", reason)

        fork = eligible_details(
            isCrossRepository=True,
            headRepoFullName="someone/example",
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            fork, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("cross-repository", reason)

    def test_item2_rejects_human_commit_and_empty_commit_list(self) -> None:
        config = sweep.SweepConfig(repo="Dustin-Dasal/example", tier="B", required_checks=["CI"])
        human = eligible_details(
            commits=[
                trusted_commit(),
                {
                    "sha": "def456",
                    "author": {"login": "ddasal"},
                    "committer": {"login": "ddasal"},
                },
            ]
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            human, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("ddasal", reason)

        empty = eligible_details(commits=[])
        eligible, reason, _ = sweep.evaluate_pull_request(
            empty, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("empty", reason)


class Round1LatestCheckSelectionTests(unittest.TestCase):
    head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    def test_item3_newest_check_run_wins_over_stale_success(self) -> None:
        checks = [
            sweep.CheckResult(
                name="CI",
                sha=self.head,
                conclusion="SUCCESS",
                completed=True,
                source="check-run",
                completed_at="2026-12-23T16:00:00Z",
                check_id=1,
            ),
            sweep.CheckResult(
                name="CI",
                sha=self.head,
                conclusion="FAILURE",
                completed=True,
                source="check-run",
                completed_at="2026-12-23T17:00:00Z",
                check_id=9,
            ),
        ]
        latest = sweep.latest_check_for_name("CI", checks, self.head)
        self.assertIsNotNone(latest)
        self.assertEqual(latest.conclusion, "FAILURE")
        ok, reason = sweep.required_checks_are_green(["CI"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("FAILURE", reason)

    def test_item3_check_and_status_fetch_is_paginated(self) -> None:
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertIn("check-runs?per_page=100", source)
        self.assertIn("statuses?per_page=100", source)
        self.assertIn("paginate=True", source)


class Round1DenylistAndFileFetchTests(unittest.TestCase):
    def test_item4_denylist_blocks_infra_and_dependabot_config(self) -> None:
        blocked = [
            "archive/old.txt",
            "wrangler.toml",
            "wrangler.json",
            "wrangler.dev.toml",
            "Dockerfile",
            "docker/Dockerfile.prod",
            "checker/scan.py",
            ".do/app.yaml",
            "fly.toml",
            ".github/dependabot.yml",
            ".github/dependabot.yaml",
        ]
        for path in blocked:
            self.assertTrue(sweep.path_is_blocked(path), path)

    def test_item4_empty_changed_file_list_fails_closed(self) -> None:
        config = sweep.SweepConfig(repo="Dustin-Dasal/example", tier="B", required_checks=["CI"])
        eligible, reason, _ = sweep.evaluate_pull_request(
            eligible_details(), [], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("empty", reason)


class Round1DeployDispatchTests(unittest.TestCase):
    def test_item5_sweep_script_never_dispatches_workflows(self) -> None:
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertNotIn("gh workflow run", source)
        self.assertNotIn("dispatch_workflow", source)
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("gh workflow run", workflow)
        self.assertIn("merged_count: ${{ steps.sweep.outputs.merged_count }}", workflow)

    def test_item5_successful_merge_does_not_dispatch_from_sweep(self) -> None:
        client = FakeGitHubClient()
        config = live_config()
        outcome = sweep.run_sweep(config, client)  # type: ignore[arg-type]
        self.assertEqual(outcome.merged, [12])
        self.assertEqual(client.dispatched, [])


class Round1TierAVersionMatchingTests(unittest.TestCase):
    def test_item6_from_to_regex_keeps_multi_dot_versions(self) -> None:
        body = "Bumps [lodash](https://github.com/lodash/lodash) from 4.17.20 to 4.17.21."
        updates = sweep.extract_updates("Bump the npm group with 1 update", body)
        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0].from_version, "4.17.20")
        self.assertEqual(updates[0].to_version, "4.17.21")
        titled = sweep.extract_updates("Bump foo from v2.3.4 to v2.3.5", "")
        self.assertEqual(titled[0].from_version, "v2.3.4")
        self.assertEqual(titled[0].to_version, "v2.3.5")

    def test_item6_tier_a_rejects_alert_without_patched_version(self) -> None:
        updates = [sweep.PackageUpdate("lodash", "4.17.20", "4.17.21")]
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "lodash"}},
                "security_vulnerability": {"first_patched_version": None},
            }
        ]
        allowed, reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertFalse(allowed)
        self.assertIn("lodash", reason)

    def test_item6_zero_x_minor_and_unparseable_versions_are_skipped(self) -> None:
        allowed, reason = sweep.tier_allows_updates(
            "B", [sweep.PackageUpdate("pkg", "0.1.0", "0.2.0")], []
        )
        self.assertFalse(allowed)
        self.assertIn("0.x minor", reason)
        allowed, reason = sweep.tier_allows_updates(
            "B", [sweep.PackageUpdate("pkg", "latest", "nightly")], []
        )
        self.assertFalse(allowed)
        self.assertIn("unparseable", reason)


class Round1CheckCompletenessAndMergeStateTests(unittest.TestCase):
    head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    def test_item7_failing_check_outside_required_list_blocks_merge(self) -> None:
        checks = [
            sweep.CheckResult("CI", self.head, "SUCCESS", True, "check-run", "2026-12-23T16:00:00Z", check_id=1),
            sweep.CheckResult("lint", self.head, "FAILURE", True, "check-run", "2026-12-23T16:01:00Z", check_id=2),
        ]
        ok, reason = sweep.required_checks_are_green(["CI"], checks, self.head)
        self.assertFalse(ok)
        self.assertIn("lint", reason)

    def test_item7_merge_state_must_be_clean(self) -> None:
        for blocked in ("BLOCKED", "UNSTABLE", "DIRTY", "BEHIND", "DRAFT", "UNKNOWN"):
            ok, reason = sweep.merge_state_allows_merge("MERGEABLE", blocked)
            self.assertFalse(ok)
            self.assertIn(blocked, reason)
        ok, reason = sweep.merge_state_allows_merge("MERGEABLE", "CLEAN")
        self.assertTrue(ok, reason)


class Round1TimeWindowRecheckTests(unittest.TestCase):
    def test_item8_window_requires_hour_and_minute_bounds(self) -> None:
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 6, 20)))
        self.assertTrue(sweep.is_within_merge_window(ct(2026, 12, 23, 22, 50)))
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 6, 19)))
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 22, 51)))
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 23, 20)))
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 5, 50)))

    def test_item8_rechecks_window_immediately_before_each_merge(self) -> None:
        times = iter(
            [
                ct(2026, 12, 23, 14, 30),
                ct(2026, 12, 23, 22, 51),
            ]
        )
        client = FakeGitHubClient()
        config = live_config(now=None, clock=lambda: next(times))
        outcome = sweep.run_sweep(config, client)  # type: ignore[arg-type]
        self.assertEqual(outcome.merged, [])
        self.assertEqual(client.merged, [])


class Round1LiveCustomerTierTests(unittest.TestCase):
    def test_item9_refuses_tier_b_on_live_customer_repos(self) -> None:
        for repo in ("Dustin-Dasal/axiaos", "Dustin-Dasal/thewatchbill"):
            ok, reason = sweep.tier_allowed_for_repo(repo, "B")
            self.assertFalse(ok)
            self.assertIn("tier A", reason)
            outcome = sweep.run_sweep(
                live_config(repo=repo, tier="B"),
                FakeGitHubClient(),  # type: ignore[arg-type]
            )
            self.assertEqual(outcome.exit_code, 1)
            self.assertEqual(outcome.merged, [])


class Round1DryRunReadOnlyTests(unittest.TestCase):
    def test_item10_dry_run_does_not_label_or_merge(self) -> None:
        client = FakeGitHubClient()
        client.details = eligible_details(
            title="Bump django from 4.2.16 to 5.1.0",
            body="Bumps django from 4.2.16 to 5.1.0.",
        )
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
            dry_run=True,
            now=ct(2026, 12, 23, 2, 5),
        )
        outcome = sweep.run_sweep(config, client)  # type: ignore[arg-type]
        self.assertEqual(client.labeled, [])
        self.assertEqual(client.merged, [])
        self.assertEqual(outcome.labeled, [])
        self.assertEqual(outcome.merged, [])


class Round1WorkflowHardeningTests(unittest.TestCase):
    def test_item11_timeout_concurrency_and_pr_pagination(self) -> None:
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(workflow.count("timeout-minutes: 50"), 1)
        self.assertIn("cancel-in-progress: false", workflow)
        self.assertIn("concurrency:", workflow)
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertIn("pulls?state=open&per_page=100", source)
        self.assertNotIn("--limit", source)


class Round2CommitAuthorTests(unittest.TestCase):
    def test_round2_rejects_commit_authored_by_web_flow(self) -> None:
        config = sweep.SweepConfig(repo="Dustin-Dasal/example", tier="B", required_checks=["CI"])
        details = eligible_details(
            commits=[
                {
                    "sha": "abc123",
                    "author": {"login": "web-flow"},
                    "committer": {"login": "web-flow"},
                    "commit": {"message": "Bump requests from 2.31.0 to 2.32.0"},
                }
            ]
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            details, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("web-flow", reason)
        trusted, trusted_reason = sweep.commits_are_trusted(details["commits"])
        self.assertFalse(trusted)
        self.assertIn("authored by 'web-flow'", trusted_reason)

    def test_round2_accepts_dependabot_author_with_web_flow_committer(self) -> None:
        config = sweep.SweepConfig(repo="Dustin-Dasal/example", tier="B", required_checks=["CI"])
        details = eligible_details(commits=[trusted_commit()])
        self.assertEqual(details["commits"][0]["author"]["login"], "dependabot[bot]")
        self.assertEqual(details["commits"][0]["committer"]["login"], "web-flow")
        trusted, trusted_reason = sweep.commits_are_trusted(details["commits"])
        self.assertTrue(trusted, trusted_reason)
        eligible, reason, _ = sweep.evaluate_pull_request(
            details, ["requirements.txt"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertTrue(eligible, reason)


class Round2GroupedTableMarkdownLinkTests(unittest.TestCase):
    def test_round2_grouped_pr_table_markdown_links_match_tier_a_alerts(self) -> None:
        title = "Bump the routine-minor-and-patch group with 2 updates"
        body = """
Bumps the routine-minor-and-patch group with 2 updates:

| Package | From | To |
| --- | --- | --- |
| [tldts](https://github.com/remusao/tldts) | `7.6.6` | `7.6.9` |
| [minimist](https://github.com/minimistjs/minimist) | `1.2.5` | `1.2.8` |
"""
        updates = sweep.extract_updates(title, body)
        packages = {sweep.normalize_package(update.package) for update in updates}
        self.assertEqual(packages, {"tldts", "minimist"})
        self.assertNotIn("[tldts](https://github.com/remusao/tldts)", packages)
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "tldts"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "7.6.9"}
                },
            },
            {
                "state": "open",
                "dependency": {"package": {"name": "minimist"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "1.2.6"}
                },
            },
        ]
        allowed, reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertTrue(allowed, reason)

    def test_round2_grouped_pr_changelog_bumps_do_not_break_tier_a_matching(self) -> None:
        title = "Bump the routine-minor-and-patch group with 2 updates"
        body = """
Bumps the routine-minor-and-patch group with 2 updates:

| Package | From | To |
| --- | --- | --- |
| [tldts](https://github.com/remusao/tldts) | `7.6.6` | `7.6.9` |
| [minimist](https://github.com/minimistjs/minimist) | `1.2.5` | `1.2.8` |

Updates `tldts` from 7.6.6 to 7.6.9
<details>
<summary>Changelog</summary>
<ul>
<li>build(deps-dev): bump globals from 17.14.0 to 17.15.0</li>
<li>build(deps-dev): bump prettier from 3.10.1 to 3.10.2</li>
</ul>
</details>
"""
        updates = sweep.extract_updates(title, body)
        packages = {sweep.normalize_package(update.package) for update in updates}
        self.assertEqual(packages, {"tldts", "minimist"})
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "tldts"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "7.6.9"}
                },
            },
            {
                "state": "open",
                "dependency": {"package": {"name": "minimist"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "1.2.6"}
                },
            },
        ]
        allowed, reason = sweep.tier_allows_updates("A", updates, alerts)
        self.assertTrue(allowed, reason)


class Round2DenylistAndPinExampleTests(unittest.TestCase):
    def test_round2_denylist_blocks_dependabot_yaml(self) -> None:
        self.assertTrue(sweep.path_is_blocked(".github/dependabot.yaml"))
        self.assertTrue(sweep.path_is_blocked("nested/.github/dependabot.yaml"))
        self.assertTrue(sweep.path_is_blocked(".github/dependabot.yml"))

    def test_round2_reusable_workflow_example_pins_commit_sha(self) -> None:
        text = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("dependabot-sweep-reusable.yml@main", text)
        self.assertRegex(
            text,
            r"dependabot-sweep-reusable\.yml@[0-9a-f]{40}",
        )


class WorkflowYamlValidationTests(unittest.TestCase):
    def test_reusable_and_ci_workflow_yaml_validate(self) -> None:
        checked = validate_workflows.validate_all()
        self.assertIn(".github/workflows/dependabot-sweep-reusable.yml", checked)
        self.assertIn(".github/workflows/ci.yml", checked)

    def test_all_actions_are_pinned_to_full_shas(self) -> None:
        workflow_dir = ROOT / ".github" / "workflows"
        for path in workflow_dir.glob("*.yml"):
            validate_workflows.assert_sha_pins(path, path.read_text(encoding="utf-8"))

    def test_reusable_workflow_has_no_deploy_job_or_actions_write(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        data = validate_workflows.load_workflow(path)
        jobs = data.get("jobs") or {}
        self.assertNotIn("deploy", jobs)
        self.assertIn("sweep", jobs)
        for block in validate_workflows.permission_blocks(data):
            self.assertNotIn("actions", block)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("actions: write", text)

    def test_sweep_job_declares_read_only_check_status_and_alert_permissions(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        data = validate_workflows.load_workflow(path)
        jobs = data.get("jobs") or {}
        permissions = jobs["sweep"].get("permissions") or {}
        self.assertEqual(permissions.get("checks"), "read")
        self.assertEqual(permissions.get("statuses"), "read")
        self.assertEqual(permissions.get("vulnerability-alerts"), "read")
        self.assertNotEqual(permissions.get("checks"), "write")
        self.assertNotEqual(permissions.get("statuses"), "write")
        self.assertNotEqual(permissions.get("vulnerability-alerts"), "write")
        self.assertNotIn("actions", permissions)
        self.assertNotIn("security-events", permissions)
        text = path.read_text(encoding="utf-8")
        self.assertNotIn("actions: write", text)
        self.assertNotIn("security-events", text)
        self.assertIn("checks: read", text)
        self.assertIn("statuses: read", text)
        self.assertIn("vulnerability-alerts: read", text)

    def test_reusable_workflow_declares_merged_count_output(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        data = validate_workflows.load_workflow(path)
        trigger = validate_workflows.workflow_trigger(data)
        outputs = ((trigger.get("workflow_call") or {}).get("outputs")) or {}
        self.assertIn("merged_count", outputs)
        value = str((outputs.get("merged_count") or {}).get("value") or "")
        self.assertIn("jobs.sweep.outputs.merged_count", value)

    def test_reusable_workflow_omits_deploy_dispatch_input(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        data = validate_workflows.load_workflow(path)
        trigger = validate_workflows.workflow_trigger(data)
        inputs = ((trigger.get("workflow_call") or {}).get("inputs")) or {}
        self.assertNotIn("deploy_dispatch", inputs)
        self.assertIn("tier", inputs)
        self.assertIn("required_checks", inputs)


class Item1LiveMergeTokenTests(unittest.TestCase):
    def test_item1_live_merge_requires_workflow_triggering_token(self) -> None:
        client = FakeGitHubClient()
        missing = sweep.run_sweep(
            live_config(merge_token="", github_token=WORKFLOW_GITHUB_TOKEN),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(missing.exit_code, 1)
        self.assertEqual(client.merged, [])
        self.assertEqual(missing.merged, [])

        reused = FakeGitHubClient()
        same_token = sweep.run_sweep(
            live_config(
                merge_token=WORKFLOW_GITHUB_TOKEN,
                github_token=WORKFLOW_GITHUB_TOKEN,
            ),
            reused,  # type: ignore[arg-type]
        )
        self.assertEqual(same_token.exit_code, 1)
        self.assertEqual(reused.merged, [])

        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("secrets.merge_token", workflow)
        self.assertIn("MERGE_TOKEN:", workflow)
        self.assertIn("required: false", workflow)

    def test_item1_dry_run_does_not_require_merge_token(self) -> None:
        client = FakeGitHubClient()
        outcome = sweep.run_sweep(
            sweep.SweepConfig(
                repo="Dustin-Dasal/example",
                tier="B",
                required_checks=["CI"],
                dry_run=True,
                now=ct(2026, 12, 23, 14, 30),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(outcome.exit_code, 0)
        self.assertEqual(outcome.would_merge, [12])
        self.assertEqual(client.merged, [])


class Item2LateScheduleWindowTests(unittest.TestCase):
    def test_item2_late_live_run_waits_into_merge_window(self) -> None:
        current = {"now": ct(2026, 12, 23, 14, 55)}
        slept: list[float] = []

        def clock() -> datetime:
            return current["now"]

        def sleeper(seconds: float) -> None:
            slept.append(seconds)
            current["now"] = current["now"] + timedelta(seconds=seconds)

        client = FakeGitHubClient()
        outcome = sweep.run_sweep(
            live_config(now=None, clock=clock, sleeper=sleeper),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(len(slept), 1)
        self.assertGreaterEqual(slept[0], 25 * 60)
        self.assertLessEqual(slept[0], 35 * 60)
        self.assertTrue(sweep.is_within_merge_window(current["now"]))
        self.assertEqual(outcome.merged, [12])
        self.assertEqual(client.merged, [(12, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")])

    def test_item2_does_not_wait_or_merge_overnight(self) -> None:
        slept: list[float] = []
        client = FakeGitHubClient()
        outcome = sweep.run_sweep(
            live_config(
                now=ct(2026, 12, 23, 23, 10),
                sleeper=lambda seconds: slept.append(seconds),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(slept, [])
        self.assertEqual(outcome.merged, [])
        self.assertEqual(client.merged, [])
        self.assertFalse(sweep.is_within_merge_window(ct(2026, 12, 23, 23, 10)))
        self.assertIsNone(sweep.seconds_until_merge_window(ct(2026, 12, 23, 4, 40)))
        self.assertIsNone(sweep.seconds_until_merge_window(ct(2026, 12, 23, 22, 51)))


class Item3BehindMainUpdateTests(unittest.TestCase):
    def _behind_client(self) -> FakeGitHubClient:
        client = FakeGitHubClient()
        client.details = eligible_details(mergeStateStatus="BEHIND")
        return client

    def test_item3_behind_main_pr_requests_update_without_merging(self) -> None:
        client = self._behind_client()
        outcome = sweep.run_sweep(live_config(), client)  # type: ignore[arg-type]
        self.assertEqual(outcome.merged, [])
        self.assertEqual(client.merged, [])
        self.assertEqual(outcome.updated, [12])
        self.assertEqual(
            client.updated,
            [(12, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")],
        )

        dry_client = self._behind_client()
        dry_outcome = sweep.run_sweep(
            live_config(dry_run=True, merge_token="", github_token=""),
            dry_client,  # type: ignore[arg-type]
        )
        self.assertEqual(dry_outcome.would_update, [12])
        self.assertEqual(dry_client.updated, [])
        self.assertEqual(dry_client.merged, [])

    def test_item3_does_not_repeat_update_while_ci_pending(self) -> None:
        client = self._behind_client()
        client.details = eligible_details(
            mergeStateStatus="BEHIND",
            commits=[
                trusted_commit(),
                update_merge_commit(),
            ],
            headRefOid="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
        client.checks = [
            sweep.CheckResult(
                name="CI",
                sha="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                conclusion="pending",
                completed=False,
                source="check-run",
            )
        ]
        outcome = sweep.run_sweep(live_config(), client)  # type: ignore[arg-type]
        self.assertEqual(client.updated, [])
        self.assertEqual(client.merged, [])
        self.assertEqual(outcome.updated, [])
        self.assertEqual(outcome.merged, [])

    def test_item3_never_merges_until_ci_passes_on_new_head(self) -> None:
        client = FakeGitHubClient()
        new_head = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        client.details = eligible_details(
            mergeStateStatus="CLEAN",
            headRefOid=new_head,
            commits=[
                trusted_commit(),
                update_merge_commit(sha=new_head),
            ],
        )
        client.checks = [
            sweep.CheckResult(
                name="CI",
                sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                conclusion="SUCCESS",
                completed=True,
                source="check-run",
            )
        ]
        outcome = sweep.run_sweep(live_config(), client)  # type: ignore[arg-type]
        self.assertEqual(outcome.merged, [])
        self.assertEqual(client.merged, [])
        self.assertTrue(any("missing" in reason for _number, reason in outcome.skipped))

        client.checks = [
            sweep.CheckResult(
                name="CI",
                sha=new_head,
                conclusion="SUCCESS",
                completed=True,
                source="check-run",
            )
        ]
        trusted, reason = sweep.commits_are_trusted(
            client.details["commits"],
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertTrue(trusted, reason)
        merged = sweep.run_sweep(live_config(), client)  # type: ignore[arg-type]
        self.assertEqual(merged.merged, [12])


class Item4SensitiveDependencyHoldTests(unittest.TestCase):
    def test_item4_holds_sensitive_dependency_updates(self) -> None:
        self.assertTrue(sweep.package_is_sensitive("stripe"))
        self.assertTrue(sweep.package_is_sensitive("@stripe/stripe-js"))
        self.assertTrue(sweep.package_is_sensitive("twilio"))
        self.assertTrue(sweep.package_is_sensitive("jsonwebtoken"))
        self.assertTrue(sweep.package_is_sensitive("express-session"))
        self.assertTrue(sweep.package_is_sensitive("django-allauth"))
        self.assertTrue(sweep.package_is_sensitive("nodemailer"))
        self.assertTrue(sweep.package_is_sensitive("@noble/hashes"))
        self.assertFalse(sweep.package_is_sensitive("requests"))
        self.assertFalse(sweep.package_is_sensitive("lodash"))

        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = eligible_details(
            title="Bump stripe from 14.0.0 to 14.1.0",
            body="Bumps [stripe](https://github.com/stripe/stripe-node) from 14.0.0 to 14.1.0.",
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            details, ["package.json", "package-lock.json"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("sensitive", reason)
        self.assertIn("stripe", reason)

    def test_item4_caller_can_extend_sensitive_packages(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
            extra_sensitive_packages="left-pad, internal-sdk",
        )
        details = eligible_details(
            title="Bump left-pad from 1.2.0 to 1.3.0",
            body="Bumps left-pad from 1.2.0 to 1.3.0.",
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            details, ["package.json"], FakeGitHubClient().checks, [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("left-pad", reason)
        self.assertTrue(sweep.package_is_sensitive("internal-sdk", ["internal-sdk"]))


class Item5DryRunDefaultTests(unittest.TestCase):
    def test_item5_reusable_workflow_dry_run_defaults_true(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        data = validate_workflows.load_workflow(path)
        trigger = validate_workflows.workflow_trigger(data)
        inputs = ((trigger.get("workflow_call") or {}).get("inputs")) or {}
        self.assertIs(inputs["dry_run"].get("default"), True)
        self.assertTrue(sweep.parse_dry_run_flag(None))
        self.assertFalse(sweep.parse_dry_run_flag(False))

    def test_dry_run_performs_no_writes(self) -> None:
        client = FakeGitHubClient()
        client.details = eligible_details(mergeStateStatus="BEHIND")
        outcome = sweep.run_sweep(
            sweep.SweepConfig(
                repo="Dustin-Dasal/example",
                tier="B",
                required_checks=["CI"],
                dry_run=True,
                now=ct(2026, 12, 23, 2, 5),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(client.labeled, [])
        self.assertEqual(client.merged, [])
        self.assertEqual(client.updated, [])
        self.assertEqual(client.comments, [])
        self.assertEqual(client.dispatched, [])
        self.assertEqual(outcome.labeled, [])
        self.assertEqual(outcome.merged, [])
        self.assertEqual(outcome.updated, [])
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertNotIn("gh workflow run", source)
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("gh workflow run", workflow)
        self.assertIn("GH_TOKEN: ${{ github.token }}", workflow)
        self.assertIn("!inputs.dry_run && (steps.app-token.outputs.token || secrets.merge_token) || ''", workflow)


class ReviewFixMergeCommitTrustTests(unittest.TestCase):
    def test_review_rejects_lookalike_merge_commit_from_other_author_or_non_main_parent(self) -> None:
        client = FakeGitHubClient()
        other_author = [
            trusted_commit(),
            update_merge_commit(author="someone-else"),
        ]
        trusted, reason = sweep.commits_are_trusted(
            other_author,
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertFalse(trusted)
        self.assertIn("merge_token identity", reason)

        foreign_parent = [
            trusted_commit(),
            update_merge_commit(second_parent="dddddddddddddddddddddddddddddddddddddddd"),
        ]
        trusted, reason = sweep.commits_are_trusted(
            foreign_parent,
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertFalse(trusted)
        self.assertIn("second parent is on main", reason)

        unverified = [
            trusted_commit(),
            update_merge_commit(verified=False),
        ]
        trusted, reason = sweep.commits_are_trusted(
            unverified,
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertFalse(trusted)

        genuine = [trusted_commit(), update_merge_commit()]
        trusted, reason = sweep.commits_are_trusted(
            genuine,
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertTrue(trusted, reason)


class ReviewFixWaitOnlyWhenEligibleTests(unittest.TestCase):
    def test_review_no_wait_when_nothing_is_eligible(self) -> None:
        slept: list[float] = []
        client = FakeGitHubClient()
        client.details = eligible_details(isDraft=True)
        outcome = sweep.run_sweep(
            live_config(
                now=ct(2026, 12, 23, 14, 55),
                sleeper=lambda seconds: slept.append(seconds),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(slept, [])
        self.assertEqual(outcome.merged, [])
        self.assertEqual(client.merged, [])
        self.assertEqual(client.updated, [])


class ReviewFixGitHubAppMintTests(unittest.TestCase):
    def test_review_reusable_workflow_mints_github_app_token_at_runtime(self) -> None:
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "actions/create-github-app-token@acaece7d8da19e4b5d04e168913c70a76932682e",
            workflow,
        )
        self.assertIn("secrets.app_client_id", workflow)
        self.assertIn("secrets.app_private_key", workflow)
        self.assertIn("secrets.merge_token", workflow)
        self.assertIn("!inputs.dry_run && steps.app-creds.outputs.present", workflow)
        self.assertIn("fine-grained PAT", workflow)
        data = validate_workflows.load_workflow(
            ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        )
        secrets = ((validate_workflows.workflow_trigger(data).get("workflow_call") or {}).get("secrets")) or {}
        self.assertIs(secrets["app_client_id"].get("required"), False)
        self.assertIs(secrets["app_private_key"].get("required"), False)
        self.assertIs(secrets["merge_token"].get("required"), False)

        client = FakeGitHubClient()
        dry = sweep.run_sweep(
            sweep.SweepConfig(
                repo="Dustin-Dasal/example",
                tier="B",
                required_checks=["CI"],
                dry_run=True,
                now=ct(2026, 12, 23, 14, 30),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(dry.would_merge, [12])
        self.assertEqual(client.merged, [])
        self.assertEqual(client.updated, [])


class BoardWaitRoundingTests(unittest.TestCase):
    def test_board_wait_wakes_inside_merge_window(self) -> None:
        start = datetime(2026, 12, 23, 14, 19, 59, 400000, tzinfo=CT)
        wait_seconds = sweep.seconds_until_merge_window(start)
        self.assertEqual(wait_seconds, 1)
        woke = start + timedelta(seconds=wait_seconds or 0)
        self.assertTrue(sweep.is_within_merge_window(woke))
        truncated = int((sweep.next_merge_window_open(start) - start).total_seconds())
        self.assertEqual(truncated, 0)
        self.assertFalse(sweep.is_within_merge_window(start + timedelta(seconds=truncated)))


class BoardUpdateCapTests(unittest.TestCase):
    def test_board_caps_branch_updates_at_one_pr_per_run(self) -> None:
        client = FakeGitHubClient()
        client.list_open_prs = lambda: [  # type: ignore[method-assign]
            {
                "number": 12,
                "isDraft": False,
                "author": {"login": "dependabot[bot]"},
                "baseRefName": "main",
            },
            {
                "number": 13,
                "isDraft": False,
                "author": {"login": "dependabot[bot]"},
                "baseRefName": "main",
            },
        ]
        details = {
            12: eligible_details(number=12, mergeStateStatus="BEHIND"),
            13: eligible_details(number=13, mergeStateStatus="BEHIND"),
        }
        client.pr_details = lambda number: details[number]  # type: ignore[method-assign]
        outcome = sweep.run_sweep(live_config(), client)  # type: ignore[arg-type]
        self.assertEqual(outcome.updated, [12])
        self.assertEqual(len(client.updated), 1)
        self.assertEqual(client.merged, [])


class BoardSensitiveDependencyInspectionTests(unittest.TestCase):
    def test_board_skips_metadata_only_stripe_and_lockfile_only_jsonwebtoken(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        metadata_only = eligible_details(
            title="Bump the production group",
            body="updated-dependencies:\n- dependency-name: stripe\n",
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            metadata_only,
            ["package.json"],
            FakeGitHubClient().checks,
            [],
            config,
            "main",
        )
        self.assertFalse(eligible)
        self.assertIn("stripe", reason)

        lockfile_only = eligible_details(
            title="Bump requests from 2.31.0 to 2.32.0",
            body="Bumps requests from 2.31.0 to 2.32.0.",
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            lockfile_only,
            [
                {
                    "filename": "package-lock.json",
                    "patch": '+    "node_modules/jsonwebtoken": {\n+      "version": "9.0.2"\n',
                    "base_content": npm_lock_json({"jsonwebtoken": "9.0.0"}),
                    "head_content": npm_lock_json({"jsonwebtoken": "9.0.2"}),
                }
            ],
            FakeGitHubClient().checks,
            [],
            config,
            "main",
        )
        self.assertFalse(eligible)
        self.assertIn("jsonwebtoken", reason)


class BoardAppOnlyMergeTrustTests(unittest.TestCase):
    def test_board_app_authored_update_stays_eligible_and_pat_owner_merge_is_skipped(self) -> None:
        client = FakeGitHubClient()
        app_commits = [trusted_commit(), update_merge_commit(author=APP_MERGE_ACTOR)]
        trusted, reason = sweep.commits_are_trusted(
            app_commits,
            merge_actor=APP_MERGE_ACTOR,
            commit_on_main=client.commit_is_on_main,
        )
        self.assertTrue(trusted, reason)

        pat_commits = [trusted_commit(), update_merge_commit(author="ddasal")]
        trusted, reason = sweep.commits_are_trusted(
            pat_commits,
            merge_actor="ddasal",
            commit_on_main=client.commit_is_on_main,
        )
        self.assertFalse(trusted)

        client.details = eligible_details(mergeStateStatus="BEHIND")
        outcome = sweep.run_sweep(
            live_config(merge_actor="ddasal"),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(client.updated, [])
        self.assertEqual(outcome.updated, [])
        self.assertTrue(any("PAT fallback" in reason for _number, reason in outcome.skipped))


class BoardAppTokenScopeTests(unittest.TestCase):
    def test_board_minted_app_token_is_scoped_to_caller_repo_by_default(self) -> None:
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        text = path.read_text(encoding="utf-8")
        self.assertIn("client-id:", text)
        self.assertNotRegex(text, r"(?m)^\s*app-id:")
        mint_block = text.split("Mint a GitHub App installation token", 1)[-1].split(
            "Sweep eligible Dependabot pull requests", 1
        )[0]
        self.assertNotRegex(mint_block, r"(?m)^\s*owner:")
        self.assertNotRegex(mint_block, r"(?m)^\s*repositories:")
        validate_workflows.validate_reusable(path, validate_workflows.load_workflow(path), text)


class BoardDryRunCredentialIsolationTests(unittest.TestCase):
    def test_board_dry_run_keeps_credentials_out_and_live_partial_app_creds_fail_closed(self) -> None:
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("if: ${{ !inputs.dry_run }}", workflow)
        self.assertIn(
            "MERGE_TOKEN: ${{ !inputs.dry_run && (steps.app-token.outputs.token || secrets.merge_token) || '' }}",
            workflow,
        )
        self.assertIn(
            "MERGE_ACTOR: ${{ !inputs.dry_run && (steps.app-token.outputs.app-slug",
            workflow,
        )
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertIn('env.pop("MERGE_TOKEN", None)', source)
        self.assertIn("Live mode has app_client_id without app_private_key", workflow)
        self.assertIn("Live mode has app_private_key without app_client_id", workflow)

        client = FakeGitHubClient()
        dry = sweep.run_sweep(
            sweep.SweepConfig(
                repo="Dustin-Dasal/example",
                tier="B",
                required_checks=["CI"],
                dry_run=True,
                merge_token=LIVE_MERGE_TOKEN,
                now=ct(2026, 12, 23, 14, 30),
            ),
            client,  # type: ignore[arg-type]
        )
        self.assertEqual(dry.would_merge, [12])
        self.assertEqual(client.merged, [])
        self.assertEqual(client.updated, [])
        self.assertEqual(client.labeled, [])


class BoardSplitTokenUseTests(unittest.TestCase):
    def test_board_merge_credential_is_used_only_for_merge_update_and_identity(self) -> None:
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertIn("def merge_gh_runner", source)
        self.assertIn("use_merge_token=True", source)
        self.assertIn('os.environ.get("MERGE_TOKEN", "")', source)
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("GH_TOKEN: ${{ github.token }}", workflow)
        self.assertNotIn("inputs.dry_run && github.token || steps.app-token.outputs.token", workflow)


def npm_lock_json(packages: dict[str, str]) -> str:
    payload = {
        "lockfileVersion": 3,
        "packages": {
            f"node_modules/{name}": {"version": version}
            for name, version in packages.items()
        },
    }
    return json.dumps(payload)


REALISTIC_JSONWEBTOKEN_HUNK = """@@ -12,7 +12,7 @@
     "node_modules/jsonwebtoken": {
       "version": "9.0.0",
-      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.0.tgz",
+      "version": "9.0.2",
+      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz",
       "integrity": "sha512-old"
     },
"""

SCOPED_PACKAGE_HUNK = """@@ -20,6 +20,6 @@
     "node_modules/@noble/hashes": {
-      "version": "1.3.0",
+      "version": "1.4.0",
       "resolved": "https://registry.npmjs.org/@noble/hashes/-/hashes-1.4.0.tgz"
     },
"""

ORDINARY_LODASH_HUNK = """@@ -8,7 +8,7 @@
     "node_modules/lodash": {
-      "version": "4.17.20",
+      "version": "4.17.21",
       "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
     },
"""


class PrecheckDryRunExpressionTests(unittest.TestCase):
    def test_precheck_dry_run_merge_token_expression_is_actually_empty(self) -> None:
        workflow = (ROOT / ".github/workflows/dependabot-sweep-reusable.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "MERGE_TOKEN: ${{ !inputs.dry_run && (steps.app-token.outputs.token || secrets.merge_token) || '' }}",
            workflow,
        )
        self.assertIn(
            "MERGE_ACTOR: ${{ !inputs.dry_run && (steps.app-token.outputs.app-slug != '' && format('{0}[bot]', steps.app-token.outputs.app-slug) || '') || '' }}",
            workflow,
        )
        self.assertNotIn("inputs.dry_run && '' ||", workflow)
        path = ROOT / ".github/workflows/dependabot-sweep-reusable.yml"
        validate_workflows.validate_reusable(
            path, validate_workflows.load_workflow(path), workflow
        )


class PrecheckLockfilePatchParsingTests(unittest.TestCase):
    def test_precheck_realistic_package_lock_hunk_and_scoped_package_are_identified(self) -> None:
        names, incomplete = sweep.packages_from_npm_lock_patch(REALISTIC_JSONWEBTOKEN_HUNK)
        self.assertFalse(incomplete)
        self.assertEqual(names, ["jsonwebtoken"])
        self.assertNotIn("version", names)
        self.assertNotIn("resolved", names)

        scoped, scoped_incomplete = sweep.packages_from_npm_lock_patch(SCOPED_PACKAGE_HUNK)
        self.assertFalse(scoped_incomplete)
        self.assertEqual(scoped, ["@noble/hashes"])
        self.assertNotIn("@scope", scoped)
        self.assertNotIn("@noble", scoped)

        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            eligible_details(
                title="Bump the production group",
                body="Routine lockfile maintenance.",
            ),
            [
                {
                    "filename": "package-lock.json",
                    "patch": REALISTIC_JSONWEBTOKEN_HUNK,
                    "base_content": npm_lock_json({"jsonwebtoken": "9.0.0"}),
                    "head_content": npm_lock_json({"jsonwebtoken": "9.0.2"}),
                }
            ],
            FakeGitHubClient().checks,
            [],
            config,
            "main",
        )
        self.assertFalse(eligible)
        self.assertIn("jsonwebtoken", reason)


class PrecheckPatchNamesStayOutOfUpdatesTests(unittest.TestCase):
    def test_precheck_tier_a_security_fix_with_realistic_lockfile_diff_stays_eligible(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="A",
            required_checks=["CI"],
        )
        details = eligible_details(
            title="Bump lodash from 4.17.20 to 4.17.21",
            body="Bumps [lodash](https://github.com/lodash/lodash) from 4.17.20 to 4.17.21.",
            commits=[
                {
                    "sha": "abc123",
                    "author": {"login": "dependabot[bot]"},
                    "committer": {"login": "web-flow"},
                    "commit": {"message": "Bump lodash from 4.17.20 to 4.17.21"},
                }
            ],
        )
        alerts = [
            {
                "state": "open",
                "dependency": {"package": {"name": "lodash"}},
                "security_vulnerability": {
                    "first_patched_version": {"identifier": "4.17.21"}
                },
            }
        ]
        eligible, reason, _ = sweep.evaluate_pull_request(
            details,
            [
                "package.json",
                {
                    "filename": "package-lock.json",
                    "patch": ORDINARY_LODASH_HUNK,
                    "base_content": npm_lock_json({"lodash": "4.17.20"}),
                    "head_content": npm_lock_json({"lodash": "4.17.21"}),
                },
            ],
            FakeGitHubClient().checks,
            alerts,
            config,
            "main",
        )
        self.assertTrue(eligible, reason)

    def test_precheck_unidentifiable_pr_with_lockfile_diff_is_still_skipped(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = eligible_details(
            title="Update dependencies",
            body="Routine maintenance.",
            commits=[
                {
                    "sha": "abc123",
                    "author": {"login": "dependabot[bot]"},
                    "committer": {"login": "web-flow"},
                    "commit": {"message": "Update dependencies"},
                }
            ],
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            details,
            [
                {
                    "filename": "package-lock.json",
                    "patch": ORDINARY_LODASH_HUNK,
                    "base_content": npm_lock_json({"lodash": "4.17.20"}),
                    "head_content": npm_lock_json({"lodash": "4.17.21"}),
                }
            ],
            FakeGitHubClient().checks,
            [],
            config,
            "main",
        )
        self.assertFalse(eligible)
        self.assertIn("Could not identify the packages", reason)


PARTIAL_HUNK_PATCH = """@@ -8,7 +8,7 @@
     "node_modules/foo": {
-      "version": "1.0.0",
+      "version": "1.0.1",
     },
@@ -40,6 +40,6 @@
-      "version": "9.0.0",
+      "version": "9.0.2",
       "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz"
"""


class LockfileContentsSourceOfTruthTests(unittest.TestCase):
    def test_partial_hunk_unidentified_sensitive_package_is_held(self) -> None:
        names, incomplete = sweep.packages_from_npm_lock_patch(PARTIAL_HUNK_PATCH)
        self.assertEqual(names, ["foo"])
        self.assertTrue(incomplete)

        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = eligible_details(
            title="Bump foo from 1.0.0 to 1.0.1",
            body="Bumps foo from 1.0.0 to 1.0.1.",
            commits=[
                {
                    "sha": "abc123",
                    "author": {"login": "dependabot[bot]"},
                    "committer": {"login": "web-flow"},
                    "commit": {"message": "Bump foo from 1.0.0 to 1.0.1"},
                }
            ],
        )
        eligible, reason, _ = sweep.evaluate_pull_request(
            details,
            [
                {
                    "filename": "package-lock.json",
                    "patch": PARTIAL_HUNK_PATCH,
                    "base_content": npm_lock_json(
                        {"foo": "1.0.0", "jsonwebtoken": "9.0.0"}
                    ),
                    "head_content": npm_lock_json(
                        {"foo": "1.0.1", "jsonwebtoken": "9.0.2"}
                    ),
                }
            ],
            FakeGitHubClient().checks,
            [],
            config,
            "main",
        )
        self.assertFalse(eligible)
        self.assertIn("jsonwebtoken", reason)
        source = (ROOT / "scripts/dependabot_sweep.py").read_text(encoding="utf-8")
        self.assertIn("Accept: application/vnd.github.raw", source)
        self.assertIn("git/blobs/", source)


if __name__ == "__main__":
    unittest.main()
