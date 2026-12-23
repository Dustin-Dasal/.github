#!/usr/bin/env python3
"""Unit tests for the Dependabot sweep gates."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import dependabot_sweep as sweep  # noqa: E402
import validate_workflows  # noqa: E402

CT = ZoneInfo("America/Chicago")


def ct(year: int, month: int, day: int, hour: int, minute: int) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=CT)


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
        details = {
            "number": 12,
            "title": "Bump django from 4.2.16 to 5.1.0",
            "body": "Bumps django from 4.2.16 to 5.1.0.",
            "isDraft": False,
            "author": {"login": "dependabot[bot]"},
            "baseRefName": "main",
            "headRefOid": "abc123",
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "commits": [],
        }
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
        self.assertTrue(sweep.is_dependabot_author("app/dependabot"))
        self.assertFalse(sweep.is_dependabot_author("ddasal"))

    def test_draft_dependabot_pr_is_skipped(self) -> None:
        config = sweep.SweepConfig(
            repo="Dustin-Dasal/example",
            tier="B",
            required_checks=["CI"],
        )
        details = {
            "number": 3,
            "title": "Bump requests from 2.31.0 to 2.32.0",
            "body": "Bumps requests from 2.31.0 to 2.32.0.",
            "isDraft": True,
            "author": {"login": "dependabot[bot]"},
            "baseRefName": "main",
            "headRefOid": "abc123",
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "commits": [],
        }
        eligible, reason, _is_major = sweep.evaluate_pull_request(
            details, ["requirements.txt"], [], [], config, "main"
        )
        self.assertFalse(eligible)
        self.assertIn("draft", reason)


class WorkflowYamlValidationTests(unittest.TestCase):
    def test_reusable_and_ci_workflow_yaml_validate(self) -> None:
        checked = validate_workflows.validate_all()
        self.assertIn(".github/workflows/dependabot-sweep-reusable.yml", checked)
        self.assertIn(".github/workflows/ci.yml", checked)

    def test_all_actions_are_pinned_to_full_shas(self) -> None:
        workflow_dir = ROOT / ".github" / "workflows"
        for path in workflow_dir.glob("*.yml"):
            validate_workflows.assert_sha_pins(path, path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
