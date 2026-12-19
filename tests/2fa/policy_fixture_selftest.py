#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mxcat contributors
# SPDX-License-Identifier: MPL-2.0
"""Validate synthetic shared-profile replay, rate and clock fixtures.

The model mirrors the documented policy constants and expected outcomes so
fixture data stays internally consistent. It is a test oracle and does not
replace the Rust `mxcat-totp`/`mxcat-core` tests or runtime persistence tests.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from common import SHARED_FIXTURES, load_json, write_json

RATE_SESSION_MAX_ATTEMPTS = 3
RATE_PEER_FACTOR_MAX_FAILURES = 5
RATE_FACTOR_MAX_FAILURES = 10
RATE_FAILURE_WINDOW_SECS = 300
RATE_COOLDOWN_SECS = 300
POLICY_SCHEMA_VERSION = 1


def check(checks: list[dict[str, Any]], check_id: str, condition: bool, reason: str = "") -> None:
    checks.append(
        {
            "id": check_id,
            "status": "PASS" if condition else "FAIL",
            "reason": reason if reason else ("ok" if condition else "assertion failed"),
        }
    )


class FailureWindow:
    def __init__(self, failures: int = 0, window_start_secs: int | None = None) -> None:
        self.failures = failures
        self.window_start_secs = window_start_secs

    def active_failures(self, now_secs: int) -> int:
        start = self.window_start_secs
        if start is not None and now_secs >= start and now_secs - start < RATE_FAILURE_WINDOW_SECS:
            return self.failures
        return 0

    def record_failure(self, now_secs: int) -> int:
        if self.active_failures(now_secs) == 0:
            self.window_start_secs = now_secs
            self.failures = 1
        else:
            self.failures += 1
        return self.failures

    def prune(self, now_secs: int) -> None:
        if self.active_failures(now_secs) == 0:
            self.failures = 0
            self.window_start_secs = None


class RateState:
    def __init__(
        self,
        session_attempts: int = 0,
        peer_factor: int = 0,
        factor: int = 0,
        cooldown_until: int | None = None,
        initial_window_start: int | None = None,
    ) -> None:
        self.schema_version = POLICY_SCHEMA_VERSION
        self.last_seen_secs = 0
        self.session_attempts = session_attempts
        self.peer_factor_failures = FailureWindow(
            peer_factor, initial_window_start if peer_factor else None
        )
        self.factor_failures = FailureWindow(
            factor, initial_window_start if factor else None
        )
        self.cooldown_until_secs = cooldown_until

    def effective_now(self, now_secs: int) -> int:
        return max(now_secs, self.last_seen_secs)

    def advance(self, now_secs: int) -> int:
        now = self.effective_now(now_secs)
        self.last_seen_secs = now
        if self.cooldown_until_secs is not None and now >= self.cooldown_until_secs:
            self.cooldown_until_secs = None
            self.session_attempts = 0
        self.peer_factor_failures.prune(now)
        self.factor_failures.prune(now)
        return now

    def check(self, now_secs: int) -> tuple[str | None, str]:
        now = self.effective_now(now_secs)
        if self.cooldown_until_secs is not None and now < self.cooldown_until_secs:
            return "Cooldown", "cooldown active"
        if self.session_attempts >= RATE_SESSION_MAX_ATTEMPTS:
            return "SessionLimit", "session attempts reached"
        if self.peer_factor_failures.active_failures(now) >= RATE_PEER_FACTOR_MAX_FAILURES:
            return "PeerFactorLimit", "peer and factor failures reached"
        if self.factor_failures.active_failures(now) >= RATE_FACTOR_MAX_FAILURES:
            return "FactorLimit", "factor failures reached"
        return None, "allowed"

    def record_failure(self, now_secs: int) -> tuple[int | None, str | None, str]:
        reason, text = self.check(now_secs)
        if reason is not None:
            return None, reason, text
        now = self.advance(now_secs)
        self.session_attempts += 1
        peer_failures = self.peer_factor_failures.record_failure(now)
        factor_failures = self.factor_failures.record_failure(now)
        denied: str | None = None
        if peer_failures >= RATE_PEER_FACTOR_MAX_FAILURES:
            denied = "PeerFactorLimit"
        if factor_failures >= RATE_FACTOR_MAX_FAILURES:
            denied = "FactorLimit"
        if denied is None and self.session_attempts >= RATE_SESSION_MAX_ATTEMPTS:
            denied = "SessionLimit"
        if denied in {"PeerFactorLimit", "FactorLimit"}:
            self.cooldown_until_secs = now + RATE_COOLDOWN_SECS
        if denied is not None:
            return None, denied, "threshold reached"
        return RATE_SESSION_MAX_ATTEMPTS - self.session_attempts, None, "failure recorded"


def check_replay(checks: list[dict[str, Any]], scenarios: list[dict[str, Any]]) -> None:
    for scenario in scenarios:
        sid = scenario["id"]
        generation = int(scenario["generation"])
        high_water = scenario.get("initial_high_water")
        current_generation = generation
        if scenario.get("rotate_to_generation") is not None:
            current_generation = int(scenario["rotate_to_generation"])
            high_water = None
        for submission in scenario["submissions"]:
            subgen = int(submission.get("generation", generation))
            step = int(submission["step"])
            expected = submission["expected"]
            if subgen != current_generation:
                outcome = "reject"
                reason = "StaleGeneration"
            elif high_water is not None and step <= high_water:
                outcome = "reject"
                reason = "StepAlreadyConsumedOrOlder"
            else:
                outcome = "accept"
                reason = ""
                high_water = step
            ok = outcome == expected
            if expected == "reject":
                ok = ok and reason == submission.get("reason")
            check(checks, f"replay/{sid}/{submission['order']}", ok,
                  f"expected {expected}, got {outcome}" + (f"/{reason}" if reason else ""))
        for submission in scenario.get("post_restart_submissions", []):
            step = int(submission["step"])
            expected = submission["expected"]
            if high_water is not None and step <= high_water:
                outcome = "reject"
                reason = "StepAlreadyConsumedOrOlder"
            else:
                outcome = "accept"
                reason = ""
                high_water = step
            ok = outcome == expected
            if expected == "reject":
                ok = ok and reason == submission.get("reason")
            check(checks, f"replay/{sid}/post-restart/{submission['order']}", ok,
                  f"expected {expected}, got {outcome}" + (f"/{reason}" if reason else ""))
        expected_final = scenario.get("final_high_water")
        check(checks, f"replay/{sid}/final-high-water", high_water == expected_final,
              "final high-water")
        if scenario.get("final_generation") is not None:
            check(checks, f"replay/{sid}/final-generation",
                  current_generation == scenario["final_generation"], "final generation")


def check_rate(checks: list[dict[str, Any]], scenarios: list[dict[str, Any]]) -> None:
    for scenario in scenarios:
        sid = scenario["id"]
        now = int(scenario["now_secs"])
        if sid == "cooldown-boundary":
            state = RateState(cooldown_until=int(scenario["cooldown_until_secs"]))
            for item in scenario["checks"]:
                reason, _ = state.check(int(item["at_secs"]))
                if item["expected"] == "allow":
                    check(checks, f"rate/{sid}/{item['at_secs']}", reason is None, "expected allow")
                else:
                    check(checks, f"rate/{sid}/{item['at_secs']}",
                          reason == item["reason"], f"expected {item['reason']}")
            continue
        if sid == "unrelated-factor-isolated":
            states = {}
            for factor, config in scenario["factors"].items():
                states[factor] = RateState(
                    peer_factor=config["peer_factor_failures"],
                    factor=config["factor_failures"],
                    cooldown_until=config["cooldown_until_secs"],
                    initial_window_start=now,
                )
            for item in scenario["checks"]:
                reason, _ = states[item["factor"]].check(now)
                if item["expected"] == "allow":
                    check(checks, f"rate/{sid}/{item['factor']}", reason is None, "expected allow")
                else:
                    check(checks, f"rate/{sid}/{item['factor']}",
                          reason == item["reason"], f"expected {item['reason']}")
            continue
        if sid == "window-expiry-prunes-failures":
            window = FailureWindow(int(scenario["failures_recorded"]),
                                   int(scenario["window_start_secs"]))
            for item in scenario["checks"]:
                actual = window.active_failures(int(item["at_secs"]))
                check(checks, f"rate/{sid}/{item['at_secs']}",
                      actual == int(item["active_failures"]), f"active failures {actual}")
            continue
        state = RateState(
            session_attempts=int(scenario.get("initial_session_attempts", 0)),
            peer_factor=int(scenario.get("initial_peer_factor_failures", 0)),
            factor=int(scenario.get("initial_factor_failures", 0)),
            initial_window_start=now,
        )
        for index, item in enumerate(scenario["failures"], start=1):
            if item.get("new_session"):
                state.session_attempts = 0
            remaining, denied, detail = state.record_failure(now)
            if item.get("expected") == "deny":
                ok = denied == item["reason"]
                if "cooldown_until_secs" in item:
                    ok = ok and state.cooldown_until_secs == int(item["cooldown_until_secs"])
                check(checks, f"rate/{sid}/{index}", ok, detail)
            else:
                check(checks, f"rate/{sid}/{index}",
                      denied is None and remaining == int(item["expected_remaining"]),
                      detail)


def check_clock(checks: list[dict[str, Any]], scenarios: list[dict[str, Any]]) -> None:
    for scenario in scenarios:
        cid = scenario["id"]
        now = int(scenario["now_unix_secs"]) if "now_unix_secs" in scenario else None
        if "time_unix_secs" in scenario:
            t = int(scenario["time_unix_secs"])
            valid = t != 0 and t <= 253_402_300_799
            check(checks, f"clock/{cid}", (not valid) == (scenario["expected"] == "reject"),
                  "wall-time range")
            continue
        assert now is not None
        code_time = int(scenario["code_time_unix_secs"])
        accepted = abs(code_time // 30 - now // 30) <= 1
        expected = scenario["expected"] == "accept"
        check(checks, f"clock/{cid}", accepted == expected, "skew membership")
        if expected and "matched_step" in scenario:
            check(checks, f"clock/{cid}/step",
                  code_time // 30 == int(scenario["matched_step"]), "matched step")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="write sanitized JSON result")
    args = parser.parse_args()

    fixtures = load_json(SHARED_FIXTURES)
    checks: list[dict[str, Any]] = []

    check(checks, "schema", fixtures.get("schema") == 1 and fixtures.get("synthetic_test_only") is True,
          "schema and test-only marker")
    limits = fixtures["limits"]
    check(checks, "rate-constants",
          limits["session_max_attempts"] == RATE_SESSION_MAX_ATTEMPTS
          and limits["peer_factor_max_failures"] == RATE_PEER_FACTOR_MAX_FAILURES
          and limits["factor_max_failures"] == RATE_FACTOR_MAX_FAILURES
          and limits["failure_window_secs"] == RATE_FAILURE_WINDOW_SECS
          and limits["cooldown_secs"] == RATE_COOLDOWN_SECS,
          "documented limits match pure policy constants")
    profile = fixtures["profile"]
    services = profile["services"]
    check(checks, "services-share-factor",
          len(services) >= 2
          and all(item["binding"] == profile["factor_name"] for item in services),
          "shared services reference one factor")
    check(checks, "unrelated-factor-distinct",
          profile["unrelated_factor"] != profile["factor_name"], "separate factor for isolation")

    check_replay(checks, fixtures["replay_scenarios"])
    check_rate(checks, fixtures["rate_scenarios"])
    check_clock(checks, fixtures["clock_scenarios"])

    failures = [item for item in checks if item["status"] != "PASS"]
    result = {
        "schema": 1,
        "synthetic_test_only": True,
        "script": "policy_fixture_selftest.py",
        "layers": ["fixture", "policy-model"],
        "runtime_cli_executed": False,
        "checks_total": len(checks),
        "checks_passed": len(checks) - len(failures),
        "checks_failed": len(failures),
        "status": "PASS" if not failures else "FAIL",
        "failures": failures,
        "checks": checks,
        "note": "Sanitized fixture/model validation only; durable runtime store and cross-process serialization remain pending.",
    }
    write_json(Path(args.out) if args.out else None, result)
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
