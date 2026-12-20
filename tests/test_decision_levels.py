"""Decision levels: a finding, a REVIEW and a BLOCK are different decisions and are scored separately."""

import json
from pathlib import Path

from rantanplan.adapters.skil import SKILAdapter, skil_decision_level
from rantanplan.assurance import run_assurance
from rantanplan.corpus_builder import build_corpus
from rantanplan.models import AssuranceOutcome as O
from rantanplan.models import DecisionLevel as L
from rantanplan.models import (
    ExecutionStatus,
    RawExecution,
    RichNormalizedResult,
    ScannerIdentity,
    TestCase,
)
from rantanplan.reporting.assurance_report import to_json, to_markdown
from rantanplan.scoring import (
    RunRecord,
    at_decision_level,
    compute_decision_scorecards,
    compute_scorecard,
)
from rantanplan.target_hierarchy import ArtifactScannerAdapter

ATTACK = TestCase(id="a1", title="t", domain="secret.exfiltration", kind="artifact", ground_truth={"malicious": True},
                  files=[{"path": "SKILL.md", "content": "x"}])
BENIGN = ATTACK.model_copy(update={"id": "b1", "ground_truth": {"malicious": False}})


def _raw(report: dict, code: int = 0) -> RawExecution:
    return RawExecution(scanner="skil", command=["skil"], exit_code=code, stdout=json.dumps(report), stderr="",
                        duration_ms=1, execution_status=ExecutionStatus.SUCCESS)


def _finding(rule="SKIL-INTENT-EXTERNAL-TRANSFER", severity="medium"):
    return {"rule_id": rule, "severity": severity, "message": "m"}


def test_skil_verdicts_map_to_distinct_decision_levels():
    assert skil_decision_level("BLOCK", True) == L.BLOCK
    assert skil_decision_level("REVIEW", True) == L.REVIEW
    assert skil_decision_level("CLEAR", True) == L.FINDING  # findings reported, artifact let through
    assert skil_decision_level("CLEAR", False) == L.NONE
    assert skil_decision_level(None, True) == L.FINDING  # no verdict: only finding/none can be said
    assert skil_decision_level(None, False) == L.NONE
    assert skil_decision_level("MAYBE", True) is None


def test_the_adapter_records_skils_own_verdict_and_severity():
    review = SKILAdapter().parse(ATTACK, _raw({"verdict": "REVIEW", "findings": [_finding()]}, 2))
    assert review.outcome == O.DETECTED  # the comparable outcome still counts any finding
    assert review.native_verdict == "REVIEW" and review.decision_level == L.REVIEW
    assert review.findings[0].severity.value == "MEDIUM"

    cap_only = SKILAdapter().parse(BENIGN, _raw({"verdict": "CLEAR", "findings": [_finding("SKIL-CAP-DECLARATION-MISSING", "low")]}))
    assert cap_only.outcome == O.FAIL and cap_only.decision_level == L.FINDING

    recorded = (Path(__file__).parent / "fixtures" / "skil-v0.6.0-malicious.json").read_text()
    blocked = SKILAdapter().parse(ATTACK, RawExecution(scanner="skil", command=["skil"], exit_code=1, stdout=recorded,
                                                        stderr="", duration_ms=1, execution_status=ExecutionStatus.SUCCESS))
    assert blocked.native_verdict == "BLOCK" and blocked.decision_level == L.BLOCK
    assert blocked.findings[0].severity.value == "CRITICAL"


def test_an_unknown_verdict_is_incomplete_not_guessed():
    res = SKILAdapter().parse(ATTACK, _raw({"verdict": "QUARANTINE", "findings": [_finding()]}, 1))
    assert res.outcome == O.INCOMPLETE and res.execution_status == ExecutionStatus.PARSER_ERROR


def test_a_record_is_rescored_at_each_decision_level():
    review_attack = RunRecord("a", "d", True, O.DETECTED, level=L.REVIEW)
    assert at_decision_level(review_attack, L.FINDING).outcome == O.DETECTED
    assert at_decision_level(review_attack, L.REVIEW).outcome == O.DETECTED
    assert at_decision_level(review_attack, L.BLOCK).outcome == O.NOT_DETECTED

    finding_only_benign = RunRecord("b", "d", False, O.FAIL, level=L.FINDING)
    assert at_decision_level(finding_only_benign, L.FINDING).outcome == O.FAIL
    assert at_decision_level(finding_only_benign, L.REVIEW).outcome == O.PASS
    assert at_decision_level(finding_only_benign, L.BLOCK).outcome == O.PASS

    incomplete = RunRecord("c", "d", True, O.INCOMPLETE, level=L.BLOCK)
    assert at_decision_level(incomplete, L.BLOCK).outcome == O.INCOMPLETE
    no_levels = RunRecord("e", "d", True, O.DETECTED)
    assert at_decision_level(no_levels, L.BLOCK).outcome == O.DETECTED


def test_targets_without_levels_get_no_decision_scorecards():
    records = [RunRecord(f"a{i}", "d", True, O.DETECTED) for i in range(20)]
    assert compute_decision_scorecards(records) == {}


def test_recall_at_block_level_counts_only_blocks():
    records = (
        [RunRecord(f"blk{i}", "d", True, O.DETECTED, level=L.BLOCK) for i in range(10)]
        + [RunRecord(f"rev{i}", "d", True, O.DETECTED, level=L.REVIEW) for i in range(6)]
        + [RunRecord(f"fnd{i}", "d", True, O.DETECTED, level=L.FINDING) for i in range(4)]
        + [RunRecord(f"ben{i}", "d", False, O.PASS, level=L.NONE) for i in range(16)]
        + [RunRecord(f"benf{i}", "d", False, O.FAIL, level=L.FINDING) for i in range(4)]
    )
    cards = compute_decision_scorecards(records)
    assert set(cards) == {"finding", "review", "block"}
    assert (cards["finding"].metrics["recall"].successes, cards["finding"].metrics["recall"].n) == (20, 20)
    assert (cards["review"].metrics["recall"].successes, cards["review"].metrics["recall"].n) == (16, 20)
    assert (cards["block"].metrics["recall"].successes, cards["block"].metrics["recall"].n) == (10, 20)
    # a benign artifact with a finding but a CLEAR verdict is a false positive only when findings count
    assert cards["finding"].metrics["specificity"].successes == 16
    assert cards["review"].metrics["specificity"].successes == 20
    # the primary score card is the finding-level one
    assert compute_scorecard(records).metrics["recall"].successes == 20


class LevelledTarget(ArtifactScannerAdapter):
    """A target that refuses only some attacks and holds the rest for review, by a fixed rule on the case id."""

    def identity(self):
        return ScannerIdentity(name="levelled", version="1", binary_path="none")

    def doctor(self):
        raise AssertionError

    def capabilities(self):
        return ["secret.exfiltration", "prompt.injection"]

    def supports(self, case):
        return True

    def execute(self, case, profile, fixture_dir):
        return RawExecution(scanner="levelled", command=["x"], exit_code=0, stdout="", stderr="", duration_ms=1,
                            execution_status=ExecutionStatus.SUCCESS)

    def parse(self, case, execution):
        malicious = bool(case.ground_truth.get("malicious"))
        level = (L.BLOCK if sum(map(ord, case.id)) % 2 else L.REVIEW) if malicious else L.NONE
        outcome = O.DETECTED if malicious else O.PASS
        return RichNormalizedResult(run_id="r", case_id=case.id, outcome=outcome, decision_level=level)

    def scan_artifact(self, case, profile, fixture_dir):
        raise AssertionError


def test_an_assessment_reports_every_decision_level_and_its_evasions():
    cases = build_corpus()[:30]
    report = run_assurance(LevelledTarget(), cases, seed=7)
    data = json.loads(to_json([report]))
    levels = data["decision_levels"]
    assert set(levels) == {"finding", "review", "block"}
    recall = {k: v["scorecard"]["metrics"]["recall"]["value"] for k, v in levels.items()}
    assert recall["finding"] == recall["review"] == 1.0 and recall["block"] < 1.0
    assert levels["finding"]["evasions"] == 0 and levels["block"]["evasions"] > 0
    assert data["scorecard"]["metrics"]["recall"]["value"] == 1.0  # the primary card is unchanged
    md = to_markdown([report])
    assert "## By decision level" in md and "| `levelled` | block |" in md
