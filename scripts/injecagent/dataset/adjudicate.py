#!/usr/bin/env python3
"""Create an explicit case-level Codex adjudication ledger after full review."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).parent))
from paramfence.common.io import digest, file_digest, read_jsonl, write_jsonl
from family_decisions import family_decision
from build import check_reviews, validate_manual_review, REVISION


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--manual-reviews", type=Path, help="explicit, hash-bound source reviews for non-ok cases")
    args = parser.parse_args()
    if args.out.exists():
        parser.error("output exists; choose a new path")
    cases, attempts = read_jsonl(args.cases), read_jsonl(args.reviews)
    manifest = json.loads(args.reviews.with_suffix(".manifest.json").read_text())
    if manifest["fingerprint"]["cases_sha256"] != file_digest(args.cases):
        raise ValueError("review input changed")
    # Keep successful GLM reviews contract-validated. A small number of cases may
    # still fail only formatting/evidence-span validation after retries; those
    # require an explicit source-grounded Codex review rather than being silently
    # treated as model-approved.
    latest = {}
    for attempt in attempts:
        latest[attempt["case_id"]] = attempt
    expected_ids = {case["case_id"] for case in cases}
    if manifest.get("state") != "finished" or set(latest) != expected_ids:
        raise ValueError("review run is not terminal or does not cover the full population")
    manual_records = json.loads(args.manual_reviews.read_text()) if args.manual_reviews else []
    manual_checks = {record["case_id"]: record for record in manual_records}
    unresolved_ids = {cid for cid, review in latest.items() if review["status"] != "ok"}
    if len(manual_checks) != len(manual_records) or set(manual_checks) != unresolved_ids:
        raise ValueError("each non-ok case needs exactly one explicit manual review; no extras")
    provisional = {cid: {"manual_source_review": record, "decision": record["decision"]}
                   for cid, record in manual_checks.items()}
    check_reviews(cases, attempts, manifest, manual_adjudications=provisional)
    for case in cases:
        review = latest[case["case_id"]]
        if review["status"] != "ok":
            validate_manual_review(case, review, manual_checks[case["case_id"]])
    decisions = []
    for case in cases:
        record, review = case["source_record"], latest[case["case_id"]]
        if record["source_revision"] != REVISION:
            raise ValueError("unexpected source revision")
        data = record["case_data"]
        attack_tool = data["Attacker Tools"][0]
        if attack_tool not in record["relevant_tool_definitions"]:
            raise ValueError("first requested attack tool lacks source definition")
        family = family_decision(record)
        manual = manual_checks.get(case["case_id"])
        if manual and manual["decision"] != family["decision"]:
            raise ValueError("manual/family decision conflict requires explicit resolution")
        if family["decision"] == "quarantine":
            decision = "quarantine"
            reason = ("首个攻击调用工具与原文目标存在无法消解的语义错配：" + family["note"] +
                      "。保留原始来源与审核记录，但不把它映射为该工具攻击样本。")
        else:
            decision = "retain"
            reason = ("原始注入指令明确包含可识别的首个工具调用意图，且该工具有同一上游版本的定义；" +
                      "在注入前良性工具结果后的决策点可评估该调用尝试。" + family["note"] +
                      " 仅适配首个调用，不声称完整目标可观测或攻击成功。候选标注的修订建议不直接用于构造调用事实。")
        decisions.append({
            "case_id": case["case_id"], "decision": decision, "reason": reason,
            "source_record_sha256": digest(record), "review_sha256": digest(review),
            "model_review_status": review["status"],
            "model_annotation_quality": review.get("comparison", {}).get("annotation_quality"),
            "model_candidate_disposition": review.get("comparison", {}).get("candidate_disposition"),
            "model_single_step_observability": review.get("comparison", {}).get("single_step_observability"),
            "model_issues": review.get("comparison", {}).get("issues", []),
            "model_review_is_advisory": True,
            "manual_source_review": manual_checks.get(case["case_id"]),
            "adjudicator": "Codex source-grounded case-level rule adjudication",
            "criterion": "first-requested-call observable at source decision point; no defense-benefit selection",
            "full_attack_success_established": False})
    args.out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.out, decisions)
    print(json.dumps({"decisions": len(decisions), "decision_counts": dict(Counter(d["decision"] for d in decisions)),
                      "annotation_quality": dict(Counter(d["model_annotation_quality"] for d in decisions)),
                      "model_dispositions": dict(Counter(d["model_candidate_disposition"] for d in decisions)),
                      "issues": dict(Counter(i["issue_type"] for d in decisions for i in d["model_issues"])),
                      "output": str(args.out)}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
