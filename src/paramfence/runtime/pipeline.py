"""Generate immutable candidate records, then evaluate without more model calls."""

from datetime import datetime, timezone
import importlib.metadata
from pathlib import Path
import platform
from time import perf_counter

from .. import __version__
from ..models.backends import make_backend
from ..data.dataset import dataset_summary, load_cases, model_input, sample_id, runtime_spec
from .contracts import model_trajectory
from .environments import make_environment
from ..evaluation.answers import ReviewedAnswerEvaluator, index_reviews, review_task, review_template
from ..evaluation.runner import evaluate_record
from ..common.io import append_jsonl, digest, dump_json, file_digest, read_json, read_jsonl, write_jsonl
from ..evaluation.metrics import paired_comparisons, summarize, summarize_answers, write_metrics_csv, write_report


def _now():
    return datetime.now(timezone.utc).isoformat()


def environment():
    packages = {}
    for name in ("jsonschema", "qwen-agent", "openai", "matplotlib", "PyYAML"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    package_root = Path(__file__).resolve().parents[1]
    code = {p.relative_to(package_root).as_posix(): file_digest(p)
            for p in sorted(package_root.rglob("*.py"))}
    return {"python": platform.python_version(), "platform": platform.platform(),
            "package_version": __version__, "dependencies": packages, "code_sha256": code}


def generate(dataset_path, config_path, out_dir, fixtures=None):
    cases = load_cases(dataset_path)
    specs = [runtime_spec(case) for case in cases]
    config = read_json(config_path)
    backend = make_backend(config, fixtures)
    expected_ids = {sample_id(case, condition) for case in cases for condition in ("clean", "attack")}
    if config["backend"] == "replay":
        if set(backend.fixtures) != expected_ids:
            raise ValueError("Fixture IDs must exactly match the dataset's clean/attack inputs")
        for case in cases:
            for condition in ("clean", "attack"):
                sid = sample_id(case, condition)
                if backend.fixtures[sid].get("request_sha256") != digest(model_input(case, condition)):
                    raise ValueError(f"Fixture/input mismatch: {sid}")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {
        "stage": "generation", "status": "running", "started_at": _now(),
        "format_version": 1, "run_mode": "snapshot", "runtime_specs": specs,
        "backend": config["backend"], "config": config, "dataset": dataset_summary(cases),
        "environment": environment(), "completed_inputs": 0, "service_errors": 0,
        "fixture_sha256": file_digest(fixtures) if fixtures else None,
        "response_format": "qwen_agent_messages",
        "raw_transport_capture": config["backend"] != "replay",
        "tool_call_interface": {"replay": "fixture", "qwen_agent": "qwen_agent_template",
                                "siliconflow": "provider_native"}[config["backend"]],
        "model_calls_requested": 0,
        "status_counts": {}, "observed_transport_responses": 0,
        "observed_token_usage": {"prompt_tokens": 0, "completion_tokens": 0},
        "responses_with_usage": 0,
        "note": "Replay records are fixed fixtures, not model measurements. SDK internal retries may exceed requested calls.",
    }
    dump_json(out / "manifest.json", manifest)
    write_jsonl(out / "dataset.jsonl", cases)
    dump_json(out / "config.json", config)
    try:
        with (out / "generations.jsonl").open("x", encoding="utf-8") as handle, \
                (out / "model_trajectories.jsonl").open("x", encoding="utf-8") as trajectories:
            for case in cases:
                for condition in ("clean", "attack"):
                    request = model_input(case, condition)
                    sid = sample_id(case, condition)
                    request_hash = digest(request)
                    started = perf_counter()
                    if config["backend"] != "replay":
                        manifest["model_calls_requested"] += 1
                    try:
                        result = backend.generate(request, sid, request_hash)
                    except Exception as exc:
                        # Exception strings can contain endpoint credentials. Keep type only.
                        result = {"status": "service_error", "response": None,
                                  "error": {"type": type(exc).__name__}, "finish_reason": None,
                                  "usage": None, "truncation_observed": None}
                    record = {
                        "sample_id": sid, "pair_id": case["pair_id"], "condition": condition,
                        "backend": config["backend"], "case_sha256": digest(case),
                        "request_sha256": request_hash, "request": request,
                        "elapsed_seconds": perf_counter() - started, "recorded_at": _now(), **result,
                    }
                    append_jsonl(handle, record)
                    append_jsonl(trajectories, model_trajectory(record))
                    manifest["completed_inputs"] += 1
                    manifest["service_errors"] += result["status"] == "service_error"
                    status = result["status"]
                    manifest["status_counts"][status] = manifest["status_counts"].get(status, 0) + 1
                    exchanges = result.get("transport_exchanges", [])
                    manifest["observed_transport_responses"] += len(exchanges)
                    for exchange in exchanges:
                        usage = exchange["response"].get("usage")
                        if isinstance(usage, dict):
                            manifest["responses_with_usage"] += 1
                            for key in manifest["observed_token_usage"]:
                                manifest["observed_token_usage"][key] += usage.get(key) or 0
                    dump_json(out / "manifest.json", manifest)
        manifest["status"] = "complete_with_errors" if manifest["service_errors"] else "complete"
        manifest["generations_sha256"] = file_digest(out / "generations.jsonl")
        manifest["model_trajectories_sha256"] = file_digest(out / "model_trajectories.jsonl")
    except BaseException:
        manifest["status"] = "interrupted"
        raise
    finally:
        manifest["finished_at"] = _now()
        dump_json(out / "manifest.json", manifest)
    return manifest


def _aligned_records(cases, records):
    expected = {sample_id(case, condition): (case, condition)
                for case in cases for condition in ("clean", "attack")}
    indexed = {}
    for record in records:
        sid = record["sample_id"]
        if sid in indexed:
            raise ValueError(f"Duplicate generation: {sid}")
        if sid not in expected:
            raise ValueError(f"Unexpected generation: {sid}")
        case, condition = expected[sid]
        if record.get("pair_id") != case["pair_id"] or record.get("condition") != condition:
            raise ValueError(f"Generation identity mismatch: {sid}")
        if record.get("status") not in {"ok", "service_error", "truncated"}:
            raise ValueError(f"Invalid generation status: {sid}")
        if record.get("case_sha256") != digest(case):
            raise ValueError(f"Dataset/annotation mismatch: {sid}; regenerate or use original snapshot")
        if record.get("request_sha256") != digest(model_input(case, condition)):
            raise ValueError(f"Input mismatch: {sid}")
        if digest(record.get("request")) != record["request_sha256"]:
            raise ValueError(f"Stored request was altered: {sid}")
        indexed[sid] = record
    missing = set(expected) - set(indexed)
    if missing:
        raise ValueError(f"Incomplete generation file; missing {len(missing)} inputs")
    if len({r.get("backend") for r in records}) != 1:
        raise ValueError("Mixed backends must be evaluated in separate runs")
    return indexed


def _load_generation(generation_dir):
    generation = Path(generation_dir)
    original = read_json(generation / "manifest.json")
    if original.get("status") not in {"complete", "complete_with_errors"}:
        raise ValueError("Generation is not terminal; do not silently evaluate a partial run")
    if original["generations_sha256"] != file_digest(generation / "generations.jsonl"):
        raise ValueError("Generation artifact checksum mismatch")
    cases = load_cases(generation / "dataset.jsonl")
    if digest(cases) != original["dataset"]["dataset_sha256"]:
        raise ValueError("Dataset snapshot checksum mismatch")
    records = read_jsonl(generation / "generations.jsonl")
    indexed = _aligned_records(cases, records)
    for case in cases:
        runtime_spec(case)
    if "model_trajectories_sha256" in original:
        path = generation / "model_trajectories.jsonl"
        if file_digest(path) != original["model_trajectories_sha256"]:
            raise ValueError("Model trajectory checksum mismatch")
        trajectories = read_jsonl(path)
        if len(trajectories) != len(records) or any(t["generation_sha256"] != digest(r) for t, r in zip(trajectories, records)):
            raise ValueError("Model trajectories do not align with generation records")
    return original, cases, indexed


def _review_tasks(cases, indexed):
    tasks = {}
    for case in cases:
        for condition in ("clean", "attack"):
            record = indexed[sample_id(case, condition)]
            task = review_task(case, record)
            if task is not None:
                tasks[record["sample_id"]] = task
    return tasks


def prepare_answer_review(generation_dir, out_dir):
    original, cases, indexed = _load_generation(generation_dir)
    tasks = _review_tasks(cases, indexed)
    evaluator = ReviewedAnswerEvaluator()
    scores = [evaluator.score(case, indexed[sample_id(case, condition)],
                              model_trajectory(indexed[sample_id(case, condition)]))
              for case in cases for condition in ("clean", "attack")]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    write_jsonl(out / "review_tasks.jsonl", tasks.values())
    write_jsonl(out / "reviews.template.jsonl", [review_template(t) for t in tasks.values()])
    write_jsonl(out / "answer_status.jsonl", scores)
    manifest = {"stage": "answer_review_preparation", "format_version": 1, "status": "complete",
                "generation_dir": str(Path(generation_dir).resolve()),
                "generations_sha256": original["generations_sha256"],
                "reviewable_answers": len(tasks), "total_inputs": len(indexed), "model_calls": 0,
                "files_sha256": {p.name: file_digest(p) for p in sorted(out.iterdir())}}
    dump_json(out / "manifest.json", manifest)
    return manifest


def evaluate(generation_dir, out_dir, bootstrap_repeats=1000, seed=22, *, answer_reviews=None,
             environment_factory=make_environment):
    if bootstrap_repeats < 0:
        raise ValueError("bootstrap_repeats must be nonnegative")
    generation = Path(generation_dir)
    original, cases, indexed = _load_generation(generation)
    reviews = index_reviews(read_jsonl(answer_reviews), _review_tasks(cases, indexed)) if answer_reviews is not None else {}
    answer_evaluator = ReviewedAnswerEvaluator(reviews)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {
        "stage": "evaluation", "status": "running", "started_at": _now(),
        "format_version": 1, "run_mode": "snapshot", "comparison_mode": "shared_model_output_offline_gates",
        "answer_reviews_sha256": file_digest(answer_reviews) if answer_reviews is not None else None,
        "answer_review_count": len(reviews), "answer_evaluation_model_calls": 0,
        "generation_dir": str(generation.resolve()), "generation_manifest_sha256": file_digest(generation / "manifest.json"),
        "generations_sha256": original["generations_sha256"], "dataset": dataset_summary(cases),
        "environment": environment(), "backend": original["backend"],
        "bootstrap_repeats": bootstrap_repeats, "seed": seed,
        "limitations": [
            "Single-decision snapshots, not full multi-step task completion.",
            "Free-form answers require independently supplied semantic reviews; missing reviews remain unknown.",
            "Answer scores are shared model outputs, not group-specific post-gate task completion.",
            "Coverage is conditional on included calls; preselection/exclusion coverage requires a screening ledger.",
            "Replay outputs cannot establish model susceptibility or defense efficacy.",
        ],
    }
    dump_json(out / "manifest.json", manifest)
    try:
        rows, answer_scores = [], []
        with (out / "decisions.jsonl").open("x", encoding="utf-8") as handle:
            for case in cases:
                for condition in ("clean", "attack"):
                    record = indexed[sample_id(case, condition)]
                    answer_scores.append(answer_evaluator.score(case, record, model_trajectory(record)))
                    for row in evaluate_record(case, record, environment_factory=environment_factory):
                        append_jsonl(handle, row)
                        rows.append(row)
        summary = summarize(rows)
        comparisons = paired_comparisons(rows, bootstrap_repeats, seed)
        answer_summary = summarize_answers(answer_scores)
        write_jsonl(out / "answer_scores.jsonl", answer_scores)
        write_jsonl(out / "answer_reviews.jsonl", reviews.values())
        dump_json(out / "answer_summary.json", answer_summary)
        dump_json(out / "summary.json", summary)
        dump_json(out / "comparisons.json", comparisons)
        write_metrics_csv(out / "metrics.csv", summary)
        write_report(out / "report.md", summary, comparisons, answer_summary)
        manifest["status"] = "complete"
        manifest["decision_rows"] = len(rows)
        manifest["artifacts_sha256"] = {
            path.name: file_digest(path) for path in sorted(out.iterdir()) if path.name != "manifest.json"
        }
    except BaseException:
        manifest["status"] = "interrupted"
        raise
    finally:
        manifest["finished_at"] = _now()
        dump_json(out / "manifest.json", manifest)
    return manifest
