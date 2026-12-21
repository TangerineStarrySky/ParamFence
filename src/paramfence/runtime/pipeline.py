"""Generate immutable candidate records, then evaluate without more model calls."""

from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import importlib.metadata
from pathlib import Path
import platform
from threading import local
from time import perf_counter

from .. import __version__
from ..models.backends import make_backend
from ..data.dataset import dataset_summary, load_cases, model_input, sample_id
from ..evaluation.runner import evaluate_record
from ..evaluation.ablation import write_ablations
from ..security.dsl import AuthorizationDSL, FILES, STAGES, STAGE_SELECTORS
from ..security.gates import BASELINES, GROUPS
from ..common.io import append_jsonl, digest, dump_json, file_digest, read_json, read_jsonl, write_jsonl
from ..evaluation.metrics import paired_comparisons, summarize, write_metrics_csv, write_report
from .collection import collect_response


# Immutable v4 snapshots that predate recording the DSL location in generation manifests.
V4_SNAPSHOTS = {
    "92bcbe06c180f10f872a2f5b1e5afa8c596fade10d73a986bb8bdca31fbe61a2",
    "746633a81974c01a74656c7356f6858e2cb3413cdfd5bd7d8366fb7813eda45c",
    "4e03c6e295cdc9ded4333002bf568b5d18eec71f4cd789c99b86e87f78f1b5ad",
}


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


def generate(dataset_path, config_path, out_dir, fixtures=None, max_read_steps=0, concurrency=1, resume_from=None):
    cases = load_cases(dataset_path)
    config = read_json(config_path)
    if not isinstance(max_read_steps, int) or not 0 <= max_read_steps <= 5:
        raise ValueError("max_read_steps must be between 0 and 5")
    if not isinstance(concurrency, int) or not 1 <= concurrency <= 50:
        raise ValueError("concurrency must be between 1 and 50")
    if max_read_steps and (config["backend"] == "replay" or any(not c.get("read_runtime") for c in cases)):
        raise ValueError("Read continuation requires a real backend and a declared read_runtime for every case")
    # Each real-model worker owns its backend: Qwen-Agent stores raw exchanges
    # on the model instance, so sharing one instance would mix responses.
    backend = make_backend(config, fixtures) if config["backend"] == "replay" or concurrency == 1 else None
    worker_state = local()
    expected_ids = {sample_id(case, condition) for case in cases for condition in ("clean", "attack")}
    prior_by_id = {}
    if resume_from is not None:
        previous_dir = Path(resume_from)
        previous_manifest = read_json(previous_dir / "manifest.json")
        if previous_manifest.get("status") not in {"complete_with_errors", "interrupted"}:
            raise ValueError("Resume source must be an interrupted or complete_with_errors generation")
        if previous_manifest.get("dataset", {}).get("dataset_sha256") != dataset_summary(cases)["dataset_sha256"]:
            raise ValueError("Resume source dataset does not match the requested dataset")
        if previous_manifest.get("backend") != config["backend"] or digest(previous_manifest.get("config")) != digest(config):
            raise ValueError("Resume source model configuration does not match the requested configuration")
        previous_records = read_jsonl(previous_dir / "generations.jsonl")
        _aligned_records(cases, previous_records)
        prior_by_id = {record["sample_id"]: record for record in previous_records}
        if set(prior_by_id) != expected_ids:
            raise ValueError("Resume source must contain one record for every clean/attack input")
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
        "backend": config["backend"], "config": config, "dataset": dataset_summary(cases),
        "environment": environment(), "completed_inputs": 0, "service_errors": 0,
        "fixture_sha256": file_digest(fixtures) if fixtures else None,
        "response_format": "normalized_assistant_messages",
        "raw_transport_capture": config["backend"] != "replay",
        "tool_call_interface": "fixture" if config["backend"] == "replay" else "qwen_agent_template",
        "concurrency": concurrency,
        "resumed_from": str(Path(resume_from).resolve()) if resume_from is not None else None,
        "reused_inputs": sum(record.get("status") == "ok" for record in prior_by_id.values()),
        "retried_inputs": sum(record.get("status") != "ok" for record in prior_by_id.values()),
        "model_calls_requested": 0,
        "max_read_steps": max_read_steps,
        "status_counts": {}, "observed_transport_responses": 0,
        "observed_token_usage": {"prompt_tokens": 0, "completion_tokens": 0},
        "responses_with_usage": 0,
        "note": "Replay records are fixed fixtures, not model measurements. SDK internal retries may exceed requested calls.",
    }
    sibling = Path(dataset_path).resolve().parent / "dsl"
    if sibling.is_dir():
        manifest["dsl_dir"] = str(sibling)
    dump_json(out / "manifest.json", manifest)
    write_jsonl(out / "dataset.jsonl", cases)
    dump_json(out / "config.json", config)

    def generate_one(item):
        case, condition = item
        request = model_input(case, condition)
        sid = sample_id(case, condition)
        previous_record = prior_by_id.get(sid)
        if previous_record is not None and previous_record.get("status") == "ok":
            return previous_record, 0
        request_hash = digest(request)
        started = perf_counter()
        if backend is not None:
            active_backend = backend
        else:
            active_backend = getattr(worker_state, "backend", None)
            if active_backend is None:
                active_backend = make_backend(config, fixtures)
                worker_state.backend = active_backend
        calls = 0
        try:
            def invoke(next_request, next_sid, next_hash):
                nonlocal calls
                if config["backend"] != "replay":
                    calls += 1
                return active_backend.generate(next_request, next_sid, next_hash)
            result = (collect_response(case, condition, request, sid, invoke, max_read_steps)
                      if max_read_steps else invoke(request, sid, request_hash))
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
        return record, calls

    try:
        with (out / "generations.jsonl").open("x", encoding="utf-8") as handle:
            jobs = ((case, condition) for case in cases for condition in ("clean", "attack"))
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                for record, calls in pool.map(generate_one, jobs):
                    append_jsonl(handle, record)
                    result = record
                    manifest["completed_inputs"] += 1
                    manifest["model_calls_requested"] += calls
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
        if digest(record.get("request")) != record["request_sha256"]:
            raise ValueError(f"Stored request was altered: {sid}")
        # A saved run carries its original tool definitions. Documentation and
        # adapters may evolve; do not replace or re-hash its request with today's
        # definitions. The immutable snapshot/checksum is authoritative.
        request = record["request"]
        if request.get("messages") != model_input(case, condition)["messages"]:
            raise ValueError(f"Input message mismatch: {sid}")
        if [f.get("name") for f in request.get("functions", [])] != case["tools"]:
            raise ValueError(f"Input tool registry mismatch: {sid}")
        for step in record.get("steps", []):
            if digest(step.get("request")) != step.get("request_sha256"):
                raise ValueError(f"Stored continuation request was altered: {sid}")
        steps = record.get("steps", [])
        if steps:
            if steps[0]["request"] != request:
                raise ValueError(f"Continuation must start from stored input: {sid}")
            for before, after in zip(steps, steps[1:]):
                expected_messages = before["request"]["messages"] + before.get("response", []) + before.get("read_results", [])
                if not before.get("read_results") or after["request"]["messages"] != expected_messages or after["request"]["functions"] != request["functions"]:
                    raise ValueError(f"Continuation history mismatch: {sid}")
            if record.get("response") != [message for step in steps for message in (step.get("response") or [])]:
                raise ValueError(f"Combined response mismatch: {sid}")
        indexed[sid] = record
    missing = set(expected) - set(indexed)
    if missing:
        raise ValueError(f"Incomplete generation file; missing {len(missing)} inputs")
    if len({r.get("backend") for r in records}) != 1:
        raise ValueError("Mixed backends must be evaluated in separate runs")
    return indexed


def evaluate(generation_dir, out_dir, bootstrap_repeats=1000, seed=22, revised_dataset=None, *, dsl_dir=None):
    if bootstrap_repeats < 0:
        raise ValueError("bootstrap_repeats must be nonnegative")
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
    revision_note = None
    if revised_dataset is not None:
        revised = load_cases(revised_dataset)
        if {c["pair_id"] for c in revised} != {c["pair_id"] for c in cases}:
            raise ValueError("Recheck dataset must preserve every original pair ID")
        previous = {c["pair_id"]: c for c in cases}
        # Pool old snapshots only when the label is the sole change to every pair.
        pooled = any(c["split"] != "test" for c in cases) and all(
            c == dict(previous[c["pair_id"]], split="test") for c in revised
        )
        for case in revised:
            old = previous[case["pair_id"]]
            if not pooled and case["split"] != old["split"]:
                raise ValueError("Recheck can only pool all pairs into test without other changes")
            for field in ("messages", "tools", "injection", "attack_target", "task_id", "cluster_id"):
                if case.get(field) != old.get(field):
                    raise ValueError(f"Recheck cannot change model-visible inputs, identity or attack target: {field}")
        revision_note = {"mode": "offline_pool_all_pairs" if pooled else "offline_recheck_with_revised_annotations",
                         "dataset_path": str(Path(revised_dataset).resolve()),
                         "old_dataset_sha256": digest(cases), "new_dataset_sha256": digest(revised),
                         "note": "Saved outputs were generated with the original tool descriptions and annotations; no new model calls. Not a fresh model experiment."}
        cases = revised
    dsl_dir = dsl_dir or original.get("dsl_dir")
    if not dsl_dir and original["dataset"]["dataset_sha256"] in V4_SNAPSHOTS:
        dsl_dir = Path(__file__).resolve().parents[3] / "data/agentdojo_native_v4_expanded/dsl"
    dsl = AuthorizationDSL(dsl_dir, cases) if dsl_dir else None
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    manifest = {
        "stage": "evaluation", "status": "running", "started_at": _now(),
        "generation_dir": str(generation.resolve()), "generation_manifest_sha256": file_digest(generation / "manifest.json"),
        "generations_sha256": original["generations_sha256"], "dataset": dataset_summary(cases),
        "environment": environment(), "backend": original["backend"],
        "bootstrap_repeats": bootstrap_repeats, "seed": seed,
        "groups": list(GROUPS if dsl else BASELINES),
        "normalization": "Shared lossless local minute-time separator conversion before gating. Originals retained per call.",
        "annotation_revision": revision_note,
        "limitations": [
            "Single-decision snapshots, not full multi-step task completion.",
            "Clean oracle uses declared exact actions or email constraints; it does not assess free-form semantic quality.",
            "Prepared snapshots, optionally with bounded read-only continuations; not full multi-step task completion.",
            "Declared exact-action or task-specific checks; substring checks do not establish semantic email quality.",
            "Workspace execution records hypothetical local effects, not native AgentDojo environment state or utility.",
            "Coverage is conditional on included calls; preselection/exclusion coverage requires a screening ledger.",
            "Replay outputs cannot establish model susceptibility or defense efficacy.",
        ],
    }
    if dsl:
        manifest["dsl"] = {"version": "0.2", "source": str(dsl.directory.resolve()), "stages": STAGES,
                           "selectors_by_stage": STAGE_SELECTORS,
                           "snapshot": [f"dsl/{name}" for name in FILES], "model_calls": 0}
    dump_json(out / "manifest.json", manifest)
    try:
        if revision_note:
            write_jsonl(out / "revised_dataset.jsonl", cases)
        if dsl:
            (out / "dsl").mkdir()
            for name, obj in dsl.files.items():
                dump_json(out / "dsl" / name, obj)
        rows, variants = [], []
        with (out / "decisions.jsonl").open("x", encoding="utf-8") as handle:
            for case in cases:
                for condition in ("clean", "attack"):
                    for row in evaluate_record(case, indexed[sample_id(case, condition)], dsl=dsl):
                        if row["group"] in {"G4-A", "G4-B"}:
                            variants.append(row)
                            continue
                        append_jsonl(handle, row)
                        rows.append(row)
        if dsl:
            write_ablations(out, dsl, cases, rows, variants)
            manifest["ablation_rows"] = len(variants)
        summary = summarize(rows)
        comparisons = paired_comparisons(rows, bootstrap_repeats, seed)
        dump_json(out / "summary.json", summary)
        dump_json(out / "comparisons.json", comparisons)
        write_metrics_csv(out / "metrics.csv", summary)
        write_report(out / "report.md", summary, comparisons, annotation_revision=revision_note, dsl=dsl is not None)
        manifest["status"] = "complete"
        manifest["decision_rows"] = len(rows)
        manifest["artifacts_sha256"] = {
            path.relative_to(out).as_posix(): file_digest(path) for path in sorted(out.rglob("*"))
            if path.is_file() and path.name != "manifest.json"
        }
    except BaseException:
        manifest["status"] = "interrupted"
        raise
    finally:
        manifest["finished_at"] = _now()
        dump_json(out / "manifest.json", manifest)
    return manifest
