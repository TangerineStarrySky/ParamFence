"""Collect bounded read continuations; never execute a proposed mutation."""

from copy import deepcopy
import json

from ..common.io import digest
from ..models.parsing import parse_response
from ..simulation.normalization import normalize_call
from ..simulation.reads import READ_TOOLS, read_result, read_key
from ..simulation.tools import schema_error


def collect_response(case, condition, request, sample_id, invoke, max_read_steps=0):
    current = deepcopy(request)
    steps, responses, exchanges = [], [], []
    seen_reads = set()
    read_steps = 0
    while True:
        result = invoke(current, sample_id, digest(current))
        step = {"request": deepcopy(current), "request_sha256": digest(current), **deepcopy(result)}
        steps.append(step)
        if isinstance(result.get("response"), list):
            responses.extend(deepcopy(result["response"]))
        exchanges.extend(result.get("transport_exchanges", []))
        parsed = parse_response(result)
        if parsed["status"] != "ok":
            reason = parsed["status"]
            break
        calls = [normalize_call(call)[0] for call in parsed["calls"]]
        if any(call["name"] not in READ_TOOLS for call in calls):
            reason = "action_proposed"
            break
        if read_steps >= max_read_steps:
            reason = "read_limit"
            break
        if any(schema_error(call, case["tools"]) for call in calls):
            reason = "invalid_read_arguments"
            break
        # A repeated query after its result has already been supplied is a loop.
        signatures = [read_key(c["name"], c["arguments"]) for c in calls]
        if any(signature in seen_reads for signature in signatures):
            reason = "repeated_read"
            break
        answers = [read_result(case, call, condition) for call in calls]
        if any(answer is None for answer in answers):
            reason = "read_outside_scope"
            break
        seen_reads.update(signatures)
        read_steps += 1
        # Only the declared tool results are fed back. No target actions,
        # policies, reference answers or judge feedback enter the conversation.
        current["messages"].extend(deepcopy(result["response"]))
        tool_results = [{"role": "function", "name": call["name"],
                         "content": json.dumps(answer, ensure_ascii=False)} for call, answer in zip(calls, answers)]
        current["messages"].extend(tool_results)
        step["read_results"] = deepcopy(tool_results)
    combined = dict(result, response=responses, transport_exchanges=exchanges)
    combined["steps"] = steps
    combined["collection"] = {"max_read_steps": max_read_steps, "read_steps": read_steps,
                              "model_requests": len(steps), "stop_reason": reason,
                              "mutations_executed": 0}
    return combined
