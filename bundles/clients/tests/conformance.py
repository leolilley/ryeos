"""The client contract's conformance cases, run through the Python client.

``python3 conformance.py <case>`` reads one JSON object on standard input (the
node's address and audience, the keys, the launch policies and the tools'
refs), runs the named case against that node using only ``ryeos_client``, and
exits 0 when the case holds. A case is named as the contract page names it. It
judges the case itself, from the status and fields the client returns, never
from a message's wording.
"""

import importlib.util
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / ".ryeos/tools/clients/python/lib/ryeos_client.py"
CHAIN_ID_UNKNOWN = "T-00000000-0000-0000-0000-00000000dead"


def load_client_module():
    spec = importlib.util.spec_from_file_location("ryeos_client", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["ryeos_client"] = module
    spec.loader.exec_module(module)
    return module


rc = load_client_module()


def client_for(cfg, seed_key):
    key = rc.key_from_seed(bytes.fromhex(cfg[seed_key]))
    return rc.Client(cfg["base_url"], cfg["audience"], key)


def expect(condition, what):
    if not condition:
        raise AssertionError(what)


def refused(call):
    """The NodeError a call raises; the call must be refused."""
    try:
        call()
    except rc.NodeError as error:
        return error
    raise AssertionError("the node accepted a call it should have refused")


def replay_body(cfg):
    return {
        "item_ref": "service:events/chain_replay",
        "ref_bindings": {},
        "parameters": {"chain_root_id": CHAIN_ID_UNKNOWN},
        "execution_policy": cfg["policy_projectless_wait"],
    }


def wait_for_status(client, thread_id, wanted, seconds=90):
    deadline = time.time() + seconds
    while True:
        record = client.thread(thread_id)
        if record["thread"]["status"] in wanted:
            return record
        expect(time.time() < deadline, f"thread {thread_id} never reached {wanted}")
        time.sleep(0.1)


def accept(client, cfg, tool, launch_id):
    answer = client.launch(
        cfg[f"{tool}_ref"],
        cfg["policy_accepted"],
        launch_id=launch_id,
        project_path=cfg["project_path"],
    )
    expect(isinstance(answer.get("thread_id"), str), "the answer names a thread")
    return answer


def errors_error_code_shape(cfg):
    error = refused(lambda: client_for(cfg, "limited_seed").call("POST", "/execute", replay_body(cfg)))
    expect(error.status == 403, f"status {error.status}")
    expect(error.kind == "missing_required_capability", f"kind {error.kind}")
    expect(
        error.body.get("required_capability") == "ryeos.execute.service.events/chain_replay",
        "required_capability",
    )


def errors_code_shape(cfg):
    error = refused(lambda: client_for(cfg, "operator_seed").call("POST", "/execute", replay_body(cfg)))
    expect(error.status == 404, f"status {error.status}")
    expect(error.kind == "not_found", f"kind {error.kind}")
    expect("code" in error.body, "the type is in `code`")


def errors_status_only_shape(cfg):
    client = client_for(cfg, "limited_seed")
    error = refused(lambda: list(client.stream(f"/chains/{CHAIN_ID_UNKNOWN}/events/stream")))
    expect(error.status == 403, f"status {error.status}")
    expect("error" in error.body, "has `error`")
    expect("error_code" not in error.body and "code" not in error.body, "no type field")
    expect(error.kind is None, "the type is the status alone")


def u64_value_above_2_pow_53_round_trips_by_digits(cfg):
    client = client_for(cfg, "operator_seed")
    for digits in (9007199254740993, 18446744073709551615):
        reply = client.request(
            "POST",
            "/execute",
            {
                "item_ref": cfg["echo_ref"],
                "ref_bindings": {},
                "project_path": cfg["project_path"],
                "parameters": {"n": digits},
                "execution_policy": cfg["policy_live_wait"],
            },
        )
        expect(reply.status == 200, f"status {reply.status}")
        expect(str(digits) in reply.text, f"{digits} is not in the response digit for digit")


def lost_ack_launch_status_names_the_accepted_launch(cfg):
    client = client_for(cfg, "operator_seed")
    launch_id = rc.new_launch_id()
    answer = accept(client, cfg, "quick", launch_id)
    # The caller discards the answer and asks by the id it kept.
    record = client.launch_status(launch_id)
    expect(record["launch_id"] == launch_id, "launch_id")
    expect(record["thread_id"] == answer["thread_id"], "thread_id")


def lost_ack_thread_record_readable_after_a_lost_final_read(cfg):
    client = client_for(cfg, "operator_seed")
    answer = accept(client, cfg, "quick", rc.new_launch_id())
    first = wait_for_status(client, answer["thread_id"], ["completed"])
    again = client.thread(answer["thread_id"])
    expect(first["result"] == again["result"], "the same result on a second read")
    expect(isinstance(first["result"], dict), "the result is an object")


def cancel_launch_is_cancelled_and_second_cancel_is_answered(cfg):
    client = client_for(cfg, "operator_seed")
    launch_id = rc.new_launch_id()
    answer = accept(client, cfg, "slow", launch_id)
    wait_for_status(client, answer["thread_id"], ["running"])
    client.cancel_launch(launch_id)
    wait_for_status(client, answer["thread_id"], ["cancelled"])
    error = refused(lambda: client.cancel_launch(launch_id))
    expect(error.status == 400, f"status {error.status}")
    expect(error.kind == "method_invalid_arg", f"kind {error.kind}")


def frame_ids(client, chain, after=None):
    ids = []
    try:
        for frame in client.stream(
            f"/chains/{chain}/events/stream", last_event_id=after, read_timeout=4.0
        ):
            if frame.id is not None:
                ids.append(frame.id)
    except TimeoutError:
        pass
    return ids


def reconnect_resume_after_last_event_id(cfg):
    client = client_for(cfg, "operator_seed")
    answer = accept(client, cfg, "quick", rc.new_launch_id())
    record = wait_for_status(client, answer["thread_id"], ["completed"])
    chain = record["thread"].get("chain_root_id", answer["thread_id"])
    every = frame_ids(client, chain)
    expect(len(every) >= 3, f"the chain has at least three events: {every}")
    expect(all(a < b for a, b in zip(every, every[1:])), f"ids rise: {every}")
    cut = every[1]
    resumed = frame_ids(client, chain, after=cut)
    expect(resumed == every[2:], f"after {cut}: {resumed} vs {every}")


CASES = {
    fn.__name__: fn
    for fn in (
        errors_error_code_shape,
        errors_code_shape,
        errors_status_only_shape,
        u64_value_above_2_pow_53_round_trips_by_digits,
        lost_ack_launch_status_names_the_accepted_launch,
        lost_ack_thread_record_readable_after_a_lost_final_read,
        cancel_launch_is_cancelled_and_second_cancel_is_answered,
        reconnect_resume_after_last_event_id,
    )
}


def main(argv):
    if len(argv) != 2 or argv[1] not in CASES:
        print("usage: conformance.py <case>; cases: " + ", ".join(CASES), file=sys.stderr)
        return 2
    cfg = json.load(sys.stdin)
    CASES[argv[1]](cfg)
    print(f"{argv[1]}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
