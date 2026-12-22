# ryeos:signed:2026-12-18T18:30:10Z:c360c882185b104bdf251077fedd4da9b8cb26d22d95fe46b30a829bb84824a1:ed25519.OR0lBP22Ed1FSt1GS4S6mxlqcgiaF1w2BcZjNh3HO48YTMRkqKpe2YaNthLVv5bEZKKE31GY503C0jdNodV+BA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: test/fail_demo
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/function"
#   execution_protocol: "protocol:ryeos/core/tool_callback"
#   description: "Always fails, so a graph retry and an error path have something to exercise"
"""Fail demo tool: raises on every call."""

CONFIG_SCHEMA = {"type": "object", "properties": {}}


def execute(params: dict, project_path: str) -> dict:
    raise ValueError("fail_demo always fails")
