# ryeos:signed:2026-12-18T18:30:10Z:a9d75147e2e53bffd399c6f58688135ebcb7502e53f2fe853f7498ab52f09c0c:ed25519.wEeBGW5XpmI7kl1zEAsX0koV/AnNA7htWtS94Rq3TJuHksCnHbXA59qrWka1Otx36RHabBv4oFs4pkC4TJ0DAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: test/anchor_demo
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/function"
#   execution_protocol: "protocol:ryeos/core/tool_callback"
#   description: "Helper module for anchor demo"
"""Helper module for anchor demo tool.

Tests that PYTHONPATH injection via anchor system allows
sibling module imports to work.
"""


def format_greeting(name: str, style: str = "friendly") -> str:
    """Format a greeting message."""
    if style == "formal":
        return f"Good day, {name}. How do you do?"
    return f"Hey {name}, nice to see you!"
