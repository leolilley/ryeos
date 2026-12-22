# ryeos:signed:2026-12-18T16:24:52Z:ed26a83743ff01976b29bf5723317d420becd3f5d6961c56426c5c9897ecba82:ed25519.34OA+wRLBn5l8qEMNLoq/wLF6I1dNr/Z4ZCy9dFsvM+KULoUz6w56nYTih0+w97QKTCTXfCz+GnYwYZ2MkZeBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: ryeos/core/integrate
#   version: "1.0.0"
#   description: Accepts the retained candidate's tree as the integrated generation without writing anything. The daemon judges the candidate's changed paths before launch and requires the integrated result to equal the candidate.
#   executor_id: tool:ryeos/core/runtimes/python/script
#   execution_protocol: protocol:ryeos/core/opaque
#   effects: live
#   workspace_access: immutable_current_generation
#   filesystem_authority: node_policy
#   network_authority: node_policy
#   config_schema:
#     type: object
#     properties: {}
#     additionalProperties: false
"""Integrate a qualified candidate by accepting its tree unchanged.

The integration workspace already holds the candidate's tree. This wrapper
takes no parameters, opens no file and writes nothing, so the generation the
integration captures is exactly the candidate. Its parameter input, which
the schema holds empty, is drained so the launcher's write never meets a
closed pipe, and then ignored. The checks that matter happen
outside it: before launch the daemon refuses the whole integration if any path
the candidate changed is one the node will not let a worker change, and after
it the daemon refuses an integrated result that differs from the candidate.
"""

import json
import sys

RESULT = {"schema_version": 1, "integrated": "candidate tree accepted unchanged"}


def integrate() -> dict:
    return dict(RESULT)


def main() -> None:
    sys.stdin.buffer.read(65537)
    print(json.dumps(integrate(), sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
