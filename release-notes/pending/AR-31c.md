## A node-space role counts only as the authority log records it

A node already refused at start a node-space role file that differs from its authority log. A running node now refuses it too: a role file in the node's own space is read only when its digest matches the one the authority log's signed head records for it. A running node checks this each time it reads the role, not only at start, and a stopped-node command checks it against the log it opens. A role file that differs from the log, such as one edited by hand, put back from an older copy, deleted, or added without being logged, is refused with the code `node_space_role_not_logged`, and so is every request that needs that role. A role changed through the node's own signed role change is read at once. A head or log that cannot be read is refused `role_unreadable`, with the read error kept, not judged as a role that differs. This holds for a bundle's roles too: every role read checks the head, so a node whose head cannot be read refuses every role.

Each node process also keeps the highest head sequence it has seen, starting from the full log check it makes at start. A head older than that, such as one put back from a backup while the node runs, is refused with `authority_log_rollback`, and the refusal names both sequences.

What this does not catch: the log, its head and the role file all put back together to an older state that the node itself once signed. Such a state verifies as a whole, and a node started on it reads it as current.

Detector: a request that needs a node-space role is refused `node_space_role_not_logged`, or the node reports `authority_log_rollback` naming two head sequences.
Operator steps: if a role file was edited by hand, stop the node, sign the edit with `ryeos node sign-edit <file>` (or put back the logged copy), and start the node. If `authority_log_rollback` appears, find out what restored the older log before you restart the node.
