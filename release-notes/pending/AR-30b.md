## A role change needs the role-change capability named exactly

A role change, through a bundle install or a node-space edit, needs the role-change capability (`ryeos.offline.node.role-change`) named exactly. A role that grants every capability (`*`) no longer includes it, and the node's last-holder check no longer counts a wildcard as a holder of it. A node's first holder keeps it: their grant carries the capability by name, kept and counted only for a call from the node's own machine. What this narrows: a holder of the `full` role, or of any role or grant whose wildcard covered the capability, other than the node's first holder, can no longer install a bundle that adds, changes or removes a role; such an install is refused with `bundle_role_change_not_authorized`, naming each role file and the capability. A node-space role edit already needed the capability by name (it stops the start with `node_space_edit_not_granted`), so nothing changes there.

Detector: `bundle_role_change_not_authorized` from `ryeos bundle install` or a staged apply
Operator steps:
- Make role changes as the node's first holder, whose grant names the capability.
