## A detached child that was not born answers its parent with the stored code

When a detached child cannot be born at restart, the same detached operation, asked again, answers with the code its reservation stored, `resume_project_not_admitted` or `parent_cannot_admit_child`, at status 409 and with fixed text that names neither a path nor a thread (an unrecognised stored code answers as an undeclared failure). The child's id goes to the node log. Before, the answer was a plain failure that reached a caller other than the operator as `internal`.

Detector: a replayed detached operation whose child could not be born answered `internal` with a fixed line to a key other than the operator key.
Operator steps:
- A client that treats the replay as an `internal` failure should read the response's `code` field instead. The thread id of the unborn child is in the node log and in `ryeos doctor`'s detached-birth check.
