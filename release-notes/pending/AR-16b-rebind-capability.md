## Who may rebind a continuation is a capability

A continuation that replaces a ref binding (`threads.input` with `target.rebind`) now needs `ryeos.execute.service.threads/input.rebind` at the thread's owner, besides the follow-up act. The service gate judges it before anything about the thread or the values is read: a caller without it is refused `service_cap_denied` naming the capability. Whether the caller is the node's operator no longer decides, and the code `rebind_operator_only` is gone. A wildcard grant that covers it (`*`, `ryeos.execute.*`) holds it; the shipped member and hosted roles do not.

A runtime declares a ref binding replaceable with `continuation_rebind: by_capability`; `never` (the default) is unchanged and refused `continuation_rebind_never` for everyone. `models.options` shows every caller the same reasons, and judges a thread's reader only through its service item's owner block.

A service item's `capability_by_value` is now a list of clauses, one per request field. A clause may say `present: {adds, must_be_named}` instead of value cases: the capability is added whenever the field exists, whatever it holds (`null`, `{}` and `[]` included). A list that is empty, names a field twice, or holds a `present` clause with `cases`, `other_value` or `declared_by` is refused at load with its own code.

`models.options` judges an item's execute capability the way a launch does, at a target the caller owns. A caller that holds that capability only for other owners' objects (a `named_owners` scope that leaves out its own identity) is no longer described the item, and its choices are not shown as executable.

Detector: none: the shipped items are updated with the release and a refused item is named at load

## Cuts

### rebind-word continuation_rebind

A runtime that states `continuation_rebind: operator` is refused at load with `runtime_continuation_rebind_old_word`, naming the binding. A thread admitted before this release sealed that word in its launch capsule: it still continues and resumes as before, but a rebind of it is refused `continuation_rebind_old_word` (HTTP 409).

A service item whose `capability_by_value` is still the single mapping read before the list is refused at load with `service_capability_clause_list_required`, naming the item (at start-up, and at admission for an item installed later). The old form is not read.

Detector: the codes `runtime_continuation_rebind_old_word` (a runtime at load), `service_capability_clause_list_required` (a service item at load) and `continuation_rebind_old_word` (on a rebind)
Operator steps:
- A runtime you wrote yourself that states `continuation_rebind: operator`: change it to `by_capability` and re-sign it.
- A service item you wrote yourself with a `capability_by_value` mapping: wrap it in a list and re-sign it.
- Give `ryeos.execute.service.threads/input.rebind` to a key that should rebind.
- A thread sealed with the old word: continue it without a rebind, or launch it afresh on the model you want.
