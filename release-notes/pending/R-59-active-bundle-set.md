## The capability report and doctor name the bundle set the node last applied

The node's signed capability report is now `ryeos.node.capability-report/v13` and carries `active_bundle_set`, always present: the selection hash of the bundle set the node last applied, or an explicit `null` when none was applied. `ryeos node doctor` has a row of the same name that reads the same record through the same function; a record that cannot be read is that row's failure and names the error, never "none applied". Everything that reads the report reads one format at a time: the node itself (at start and when it refreshes the report), the `capability_report` record the node serves to a peer or tool that asks for it, and `ryeos node doctor`. A report of an older number is refused as stale until its node starts once on this build, which writes a current one.

Detector: `ryeos node doctor` row `active_bundle_set`; an older report is refused as `stale report`
Operator steps:
- None.
