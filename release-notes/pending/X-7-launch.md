## A remote worker workflow's worker child keeps its result

The remote worker workflow now launches its graph on the target with its children pinned at spawn and their terminal result retained, and accepts only that launch when it checks the target's admitted record. Before, the graph's children inherited the graph's generation, which discards a child's result, and a worker refuses to start under a discarded result, so a real run of the workflow was refused at its worker step. A target launch admitted with inherited children is now refused by the check. Every mismatch between the bound target launch and the workflow's request is now one typed 409, `remote_worker_target_launch_differs`, whose body carries the check's eight results (`item`, `definition`, `parameters`, `snapshot`, `bindings`, `selections`, `lifecycle`, `project`) as true/false fields; it was an untyped 500.

Detector: none: a workflow launched before this release is not resumed through the new check; start it again
Operator steps:
- Start a remote worker workflow that was accepted but not completed before this release again.
