## The browser tool reports a Node runner that exits early with its own result

When the Node runner exits before it has read the whole request, the browser tool now returns what the runner reported instead of a bare broken-pipe error.

Detector: a browser tool call whose Node runner exits at once failed with `Broken pipe (os error 32)`.
Operator steps:
- None.
