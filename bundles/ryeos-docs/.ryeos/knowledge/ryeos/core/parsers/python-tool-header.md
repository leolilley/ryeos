<!-- ryeos:signed:2026-12-18T17:25:04Z:38e0bbccb29417135f8b620eb85475f2dc9b70738b9bbe0e1375e13bec545f67:ed25519.7JEAGuhN4x6W7dNP7FFtE47X3SBqSu7GPncPqosrrtU1dk9RJRleX7J40pZIzdbclMFpX5hH45CQ2EfuXGC0Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/parsers
tags: [parser, python, metadata, tools]
version: "1.1.0"
description: Python tool-header parser reference.
---

# Parser: python/tool-header

Invariant: `parser:ryeos/core/python/tool-header` extracts Python tool metadata from a `# ryeos-tool:` comment-YAML header without executing the file.

It is bound through the parser registry and feeds the `tool` kind for `.py` files.

The header must appear in the file prologue, after an optional shebang
and after any Rye OS signature line has been stripped by the parser
dispatcher:

```python
#!/usr/bin/env python3
# ryeos-tool:
#   category: my/project
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/function"
#   description: "Run a Python function tool"

def execute(params, project_path):
    return {"ok": True}
```

The parser uses `handler:ryeos/core/yaml-header-document` with its
`comment_marker` form. It returns the inner mapping under `ryeos-tool`,
so downstream `metadata.rules` see the same plain-key shape as YAML tool
descriptors.
