<!-- ryeos:signed:2026-12-18T16:24:59Z:7b3ae3dedb1ef1794898f97f940235a2de47e937d8e6fd95f98c4a8d118bb2e4:ed25519.Cb1bvb3YqjgnTA2phbFgJmIeWv0ffQwLaA4A+GQzJuopeG/iqIJWiWWkUzyVVpS8R8aODji05bly0Wnd1THbCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
# ryeos:signed:2026-06-07T05:37:38Z:578da9a3092b96b72a3914815df0bb04b95d3d8e1fd328d777d86d9a67c7a900:4c/7joPzCtkgJiYd+/tNnsWztoe1FPVMIIBl6tjFjHyO5HDZyURr4D1WQj03hJwu8pdiXe1QGp4kvpQyT9IiAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
---
category: ryeos/core
tags: [reference, parsers, formats, parsing]
version: "1.1.0"
description: >
  How file parsing works — parsers, handlers, and the multi-format
  metadata extraction pipeline.
---

# Parsers and Formats

Rye OS supports multiple file formats through a two-layer parsing
system: **parsers** (declarations) and **handlers** (implementations).

## Architecture

```
File → Kind → Parser → Handler → Metadata dict
```

1. The **kind** schema maps file extensions to parsers
2. The **parser** declaration specifies which handler to invoke
3. The **handler** extracts metadata from the file content
4. The result is a normalized metadata dictionary

## Built-in Parsers

### YAML Parser (`parser:ryeos/core/yaml/yaml`)
- **Handler:** `handler:ryeos/core/yaml-document`
- **Extensions:** `.yaml`, `.yml`
- **Behavior:** Parses the entire file as a YAML mapping. The most
  generic parser — used by config, handler, kind, node, parser,
  protocol, runtime, service, and tool kinds.

### Python Tool Header Parser (`parser:ryeos/core/python/tool-header`)
- **Handler:** `handler:ryeos/core/yaml-header-document`
- **Extensions:** `.py`
- **Behavior:** Extracts a `# ryeos-tool:` comment-YAML header from the
  Python file prologue. The handler unwraps the marker mapping and
  returns the same plain-key metadata shape as YAML tool descriptors.

### JavaScript Parser (`parser:ryeos/core/javascript/javascript`)
- **Handler:** `handler:ryeos/core/regex-kv`
- **Extensions:** `.js`, `.ts`, `.mjs`, `.cjs`
- **Behavior:** Extracts `const __X__ = "value"` assignments using regex.
  Also extracts `CONFIG_SCHEMA`, `ENV_CONFIG`, and `CONFIG` objects
  with balanced-brace matching and JS-to-JSON conversion.

### Markdown Directive Parser (`parser:ryeos/core/markdown/directive`)
- **Handler:** `handler:ryeos/core/yaml-header-document`
- **Extensions:** `.md`
- **Behavior:** Extracts YAML header (either `---` frontmatter or
  ` ```yaml ` fenced block) plus the body text. Used for directive
  files where the header defines metadata and the body is the LLM
  prompt. Header is required.

### Markdown Frontmatter Parser (`parser:ryeos/core/markdown/frontmatter`)
- **Handler:** `handler:ryeos/core/yaml-header-document`
- **Extensions:** `.md`
- **Behavior:** Extracts optional YAML from ` ```yaml ` fenced blocks
  in markdown. Used for knowledge entries. Header is optional — plain
  markdown without metadata is valid.

## Handlers

Handlers are the executable backends that parsers delegate to:

| Handler                        | Serves   | Description                              |
|--------------------------------|----------|------------------------------------------|
| `yaml-document`                | parser   | Parse entire file as YAML mapping        |
| `yaml-header-document`         | parser   | Parse YAML header + body (markdown/comment headers) |
| `regex-kv`                     | parser   | Extract key-value pairs via regex         |
| `extends-chain`                | composer | Resolve inheritance chains               |
| `identity`                     | composer | No-op pass-through                       |
| `graph-effective-validator`    | effective validator | Validate fully composed graph semantics |

## Result caching

Parser execution is uncached unless the signed parser descriptor explicitly
declares that it is deterministic and side-effect-free:

```yaml
cache:
  mode: content_addressed
```

The cache key binds the effective parser and handler registry fingerprint, the
canonical parser ref, the digest of the exact signature-stripped content, and
the exact source-path string supplied to the handler. A parser descriptor or
handler-binary change therefore causes a safe miss. Signature verification,
trust checks, metadata anchoring, and composition still run normally; a cache
hit skips only the parser handler subprocess.

Only successful results are retained. Entries and bytes are bounded with LRU
eviction, and concurrent identical misses share one in-flight parse. Parsers
that omit `cache` remain uncached, which is required for implementations that
are nondeterministic, depend on external state, or have visible side effects.
The built-in parser descriptors opt in because their handlers are pure
functions of their signed configuration, content, and source path.

## Format Normalization

Regardless of file format, all tools produce the same metadata shape.
A Python tool's `# ryeos-tool:` header and a YAML tool descriptor both
result in the same parsed metadata keys such as `category`, `version`,
`executor_id`, and `required_secrets`.

This means you can convert a tool from Python to YAML (or vice versa)
without changing how the engine sees it.
