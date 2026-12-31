<!-- ryeos:signed:2026-12-18T16:25:02Z:5dbb08dfe67b1b095a1bb82af568c1dfe6a0752de38a29dba41425ea3457d29c:ed25519.xUdOKV9QE+3OsDT04jRywJ1VFYr2Sg1I05DBCOMCRw78HXHSTkdyzxvbr+5Jnw1nAo+6VKcc/w3jjE+sE942DA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
tags: [fundamentals, knowledge, composition, context]
version: "1.0.0"
description: >
  How knowledge entries are composed into LLM context blocks —
  the compose operation, token budgets, position-based injection,
  and exclude filters.
---

# Knowledge Composition

Knowledge entries are not directly executed — they are **composed**
into context blocks that get injected into LLM prompts. The compose
operation assembles relevant knowledge within a token budget.

## Two Operations

The knowledge kind supports two named operations:

### `compose` (default)
Assemble knowledge entries into a single context block.

**Parameters:**
| Parameter        | Type     | Default | Description                    |
|------------------|----------|---------|--------------------------------|
| `token_budget`   | integer  | 4000    | Max tokens for the composed block |
| `exclude_refs`   | string[] | []      | Knowledge refs to exclude      |

**Process:**
1. Walk the graph from the root ref: its `extends` ancestors, then the
   root, then the items it `references`. An item the root does not reach
   is never composed.
2. Order the items: ancestors deepest first, then the root, then the
   references in the order their edges are declared. Nothing is ranked by
   relevance.
3. Omit any ref in `exclude_refs` (reported as `excluded`; it costs no
   budget).
4. Render each remaining item and count its tokens. An item that does not
   fit in the tokens left is omitted whole (reported as `over_budget`),
   never truncated, and the walk goes on: a later, smaller item that fits
   is still composed. An item whose tokens exactly fill what is left fits.
5. Return the composed text block, the items composed and omitted with
   their reasons, and the tokens used and left.

An item signed by a pinned key renders with a plain header. An item that
is not (admitted by node policy, or unsigned) carries a note in its
header saying so. The runtime has no notion of a stale or superseded
item: a reachable item is composed as written, so exclude one you know is
out of date.

### `compose_positions`
Compose knowledge at specific prompt positions with per-position
budgets.

**Parameters:**
| Parameter             | Type                | Description                        |
|-----------------------|---------------------|------------------------------------|
| `roots_by_position`   | map<string, refs[]> | Knowledge refs grouped by position |
| `per_position_budget` | map<string, int>    | Token budget per position          |

**Process:**
1. Positions are composed in a fixed order: `system`, `before`, `after`,
   then any other position in name order.
2. For each position, compose each of its refs as above within that
   position's budget (`per_position_budget`, else the default budget).
3. An item composed in an earlier position is not composed again: a later
   position that names it reports it as `excluded`.
4. Return a map of position → composed text, with each position's items
   composed and omitted.

## Context Injection in Directives

Directives specify knowledge context in frontmatter:

```yaml
context:
  - position: system
    ref: "knowledge:ryeos/core/signing"
  - position: system
    content: "Inline text injected at system position"
  - position: user
    ref: "knowledge:project/api-docs"
```

During directive launch:
1. The engine pre-resolves all `ref:` entries via `compose_context_positions`
2. Knowledge content is fetched and assembled
3. The composed blocks are placed at their declared positions in the prompt
4. The assembled prompt is sent to the LLM

## Token Budget

Token budgets prevent context overflow. When composing:
- Each rendered item (its header and body) is token-counted
- Items are added in order while they fit
- An item that does not fit is left out whole; nothing is truncated

The directive's `limits.tokens` is the hard cap. Context blocks must
fit within this budget alongside the prompt body and conversation
history.

## Knowledge Entry Format

Knowledge entries can be:

### Markdown (`.md`)
```markdown
---
tags: [signing, trust]
version: "1.0.0"
description: "Brief description for catalog"
---

# Title

Content body...
```

Frontmatter is optional. The body is the composed content.

### YAML (`.yaml`)
```yaml
tags: [signing, trust]
version: "1.0.0"
description: "Brief description for catalog"
data:
  key: value
  nested:
    - item1
    - item2
```

YAML knowledge entries provide structured data rather than prose.
The entire document is available as composed context.

## Knowledge in Extends Chains

Context blocks merge through directive extends chains:
- Parent context entries come first
- Child context entries are appended after
- Merge strategy: `dict_merge_string_seq_root_last`

This means a child directive always inherits its parent's knowledge
context, and can add more entries on top.
