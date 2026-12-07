<!-- ryeos:signed:2026-12-07T14:53:55Z:3d5d7189e5c3d79c46614ce91841c1e5f63d219bdf6c460af1ac2abbb1f39efa:MX3qzFzTn5k2qnDvmta75lIRYOCOVfS5Y52RAGUKlW85xN+uDm75RXXPIYvQLX4+r9U3kKcs9+2taiKYUPRuBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/ryeos-ui"
name: "frame-v2"
title: "RyeOS UI Frame Contract v2"
description: "The closed widget-primitive set and view-binding schema renderers implement; content composes against this, never against client source"
entry_type: reference
version: "2.8.0"
```

# RyeOS UI Frame Contract v2

Frame contract version `2.5.0`, implemented with UI binding contract
`ryeos.ui.binding.v19` and timeline contract `ryeos.timeline.v1` (the
`timeline-v1` document). A renderer and the daemon cut over together: the
frame, the binding contract and the timeline contract each have exactly one
version in force, and there is no reader for an earlier one.

A renderer implementing this contract is a full seat. Content (`view:`
items) composes against this contract; nothing semantic lives in client
source.

The effective signed surface supplies separate `capabilities.sources` and
`capabilities.affordances` ceilings. The daemon compiles that surface and its
effective view closure into a session-bound dispatch table. Renderers send
binding coordinates and bounded producer payloads; they never select target
refs or mint authority. A child surface may retain its parent's source ceiling
and set `affordances: []`, yielding an observation-only binding without a UI
mode flag.

## Content-bindable widgets (closed set)

| Widget | Renders | Record shape |
|---|---|---|
| `rows` | selectable list | `{primary, meta?, tone?, raw}` |
| `table` | columned rows | records read through `projections.columns` |
| `sections` | titled groups of rows, one per section | each section's collection of its source channel |
| `key_value` | field/value detail | `[(key, value)]` |
| `text` | text body | string/detail fallback |
| `timeline` | the daemon-folded timeline | items of the timeline contract: `{item: entry\|cluster\|recap, ...}` |
| `field` | multi-source entity/relation evidence field | `ryeos.ui.field.facts.v1` documents |
| `document` | one file's text | projected `path`, `content`, `truncated?` |
| `hero` | one record at display size | the first record of its source collection, read through the `hero` block |

The view kind schema closes `widget` to these nine: a view naming any other
widget is refused when it is read.

Engine chrome (not content-targetable in v1): notice, tile chrome.
Navigation is not chrome: a list of destinations is an ordinary view placed in
the layout like any other, so surfaces declare no separate
navigation list and renderers draw no navigation rail.
Input is no longer engine chrome: it is a content capability (the `input`
block below), and a view's `completion` source drives the suggestion rows.

## View binding schema (`view:` items)

```yaml
widget: rows | table | sections | key_value | text | timeline | field | document | hero
sources:
  default:                    # channel name; multi-source views use additional named channels
    ref: <service ref>        # substrate services; never session-gated wrappers
    role: <projection role>   # OPTIONAL inert renderer projection; never execution authority
    params: { ... }           # values may use "@facet:<key>[.path]" (explicit references)
    dynamic_parameters: []    # OPTIONAL bounded keys the renderer may vary at fetch time
    activation: initial | on_demand # OPTIONAL; omitted means initial
    requires_project: true     # OPTIONAL; daemon omits this coordinate when projectless
    collection: <field path>  # records array for rows/timeline
    refresh: { on_hint: <kind> | on_facet: <key> } # optional per-channel override
projections:
  primary: <field path>
  meta: <field path>
  tone: { field: <path>, missing: <tone>, map: {value: tone}, default: <tone> }
  detail: [<field path>...]   # key_value
  default: { ... }            # fallback projection for rows
selection:                    # OPTIONAL: explicit row-activation binding (rows widget)
  activate: <affordance_id>   # row activation fires this affordance; reads {record.<field>}
input:                        # OPTIONAL, SINGULAR: one transient view-local buffer per view
  id: <id>                    # unique within the view (instance keying)
  placeholder: <string>
  target_label: <string>      # OPTIONAL author label for the prompt's target strip; else derived
  feeds: { param: <name>, debounce_ms: <int> }  # OPTIONAL: buffer -> this view's default source param
  completion: { ref: <service ref>, collection: <path> }  # OPTIONAL suggestion source
  submit: <affordance_id> | route   # OPTIONAL Enter behaviour (see "Input" below)
affordances:
  - id: <id>
    label: <label>
    producer: selection | input | tokens # OPTIONAL when unambiguous from the view binding
    visible_when: <condition>  # OPTIONAL; see "Affordance eligibility"
    enabled_when: <condition>  # OPTIONAL; see "Affordance eligibility"
    disabled_reason: <string>  # OPTIONAL; shown when visible but not enabled
    requires_project: true     # OPTIONAL; daemon omits this coordinate when projectless
    invoke:
      plane: ui | rye
      # ui: facet write -- facet/value or facet/merge; whole-value placeholder substitutes a payload
      # rye: one signed ref + args (registry-resolved daemon-side)
      # Placeholders are NAMESPACED by producer:
      #   {record.<field>} -- from selection (row activation)
      #   {value}          -- from an input submit (the buffer text; no {input} alias)
      #   @facet:<key>      -- facet reads (unchanged)
refresh: { on_hint: <kind> | on_facet: <key> } # default for channels without their own refresh
field_state:                  # OPTIONAL; field widget only; composes atomically
  cursor_scope:
    id: <scope-id>
    subject: ["@facet:<key>[.path]", ...]
```

### Shared field cursor scope

A field view may bind its cursor parameter to `@field:cursor` and join a signed
`field_state.cursor_scope`. Views with the same scope ID in one surface instance
share one causal cursor and playback state in both web and terminal. Every
member refreshes before playback advances. The nonempty `subject` list names
the facet values that define what is being replayed; any subject transition
resets the whole scope to live and advances its generation, so switching away
and back cannot resurrect a cut from another selected subject.

`field_state` composes as one root-last value. Scope IDs are bounded lowercase
identifiers, subject bindings are bounded and unique, and peer declarations for
one ID must have exactly the same subject list. A non-field declaration, a
scope with no participating `@field:cursor` source, or divergent peers fails
content validation/degrades visibly rather than creating independent cursors.

### Affordance eligibility

`visible_when` and `enabled_when` are presentation eligibility over the
affordance's record, never authority: an affordance the surface does not admit
is absent from the compiled binding whatever they say. A condition is
`{field: <path>, equals: <scalar>}` (the record's field at the path equals a
JSON scalar) or `{all: [<condition>, ...]}` of one to eight such comparisons,
nested at most one level. An affordance with no `visible_when` is always
visible; one that is visible with no `enabled_when` is enabled. A visible,
disabled affordance is drawn disabled with its `disabled_reason` (at most 256
characters). A renderer never decides eligibility itself.

### Selection (row activation)

Row activation is intrinsic to the `rows` widget but **explicit**: a view
names which affordance row-activation fires via `selection.activate`. There
is no implicit "first affordance" activation. The named affordance is fired
by the `selection` producer and reads `{record.<field>}`.

### Input (one capability, three submit modes)

`input` is the single new optional capability: a transient, view-local
keystroke buffer — NOT a facet, NOT a widget. Exactly one per view (there
is no `inputs:` list). Any widget may carry a prompt; input is orthogonal
to display. The buffer is keyed layout-neutrally by
`{view_instance_id, view_ref, input_id}`, so the same `view:` rendered
twice has independent buffers. Printable keys edit the buffer of the
**focused view instance** that declares `input`; otherwise they fall
through to the keymap. No placement is special — initial focus (e.g. a
composer tile) is frame policy, not an input rule.

Three submit modes, all from the one capability:

1. **`feeds` (no submit)** — the buffer is a parameter to THIS view's own
   `source`; on edit (debounced by `debounce_ms`) the source refetches.
   The filter case. **One writer per source param:** if `feeds.param`
   names a param the source already declares, that is a parse error. A
   `feeds` input works with an observation-only binding (no durable write) and Enter does
   nothing.

2. **`submit: <affordance_id>`** — Enter fires that content affordance with
   the buffer text as `{value}` (the `input` producer namespace). The
   affordance does the durable thing (a `ui` facet write or `rye`
   dispatch). The command-palette / vault-setter case. Blocked when the
   compiled binding contains no matching affordance coordinate.

3. **`submit: route`** — a reserved value naming the engine's existing
   route-fold dispatch: classify the line (slash → tokens →
   `commands/dispatch`; plain → the `input.route` invocation template),
   carry `route_seq` stale-protection, apply compiled-binding / empty handling,
   and ratchet the route on launch. This is the chat box
   (`view:ryeos/input`). The route metadata lives in the surface's
   top-level `input.route` block (a seat facet), not in the view.

A route input may also name `command_submit` and `thread_control` affordance
IDs. The former must declare `producer: tokens`; the latter must declare
`producer: selection`. They are roles in signed content, not special service
refs in a renderer. The daemon compiles their exact targets into the session
binding, and a surface whose affordance capability lane is empty cannot invoke
either role.

Placeholder validation runs at **binding resolution** (`selection.activate
→ X`, `input.submit → Y`), not on the affordance alone: a placeholder a
producer can't supply fails closed before runtime. The prompt's target
strip is `target_label` if authored, else derived from the bound submit
target.

Session project markers are explicit about absence. `@session:project_root`
requires a project-scoped session and refuses otherwise;
`@session:project_root_or_null` binds the canonical project root when present
and JSON `null` otherwise. Command dispatch uses the latter so its signed
descriptor—not the UI session—decides whether a token invocation is
projectless, project-bound, or binds a selected source path into parameters.
Absent session context never triggers project discovery from the daemon's
app directory. Relative project selectors require explicit caller context.

Terminal and daemon token invocations share command compilation, including
typed input binding and descriptor-required pinned admission. Command dispatch
uses the same execution admission owner as direct execution: permission to
invoke `commands/dispatch` does not grant permission to its selected target or
bound references. Nested executions preserve verified identity, grant evidence
and origin, but acquire their own recorded-service root.

Execute and streaming requests default to `parameter_encoding: typed`.
Compiled command clients send `parameter_encoding: command`; its scalar
coercion uses the selected callee's schema after project realization and before
preflight. Clients must not normalize against a live checkout when requesting
a retained generation. This input-format choice grants no execution authority.

File/stdin input is acquired by the client and supplied as structured
`arguments`; the daemon never opens a token-selected input file. Buffered
command dispatch is not a streaming transport. An accepted command requires a
caller-retained `launch_id` before submission; clients without that recovery
coordinate must use buffered execution, not mint an identity after contact.

Tones: `neutral | accent | good | warn | danger` (renderers map tone to
palette; content never names colors). A tone map's optional `missing` tone is
used when the configured field is absent; `default` is used when the field is
present but unmapped.

### Hero widget

A `hero` view draws one record large, read-only: the first record of its
source collection. Its `hero` block names the parts, every word signed view
data or a record field:

```yaml
hero:
  eyebrow:  [<part>]          # small caps above the title; a step's position is appended
  title:    [<part>]          # required
  line:     [<part>]          # the sentence under the title
  numerals: [{label, field, format?: count|count_compact|amount}
             | {label, unavailable: {producer, reason}}]   # at most 4
  actions:  [<affordance id>] # at most 4, the view's own affordances
  quiet:    [<part>]
  provenance: {signer: <field>, parts: [<part>]}
  units:    {<unit>: {symbol?, decimals?}}
```

A `<part>` is `{text}` or `{field, present?, labels?}`; present parts are
joined with a middle dot and a part whose field is absent is dropped with its
separator. A numeral whose field is absent draws a dash, never 0. A numeral
naming `unavailable` is static: it names the producer that will supply it and
the client makes no request for it. An `amount` is `{unit, value}` with a
canonical decimal value, written by its unit's entry (`$4.18` with a symbol,
`4.18 usd` without one); a unit with no entry is written plainly,
`<value> <unit>` at two decimals. An absent or malformed amount draws a dash,
and amounts of different units are never summed. The provenance line is drawn only when the
record's `signer` field is a verified signer fact `{fingerprint, name?,
trusted: true}`; an unsigned or untrusted record draws none.

An affordance may be `primary: true` (at most one per view) and may name a
`key`: `enter`, `esc`, `1` to `9`, or one lowercase letter, scoped to the
page, never repeated in a view. The binding compile refuses a view that breaks
either rule, or whose hero names an affordance it does not have, with a typed
code (`ui_view_more_than_one_primary`, `ui_view_key_outside_set`,
`ui_view_duplicate_key`, `ui_view_invalid_hero`). The terminal draws a hero as
a stacked text block with no border: eyebrow, title, line, the numerals on one
row, the actions as key chips with the primary first and marked, the quiet and
provenance lines.

### Timeline widget

A `timeline` view reads the daemon timeline service
(`service:ui/ryeos-ui/timeline/thread`, `collection: items`). The response, its
entry types, ids, paging, upserts, status lane and the states a client draws
are the timeline contract, `ryeos.timeline.v1`, and are not restated here. A
source response that does not carry exactly that version is refused: the
source fails with the code `timeline_contract_mismatch` and nothing of the
response is drawn.

A view's `limit` source param bounds how many top-level items the service
returns; a source that declares `since_chain_seq` among its
`dynamic_parameters` asks only for what changed since the window it holds. A
view may bind `selection.activate` to an affordance that widens the window; it
receives `{older, next_limit}` as its record.

The renderer receives a `Timeline` view model, not the response. Besides
`title`, `source_status`, `provenance` and `affordance_hints`, it carries:

- `entries`: the visible entries, each one of `block`, `line`, `pair` or
  `separator`, with `entry_ids`, `entry_roles` (the entry type, `cluster`,
  `recap`, or `status` for lines the client adds), `entry_indents`,
  `entry_cursors`, `entry_arrived_at_ms`, `selected` and `fold_section`;
- `entry_expandable`, `entry_expanded` and `entry_details`, the detail fields
  a view's `projections.expand.fields` names for an entry's item;
- `lane`: `{label, tone}`, what the thread is doing now, from the response's
  `lane`; absent when idle. A renderer reserves the lane's height whether or
  not it is present, so the transcript does not jump;
- `dock`: the pending asks (entries of type `ask` whose state is `pending`),
  each `{id, entry, actions}`, drawn at the tail of the tile directly above the
  composer. An ask also keeps its summary row in the flow. `actions` are the
  view's affordances that declare `visible_when` and are visible for the
  ask, other than the `selection.activate` affordance; each is
  `{label, intent?, disabled_reason?}`, with `intent` absent when the
  affordance is not enabled for the ask. The record an action reads holds
  `type`, `state`, `chain_root_id`, and from the ask's slots `approval_id`,
  `request_digest`, `option_set_digest` and `accept_allowed`; an ask without
  `approval_id`, `request_digest` and `option_set_digest` has no actions, and
  a surface that admits no affordance shows the ask without buttons.

## View sets (`view_set:` items)

A view set is the arrangement of views one tab opens with, and it is its own
signed item of the `view_set` kind (version `1.0.0`, directory `view_sets`,
`project_shadowing: refuse`). A Surface (kind version `3.0.0`) lists the sets
it opens by ref, in tab order; it never carries one inline, and a Surface
that does is refused when it is composed. Name the set as an item and list its
ref instead.

```yaml
# surface
view_sets:
  - view_set:ryeos/ui/development
  - view_set:ryeos/ui/work
```

```yaml
# view_set:ryeos/ui/work
schema: 2                  # composition schema, required
id: work                   # tab identity within the Surface, unique per Surface
title: Work
presentation: tiled        # tiled (default) | page
scroll: false              # page only: the tree is read as rows and the page scrolls
sequence: welcome          # opaque step identifier; list order is the step order
offered: true              # listed where a person adds a tab (default true)
root:                      # group / split tree of `view:` refs; absent = empty set
  type: split
  axis: horizontal
  ratio: 0.22
  first: { type: group, label: Work, views: ["view:ryeos/work/list"], active: 0 }
  second: { type: group, views: ["view:ryeos/work/overview"], active: 0 }
```

- The body is the composition the daemon validates for the operator's saved
  personal templates too: one validator, bounded depth, tile count, labels and
  ratios. A set has no `extends`; an arrangement is replaced whole.
- A set is arrangement only. It names no sources, affordances or capabilities,
  so it holds no authority; the views it arranges compile under their own
  authority and the Surface's ceiling, unchanged.
- The daemon resolves each ref when it composes the Surface and embeds the
  composition in the effective presentation in the authored order, so a client
  sees the same `view_sets` list of compositions as before. The binding's
  `view_sets` map holds the identity of every set the Surface names, so a
  changed set changes the binding digest and a dispatch against the old
  binding is stale.
- A set that is not embedded does not stop the Surface opening. The binding
  records an attenuated entry (coordinate: the `view_set:` ref) with a typed
  reason: `view_set_invalid_ref`, `view_set_unresolved` (no such item, or a
  project file shadowing a bundle set), `view_set_untrusted` (unsigned, or
  signed by a signer the node does not trust), `view_set_malformed` (the body
  fails the composition validator) or `view_set_duplicate_id` (an earlier set
  in the list has the id).
- A project may author view sets. They are subject to the same trust gate as a
  project Surface and the same bounds as every set; a trusted project set that
  names project views takes the project-view rules for those views.
- `presentation`, `scroll` and `sequence` reach the view model (`presentation`,
  `scroll`, `sequence` on the view-set VM, absent at their defaults). A
  renderer that implements page presentation reads them there; the others draw
  the tiled form.

## Surface chrome (`chip` and `style`)

A Surface declares how its switcher chip is marked and where its chrome sits.
Every value is a closed word; an unknown value is refused when the Surface is
composed.

```yaml
chip:
  mark: grid | key | initial | picture   # default initial
  art: { sha256: <64 hex>, media_type: image/png | image/jpeg | image/webp }  # for mark: picture
style:
  switcher: left | top | right | hidden     # default left
  status_bar: bottom | top | hidden         # default bottom
  add_tab: true | false                     # default true
```

- `chip.mark` picks one of four client drawings: the Home grid, the node's
  key (drawn from the node key fingerprint the view model carries on the
  chip), the title's first letter, or the signed picture `chip.art` names. A
  client that draws no pictures draws the initial for `picture`.
- `style.switcher` and `style.status_bar` place a bar on an edge or hide it.
  The operator's `alt+t` and `alt+b` toggles can hide a bar for the session;
  they never reveal one the Surface hides. The overlay key and the number keys
  work whatever the Surface declares.
- A Surface authored in a project is clamped by the daemon: `chip.art` is
  dropped, `chip.mark` becomes `initial`, `switcher: hidden` becomes `left`,
  `status_bar: hidden` becomes `bottom`, `add_tab: false` becomes `true`. Each
  change is recorded as an attenuated entry (`surface/chip.art`,
  `surface/chip`, `surface/style.switcher`, `surface/style.status_bar`,
  `surface/style.add_tab`). A project may still
  choose `top` or `right`. Its chip carries `authored_in_project` from the
  daemon's authorship marker, which the item cannot remove.

The view model (`ryeos.ui.vm.v4`) carries the result as the Surface chip on each
switcher entry (`mark`, `authored_in_project`, `fingerprint`), `chrome.switcher.edge`,
`status_bar.edge`, and `status_bar.key_hints` (at most seven `{keys, word}` pairs
for the focused context, replacing the single hint string).

## Pictures (`art`)

A picture is a signed `picture` record in an installed bundle: image bytes
named by content hash, with title, source URL, licence and renditions. Signed
content refers to one only by `{sha256, media_type}`: a Surface through
`chip.art`, a view through its top-level `picture`. The reference carries no
URL and no path.

- The daemon compiles the references of the node-authored Surface and views
  into the binding (`art`, keyed by hash). A project-authored Surface or view
  names no art: the daemon drops the reference and records an attenuated entry
  (`surface/chip.art`, `<view ref>/picture`). A malformed reference, or one hash
  named under two media types, is attenuated the same way and never listed.
- A client fetches a picture with `GET /ui/art/<sha256>` under its session
  cookie, building the path from a hash the view model gave it. The daemon
  answers only a hash a binding attached to that session names, or one in the
  session's grant set (pictures a service run for the session handed it), and
  only from installed bundle bytes that verify through the bundle's signed
  picture manifest and signed records. Anything else, including a hash only
  another session may fetch, is the same 404.
- The response carries the media type from the signed record, `nosniff`, a
  `default-src 'none'; sandbox` policy and immutable private caching. PNG,
  JPEG and WebP only; animated images, SVG and GIF are refused, as are bytes
  whose magic, hash, size or dimensions differ from the signed record.

## Themes and the drawn ground

A theme is a signed `theme` item (`theme:ryeos/night`): a six-colour palette,
pictures by slot (`grounds`), and the picture behind a named Surface
(`surface_grounds`, keyed by Surface ref). It replaces the constant palette
list: the stored preference is `system` or an installed theme's ref, and
`system` follows the platform through the pair named by the signed config
`config:ryeos/ui/themes`. See the theme kind page in the docs bundle.

- The theme source (`ui/ryeos-ui/config/get`, role `theme_preference`) carries
  three of the person's appearance preferences: `theme`, `density` (`roomy` or
  `compact`) and `text_size` (`small`, `default` or `large`). A client reads
  each field by itself: an absent field (an older daemon) or a word outside
  its closed set is not applied and the default is drawn. `presentation.theme`
  carries `density` and `text_size` when they are not the defaults. Density
  sets how much room rows take; text size scales every type size (the terminal
  draws no type, so text size is its terminal's font). Neither changes what
  anything is allowed to do. The source also returns
  `theme_catalogue` beside `theme`: each installed theme's ref, id, title and
  palette. For a browser session it also carries the Surface grounds of the
  themes that session may draw now, each `{picture: {sha256, media_type}}` the
  daemon resolved through the picture index and granted to the session, or
  `{picture_state: unavailable}` when the binding failed.
- `presentation.theme` carries `id` (the stored preference), `catalogue` (when
  delivered) and `grounds`: the active Surface's ground in each theme that
  names one, by theme ref, each with `origin: theme`. A renderer resolves `id`
  against the catalogue (`system` follows the platform), draws the matching
  ground and ignores a ground that is absent or `unavailable`.
- Ground precedence: principal choice, node operator overlay, the Surface's
  own binding, the theme's `surface_grounds`, then flat. Only the theme tier
  exists today; the others are consulted ahead of it when they are built.
- Rune draws the picture full-bleed behind the panels at opacity 0.70 and blur
  10 under a vertical wash of the theme's ground colour (0.45 at the top to 0.90
  at the bottom). The terminal draws no pictures.

## Attention (`ryeos.ui.attention.v3`)

The `work/attention` service answers one response, which the shell reads whole;
a response of any other version is refused and its counts and rows are dropped.

- `attention[]` is a page of the needs-you queue, oldest first, in the item shape
  `ryeos.ui.attention_item.v3`: the v2 fields plus `project_root`, the project
  the item's work ran in or null. The page length is the source's `limit`.
- `counts` holds `total`, `by_kind`, `by_project` (`{project_root, count}`, null
  for projectless) and `chains`, the distinct chain ids of the whole queue
  (capped at 500, with `chains_truncated`). The daemon counts; a client only
  tests membership in the id lists.
- `running` is what the principal launched or follows (never scheduled or child
  runs): `count`, `label`, `tone`, `by_project`, `chains`, `chains_truncated`
  and a page of `items` (`id`, `title`, `item_ref`, `project_root`, `subject`,
  `state`, `since_ms` as the head thread's start). Its statuses are the ones the
  attention config maps to the `running` category.

The shell fills each Surface chip's counts from `by_project` by the Surface's
project (a projectless Surface takes the totals), each tab's flags from its
selected work's chain, and the overlay rows from the two item lists. Counts and
flags are None when attention is unavailable or a chain list was cut short.

## Table columns and roles

`projections.columns` is the ordered list of a `table` view's columns. Each is
`{label, field, role?, present?, fallback?, tone?}`. A column may name what it
holds with `role`, a closed set of mechanical drawing choices (the view names
the field; the client chooses font, dimming, alignment, truncation and default
width):

| role | draws | default width |
|---|---|---|
| `text` (default) | sans, body ink, takes the room left over | grows |
| `id` | mono, truncates in the middle | 100 |
| `ref` | mono, truncates in the middle and keeps the leaf | grows |
| `path` | mono, dim, truncates from the left | grows |
| `kind` | sans, soft ink | 84 |
| `status` | a 6 px dot in the row's tone, then the word, in one cell | 100 |
| `time` | sans, dim | 84 |
| `count` | sans, right-aligned | 56 |
| `hash` | mono, dim, first eight characters | 84 |
| `action` | one quiet affordance | 50 |

A view with a `status` column has the row's tone drawn as the dot in that
cell, and no dot before the first cell; a view with none keeps the dot before
the first cell. The view model carries `column_roles`, parallel to `columns`;
an absent or unknown role is `text`. A terminal has no font or dimming, so it
keeps right alignment for `count`, truncation, the first eight characters of a
`hash`, and the status mark and word. The `view` kind schema refuses a word
outside the set.

## Coverage wording

A table source may name a `coverage` field holding `{state, reason}` codes. A
client never draws the codes. The Surface source with role `coverage_wording`
(`service:ui/ryeos-ui/coverage/wording`, declared once on the shared `lens`
Surface and admitted by both shared presentations) answers one response of
contract `ryeos.ui.coverage_wording.v1`: `fallback`, `states` and `reasons`,
each entry `{label, tone}` with tone one of `none`, `good`, `warn`, `danger`,
`accent`. The words are the signed config `config:ryeos/ui/coverage-wording`;
no client holds any of them. The view model carries the resolved `label` and
`tone` beside the codes:

1. a state the wording does not list reads as `fallback`;
2. otherwise a reason the wording lists gives its sentence;
3. otherwise the state's own sentence.

With no wording loaded, or a response that is refused, every coverage line
reads "This page's coverage is not known." A client never draws a code.

## Backdrop

There is no "home" mode. The center is the tiling algorithm over the tile
list: an **empty center** (zero tiles) renders the empty state; tiles fill it
otherwise; closing the last tile returns to an empty center. No mode, no
destination — `center_is_empty` is a derived query.

Backdrop removed 2026-11-08; an empty centre renders the empty state. The
ambient-scene intent is kept in the project's future notes for the GPU renderer.

## Live item pickup (`item.hint`)

A session whose attachments name a revised item receives the session-bus event
`item.hint` with `{ item_ref, digest, revision, change_set }`. The hint carries
no content; it prompts a look. The seat reacts only to non-root attachments:

1. The seat posts `ui/api/session/attachments/revise` for each held non-root
   attachment (effect `revise_binding_attachment`). The daemon recompiles the
   attachment from its own origin under the current engine generation. When
   the digest is unchanged it answers `revised: false`. Otherwise it publishes
   a successor attachment beside the source and answers with the successor's
   public descriptor. Both stay owned by the Surface until the swap settles.
2. The seat journals one composition mutation, `rebind_attachment`
   (`from`, `to`, and the complete successor descriptor), for the owning
   Surface. Every coordinate equal to `from` in the Surface binding, its tile
   bindings, dialogs, saved-tab provenance, insertion defaults and lens frames
   becomes `to`. Tile ids and instance keys do not change, so facets,
   selection, scroll and composer drafts carry over. A tile whose view is
   absent from the successor closes in the same step.
3. After the completion settles, the daemon's authenticated reconciliation
   moves the Surface's ownership from `from` to `to` and drops `from` from the
   session. A detach of `from` before that point is refused (the Surface still
   owns it); after it, the detach is the idempotent "already gone".

Hints sharing a `change_set` produce one sweep, so a seat never renders half
of a set. The root attachment is immutable: a hint naming only root items
changes nothing, and a revise request for the root or for an attachment the
presentation does not own is refused. A dispatch refused with
`ui_binding_stale` revises the attachment once; a second stale for the same
attachment is reported as before. An unsigned hand edit announces nothing and
still surfaces through that dispatch-time refusal.

## Acts and the Surface ceiling

An act is anything a view invokes that changes state: a transition
(`projects/open`, `ui/session/surfaces/open`, `surfaces/resume`,
`view-sets/resume`, whose result is a binding descriptor), a session act
(`attachments/*`, `seat/*`) or a write (`config/update`, `recent/touch`,
`work/acknowledge`, a form submit). Every act, and every read, passes four
checks in this order, each a check of its own:

1. **The Surface's ceiling.** The Surface's signed `capabilities.sources`
   (reads) and `capabilities.affordances` (acts) name every service its views
   bind, each by its exact name. A ceiling is never a wildcard, whole
   (`ryeos.execute.service.*`) or partial (`ui/ryeos-ui/*`). A root Surface's
   ceiling is exactly the union of what it and its descendants bind, and a
   child's list must be covered by its parent's. The binding compiler refuses
   a view source outside the ceiling, and `ui/invocations/dispatch` checks it
   again on every call, so a request the browser crafts for a coordinate its
   Surface's compiled binding does not hold is refused. A service listed as an act must declare non-empty `required_caps`; no act is
   admitted by disclosure tiers alone.
2. **The session's grant.** What the seat's key and principal were granted
   when the session was minted. Authority comes from key, grant and
   capability only; the kind of caller is never consulted.
3. **The service's capability.** The service item's `required_caps` and, for
   a read whose `required_caps` is empty, the read-disclosure tiers for the
   caller.
4. **Result shaping.** What the act returns is cut to the caller's tier. Any
   grant an act makes to the session (a picture hash, an attachment) comes
   only from signed data and the caller's own authorised subjects, never from
   a request field.

The ceiling is the first check, not a substitute for the others: a listed
service still passes checks 2 to 4. A `when:` condition decides none of the
four. Observation Surfaces declare `affordances: []`, so their views' acts
compile out and they list sources only. No Surface may name
`ui/ryeos-ui/node/capabilities`.

## Laws

- Projections are flat field paths; no logic — anything conditional
  belongs in the source service.
- An unknown widget is refused when its view is read (the kind schema
  closes the set); the Surface opens without that view, which the binding
  holds as unavailable with its reason.
- Unknown kinds, keys, and absent projections DEGRADE (raw + provenance),
  never error.
- Sources are substrate services invoked through the one daemon path.
- Surface-wide and view-local sources use the same compiled binding lane.
  A browser cookie is transport identity only and cannot call a source route
  directly. Optional source `role` values select inert client projections;
  they never select a service, capability, project, or parameter authority.
- A source enters that lane only when its resolved service is both
  `ui_read_only: true` and `state_access: read_only_existing`. The daemon
  derives this property from the verified service; content and clients cannot
  assert it. Merely listing an endpoint in a surface does not make it safe.
- Source results are retained under the exact
  `{surface/view instance, channel, parameter identity}` coordinate that
  requested them. In particular, on-demand file reads do not update a global
  "current file" slot that another tile can accidentally consume.
- `activation` and `requires_project` are signed presentation behavior. They
  replace endpoint-name guesses in clients. Projectless compilation removes
  project-required routes, sources, and affordances and records the attenuation.
- The project root is an open, pinned directory authority retained by the
  session. Dispatch rechecks its path binding and uses the descriptor-derived
  path; a browser-supplied string is never project authority.
- File lists, trees, and reads stay descriptor-relative for their complete
  traversal and refuse symlink or parent-component escapes. Tree exclusions
  come from the compiled node `ingest_ignore` policy; the UI owns no hidden
  filename or directory ignore list.
- A project switch cannot mutate an existing compiled binding. It mints an
  immutable successor session. Browsers redeem its short-lived, replay-safe same-tab launch;
  native clients replace the whole session generation, including hint streams,
  live tails, and durable seat attachment. The predecessor remains bounded by
  session expiry so a lost replacement response cannot strand the operator.
- Cookie-authenticated data endpoints do not bypass the binding compiler.
  Executable UI data is reached only by signed binding coordinates through
  `ui/invocations/dispatch`; direct cookie routes are limited to transport and
  session/seat lifecycle.
- Seat lifecycle services use `ui_dispatch: verified`, preserving the
  authenticated route context just like `session/current`. Their handlers
  resolve the live browser session and enforce ownership of its seat. This
  dispatch class verifies the service definition; it does not turn a browser
  cookie into a signing principal. `ui_dispatch: session_local` is reserved
  for targets invoked through a compiled binding, such as project actions;
  generic routes refuse those targets.
- The grammar shown is the grammar held: affordances and completion are
  capability-filtered daemon-side.
