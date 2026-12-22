<!-- ryeos:signed:2026-12-18T16:24:15Z:2123e03af69ec0d3a5554f7eab503b1068ef340376123953621ec6e3bbf9db85:ed25519.99svEFTaNpCXgIuM+/0iSZl3WAfEQVW25fOV8+zfADJq6rE4kJ3SkhsNT7Ldo01QdhTJThLizSwpJBFESg8lBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/future
name: web-apps-through-ryeos
title: Hosting Web Apps Through ryeos
description: Deferred design for serving a bundle's web app from its signed files on its own host name, with a backend of signed routes
entry_type: design
version: "1.0.0"
status: deferred
---

# Hosting web apps through ryeos

## Status

Deferred until after the public release (Leo, 7 Dec 2026, decision 170). The
shape below is supported by design. It is not built, and no release work waits
on it.

The ryeos public page is not a web app in this sense. It is a signed surface
drawn by the ryeos client with the page presentation, under a keyless session
that opens only that surface (decisions 166 and 170).

## The claim

Someone who builds a web app can ship it as a ryeos bundle and have a node host
it correctly. "Correctly" means that what the browser receives is exactly what
was signed, the app cannot reach the ryeos client or the person's keys, its
backend runs under the same grants and capabilities as everything else, and who
can reach it is the operator's signed choice.

## What exists on next (7 Dec 2026)

- A bundle declares routes. Each route item is signed and has a response mode:
  `static`, `json`, `execute`, `launch`, `handler`, and the event and channel
  stream modes (`crates/daemon/ryeos-api/src/routes/response_modes/`).
- An app's backend logic can already run as signed items behind its routes,
  through `execute` and `launch`, judged by the route's authority.
- A route signed `public: true` must be keyless and static, and is served only
  where the node's `public_routes` section names it.
- `static` serves either one inline body (`body_b64`) or files compiled into the
  daemon through the `embedded_asset` provider. It cannot serve a bundle's own
  files.

## What is missing

1. **Serving the app's files from the signed bundle.** A real app ships many
   files: markup, scripts, styles, images, fonts. The node serves them from the
   installed bundle by content hash, so the bytes served are the bytes signed,
   with content types and caching derived from the hash. Paths map to files
   inside the bundle only; nothing outside the bundle is reachable.
2. **Each app on its own host name.** The ryeos client is served by the node,
   including the page where a person unlocks their sealed key with their
   password (decision 167). An app's scripts on the same origin could read that
   password or act as the person. Every hosted app gets its own host name (or
   origin), never the client's, and the client's origin never serves bundle web
   files.
3. **Declared in the manifest.** The bundle manifest declares its web app (the
   files and the routes), as decision 101 (5) chose a manifest field over a new
   kind for project-deployed content. No new item kind.
4. **Visibility is node policy.** An app is public only where the node's signed
   policy lists it, as `public_routes` does today. An app reached by signed-in
   people uses its own sessions on its own origin; it never inherits a ryeos
   client session.
5. **Backend authority.** Backend routes run signed items under the route's
   grant, never the visitor's ryeos keys. Decision 168 applies: every power is a
   capability in a grant.
6. **Project-deployed apps.** An app authored in a project travels through the
   deployable-surface path ([project AI surface registry](project-ai-surface-registry.md),
   row A-31); project node routes never sync (they are node-owned today).

## Questions to settle when it is picked up

- How a node maps host names to apps (a configured suffix per node, or names the
  operator assigns), and how certificates are obtained for them.
- Whether an app may call the node's own services, and through which grant.
- Size and file-count limits per app, and how an update swaps files atomically.

## Rows

- U-29, rewritten to this general case and placed after the release
  (decision 170).
- A-31 for apps authored in projects.
