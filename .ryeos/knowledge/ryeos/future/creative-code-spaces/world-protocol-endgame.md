<!-- ryeos:signed:2026-12-18T16:24:13Z:14151d8874ebae2a87688e7df1fb35151b19e33bac1416b2627ca9294eca7b74:ed25519.pWlP6cPiQULnHnHyeQiNo0EPwOH1OO33/VxbuWkQLrKXRFCamtijBx+S5YwYzXRI/VKZ6O2Lof0OGi8aZZWODQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/future/creative-code-spaces
name: world-protocol-endgame
title: World Protocol Endgame for RyeOS Digital Spaces
entry_type: concept-note
version: "0.2.1"
author: amp
created_at: 2026-05-28T00:00:00Z
updated_at: 2026-10-06T00:00:00Z
description: Far-future vision for RyeOS as a protocol for many signed worlds, portals, dimensions, hosted presence, and cockpit-native digital spaces rather than one central metaverse.
tags:
  - creative-code-spaces
  - world-protocol
  - portals
  - dimensions
  - cockpit
  - hosted-node
  - signed-cas
  - future-work
```

# World Protocol Endgame for RyeOS Digital Spaces

## Place in the platform direction

This is a deferred application-family proposal under the
[platform direction and delivery](../platform-direction-and-delivery.md).
Its examples, object names and sequencing are prospective domain designs, not
new core kinds, current API guarantees or the project-wide delivery order.
Choose a concrete creative application before scheduling this branch; begin
with one persisted object, an admitted action, a view and a reusable application
edit. Richer simulation, open frame authoring and federation follow their own
requirements. Re-audit the historical baseline below against current owners.

## Purpose

This note captures the far edge of the RyeOS digital spaces direction.

The endpoint is metaverse-shaped only if “metaverse” means many independently owned, signed, portable worlds. It is not one corporate 3D world, one account system, one marketplace, or one global server.

```text
not one metaverse
many signed worlds
```

## Core thesis

A world is not a server-owned database. It is a signed CAS graph interpreted by a frame.

A hosted node can keep that world online, admit changes, publish heads, serve subscriptions, and run jobs. But durable reality remains verifiable signed state.

The Cockpit is the home dimension where a principal sees, opens, inspects, remixes, hosts, and syncs those worlds.

The deeper endgame is not only many user-owned worlds. It is many user-created layers for making worlds: renderers, engines, frames, object systems, editors, policies, simulations, portals, and games. One person can create a renderer; another can create a world family on top; another can create a game, mod, object pack, or social space on top of that. RyeOS should make those layers portable, inspectable, signed, forkable, and hostable.

## Worlds as digital places with gravity

Current digital spaces often lack weight:

- ownership is a platform row;
- history can be silently rewritten;
- presence is simulated by centralized session state;
- portability depends on export features;
- provenance is hidden or absent.

RyeOS worlds should feel different because the underlying facts are signed and content-addressed.

The geometry can vary, but the state has gravity:

- things are where their hashes say they are;
- authorship is signed;
- history is replayable;
- policies are inspectable;
- hosted nodes are replaceable;
- renderers are interpretations, not truth.

## World documents

The atomic unit may not be an app, game, page, or file. It may be a world document: a signed object graph that can be entered through portals and rendered through dimensions.

A world document can contain:

- world policy;
- frame contract;
- accepted heads;
- scene/state objects;
- event history;
- dimensions/renderers;
- directive/tool inhabitants;
- hosted node descriptors;
- admission records;
- permissions and grants;
- remix/provenance lineage;
- sync metadata.

It is closer to:

```text
Git repo
+ game save
+ package
+ website
+ social space
+ simulation state
+ agent workspace
```

than to a traditional file.

## Portals as an application interaction style

A world application may offer the following interaction style. Other RyeOS applications retain the controls and views appropriate to their work. This is a proposed experience within the platform, not a replacement platform identity.

The familiar pattern is:

```text
open app
use interface
save file
```

A world application could instead offer:

```text
open Cockpit
enter portal
inhabit dimension
modify signed state
publish or keep changes
sync with peers or hosted nodes
```

A portal can lead to:

- a game;
- an art world;
- a simulation;
- a codebase world;
- a classroom;
- a music space;
- a memory landscape;
- a collaborative fiction room;
- a research lab;
- a personal garden.

The portal is not the authority. It is an entry point with provenance, policy, and required object closures.

## Dimensions, not one renderer

The same world can be interpreted many ways.

```text
same signed state
  -> Three.js spatial dimension
  -> TUI operator dimension
  -> graph/provenance dimension
  -> timeline/history dimension
  -> editor/devtools dimension
  -> simulation dimension
  -> share-card/web dimension
```

This is the key difference from ordinary games and platforms. The shared truth is semantic and signed; the geometry is a choice.

Dimensions are also authored artifacts. A community should be able to create a new visual or interactive interpretation of existing world state without asking RyeOS to bless a single graphics stack. Three.js, cards, voxels, text, graph views, custom editors, and future immersive runtimes can all be user-created dimensions over the same substrate.

## Frames as constitutions

A frame is the constitution of a world family.

It defines:

- what can exist;
- what can happen;
- how objects are validated;
- who can publish;
- what needs approval;
- how time works;
- what directives/tools can do;
- how renderers interpret state;
- what safety limits apply;
- what counts as accepted reality.

A hard-scifi simulation frame, garden frame, codebase frame, classroom frame, art frame, and dungeon frame should not share one universal policy. Each frame carries its own rules.

Frames are therefore not only protocol machinery. They are the shareable form of a genre or world-making tradition. A frame can become the thing other people build on: the base rules for a garden, the canon machinery for a fiction room, the component model for a creature game, the physics contract for a simulation, or the inspection model for a codebase world.

## Hosted nodes as presence, not authority

A hosted node is a high-uptime RyeOS node.

It can act as:

- gallery;
- ryeos-ui;
- lab;
- classroom;
- game server;
- portal host;
- world mirror;
- subscription hub;
- job runner;
- indexer/search node.

It says:

```text
I host this portal.
I serve these object closures.
I accept these heads under this policy.
I run these jobs under these grants.
```

It does not say:

```text
I am global truth.
I own your identity.
I authorize all RyeOS execution.
```

Nodes can develop culture and reputation through the policies they enforce and objects they admit. People can choose nodes based on trust, taste, reliability, strictness, safety, or community.

## Identity as authorship

A RyeOS principal is not just login. It is authorship and authority.

Over time, a key accumulates:

- worlds founded;
- objects created;
- frames authored;
- renderers built;
- portals hosted;
- policies signed;
- jobs run;
- remixes made;
- nodes trusted;
- collaborations joined.

This becomes reputation through provenance, not a platform-owned score.

App-local realm auth can still exist for visitors. A portal may allow someone to enter with a normal browser session. But signed world authorship and RyeOS protocol authority belong to RyeOS principals.

## Directives and tools as inhabitants

Directives, tools, graphs, and schedulers can become inhabitants of worlds.

Examples:

- `worldsmith` proposes valid world objects;
- `artist` generates styles and material variants;
- `curator` reviews admissions and explains policy;
- `scheduler` advances frame time;
- `ecologist` evolves a garden or biome;
- `test-agent` lives near failing code paths;
- `release-agent` guards a deployment portal;
- `tutor` inhabits a classroom world.

They act through scoped context, permissions, budgets, and signed outputs. They should not receive the whole universe by default.

## Time as replayable graph

World time should be replayable and inspectable.

Instead of uncontrolled mutation, worlds should accumulate signed events, snapshots, admissions, and head updates.

```text
prior head
  -> signed event/object proposal
  -> validation
  -> admission/policy decision
  -> new accepted head
```

This makes history load-bearing. The Cockpit can replay, fork, compare, and explain how a world came to be.

## Economies without platform ownership

If worlds support exchange, ownership, editions, or rewards, those should emerge from signed provenance and policy, not a platform database.

Possible future objects:

- signed edition records;
- ownership/transfer attestations;
- paid hosted presence leases;
- creator support records;
- world object licenses;
- admission fees or contribution policies;
- hosted node service agreements.

Avoid building the financial layer first. The first value is presence, creation, provenance, and portability.

## The endgame

At the far edge:

- every project can become a world;
- every world can have portals;
- every portal can have dimensions;
- every dimension is a projection over signed state;
- every hosted node is a reachable peer, not an authority;
- every meaningful change has provenance;
- every user can return to the Cockpit and inspect what happened.

The pitch is not “decentralized game platform.”

The deeper pitch is:

> digital spaces whose reality is signed, portable, inspectable, and yours.
