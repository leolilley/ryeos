---
id: stoic
title: Stoic
palette:
  bg: "#060708"
  ink: "#f3f1ec"
  accent: "#fe8019"
  good: "#9ccf8a"
  warn: "#f2c24f"
  danger: "#f0604d"
surface_grounds:
  "surface:ryeos/ui/base": { picture: "picture:ryeos/marble-youth", role: hero }
  "surface:ryeos/ui/lens": { picture: "picture:ryeos/marble-youth", role: hero }
  "surface:ryeos/ui/workbench": { picture: "picture:ryeos/marble-youth", role: hero }
  "surface:ryeos/ui/project": { picture: "picture:ryeos/youth-wide", role: hero }
  "surface:ryeos/ui/node": { picture: "picture:ryeos/piranesi-tower", role: hero }
  "surface:ryeos/ui/base-observe": { picture: "picture:ryeos/marble-youth", role: hero }
  "surface:ryeos/ui/lens-observe": { picture: "picture:ryeos/marble-youth", role: hero }
  "surface:ryeos/ui/member-home": { picture: "picture:ryeos/marble-youth", role: hero }
grounds:
  project:
    - { picture: "picture:ryeos/eros-sleeping", role: card }
    - { picture: "picture:ryeos/martin-joshua", role: card }
    - { picture: "picture:ryeos/hokusai-wave", role: card }
    - { picture: "picture:ryeos/piranesi-well", role: card }
    - { picture: "picture:ryeos/martin-paradise", role: card }
    - { picture: "picture:ryeos/marble-polykleitos", role: card }
    - { picture: "picture:ryeos/atlas-grey", role: card }
    - { picture: "picture:ryeos/atlas-clodion", role: card }
    - { picture: "picture:ryeos/dionysus-torso", role: card }
    - { picture: "picture:ryeos/nike-torso", role: card }
    - { picture: "picture:ryeos/piranesi-platform", role: card }
    - { picture: "picture:ryeos/martin-feast", role: card }
look:
  ink:
    strong: 0.96
    body: 0.90
    soft: 0.72
    dim: 0.45
    faint: 0.38
    mute: 0.30
  solid:
    plane: 0.04
    plane_raised: 0.07
    plane_selected: 0.12
    line_strong: 0.22
    muted: 0.62
    faint: 0.46
    sheet: 0.035
  surfaces:
    sheet_fill: 0.58
    sheet_border: 0.08
    sheet_focus: 0.70
    select_fill: 0.08
    rule: 0.10
    control_border: 0.12
    control_border_strong: 0.18
    bar_fill: 0.50
    bar_border: 0.10
    scrim_fill: 0.62
  pictures:
    behind_tiles:
      opacity: 0.70
      blur: 10.0
      wash_top: 0.45
      wash_bottom: 0.90
    behind_page:
      opacity: 0.92
      shade:
        left: 0.94
        third: 0.70
        clear_at: 0.62
      vignette:
        strength: 0.88
        center: [0.62, 0.45]
        radius: [0.62, 0.75]
        clear_until: 0.55
  lettering:
    reading:
      family: Inter
    code:
      family: IBM Plex Mono
    names:
      family: Inter
      weight: 400
      scale: 1.0
      tracking: -1.5
---

# Stoic

A draft, written by the UI lab session on 16 Dec 2026 for Leo to rewrite. The
values above are the ones the client drew with before this file existed: the
`night` theme's colours and pictures, and the numbers that were constants in
the client's code. Choosing this theme changes nothing on screen.

## What it is

Greek and Roman sculpture and old engravings, in grey, on a near-black
ground. Text is off-white. Colour is kept for state.

## Credits

Each picture is a signed picture item that carries its own title, date,
source and licence. Inter and IBM Plex Mono are under the SIL Open Font
License.
