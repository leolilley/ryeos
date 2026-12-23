## A browser without WebGPU gets the CPU renderer

A browser that has no WebGPU now gets Rune's software (CPU) renderer. The renderer is built on a newer Rune, which retired its WebGL2 renderer, so the WebGL2 path a browser without WebGPU used before is gone; the page looks the same and draws more slowly there.

The renderer's WebAssembly download (gzipped) grows because the CPU renderer is built in: it was 5,014,462 bytes before the Rune move and is 8,833,710 bytes now, about 0.95 MB more than the same move built without the CPU renderer.

Detector: none: the node serves the new package; no stored record changes
Operator steps:
- None. A browser without WebGPU shows the same page drawn by the CPU renderer.

## The browser package is rebuilt on the newer Rune

The shipped browser package is rebuilt on the newer Rune, and its closed asset set changes with it: the renderer's JavaScript modules are a different set (the list in `rune-snippets.toml`), and one of them is an inline module Rune declares, pinned by a digest in that list. The checks that read the places Rune can fetch or start code at runtime were updated to the newer Rune; the page still fetches only the three full Inter faces it ships.

Detector: none: the node serves the new package; no stored record changes
Operator steps:
- None.

