<!-- ryeos:signed:2026-12-18T18:30:10Z:d6c6498edcda9dfa72a9aa85a04c73096d9eb5ae81ff7a7a9738a9a2895afaef:ed25519.riz6WkVzMEJhdfKU4EquxJ0zfZlezFIQUT87c/gp1iZOPRpiSq+dLFVWt1XYc9FkH0IMx1380tckt9FeAxLtCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
kind: knowledge
id: test/mcp-integration
version: "1.0.0"
tags: [mcp, testing, v2]
---

# MCP Integration Notes

The ryeos-rust-v2 MCP server is a thin Python wrapper that exposes the `ryeos` CLI as a single `cli` tool.

## Architecture

- MCP server: `ryeos-next/integrations/mcp/ryeosd/`
- CLI binary: `ryeos-next/target/release/ryeos`
- Transport: stdio (local single-user)
- Tool name: `cli`
- Input: `args[]`, `project_path`, `timeout_s`
- Output: `exit_code`, `stdout`, `stderr`, `json` (parsed when possible)
