# Jagain

Jagain checks OpenCode tool calls before execution with Liquid `d1.2`. It redacts sensitive input locally and can allow, request approval, or block a call. The Desktop control is under **Settings → Jagain**.

## Install

1. Copy `plugin/jagain.js` and `plugins/jagain-controls/` into the corresponding directories under `~/.config/opencode/`.
2. Add `"./plugins/jagain-controls"` to the `plugins` array in your global `opencode.jsonc` for the Desktop switch.
3. Set `LIQUID_API_KEY` in the environment that launches OpenCode or its background server, then start OpenCode.

The switch defaults to On. Off skips Liquid checks for new tool calls. OpenCode's own permission rules still apply.
