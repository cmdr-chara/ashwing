# Plugin live status on Windows (2026-12-15)

## What works
- Plugin loading, settings, permissions, IPC, hot-reload: verified live.
- OPS layer submit hooks: 29 arms hooked (send kinds + command kinds), verified
  stable with the per-slot gateway fix (47e3e13).
- The client survives message sends with all hooks installed.

## What does NOT work yet: plugin message interception
`phoenix.messages.onSend/onEdit` and `phoenix.commands.register` route through
`discord-request-filter` topics — an HTTP interception seam that does not exist
in the native Windows client. Verified live: a probe onSend handler never fires
even with full permissions, while messages post normally.

CRITICAL TRAP for future testing: Discord natively converts ASCII emoticons
(`:)`, `<3`) to emoji (user setting, on by default). All earlier "emote-replacer
works live" evidence was native conversion, not plugin rewriting. Any live test
of message rewriting MUST use a marker Discord would never transform (e.g. a
`ZZTEST` prefix) and verify the exact byte-level outcome.

## UPDATE: the ops layer does not fire either (2026-12-15 late)
Instrumented verification with PHOENIX_OP_DIAG=1: `on_op_submit` NEVER fires
when a plain message is typed and sent — the diag log is not even created.
The 29 "hooked submit arms" install cleanly but the client's real send path
does not pass through them on this build (2.0.101497). Consequences:
- NO outbound message interception currently fires on Windows: not the
  discord-request seam (absent on native), not the ops layer (cold arms).
- What DOES work inbound: gateway dispatch — MESSAGE_CREATE events flow
  through the plugin pipeline (verified in gw-diag), so inbound plugins
  (zalgo-defence, gateway observers) are testable with a second account.
- Outbound interception needs fresh RE: either the real submit path is
  elsewhere (find xrefs to the send arm table / trace the composer submit
  chain) or the trampolines fail silently at runtime.

## The bridge that needs building
The OPS layer (`on_op_submit` in loader/ops.rs) already intercepts message
submits, extracts text candidates, dispatches `messages:send`, and supports a
DROP verdict. Missing pieces:
1. Engine bridge: `messages.onSend`/`commands.register` must also hook the
   ops-level `messages:send` topic (adapting candidates[0] as content).
2. Modify verdict: ops currently supports only drop/continue. Rewriting the
   outgoing text in op memory is needed for emote/text-replace/unindent.
   Commands need only drop + echo, so they can land first.
3. Command echo: `ctx.reply`/`messages.addLocal` injects local messages —
   verify it renders on Windows (it may depend on inject_gateway_event, whose
   rendering is unverified on this client).

## Slash-command semantics decision (user-approved direction)
Intercept at ops level: content starting with `/` matching a registered command
→ execute locally, DROP the outgoing message, echo result locally via
inject_gateway_event MESSAGE_CREATE (Vencord-like UX).

## Shim install (2026-12-16)

`phoenix-patcher install` renames `DiscordDevelopment.exe` → `DiscordCore.exe`,
places a copy of the patcher under the original name, and deploys
`phoenix_mod_loader.dll` beside it. Launching the client normally runs the
shim, which spawns `DiscordCore.exe` suspended, injects the loader via
`CreateRemoteThread`+`LoadLibraryW`, and waits. Verified live: Phoenix
attached, 9 plugins, IPC at 127.0.0.1:43910 (env `PHOENIX_MOD_IPC=1` passes
through the shim). `uninstall` reverses everything.

Known anomaly: a transient "DiscordDevelopment.exe - System Error /
phoenix_mod_loader.dll not found" dialog can appear during shim launches.
Self-dismissing, cosmetic only — process audit shows no extra spawns and the
client binary is pristine (42 stock imports). Possibly a queued loader
notification from the earlier import-append experiments. Not blocking.
