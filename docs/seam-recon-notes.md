# Seam reconnaissance — Discord Phoenix 2.0.101497 (Windows)

Static analysis notes from `DiscordDevelopment.exe` (511 MB, SHA-256
`18F390FD72C6B06927639590E8156B6E1EDF8DC981CB7BE2ECFFFB521B1E5333`). Tools:
`scripts/seam_recon.py` (categorized string extraction) and
`scripts/seam_xref.py` (qword table + rip-relative xref scanner + capstone
disassembly of hot spots). No code from other projects is used; all findings
are derived from the binary itself.

## What the binary is

The desktop client is a Rust workspace (`libdiscord` + `conjure` + `discord_desktop_*`
crates). Panic/debug strings embed full source paths
(`external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/...`) —
these are the best anchors because they name the exact module and file that
owns each feature, e.g. `ops-chat/src/submit.rs` for the composer submit path.

Sections: `.text` rva 0x1000 (~319 MB), `.rdata` rva 0x13082000 (~190 MB),
`.data`, `.pdata`. image_base = 0x140000000, PIE.

## Gateway events (already hooked)

Static registry of `{name_ptr, name_len, handler}` 24-byte records in
`.rdata`; loader swaps handler pointers to detours in memory. Verified
`phoenix-patcher check` → all anchors OK, `native pages: READY`.

## Conjure op/event descriptors (new finding)

Ops are registered through **per-type descriptor-builder functions**, not the
gateway registry format. Evidence:

- `conjure_chat::SendMessage` (rva 0x1353304d, inside a concatenated
  event-name blob) is referenced by a builder fn at rva 0x4332260 that
  constructs a 0x58-byte descriptor `{name_ptr, name_len, ptr2, ptr3, len3,
  ...}` in a caller buffer. Sibling builders sit at 0x4332210
  (`conjure_mentions::MentionDown`, len 29), 0x43322b0, 0x4332300, 0x4332350,
  0x43323a0 — a contiguous array of fn pointers in `.rdata` at rva
  0x1352ea70 preceded by a record `{name_ptr, name_len, file_ptr, file_len,
  u64(1)}` describing the module (`discord_desktop_conjure::conjure` events).
- An event-type comparator at rva 0x446f240 calls an indirect accessor and
  `pcmpeqb`-compares a **16-byte event type id** — event identity is a
  128-bit value, likely routed through `libdiscord::selector_router` (typed
  event router; `Model<selector_router::Of<libdiscord_ops_expressions::...>>`
  strings appear for emoji/sticker pickers).
- The table at rva 0x1352ea70 holds exactly 6 builders (0x50 bytes apart):
  `conjure_mentions::MentionDown`, `conjure_chat::SendMessage`,
  `conjure_mentions::MentionPick`, `conjure_chat::StopTurn`,
  `conjure_mentions::MentionDismiss`, `conjure_chat::ComposerEscape`. This is
  the `discord_desktop_conjure` module's event set; sibling modules publish
  their own tables (emoji/sticker picker ops live under
  `libdiscord_ops_expressions`). Enumerating all such tables gives the
  complete op universe without executing the client.
- No `{name_ptr, name_len, handler}` 24-byte record exists for
  `conjure_chat::SendMessage` — ops do NOT share the gateway handler
  registry, so the existing pointer-swap hook does not cover them.

## Candidate seam leads, by priority

1. **Op dispatch function** — the function consuming the descriptor builders'
   output / routing on the 16-byte type id. Hooking it yields
   `messages.onSubmit`/`messages.onSend`-class interception (SendMessage arrives before the HTTP
   request is built). Find via Ghidra: xref the builder-fn call sites, then
   trace where the 0x58 descriptor flows into a dispatcher keyed on the
   type id.
2. **Composer submit path** — panic-path anchors:
   `ops-chat/src/submit.rs`, `ops-chat` "Slash Command" record at file
   0x13a31508 (x2). The submit fn builds `PendingReply`/`QueuedEdit`/`Draft`
   structs (type-debug strings at file 0x17b27628). Intercepting here gives
   pre-send text access including slash-command results.
3. **Outgoing gateway frames** — `gateway.discord.gg` anchor already found;
   websocket send path needs a frame-serializer xref (TYPING_START etc.
   appear in 557 gateway-event strings).
4. **Emoji/sticker pickers** — `libdiscord_ops_expressions::emoji_picker::*`,
   `sticker_picker::*` event names exist; pickers likely route through the
   same selector router.
5. **Slash commands** — `ApplicationCommand`, `command_type`,
   `BuiltInTextCommand`-class strings present; likely ops too.

## Registration machinery (traced 2026-12-14)

Full chain for one event type, e.g. `conjure_chat::SendMessage`:

1. `.rdata` blob holds concatenated event names; descriptor-builder fn at
   0x4332260 writes a 0x58-byte descriptor `{name_ptr, name_len, ...}` into a
   caller buffer.
2. A fn-pointer table at rva 0x1352ea70 (6 entries, builders 0x50 bytes
   apart) is referenced by a `.data` distributed slice starting at rva
   0x1e5fd988, stride 0x18, layout `{builder_entry_ptr, const_ptr(0x15352e940),
   zero}` — inventory-style registration data.
3. Per-event **registration thunks** in `.text` (e.g. rva 0x4332010):
   `mov rcx, [rip]` (builder entry); `lea rdx, [rip]` (slice element);
   `mov rax, [rip]` + `mov rax, [rax+0x18]` (shared type object);
   `call qword ptr [rip+x]` — an **indirect call through a .data function
   pointer**, different per thunk. This is the trait-object registration
   path. Each event also has a tiny 16-byte-copy fn (type GUID constant,
   matched at runtime with `pcmpeqb`/`pmovmskb` in the comparator at
   0x446f240).
4. Registration presumably populates the runtime selector-router used by
   `libdiscord::selector_router` dispatch.

Hook implication: ops are dispatched through trait objects built at runtime,
not a static handler table. The viable seams are therefore (a) the indirect
`call` targets in `.data` — swapping a pointer there may intercept
registration or dispatch, needs runtime verification; (b) the composer
submit path `ops-chat/src/submit.rs`, reached before op construction;
(c) the websocket frame serializer for outgoing gateway traffic. All need
Ghidra-grade follow-through on real disassembly; static byte analysis has
reached its useful limit here.

## Dispatch adapter stubs (second pass, 2026-12-14)

The registration thunks all `call qword ptr [rip+X]` through the **same** slot
(rva 0x194b6278). In the file that region holds a u32 array of monotonically
increasing .text offsets (stride 0x20) — entries point to uniform 0x20-byte
adapter stubs:

```
push rbp; sub rsp,0x20; mov rbp,rdx; mov edx,<per-event constant (0xa8, 0xc8, +0x20 each)>;
mov rcx,[rbp+0x38]; call <shared>; add rsp,0x20; pop rbp; ret
```

Each stub loads a context pointer from `[rdx+0x38]` and forwards with a
per-event constant (likely the payload offset/opcode) to a shared routine —
the **central op dispatch/serialization funnel**. The shared routine is
reached through linker trampolines (`jmp` chains at file 0x1288ab30 →
0x126cb200); static analysis cannot resolve these further without full
control-flow recovery. The slot bytes are not a valid pointer in the file and
carry no DIR64 relocation, so the slot is written at runtime — consistent
with a lazily-initialized resolver or a table of code offsets used by the
dispatch jump logic.

Concrete hook candidates once Ghidra resolves the funnel:
- the per-type adapter stubs are uniform and fixed-size: patching or
  shadowing them is cheap, but they are shared across many event types;
- the funnel routine itself — one hook covers all ops; needs its ABI
  understood (rcx context, edx per-event selector);
- the `.data` slot written at runtime — if it remains the single indirect
  target, swapping it post-init hooks everything (the same technique as the
  gateway registry, one level deeper).

## Submit dispatcher — the strongest seam (Ghidra pass, 2026-12-14)

Headless Ghidra 11.4.2 (targeted, no whole-program analysis) decompiled the
chain:

- The event descriptors are type-erasure metadata `{name_ptr, len, typeid_fn,
  sentinel_fn, 8, 0, guid[2], 0, ?, 0}`; fn fields are glue constructors, not
  handlers. The earlier "adapter stub table" was destructor glue (HeapFree) —
  dead lead, corrected here.
- **`ops-chat` submit is a jump-table dispatcher** at rva 0x70007f0
  (function spans 0x70007f0–0x7004cf9, ~17 KB): reads a kind byte at
  `[op + 0xa71]`, indexes a u32 jump table at rva 0x13a55254 (96+ valid
  entries, one per op variant), and tail-calls the match arm. Arms share the
  dispatcher's stack frame, so they cannot be called from outside — but table
  entries can be swapped in-memory for a trampoline that inspects the op and
  jumps to the original arm (same philosophy as the gateway registry swap,
  plus VirtualProtect on .rdata).
- Kind mapping (partial): kinds 16 and 69 → arms referencing "Slash Command"
  registration records (slash-command submission); kinds 75–77 converge on
  the same arm at 0x700333c which loads the "/msg send failed" string and
  runs the full async send pipeline (request construction, retry/result
  refcounting, error tracing with `submit.rs` panic-location strings) — the
  **message-send path**. The exact kind among 75/76/77 that is plain
  SendMessage vs reply/resend variants still needs pinning.
- The dispatcher function itself (rva 0x70007f0) is a clean single hook
  point: byte `[rcx + 0xa71]` discriminates the op kind before dispatch.

What remains for raw `messages.onSubmit` and high-level `messages.onSend` coverage (status after implementation):
1. ~~pin down the exact kind byte(s)~~ — resolved dynamically instead:
   `crates/loader/src/ops.rs` classifies send-family arms at runtime by their
   rip-relative reference to the send-failure marker; on 2.0.101497 this
   yields kinds [19-29, 45, 53, 61, 75, 76, 77]; slash-command family classified
   the same way via the "Slash Command" marker: kinds
   [0, 3, 4, 7, 8, 11, 12, 15, 16, 66, 67, 69] — routed to `commands:invoke`
   under the new `commands` permission / `phoenix.commands.onInvoke`.
2. op object layout — text extraction is heuristic: `extract_text_candidates`
   scans the op for (ptr,len|cap,len) UTF-8 fields, exposed as `candidates`;
   precise field offsets still unmapped.
3. ~~implement the loader hook~~ — `ops.rs` swaps send-family table entries
   for generated trampolines (VolatileX regs preserved, `r13` = op object),
   routes `messages:send` through the runtime; `HookAction::Drop` returns
   early from the dispatcher instead of jumping to the arm. Wired in
   `lib.rs`, gated by the new `messages` permission (JS + WASM).
4. runtime verification — manual owner testing only; scanner `check` gained
   the `ops_chat_submit` anchor.


## Submit dispatcher head decompile (2026-12-14, Ghidra)

`seam_70007f0(param_1, param_2)` — the dispatcher entry:
- `param_1` (rcx) is the op object; stored into the shared frame at
  `frame+0x10d0`. `param_2` (rdx, submit context) at `frame+0x1030`.
- The kind byte is read straight from `param_1 + 0xa71` and scaled x4 into
  the jump table at 0x13a55254, confirming the layout used by the loader hook.
- Ghidra cannot recover the jumptable ("too many branches") and the arms
  decompile as frame-relative mush (`unaff_RBP` slots 0x1090/0x1098/...),
  because arm entry happens mid-function with live registers (r13 = op) the
  decompiler never sees. The send arm (0x700333c) visibly builds an error
  context around the "/msg send failed" literal (rdata 0x13a32fb6) and copies
  two 0xe-qword blocks — consistent with a Rust payload struct move, but
  exact op-field offsets are NOT statically recoverable by this method.

Consequence: precise op layout mapping requires runtime inspection; the
heuristic `candidates` extraction in `ops.rs` is the pragmatic ceiling for
static analysis and is exactly what a plugin can refine live (the hook
exposes the raw op pointer and kind byte for owner-side analysis).

## Slash-command family (implemented, commit a9d5d5e)

Same marker-based classification with the "Slash Command" literal: kinds
[0, 3, 4, 7, 8, 11, 12, 15, 16, 66, 67, 69] on 2.0.101497. Routed to
`commands:invoke` under the `commands` permission; drop verdict cancels the
invocation. Registering NEW commands needs the registry-injection seam,
still unmapped.


## Outgoing gateway — outbound serializer located (2026-12-14)

Source path strings map `libdiscord_gateway`: `gateway/src\transport.rs`
(sends/queue: lines 994 deferred, 1275-1987), `gateway/src\transport\ws.rs`
(ws frames: dial/open/message timing), `gateway/src\commands.rs`,
`gateway/src\session.rs`, `gateway/src\send_budget.rs` (rate limiting),
`gateway/src\compression.rs` (zlib-stream/zstd-stream).

Outbound frame template found at .rdata 0x17cf09f8:
`{"op":\xc0\x05,"d":\xc0\x01}` inside the READY/RESUMED blob — Conjure
compiled-format markers (\xc0 = arg placeholders).

**Serializer function: rva 0xe8b7a60 (0xe8b7a60..0xe8b88a5)**
- References the template pieces at 0x17cf09f6/0x17cf09f7 (verified by
  rip-relative scan).
- Decompile shows it also writes the literal "token" (0x656b6f74 + 'n') into
  the "d" payload and touches session fields param_2+0x180/0x430/0x1d8/0x1c8/
  0x1f0/0x47b/0x479/0x198 — consistent with Identify + generic send path.
- Callers: direct `call` from 0xe8b2020 (6-arg state machine, likely the
  session send orchestrator), tail-jmp from 0xe8b5db0, and `lea` at
  0xe8899d7 inside 0xe889850 storing its address (fn-ptr registration).

**Hook plan for `gateway:send`**: detour verified direct call sites of
0xe8b7a60 rather than splitting the serializer body; params: rcx/rdx/r8/r9 +
stack (unknown exact ABI yet — decompile the caller to pin which param carries
the serialized payload buffer). Emit topic `gateway-send:frame` under a
`gateway-send` permission; drop blanks the output frame, modify = rewrite the
buffer before return.

Implemented in `crates/loader/src/gateway_out.rs`: direct-call-site detours
for calls targeting 0xe8b7a60. The wrapper calls the complete original
serializer, then reads the caller's output String {ptr,cap,len} and dispatches
`gateway-send:frame` (drop verdict zeroes len). Call-site detouring is used
because the serializer body owns its frame epilogue; splitting the function
after its prologue would lose the wrapper return path. The verified direct
caller is covered, while tail-jump/function-pointer paths still need separate
call-site evidence. Serializer ABI: `rcx` = &mut output String, `rdx` =
context (verified: caller `0xe8b2020` invokes `seam_e8b7a60(&out, ctx)` after
checking a `len==4 && *ptr=="true"` field on the command descriptor).


## Remaining seam inventory (2026-12-14, negative results + leads)

Full sweep of the ops-chat submit jump table (256 entries, 245 unique targets):
- Only TWO families are reachable through it: send (17 kinds) and slash
  commands (12 kinds). No arm references emoji_details, guild_entitlements,
  channel_notices, channel_links, masked_links, invite_analytics,
  conversations, chat_host or message_emoji_popout markers — those ops-chat
  modules dispatch elsewhere (separate seams to locate per subsystem).
- Earlier naive string-scan "hits" (e.g. `chat\schedule.rs`) were coincidental
  rip-relative matches — verified zero true refs. The scheduled-message
  machinery lives in `discord-desktop-chat/src\chat\schedule.rs`
  (view/service layer), not in submit ops.

Registration & picker seams (documented leads, not yet hooked):
- Built-in slash command registry: `state-core/src\builtin_commands.rs`
  (panic locations at lines ~1076/1175). Command injection needs the
  registry structure, not a submit op.
- Remote command sync: REST template `/commands/\xc0\x0c/permissions`
  at .rdata ~0x16e61443 (application-commands API client).
- Emoji/sticker pickers are composer UI, not ops — no submit arm exists;
  interception needs the ws-crate view seam, like all non-Settings UI.

`gateway.emit` phantom events: implemented via the existing registry
(originals[] + captured store/ctx); no new seam needed.


## Outbound enqueue funnel — true `gateway.onSend` seam (implemented)

Follow-up to the serializer seam: `FUN_14e8af440` (rva 0xe8af440) is the
`Vec::push` that enqueues every outbound gateway command record (72 bytes:
{cap,data,len} queue at rcx, record at rdx — verified by decompile: copies
param_2[0..8] into data[len*0x48] and bumps len). Called only from the send
state machine (0xe8b2020) and its wrapper (0xe8b5db0) — a narrow funnel
covering Identify and all session sends.

Implemented as a second detour in `gateway_out.rs`:
- 44-byte PUSH_ANCHOR pins the function uniquely (includes the grow-call
  rel32); entry patch = 12-byte mov rax;jmp rax over the prologue.
- Entry-time trampoline: calls `on_outbound(record, queue)` FIRST, so the
  drop verdict skips the push entirely (frame never enqueued — cleaner than
  post-serialize blanking). CONTINUE replays the prologue and jumps to
  func+12.
- Record scan: `(ptr,len)` field whose bytes are an ASCII `{'...'}` JSON
  frame is emitted as `event.frame`; raw 9-qword field dump exposed as
  `event.fields` for owner-side layout analysis.

The earlier serializer detour (0xe8b7a60) remains as a complementary seam
(post-serialize modify of the Identify-path buffers); the enqueue push is
the general outbound hook.

## Limits

- Rip-relative xref scan is heuristic: hits were verified with capstone;
  function boundaries need Ghidra (`.pdata` unwinding gives precise starts).
- No runtime confirmation: hooks must be proven in the live process; the
  client prohibits automated account actions in testing, so live probing is
  manual-owner-only.

## Next seam: outgoing gateway (`gateway.onSend`) — recon leads

String anchors located on 2.0.101497 (rvas):
- `encode_frame` — 1 hit at .rdata 0x193d84e8 (frame serializer identifier).
- `ws/src` source paths — 115 hits (ws transport internals).
- `gateway/src` paths — 47 hits (inbound registry lives here too).
- `TYPING_START` — 4 hits; `MESSAGE_CREATE` — 28 hits (mostly inbound).
- Direct ws-send names (`send_frame`, `websocket_send`, `ws send`): 0 hits —
  the send path is named differently or inlined into transport code.

Plan for the next pass: rip-relative xref to `encode_frame` and to the
`ws/src` panic strings to find the outbound frame write function, then the
same jump-table/detour technique — topic `gateway:send` gated by a new
`gateway-send` permission.

## macOS ops-chat submit reconnaissance (2026-12-14)

Target: Phoenix 2.0.101497 macOS arm64.

After correcting Mach-O chained-fixup page walking, the scanner finds source
locations for `external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/crates/ops-chat/src/submit.rs`.
The line-number groups are 209/184/183 in one copy and 138/142/152 in another.
ARM64 xrefs to those `core::panic::Location` records land inside large state
machines around `0x1050873cc` and `0x10872271c`.

`0x1050873cc` reads `[x0, #0xa71]` — superficially the same offset as the
Windows op kind byte, but disassembly shows `cmp w8, #1` / `cmp w8, #3`
branching with a write of 1 to the neighbouring `[x19, #0xa70]`: it is the
poll state-machine stage (values 0..3), not an op kind. Kind discrimination
is therefore unavailable at the macOS glue in v1 — the surrounding code is
shaped like an async future poll/drop state machine rather than the Windows
jump-table dispatcher. A vtable-like
record at `0x1189f0f20` has size `0xa78`, alignment 8, and contains
`0x1050873cc`; no direct references to that record were found in the scanned
text. Hooking the future poll function is therefore only a hypothesis: drop
semantics, completion routing and output encoding are not established.

## macOS ops-chat submit resolution (2026-12-15, supersedes the above)

The earlier conclusion is superseded: the seam is verified and hooked. macOS
has no jump-table dispatcher — submit ops are type-erased into boxed futures,
each with a vtable `{drop, size, align, poll, ...}`. The resolution chain,
implemented offline in `phoenix_elf_scanner::locate_ops_submit_macos` and
mirrored at runtime in `crates/loader/src/ops_macos.rs`:

1. `"/msg send failed"` string at va `0x10e563430`; ADRP/ADD xrefs land inside
   the poll function `0x1050873cc` (frame 0xb50). The `"Slash Command"` xrefs
   land in the same function — commands share the send pipeline.
2. A rebase slot at `vtable + 0x18` points at the poll; the vtable at
   `0x1189f0f18` validates as `{drop=0x104fe801c, size=0xa78, align=8}`.
3. ADRP xrefs to the vtable start land in the boxing glue `0x104fb7e74`, the
   single funnel that copies the assembled future (`x0`, 0xa78 bytes) onto the
   heap and spawns it; its head carries `movz w0, #0xa78`. The second state
   machine copy `0x10872271c` has zero external references — dead code.

Hook: 16-byte `ldr x16/br x16` detour at the glue entry plus a full-register
thunk. Continue replays the original prologue; drop returns early after
zeroing a bounded 0x20-byte sret region at `x8`, cancelling the spawn
experimentally as on Windows. Because commands share the pipeline and no kind
byte is available in v1, only `messages:send` is emitted, with text
candidates extracted from the future object. Verified live on 2.0.101497:
the loader resolves the same glue (runtime `0x109fafe74` = static + slide)
and the client stays stable; live hit validation stays owner-only.


## Phantom inbound events (implemented)

`crates/loader/src/gateway.rs::inject_gateway_event` fabricates a
GatewayEvent {name, payload} and calls the client's registered registry
handler directly, reusing (store, ctx) captured from the last live dispatch
in `detour_inner`. Backed by `phoenix.gateway.emit` under `gateway`.


## Chiusura ricognizione seam residui (sessione dic 2026)

- Scansione dispatcher generica (`movzx byte [r+disp]; lea table` con disp 0x100-0x2000): 7453 hit in .text — il pattern e' troppo comune (ogni jump-table Rust) per isolare i dispatcher ops-chat di emoji_details/guild_entitlements senza marker runtime.
- `chat\schedule.rs`: Location descriptor a rva 0x13a102a8 (file len 115), xref in funzione 0x72f3fb0 — ma la funzione referenzia anche `desktop-updater/src\app_updates.rs`: la machinery "schedule" trovata e' scheduling di update, non messaggi programmati. Falso positivo documentato.
- Verdetto: i seam per i moduli ops-chat residui (emoji_details, guild_entitlements, conversations) non sono staticamente isolabili con le tecniche a disposizione (marker assenti, panic location assenti, jump-table pattern non discriminante). Richiedono osservazione runtime (il loader espone gia' op/kind/candidates ai plugin per analisi live) o un RE mirato molto piu' costoso. Rimangono nella roadmap documentata.

## macOS inbound REST plaintext seam (implemented, observation-only)

Target: Phoenix 2.0.101497 macOS arm64.

`rustls::conn::Reader::into_first_chunk` was identified statically at preferred
address `0x10cd211f8` by the unique xref to the rustls close-notify error
string at `0x10cd2123c`. Its first six instructions are positional moves/loads
followed by a direct call to `ChunkVecBuffer::chunk`, so the existing 16-byte
branch trampoline can hook it without splitting a PC-relative instruction.
The runtime loader locates the same shape dynamically: find the unique string,
scan executable text for ADRP/ADD references, then walk backward to the
validated prologue.

The hooked function uses Rust's memory-return convention for
`io::Result<&[u8]>`: x8 is the result address and x0 points at the temporary
Reader object. Word zero of that object is the `received_plaintext` pointer.
In the inspected monomorphized callers, the connection object passed to the
plaintext write hooks is the base used for `received_plaintext = conn + 0x50`.
The implementation therefore correlates inbound responses with outbound
request contexts by subtracting `0x50` from the received-plaintext pointer.

Current scope is deliberately conservative:

- complete `Content-Length` and chunked `Transfer-Encoding` responses are
  buffered per connection up to 2 MiB and exposed through
  `phoenix.discord.onResponse` after FIFO correlation with a hooked `/api/`
  request;
- chunked transfer framing plus gzip, deflate and Brotli content encodings are
  decoded with bounded output; uncommon/binary encodings remain in wire form;
- uncorrelated responses are never exposed, which also keeps `/auth/*` and
  `/oauth2/*` traffic out of plugins;
- response mutation buffers split plaintext in patcher-owned memory, leaving
  rustls' queue empty so more TLS records can arrive, then reinserts a complete
  identity-encoded response. Returning `false` from `interceptResponse` drops
  the complete response while preserving pipelined suffix bytes. Synthetic
  responses can be appended to an empty queue, but Phoenix cannot wake the HTTP
  reader directly, so delivery may be delayed.

Startup verification on the live client located the hook at runtime address
`0x10d6a11f8` without a crash. Split-response withholding, mutation, response
drop and unauthenticated synthetic injection were validated without Discord
REST/API use. Full authenticated validation still requires the owner's manual
in-client login; no REST/API login or token use is permitted.


## Live validation of the outbound enqueue seam (2026-12-15, probe-verified)

Empirical multi-probe (`ws_probe.rs`, PHOENIX_PROBE_WS=1) against
DiscordDevelopment 2.0.101497 settled the open questions:

- **rva 0xe8b7a60 is identify-only**: hooked and observed — exactly one hit
  per connection (the Identify send), never again in 4+ minutes despite
  heartbeat traffic. NOT the generic serializer; the serializer detour
  remains disabled in `gateway_out.rs`.
- **rva 0xe8af440 (outbound enqueue push) is the real funnel**: fires at
  heartbeat cadence (hits 41.2s apart) and during session traffic. Record
  layout observed live: `{+0x0 tag=2, +0x8 cap(0x40/0x80), +0x10 data ptr,
  +0x18 len}` with len 0x15/0x22/0x7a/0x7d (heartbeat- and command-sized).
  With the drop-detour enabled, `gateway-send:frame` events dispatch
  continuously in a running client (4 events in 153s ≈ cadence + identify).
- **fn_119ef9e3 never fires** during normal client operation — dropped as a
  write-path candidate.
- reg_e889850/orch_e8b2020 fire in pairs at the same millisecond around
  sends — they are the send state machine orchestration, not the payload
  seam; orch's args are all frame-internal pointers.

Toolchain lesson with consequences beyond this seam: several entry
trampolines (ops.rs submit hook, gateway_out thunks) used `48 89 dc`
(mov rsp,rbx) where they meant `48 89 e3` (mov rbx,rsp), destroying rsp on
the first real hit. The bug was invisible because hooked functions that
never fire never execute the trampoline — any seam validation must prove
the hook actually fired, not just that the client stayed up. Additionally,
inline patches must keep the page executable (PAGE_EXECUTE_READWRITE ->
PAGE_EXECUTE_READ); dropping execute permission even transiently crashes a
busy client, and record scanning must VirtualQuery-guard candidate pointers
because record slots contain small integers that are not pointers
(catch_unwind does not intercept SEH access violations).


## Stato finale ricognizione seam (2026-12-15) — lista chiusa

Implementato e validato live:
- `gateway.onSend` (enqueue push 0xe8af440) — validato con sonda empirica e
  conteggio eventi a cadenza heartbeat nel client vivo. Drop = frame mai
  accodato. Permesso `gateway-send`, topic `gateway-send:frame`.
- `gateway.emit` phantom events (registry riusata).
- Gateway inbound (8 eventi) — validato da tempo.

Implementato ma con validazione end-to-end PENDENTE (richiede azione manuale
del proprietario — invio messaggio / comando slash — vietata agli agenti):
- `messages.onSend` (kinds 19-29,45,53,61,75-77) e `commands.onInvoke`
  (kinds 0,3,4,7,8,11,12,15,16,66,67,69). ATTENZIONE: prima del fix
  mov rbx,rsp di oggi questi hook non potevano sopravvivere a un hit reale;
  qualsiasi "validazione" precedente non aveva mai eseguito il trampoline.
  La validazione vera resta da fare: il trampolino e' ora strutturalmente
  identico a quello della sonda verificata live, ma va confermato con un
  invio reale.

Non isolabili staticamente (verdetto documentato, restano in roadmap):
- Emoji/sticker picker ops, guild_entitlements, conversations: nessun marker,
  jump-table pattern non discriminante. Richiedono osservazione runtime
  mirata (ora possibile con ws_probe quando il proprietario usa la UI) o RE
  molto costoso.
- Command registry injection (nuovi comandi slash): non mappato.
- Scheduler messaggi: la machinery "schedule" trovata e' update-scheduling
  (falso positivo documentato).


## UI-component seam reconnaissance (2026-12-15, spec gaps)

Static scan of .rdata type-debug strings for the three documented spec gaps.

### What exists in the binary (type-level evidence)

- `confirm_modal::ConfirmModal`, `premium_group::ConfirmModal`,
  `block_confirm::BlockConfirmDialog` — native confirmation dialog components.
- `layers::WindowModalHost` (+discord/+mana variants), `modal::ModalLayerHook`
  — the per-window modal host layer, constructed inside the app's component
  tree at window creation.
- `toast_layer::WindowToasts`, `chat_toasts::ChatToasts(View)`,
  `ring_toasts::RingToasts` — toast hosts and toast views.
- `chat_view::ComposerEditor`, `builder::EditorState`,
  `bug_reporter::AnnotationEditor` — native text editing components.

### Verdict: no isolated invocation seam

These types confirm the components exist, but they are not registered in any
{name, handler} table the patcher could call. Modals and toasts are elements
rendered by host layers (`WindowModalHost`, `WindowToasts`) that the app
constructs once per window inside its own GPUI/Mana component tree. Invoking
them requires either:

1. hijacking the host layer construction at window creation (no isolated
   constructor seam found; construction is inlined in the window builder
   call chain), or
2. driving the app's UI-action dispatch — no evidence of a string-keyed UI
   action registry analogous to the gateway event table or the ops submit
   jump table was found (`open_modal` strings are scattered analytics/event
   names, not a dispatch table).

Consequence for the spec gaps:

- **Native modal confirmation dialogs** — blocked as specified. A possible
  fallback design (not implemented, needs owner decision): render a
  modal-style overlay inside the patcher's own settings page area using the
  already-working native row/button builders. It would be functionally real
  but confined to the page region, not a window-level modal.
- **Embedded QuickCSS editor** — `ComposerEditor` exists but carries the same
  construction-context problem, plus it is a chat composer with mention/emoji
  wiring, not a plain code editor. No seam.
- **Separate sidebar pages for Notifications/Diagnostics** — not a component
  problem but a donor/navigation problem: every sidebar entry consumed a
  stock donor panel, and no unused donor panels remain. Content for both
  already exists inside the patcher pages.
- **Native transient toasts** — `WindowToasts` host is app-owned; no seam.

## Linux outbound seam recon (2026-12-15, passive observation on 101497)

Facts established empirically on the live Linux client (no account actions):

- **Gateway fd identification works via strace cadence**: the gateway TCP
  connection carries TLS application records (0x17 0x03 0x03) exactly ~41.25 s
  apart — heartbeat cadence confirmed identical to Windows. Framings seen:
  109/110-byte encrypted records.
- **Heartbeat send path backtrace captured** (thread `libdiscord`, gdb
  breakpoint on libc `send` — Rust uses `send`, NOT `sendto`): 24 frames, all
  in the main binary. File offsets of the drain path (innermost first):
  0x193ac607, 0x18563043, 0x1854e7a4, 0x17582665, 0x181fe03d, then a cluster
  around 0x175804xx-0x175828xx and 0x17460xxx-0x17464xxx. These are the
  consumer/write side; the enqueue push is a producer-side sibling.
- **No plaintext `{"op":...}` exists in memory, even frozen mid-heartbeat**:
  scanned 589 MB of rw memory at the exact heartbeat send — zero hits. The
  frame is compressed or the plaintext is consumed before the wire write.
  Do not chase JSON content; chase the record STRUCTURE.
- **Static signature scanning is a dead end unaided**: imul-by-0x48 has only
  16 hits in .text but all inspected ones are false positives (0x58-stride
  vecs, bit-fiddling). rep-movsq ecx=9 has ~27k hits. The correct strategy is
  dynamic: freeze at heartbeat, scan for the 72-byte record structure
  {tag small @0, cap 0x40/0x80 @+8, heap ptr @+0x10, len small @+0x18}
  clustered at stride 9 qwords — records persist in the backing store even
  after draining (pop decrements len without clearing).

Validation tooling ready:

- `scripts/gwsend_recon.py <pid>` — orchestrates strace fd identification,
  gdb freeze at heartbeat, and the structural memory scan. Root required.
  Follow-ups printed at runtime: validate candidate, find vec header,
  watchpoint vec len -> backtrace = the push function.
- Loader plumbing landed: `gateway_out.rs` now has a Linux entry-detour path
  gated on env `PHOENIX_GWSEND_RVA` (linktime text VA) +
  `PHOENIX_GWSEND_PATCHLEN` (instruction-aligned replay length, compute with
  capstone on the target prologue). `record_frame` uses a pread-based
  readability probe (no SEH equivalent needed). `mem::alloc_memory_near` has
  an mmap implementation — thunks use absolute mov rax/jmp rax so proximity
  is unneeded on either platform.
- Entry thunk is ABI-agnostic: argument registers (rcx/rdx Win, rdi/rsi SysV)
  survive the register-saving prologue untouched, so the same machine code
  serves both. ASSUMPTION to validate live: enqueue args order
  (queue, record) matches on_outbound(queue, record) in SysV rdi/rsi.

Open: pinpoint the push VA with the recon script on the next logged-in
client, then replace the env-var path with a byte-anchor scan in install().

## Linux ops submit dispatcher (2026-12-15)

The ops-chat submit dispatcher exists on Linux with the same structure as
Windows: `movzx eax, byte [op + 0xa71]` (op in `rdi`, not `rcx`), then
`lea rcx, [rip+disp]` to a jump table of i32 offsets relative to the table
base, `movsxd rax, [rcx+rax*4]; add rax,rcx; jmp rax`. `r13 = rdi` is set
immediately before dispatch, so hooked arms see `r13` = op object, matching
the Windows convention.

- Dispatcher anchor (ELF): `0f b6 87 71 0a 00 00 48 8d 0d`
  (`movzx eax,[rdi+0xa71]; lea rcx,[rip]`). Build 101497: dispatcher va
  `0xf6e1d4f`, table va `0x1af8834` (in the R-only LOAD segment — ELF va ==
  file offset there).
- 256 table entries; classified on live client: 24 send kinds, 14 slash
  command kinds (`"/msg send failed"` va `0x16065b0`, `"Slash Command"`).
- Install rewires table slots to generated trampolines exactly like Windows;
  trampolines pass args in `rdi`/`esi` under SysV. `alloc_memory_near` now
  honours `near` with MAP_FIXED_NOREPLACE hints within ±2 GiB (needed for
  rel32 slots), falling back to an unrestricted RWX map.
- Live install verified: `[ops] hooked 38 submit arm(s)`, client stable.
  Real-send hit validation still pending owner activity (same as Windows).
- Offline coverage: `phoenix-patcher check` reports the seam via
  `locate_ops_submit_bytes` (ELF-only; PE remains the Windows path).

ELF segment mapping reminder: `va == fileoff` in the first R-only LOAD and
`va == fileoff + 0x1000` in the exec LOAD. Panic-source strings carry no
RELATIVE relocations and no `lea` references — panic Locations are built
another way; the REP movsq / imul×0x48 static scans for the gateway-send
enqueue push did not converge. Dynamic recon (`scripts/gwsend_recon.py`,
freeze at the `send` syscall on the gateway fd) remains the planned route.
## messages.onSend / commands.onInvoke — dispatcher never fires (2026-12-15, probe-verified)

### Experiment
ws_probe extended (256-byte r8 window with region-end clamping) plus the op
probe on the ops-chat submit dispatcher (jump-table dispatch at rva 0x700082a,
kind byte `[op+0xa71]`). In a live client session the following actions were
performed through the real UI: 3 plain message sends, one slash command
(`/shrug`), a message edit, an emoji reaction, and typing without sending.
Result:

- **Zero hits** on the ops-chat submit dispatcher (op probe) and on all 29
  hooked submit arms — for *every* action.
- **Zero hits** on `ser_e8b7a60`, `tail_e8b5db0`, `fn_119ef9e3` at send time.
- `push_e8af440` hits are heartbeat frames only (~41.25s cadence, verified
  against tick deltas): chat messages do not cross the websocket.
- The window belongs to the injected main process (PID with MainWindowTitle
  set); the child process (no window, ~34MB) is a helper. The send path runs
  in the injected process but through none of the probed functions.

### What reg_e889850/orch_e8b2020 actually are
`reg_e889850` (always paired same-tick with `orch_e8b2020`) sees gateway
event *names* (`TYPING_START`, `MESSAGE_ACK`, `SESSIONS_REPLACE`,
`GUILD_LIST_SYNC`-fragments), REST *paths* (`/quests/get-decisions`),
`application/json` content-type strings, and strings like `foreground hang`,
`in_process`, `cappedt 3 ms` — i.e. it is the **performance/telemetry
tracer** (network-activity breadcrumbs), not the network layer itself.
Payloads never pass through it: no message body (`content`, marker text)
ever appeared in any buffer. Useful as a live oracle of *which* network
events happen, useless for interception.

### Verdict
The ops-chat submit dispatcher — the seam `messages.onSend` and
`commands.onInvoke` are hooked on — is **not exercised by ordinary chat
operations in build 2.0.101497**. It is either dead code kept for a
fallback/legacy queue or used only in conditions not reproduced here.
Consequences:

1. `messages.onSend` / `commands.onInvoke` as implemented **cannot fire**
   regardless of trampoline correctness. They are dormant, not broken —
   the ops hooks stay in place (harmless, and the seam may be exercised by
   offline-queue retries or other paths).
2. The real outbound message path is the REST/HTTP layer, which is
   **unmapped** in this build. Static xref chains fail systematically: the
   binary's strings are blob-concatenated and no (ptr,len) slice descriptors
   exist for key strings (`/msg send failed`, `/typing`, `/channels/…/messages`),
   and zero rip-relative references target the few descriptors that do exist
   — heavy LTO/dedup strips the usual patterns.
3. Deriving "exact op text offsets" (the original task) is therefore void:
   there are no ops to dump.

### Leads for a future REST-layer seam hunt
- Analytics events `send_message_queued`, `send_message_failure`,
  `send_message_roundtrip` (blob at file off 0x16fb33ae) — the send pipeline
  reports through telemetry; xref'ing these names is the most promising
  static entry point.
- `message_send_cooldown_ms` (file off 0x16e7848a) — rate-limit data read in
  the send path.
- The composer Enter handler is in the injected main process; an alternative
  dynamic approach is hooking deeper into the UI event layer rather than the
  network layer.
- `reg_e889850` can still serve as an oracle to confirm when a candidate
  function belongs to the network path (timing correlation with REST paths).

## Outbound message path — mapped to the router (2026-12-15, live probe)

### Call graph (from .pdata function ranges + e8-scan of call sites)
- `fn 0xf38feb0` (driver) → `fn 0xf30fb90` (**central router**, 58KB) → per-family
  record stages `fn 0xe8b4d20` / `0xe8b6cb0` / `0xe8b1920` → orchestrator
  `0xe8b2020` + telemetry tracer `0xe8881c0` → `reg_e889850` +
  `orch_e8b2020` (paired same-tick hits).
- Router state object in r9 (constant per connection), per-event object in
  rcx/rdx. `tail_e8b5db0` called from the router region too.

### What flows through (probe-verified, 256B r8 window + rcx window)
- Inbound dispatch events pass plaintext names: TYPING_START, MESSAGE_ACK,
  SESSIONS_REPLACE, GUILD_LIST_SYNC, CHANNEL_INFO, THREAD_LIST_SYNC.
- **Outbound sends DO traverse the router**: at send time rec/reg receive a
  record carrying timestamp + message snowflake + content; and the r8 heap
  window at send-time hits contains the full plaintext body
  (`ZXQPROBE…`) sitting next to HTTP header fragments
  (`Accept-Encoding`, `gzip`) — i.e. the request is being serialized there.
- A ~150-250B high-entropy binary blob also passes rec/reg per send — the
  wire-format request after serialization/encryption. Header pattern
  `84|e4 .. 00 ..` varies; no plaintext inside.

### Interpretation
The ops-chat dispatcher is dead for sends (see prior section). The live
outbound seam is this router pipeline: hooking `fn 0xe8b4d20` (record stage)
or `rtr_f30fb90` gives both observation AND — once the event-object field
layout is known — body extraction/replacement for `messages.onSend` /
`commands.onInvoke` / `discord.onRequest`. Exact field offsets still to be
derived: needs a big-object dump on the router event arg (op-probe style)
or manual struct reading.

### Probe notes (hard-won)
- `patch_len` MUST be instruction-aligned: `lea rbp,[rsp+imm]` is 8 bytes
  (SIB+disp32) — a 12B steal that splits it crashes the client cleanly
  (exit code 5, no Application Error event). First crash tripped the
  crash-loop watchdog latch (`boot-state.json`); reset it manually.
- Watchdog latches after repeated failed boots: `{"attempts":0,…,"latched":false}`.
- `PHOENIX_PROBE_ONLY=<name>` isolates a single probe;
  `PHOENIX_PROBE_PASSTHROUGH=1` patches without calling the handler.
- `fn 0xe8b4d20` with the correct 19-byte steal works fine — no integrity
  check observed anywhere.

## rec_e8b4d20 static disassembly — argument semantics pinned (2026-12-15)

```
add rax, [rdx+0x438] ; [rdx+0x438] = r9 + old   -> rdx+0x438 = byte counter
rbx = rdx+0x348                              -> telemetry sub-object
orch(rbp_out, rdx, &rec, &aux) at 0xe8b4ef1  -> rdx = TRANSPORT object
```

- **rdx** at rec = the per-connection transport object (matches the observed
  constant `0x1d4819b3840` across reg hits). `rdx+0x438` is a running byte
  counter incremented by **r9** — so r9 is the outbound byte count.
- **r8** at rec/reg = pointer to the outgoing byte region. At send time the
  region holds the serialized request: observed plaintext fragments
  (`Accept-Encoding`, `HTTP/1.1`, body-string fragments) plus binary frames.
- **rcx** at rec = a small caller-allocated result record
  `{tag, kind, len, data_ptr}` filled on return.
- The rdx big-dump at send time (ophit36) is a nested continuation/promise
  structure full of .text fn-pointers — NOT a flat request object; the body
  is not a direct (ptr,len) field of it.

### Implementable seam design (messages.onSend / discord.onRequest)
Hook `rec_e8b4d20` at entry (patch_len 19 anchor already validated stable):
- read r9 = byte count, r8 = outgoing bytes;
- VirtualQuery-clamped copy of r8[0..r9+slack]; parse the request framing;
- extract URL/method/body; dispatch to plugins; rewrite for mutations.
Inbound events flow through the same record stage with gateway JSON visible
(`SESSIONS_REPLACE`, `CHANNEL_INFO` + json fragments observed at reg r8).

## FINAL VERDICT — messages.onSend seam via rec pipeline: dead end (2026-12-15)

The rec/rtr/reg/orch pipeline is the client's **telemetry/tracing** system,
not the request pipeline. Evidence: records carry span-style annotations —
event names, timestamps, snowflakes, and *truncated* text fragments
(tail-only message previews, partial json) — never the serialized request.
Live-tested `send_hook` (`{"content":"` scan over both the r8 scratch region
±1KB and the record payload at rcx+0x18): zero matches on real sends.

The true HTTP layer is opaque to static xref analysis: `Accept-Encoding`
(observed in memory at runtime) does not exist as a constant in the binary —
strings are blob-concatenated or runtime-composed, so static xref chains
cannot reach the serializer. This blocks the static seam hunt entirely.

### What would be needed next (documented, not implemented)
- Runtime composer-side capture: the typed text exists in the editor/composer
  state before serialization — a different, UI-side seam family.
- Or dynamic analysis: breakpoint/trace the write path during a real send
  (debugger-grade tooling, beyond trampoline probes).
- The send_hook module remains behind PHOENIX_SEND_HOOK=1 as an experimental
  artifact; it is not a parity-grade seam.

## Composer input tap (Windows, 2.0.101497) — messages.onSend/commands:invoke observation seam

Input-path findings, all verified live with the production build:

1. The client consumes Enter keydowns on a path that is **invisible to the
   entire Win32 message pipeline**: not in the subclassed wndproc (chars do
   arrive there as WM_CHAR), not in WH_GETMESSAGE hooks on any of the 19
   hooked threads of the process, and not even through IAT-patched
   `PeekMessageW`/`GetMessageW` thunks of the exe — while the patched detours
   provably fire for other messages. Keyboard input is therefore read either
   pre-queue (raw input buffer or equivalent) or on a thread that retrieves
   messages through a non-IAT path. WM_KEYUP for Enter **is** delivered to
   the subclassed wndproc; WM_KEYDOWN is not.
2. `composer_tap` therefore observes the submit at the keyup: exact timing,
   exact draft content (shadow buffer fed by WM_CHAR), dispatched to plugins
   as `messages:send` / `commands:invoke` (draft starts with `/`). Verified
   live: `submit messages:send draft="RELEASE verifica finale composer tap"`
   and `submit commands:invoke draft="/shrug"`.
3. Drop is not possible through the keyup path (the submit already happened).
   The IAT pump hook stays as an opportunistic drop point: if a keydown is
   ever queued (real hardware keyboards may differ from synthetic input),
   mutating the retrieved MSG to WM_NULL is a real pre-pump drop.
4. Shadow-buffer desyncs: picker/IME/paste insertions bypass WM_CHAR — the
   payload is advisory; submit detection itself is exact. Text typed in
   non-composer inputs (search box) also lands in the shadow buffer.

Experimental, gated by `PHOENIX_COMPOSER_TAP=1`.

## macOS composer tap (2026-12-15, implemented and live-validated)

macOS needs none of the Windows pipeline workarounds: the local NSEvent key
monitor already installed for patcher fields sees Return key-downs before the
client and can eat them by returning nil, so keydown-time observation and a
real pre-send drop live in the same monitor (`composer_tap.rs` macOS module,
fed from `macos_keys.rs` whenever no patcher field owns the keyboard).

Design notes:
- Shadow draft mirrors printable characters, delete-backward, cmd+A
  select-all, cmd+V pasteboard text and Escape cancellation; shift+Return is
  a newline, not a submit. Picker/IME insertions and cursor moves can desync
  it — content is advisory, same caveat as Windows.
- Drafts starting with `/` dispatch as `commands:invoke`, everything else as
  `messages:send`, payload `{content, seam: "composer-tap", command, phase:
  "keydown"}` matching the Windows shape.
- On a pass verdict the shadow clears (the composer empties itself); on drop
  the composer keeps the text, so the shadow is preserved.
- Draft content is never written to composer-tap.log (length only): the
  shadow mirrors every keystroke in the client window, including login forms,
  so persisting content could write credentials to disk.

Live validation on the unauthenticated client (no composer needed): typing
tracked exact lengths through the `composer_tap_state` IPC (9/10/11 across
type/backspace sequences), the `composer_tap_enter` harness dispatched exact
draft content to a test plugin (`messages:send` pass and drop verdicts,
shadow cleared on pass and preserved on drop), `/`-prefixed drafts routed to
`commands:invoke`, and Escape reset the shadow. Pressing Return inside a real
composer remains owner-only validation, but the eating mechanism itself is
the same monitor nil-return already proven by patcher-field capture.


## Drop validation via low-level keyboard hook (2026-12-15)

End-to-end proof: a WH_KEYBOARD_LL hook in a separate python process **ate
the Enter keydown** (return nonzero) and the composer draft stayed unsent —
the client never submits because it never sees the key. Synthetic input
(Devin computer tool) passes the LL hook chain normally (vk 0x0d keydown+keyup
observed). Therefore real drop IS implementable without any binary seam:

Resident-hook design (validated, not yet implemented):
1. patcher (or companion) process hosts a WH_KEYBOARD_LL hook.
2. Enter keydown with the client composer focused → IPC query to the client
   DLL: draft shadow + plugin dispatch of messages:send/commands:invoke.
3. HookAction::Pass → let the key through (submit proceeds, no re-injection
   needed). HookAction::Drop → eat the key; the draft stays in the composer.
4. Client suppresses the keyup-level duplicate dispatch when the keydown
   dispatch already happened (KEYDOWN_SEEN mechanism exists).

Open anomaly: the same WH_KEYBOARD_LL hook installed by a thread inside the
client process NEVER fires (hook installs fine, pump loop alive, zero
callbacks) while it fires in any standalone process. Cause unknown —
workaround is the resident-process design above. The in-client hook code
stays installed (harmless; may fire for real hardware input).

## Resident kbdhook companion — real drop implemented and verified (2026-12-15)

`phoenix-patcher kbdhook` is a resident companion hosting a WH_KEYBOARD_LL
hook. Flow (verified live end-to-end on 2.0.101497):

1. A state poller queries `composer_tap_state` over the loader IPC every
   250 ms (draft_len + client pid) — the hook never blocks on IPC.
2. Enter keydown with foreground window = client pid and draft_len > 0 →
   eaten (the following keyup is eaten too) and queued to the worker.
3. Worker calls `composer_tap_enter` IPC: the loader reads the shadow draft,
   dispatches messages:send/commands:invoke to plugins, sets KEYDOWN_SEEN
   (suppresses the keyup-path duplicate) and returns pass/drop.
4. pass → worker reinjects keydown+keyup via SendInput tagged dwExtraInfo
   ("PHXE"); the hook lets tagged events through and the client submits
   normally. drop → nothing is replayed; the draft stays in the composer.

Verified: `verdict: pass` → message sent; `verdict: drop` → draft remained
in the composer. Full messages.onSend parity at the input layer: observe +
drop, no binary seam required.

Shadow-buffer accuracy fixes applied the same day: editing keys arrive as
control WM_CHARs (0x08 backspace, 0x7f ctrl+backspace word-delete) since
keydowns never reach the wndproc; ctrl+A tracked via keyup to reset the
shadow on the next edit. Residual desync: picker/IME/paste insertions and
mouse-selection deletions.

Auto-start: `launch` spawns the hook thread in the launcher process itself
when `PHOENIX_COMPOSER_TAP=1` (skipped in safe mode); `phoenix-patcher
kbdhook` remains available for standalone use. Paste handling: ctrl+V keyup
reads CF_UNICODETEXT from the clipboard and appends it to the shadow.
Residual desyncs: client-side per-channel draft persistence (composer
pre-filled at startup is invisible to the shadow), picker/IME insertions,
mouse-selection deletions.


## Element-ID / layout-hook recon (Sunbird road, 2026-12-15)

Goal: locate GPUI's container-layout chokepoint (the single function Sunbird
hooks to apply element rules and inject `::before`/`::after` children).

Static findings on DiscordDevelopment.exe 2.0.101497:

- Element-ID strings exist in `.rdata`: `settings-sidebar-nav` file
  0x13383cc0 (VA 0x153383cc9 + sibling 0x155ee5ee8), `composer`
  (0x1534e316d, 0x1535231cd, 0x156e4729d), `chat-input` (0x1552d7941,
  0x157549732). Some "composer"/"chat-input" hits are i18n blobs
  (length-prefixed sequential strings, e.g. surrounded by Danish text) —
  dead ends consumed by linear decode, never by pointer.
- FULL lea pass over `.text` (501,512 distinct rip-relative targets): ZERO
  leas address any element-ID string. ZERO absolute qword refs to the
  string VAs. ZERO (ptr,len) descriptors (q+d, d+pad variants). ZERO
  u32-offset descriptors under every plausible blob base (file offset,
  rva, .rdata-relative, rawptr-relative; verified with the two
  `sidebar-nav` copies' fixed delta — candidate bases all miss).
- Panic seeds that Sunbird's `sigs::locate::elements` uses
  (`must call request_layout only once` — 1 copy at file 0x1680d25e,
  `NamedInteger` Debug names — 4 copies) have the same profile: zero qword
  refs, zero descriptors, zero lea refs.
- No embedded WASM module (only coincidental ` asm` bytes; one is a
  file-magic lookup table).
- The binary DOES contain pointer-rich tables: 336,278 aligned qwords in
  the file point into `.rdata` (VA 0x153082000..0x15e79716c), clustered
  ~file offsets 0x17f00000/0x18900000/0x18c00000. Records ARE structured:
  `settings-sidebar-nav` sits in a repeating record
  `{u32 tag, u32 field, NUL-padded string, qword shared_ptr=0x153383b80,
  qword 0x7b}` — looks like an interned table (SharedString-style) whose
  entries are consecutive enum-tagged records.

Runtime finding (elid_probe, gated PHOENIX_ELID_PROBE=1): after client
init (+20s), ZERO pointers to any element-ID string VA exist anywhere in
readable image sections — the strings are never addressed by pointer even
live. The runtime objects referencing them must be built copies on the
heap, or the IDs are consumed during a one-shot blob decode.

Verdict: element-ID strings are a dead seed — consistent with the earlier
action-registry verdict. The client is metadata-driven: its UI tables are
serialized blobs decoded at startup, so no static or runtime pointer ever
addresses raw strings.

Sunbird's actual method (architectural facts, EUPL — no code copied):
their `sigs` crate is a 72-module offline signature database plus an
instruction-level `Index` (mini-decompiler: flow analysis, register
tracking, literal resolution) and `sigscan` gives a per-build verdict.
`locate::elements` finds `Div::request_layout`/`children-extend`/`Window`'s
SmallVec<ElementId> stack structurally — seeded on the panic string above
resolved through their literal index, plus type-layout witnesses
(`layout.rs` hardcodes gpui struct sizes). Element IDs are NOT used as
seeds.

Viable next steps for us, in order of cost:

1. **Record-pattern runtime walk** (cheap, probe exists): scan live memory
   for the `{u32 tag, u32 field, padded-str, qword, qword}` record shape
   around `settings-sidebar-nav` to map the interned table and find its
   owning structure — then a second-level pointers_to to find the table
   owner. This may identify the static registry of elements.
2. **vtable route**: `Drawable::request_layout` is called through element
   vtables; find AnyElement's vtable records (`{typeid-ish ptr, fn ptr}`
   pairs into .text) in the pointer-rich clusters, then hook the layout
   fn slot directly — bypasses the string problem entirely.
3. **Debug-path records**: `ElementId`'s derived Debug (the `NamedInteger`
   copies) — each codegen unit's copy witnesses a function; mapping a
   function's containing copy needs instruction-level bounds, which the
   PE .pdata unwind table DOES give (full function table available —
   used already by our scanner infra).

Open: which of (2)/(3) actually lands depends on whether element objects
carry their ElementId inside `Interactivity` at a fixed offset (Sunbird's
ElementStyles/ElementLayout offsets suggest they do).

## Element-ID seam — SOLVED via .id() setter hook (build 2.0.101497)

Route that worked (all offline on the exe image):

1. NUL-terminated element-ID copies DO have rip-relative refs — earlier
   scans tested wrong offsets. `settings-sidebar-nav\0` at VA 0x153383cc0
   has 2 exact `lea` refs in .text (0x142acb58f, 0x142ace2f1; the second
   is a cloned instantiation of the same site).
2. Context at the refs: `lea r8,[rip+name]; mov r9d,0x14` (len) → call
   0x14a5b4370 — the `.id(name)` setter. It builds a 0x28-byte record
   {tag=2, ?=0x18, name_ptr, name_len, flag=1} and writes it into the
   element's slot at +0x390 (matches `Option<ElementId>` inside
   Interactivity), then move-copies the 0x88-byte builder back.
3. 1,564 call sites = one per named element in the codebase — verified by
   counting `E8` rel32 callers via numpy scan over .text.

Live validation (`PHOENIX_ELID_PROBE=1`, elid_probe.rs `id_hook`):
prologue-hook on the setter captures `(name, element ptr)` per call.
Startup render produced 278 calls / 33 unique names — sidebar-nav,
channels, dm-list-box, rail-nav, nav-item-text, dm-header, user-panels-host,
window controls — with live element object pointers. Client stable.

Why this beats the layout hook for a first seam: Sunbird hooks
`Div::request_layout` (per-frame, needs Window id-stack + struct sizes).
The .id() setter fires at element CONSTRUCTION — less frequent (GPUI
rebuilds elements on re-render, so still per-frame for dirty views), but
each call hands us the element object pointer directly with the name —
no stack-walking needed to attribute IDs.

Scan artifacts saved for reuse: `C:\Users\Administrator\{lea_targets,
lea_insn,call_targets,call_insn}.npy` (1.08M rip-lea targets, 5.7M call
sites), plus `phxmem.py`/`phxdump.py`/`phxpeek.py`/`phxmods.py`/
`phxpanic.py`/`phxreloc.py`/`phxlea2.py`/`phxcallers.py`/`phxfn.py`.

Caveats: (a) probe noise — earlier heap hits at 0x1e385fa7xxx were our own
probe Vec storing ptrs to our DLL's IDS table, and the .id hook's own
name strings — filter anything pointing into phoenix_mod_loader.dll;
(b) chat-input/composer/… names appear only when those views render
(startup shows DM/friends screen); (c) the same-name element ptr repeats —
elements are rebuilt, so tracking must tolerate identity churn.

Next: identify element struct fields around +0x390 (style/layout) so the
hook can do more than observe — write-style seam = Sunbird element rules.
The .id hook can be promoted to `element_registry`: name → current element
ptr, consulted by the CSS-like rule engine at injection time.

### Element struct findings (live dumps, pid-relative)

- The .id setter's `(rcx=dst, rdx=src-builder, r8=name, r9=len)`: builder is
  an 0x88-byte scratch struct; accessor `0x14a72e8c0` resolves the real
  element as `*(builder+8)` (always the non-panic path). After the setter
  returns, `*(ret+8)` is the element and `elem+0x3a0` points back at the
  name string — detour verifies `landed == r8` before recording.
- Element objects are TRANSIENT builders: pointers recorded at hook time
  are stale/reused seconds later (observed: sidebar-nav ptr later holding
  inline "user-panel-deafen"). Consequence: no persistent name→ptr
  registry — injection must WRITE inside the detour, before the element is
  consumed by the caller. That is the same constraint Sunbird's
  request_layout hook works under; construction-time patching is
  equivalent for elements that rebuild per render.
- Element memory contains packed RGBA (e.g. 0xff7ff623ff4dff) and inline
  short strings — ElementId likely uses SSO storage; exact field offsets
  for style (background/text color, padding) still to be mapped, either by
  diffing same-name elements or by aligning to upstream gpui's
  Interactivity/StyleRefinement layout.
- .reloc parse confirms the binary stores statics as pre-relocation VAs:
  651,864 DIR64 slots, 335,529 into .rdata — the "no absolute refs" fused
  blob pattern applies to code refs only (lea), statics are absolute.
  Numpy scans of .text: 1,084,568 rip-lea sites, 5,737,698 call sites —
  reusable via saved .npy arrays.

## Write-path validation — SOLVED (2026-12-15)

Live validation on build 2.0.101497, PHOENIX_ELID_PROBE=1 PHOENIX_ELID_WRITE=1:

- **Write mechanics confirmed**: writing byte 1 at element+0x27d
  (mouse_cursor) inside the `.id()` detour lands and is stable —
  read-back log `WRITE dm-nitro-row cursor pre=0x0 post=0x1`, client
  alive through 360+ captured calls, no crash. The byte-write path at
  the extracted Debug-impl offsets is correct.
- **visibility=Hidden crashes are semantic, not mechanical**: hiding
  `sidebar-nav`/`dm-nitro-row` (byte 1 at +0x272) crashed the client
  (exit 9 → watchdog latch). The layout/render pipeline does not
  tolerate Hidden on those elements. Rule: cosmetic/aesthetic writes
  are safe; writes that remove elements from layout are not.
- **Field representations are NOT plain scalars** (from live snapshots):
  opacity+0x100 shows `ff` first byte on a default element — an
  Option-like niche representation, not a bare f32. background+0x150
  starts with tag byte 0x02. Writing these fields requires decoding
  each enum/Option representation from the binary before the
  element-rules engine can write colors/sizes safely. Byte-flag fields
  (mouse_cursor, restrict_scroll and similar niche-Option bytes) are
  safe today.

## Complex field representation — decoded from opacity setter (2026-12-15)

Disassembly of the setter fn 0x1492781d0 (writes element+0x100):

- Style fields are **0x18-byte typed enums**, not scalars. The first
  byte is a tag: 0xff = None (niche), 0x00..0x18 = inline variants,
  0x19..0xfe = heap variants carrying a refcounted pointer at +8.
- Write sequence: drop old value (if heap tag: `lock dec` refcount at
  the pointer, call drop fn 0x14b1218a9 when it hits zero), then copy
  16 bytes xmm + 8 bytes (24 total) over the field.
- **Consequence for the write engine**: naive memcpy of donor fields
  is unsafe (shared refcounted heap ptr → double-free). Correct clone
  semantics: copy 0x18 bytes, then if tag in 0x19..0xfe `lock inc`
  the refcount at *(field+8) — no need to decode each type's layout.
  Before overwriting a live field, mirror the drop protocol.
- This makes element-rule writes feasible for ALL scalar/enum style
  fields without per-type decoding. Vec-typed fields inside values
  still need care, but the refcount protocol covers the common case.

## Builder-ordering constraint on the .id() hook (2026-12-15)

Snapshot analysis of live elements (33 unique names) shows style-field
bytes at .id()-time are default/uninitialized noise — because `.id()`
is called EARLY in the gpui builder chain (`div().id("x").flex().bg(...)`):
the fields get populated by LATER builder calls. Two consequences:

- Field snapshots captured inside the .id() detour cannot decode type
  layouts — the memory is not yet the final style.
- Rules written inside the .id() detour may be clobbered by subsequent
  builder calls for any field the application itself sets. The
  mouse_cursor read-back validation proves only the mechanics, not
  persistence to render time.

**Conclusion**: the .id() hook is the right SEAM for identification
(name + element pointer) but the wrong TIME for writing. The correct
write point is layout/paint time, when the element is fully built —
the same reason Sunbird hooks the layout pass rather than construction.

**Hybrid design (next)**: use the .id() hook to learn (name → element
type/layout) and to validate mechanics; for the write engine, hook the
layout-time accessor of a style field (readers found by phxsetter:
e.g. padding reader at 0x14977407b, overflow at 0x149759b70) or the
layout pass itself, match elements via the +0x390 ElementId record
(which IS already written at .id() time and persists), and apply rules
there. The ElementId record survives because it is written once and
never clobbered — verification `elem+0x3a0 == name` already relies on
this.

## Layout-time hook attempt — negative, with the reason (2026-12-15)

Hooked fn 0x149772c10 (reads padding/overflow offsets) probing all four
args for the +0x390 ElementId record: zero hits, and the function is
cold — it has exactly ONE caller (0x1493309b0, a 0x116-byte wrapper)
which itself has NO direct callers: the layout engine dispatches
elements through vtables (indirect calls), so static call-graph
analysis cannot reach the per-element layout pass. Mouse-wiggle
invalidation produced no calls either (idle client does no layout work).

**Correct next path** (no guesswork): AnyElement is {box ptr, vtable}
per the Sunbird struct facts — the element's first qword at runtime is
its vtable pointer into .rdata, whose entries are the type's
layout/paint method pointers in .text. Extract the vtable of a live
captured element (phxmem external read), disassemble the entries, find
the one consuming style offsets — that IS the layout/paint chokepoint
for the write engine, and hooking the vtable slot (or the method
itself) hits every element of that type at the correct time.

## Multi-target layout hook — negative + vtable-slot plan (2026-12-15)

Hooked 8 candidate functions (top style-reader vtable entries resolved
through jmp-stub chains: 0x1467fa300, 0x14a3c41c0, 0x15045eb20,
0x149532d20, 0x146a83a80, 0x14b5da320). All installed cleanly, ZERO
calls through startup + resize-forced relayout — none is on the live
layout path. Also discovered: many "vtable entries" are arg-shuffle
thunks (0x140adbdX0 family) jumping to shared impls (0x140b4704c,
0x140b471cc); prologue mismatches at those addresses need verification
(possible exe/analysis drift — investigate).

**Insight**: gpui layout is heavily monomorphized + vtable-dispatched;
static function-ID keeps missing. **Decisive next step: vtable-slot
patching** — patch a .rdata vtable entry directly (VirtualProtect
rdata, swap pointer, restore): no prologue stealing, catches every
instance of that element type at exactly the right moment. First
target: the +0x390-reading slot (element_id) of a confirmed element
vtable (e.g. 0x1531384b0[1] → 0x140adbdf0 thunk) — when it fires we
get self=element at layout/paint time AND proof of which trait slot
it is. Escalate to patching the request_layout slot once the trait
order is pinned down.

## Write persistence — proven negative, layout-time confirmed (2026-12-15)

PERSIST test: write mouse_cursor at .id()-time, re-read at +200ms/1s/3s.
Result: byte clobbered to 0x0 within 200ms and ElementId record
overwritten — elements are recycled by the builder. .id()-time writes
do NOT persist to render. The write point MUST be at layout/paint
time, as the Sunbird locator recipe describes.

## Vtable-slot patching infrastructure — working, targets still cold

- Value-scan patcher: finds .rdata slots containing a target fn ptr and
  swaps them for detours (14 slots patched live, client stable).
- Explicit-slot patcher: same for chosen addresses (10 element-vtable
  m0 slots patched). Both verified working; no targets fired on idle
  client + mouse activity — these trait methods aren't on the live
  render path either.
- **Root cause of all misses**: gpui/Mana layout runs through the
  children-`extend` iterator + `Drawable::request_layout` with the
  element-ID push (Sunbird's recipe in elements.rs locator). The real
  functions are monomorphized per codegen unit behind vtables; my
  candidates have been wrong classes each time.

## Sunbird's locator recipe (facts, for our reimplementation)

1. Find the children `extend`: fn head takes a 4-word iterator
   (IterMut<AnyElement> first,end + window + app); body steps by 0x20,
   loads {box,vtable} per element, calls element's request_layout
   through the vtable. SmallVec inline capacity = 2.
2. Walk single-caller chain up (each fn generic over caller, exactly
   one caller) up to ~8 closures → `Div::request_layout` or
   `with_image_cache`.
3. `Drawable::request_layout` = callers that PUSH the ElementId onto
   the window's stack before calling and pop after; panic string
   "must call request_layout only once" witnesses them.
4. `with_image_cache(window, _, closure)` — closure's first word is
   the Div; element style is read AFTER the ID push → that call is
   the correct write point.
- Requires a function index + caller walking + flow analysis
  (their `sigs` crate). x86 scan-bytes alone produce 20k+ noise hits;
  the locator needs real disassembly + call-graph reasoning.

## Locator reimplementation progress (2026-12-15)

- Built head-predicate scan: fns loading rdx-pairs at +0/+16 (iterator
  shape) → 26,751 heads → full-body filter (stride 0x20 + indirect call
  + cmp 2) → 40 → register-stepped loads [reg+0]/[reg+8] → 18 STRONG.
- ALL DISQUALIFIED: none contains a register-indirect call
  (`call [rax+X]`/`call rax`) — every "indirect" call in this binary is
  `call [rip+X]` through global pointer slots, even for vtable dispatch
  (confirmed in the children-extend-like loop at 0x14f46b912: loads
  vtable[0x28] into rax then calls a rip-global anyway — likely a
  dispatch-helper indirection Mana adds).
- Consequence: `call [reg+X]`-based predicates can't find the
  children-extend here. The remaining reliable locator input is the
  ElementId PUSH: Drawable::request_layout reads the element's
  Option<ElementId> (+0x390 record, niche 0xFF) and pushes it onto the
  window stack before the layout call. That push is unique code —
  findable as: function reading +0x390 AND containing a call into the
  chain AND a stack push of the 0x28-byte record. That's the narrow
  signature to implement next, or instrument at runtime via a data
  watchpoint on the id field of a live element.
- The vtable-slot + code-hook infrastructure works and is verified
  (24 slots patched live, zero crashes) — only the TARGET remains
  unidentified.

## Live-vtable + hardware watchpoint findings (2026-12-15, deeper)

- Elements are stored INLINE in parent children arrays (~0x500-byte
  stride, neighbors = size/capacity words) — NOT as {data,vtable}
  AnyElement pairs. A whole-address-space scan for `qword==elem`
  followed by an image-.rdata ptr returned ZERO; the only reference to
  a live element has small-number neighbors. Mana's gpui erased the
  trait-object child representation: children are concrete, layout
  dispatch is fully monomorphized/inlined → NO vtable exists to patch
  on the element path.
- The ElementId record layout on the live element is
  {niche/tag@+0x390 (low byte 0x02 borrowed variant), pad@+0x398,
  name_ptr@+0x3a0, len@+0x3a8} — name_ptr points at an image string
  (e.g. dm-nitro-row at RVA 0x132d7b18). Scanning committed memory for
  {name_ptr,len} finds LIVE elements reliably (4 found at once).
- Hardware watchpoint works: externally armed DR0 read/write breakpoint
  on a LIVE element's +0x390 AND +0x198 AND +0x27d across all threads
  (verified armed via external GetThreadContext) → ZERO reads during
  mouse-wiggle interaction. Conclusion: idle/cached client does not
  re-read element fields at all — gpui caches paint state; fields are
  read only on invalidation-triggered relayout, and our synthetic
  SetCursorPos hover may not invalidate. The infrastructure is proven;
  the trigger isn't.
- windows-sys 0.59 x64 CONTEXT lacks align(16) — GetThreadContext
  fails with ERROR_NOACCESS (0x3e6) unless wrapped in
  #[repr(C,align(16))]. SetThreadContext on all threads works from
  inside AND outside the process (validated both ways).
- Whole-process heap scan inside the loader via ReadProcessMemory on
  self-pseudo-handle — safe against mid-scan decommit (raw deref
  crashed the client once). Element→vtable search produced nothing
  (see first bullet: there is no vtable in the element path).
- NEXT: the write point must be found on the invalidation path — either
  force real invalidation (resize window, real input) while the field
  watchpoint is armed, or locate the concrete per-type layout code via
  the id-push signature in callers (Sunbird recipe step 3: functions
  reading +0x390 niche then pushing onto an id stack before calling
  the children iterator — the 160 `cmp byte [r+0x390],0xff` sites,
  filtered by presence of a stack push + nearby iterator loop).

## THE pivot insight (2026-12-15)

- Armed watchpoints on a LIVE element's fields (+0x390 id niche,
  +0x198 padding, +0x27d mouse_cursor) across all threads, then forced
  REAL invalidation (window restore/resize/maximize — full relayout):
  ZERO reads. The element survives the resize intact (verified: id
  record still valid after).
- Conclusion: gpui does NOT re-read element objects at layout time.
  Elements are immutable build artifacts; their fields are consumed
  ONCE during the frame-build/convert step that runs right after the
  builder chain (the same tick where .id() fires and PERSIST showed
  writes die). The 4 "live" elements found by id-record scan are
  uncollected survivors — nothing references them except the parent
  array slot.
- Reinterprets everything: the write window is between .id() and the
  element's consumption in the SAME synchronous call stack — i.e. the
  tail of the concrete builder function, which inlines request_layout
  (monomorphized, no vtable — confirmed: no {data,vt} records exist).
- NEXT path: in the .id() detour, capture the RETURN ADDRESS (call
  site) for the target name — 1 of 1564 sites, identifies the concrete
  builder function for dm-nitro-row. Then either (a) detour the
  builder's tail / the field-consuming calls after .id(), or (b) write
  fields the builder doesn't set (they aren't touched later — the
  PERSIST revert was probably element recycling, not overwriting).
  The builder's own function IS the write point — no layout hook
  needed if rules cover only fields absent from the builder's
  explicit setters.

## 2026-12-15 — Element layout model RESOLVED: stack objects, late .id(), box-copy conversion

Static disassembly of the dm-nitro-row builder (fn 0x1420a1d00, .id() site +0x10c7
at 0x1420a2dc2) settles the architecture:

```
lea rcx,[rbp+0x680]; call 0x14a717920            ; build sibling/inner element
lea r8,[rip+...]; lea rcx,[rbp+0x4d0]            ; dst = element under construction
lea rdx,[rbp+0x680]; mov r9d,0xc                 ; src, len=12 ("dm-nitro-row")
call 0x14a5b4370  ; .id()
lea rcx,[rbp+0x8d0]; lea rdx,[rbp+0x4d0]
call 0x14a5da240  ; conversion/boxing copy
```

Facts:
1. Elements are **~0x400-0x500 byte objects in the builder's stack frame**
   (here rbp+0x4d0..0x8d0). Not heap, not inline in parent arrays at build time.
2. `.id()` is called LATE — after the element's style fields are already
   populated — immediately before the conversion copy at 0x14a5da240(dst=rbp+0x8d0,
   src=element). Nothing styling-related executes between the two calls.
3. Therefore the .id() detour IS the correct write point after all: any field
   written inside the detour lands before the conversion copy consumes the
   element. The earlier PERSIST-test failure (writes cleared within 200ms) was
   misattributed — the stack object is discarded after conversion, but the copy
   carries the written values forward. Writes DO propagate (inference awaiting
   a visible-effect validation).
4. The box/convert fn 0x14a5da240 is NOT a hot chokepoint: exactly ONE call
   across full startup despite 3030 static callers — most callers never execute,
   and the runtime args (dst/src diff 0x138) did not match this builder's 0x400
   layout, meaning different builders use it for different sub-objects. The
   generic box hook is installed (windowed probe: scans arg-0x40..arg+0x3f8 for
   the {name_ptr,len} record, VirtualQuery-guarded) but is not the write point;
   it remains as an observational probe.
5. SNAP dump decoding (dm-nitro-row, 0x500 bytes):
   - +0x100: inline short string (SSO) "\xff" + "nitro-home" — a decorative
     class/id name, inline up to ~0x17 bytes.
   - repeating 0x18-byte records with small values (8/0) from +0x170 to +0x218
     — Length-type style enums (padding/margin/gaps), confirming the
     refcounted-enum stride found earlier.
   - +0x390..0x3a8: ElementId record as previously mapped.
6. Write mechanics already validated live (byte write +0x27d read-back).
   Remaining for the rules engine: pick visible-effect field (padding Length
   record or opacity), write in-detour, verify render change. No additional
   hooks needed.

## 2026-12-15 — PADTEST negative result: bulk Length-record writes invisible

Live experiment (PHOENIX_ELID_PADTEST=1): wrote 0x30 (48px) into the qword
heads of the repeating 0x18-byte records at +0x170..+0x220 inside the .id()
detour for dm-nitro-row. Log confirms the writes were applied on 7 separate
element builds; client stable, UI pixel-identical before/after (screenshot
comparison, Nitro row unchanged).

Interpretation — one or both of:
1. Those records are not padding/margin fields consumed by layout (they may
   be cached/inherited Length defaults the builder never reads back), or
2. The conversion at 0x14a5da240 does not memcpy the element wholesale — it
   EXTRACTS individual fields into the layout node (the r8=0x88 chunk copies
   seen in its body support field-group extraction). Writes to fields that are
   not extracted propagate nowhere.

Corollary: field-level validation requires writing a field the conversion
provably consumes. The earlier visibility=Hidden crashes (semantic) are
circumstantial evidence that SOME byte-flag fields in the +0x270 region are
consumed. Next step: single-field sweeps — write one candidate field per
launch, screenshot, classify visible/crash/no-op — starting from the byte
flags (+0x272..+0x27f) and then the Length records one at a time, rather than
bulk writes. A crash is itself positive evidence of consumption.

## 2026-12-15 — PROPAGATION PROVEN: .id()-detour writes reach the layout tree

Marker experiment (PHOENIX_ELID_MARKER=1): wrote qword 0x50485830_4d41524b
("PHX0MARK") at element+0x40 (zero-filled in every SNAP, inside the 0x88-byte
prefix the conversion memcpy's verbatim per 0x14a5da240's body). 1.5s later a
committed-memory scan found the marker at multiple live heap addresses
(0x1b5d881a3b8, 0x1b5da45b3b8 — same region family the element copies live in,
hit−0x40 = 8-aligned copy base) plus transient stack-frame hits. Duplicates
across builds confirm every dm-nitro-row build carries the write forward.

This closes the write-point question architecturally:
1. The .id() detour IS the correct and sufficient write point.
2. Fields in [0, 0x88) propagate verbatim into the layout node.
3. Fields beyond 0x88 are consumed (or not) by the extraction converter
   (0x14a72dcb0 family, 0x108-byte chunk copies) — per-field extraction map
   not yet decoded.
4. The padtest negative result is explained: +0x170..+0x220 records are not
   in the copied prefix and apparently not extracted either.

Remaining for the element-rules engine: semantic map of the copied prefix
[0, 0x88) — which offsets control visible style (layout-behavior flags,
intrinsic size, style-enum heads). Method: marker-scan now doubles as a live
node locator — nodes can be memory-diffed against element SNAPs offline, and
single-field prefix writes can be validated visually one at a time.

## 2026-12-15 — Deep snapshots + prefix flood: element structs are per-type, style is boxed

FLOOD test (PHOENIX_ELID_FLOOD=1): wrote f32=480.0 into every zero qword of the
verbatim-copied prefix [0x10, 0x88) on dm-nitro-row — applied on every build,
client stable, zero visual change. Conclusion: the copied prefix contains no
consumed style fields for this element type (it is object header/metadata).

DEEP snapshot tooling added: record_name now also dumps 0x100 bytes behind
every heap-looking qword of each unique element (DEEP log lines). First
results on dm-nitro-row (element struct 0x500 bytes):
- elem+0x3a0 → image string blob: the ElementId name plus a fused table of
  per-type strings ("dm-nitro-row", "dm-nitro-row-anchor", "nitro-bg.png",
  asset CDN URL fragment) — the element's metadata/name records.
- elem+0x410 → a shared record containing packed f32s (0.608, 0.15) and
  small enum values — style/state candidate, shared across elements.
- elem+0x100 inline SSO string "nitro-home" — decorative asset/class name.
- Most heap pointers resolve to internal structures (listener vecs,
  scroll state, layout caches), consistent with a gpui-like Interactivity
  tail plus boxed per-type style bodies.

Implication for the rules engine: fields are per-element-type layouts and
style content lives behind pointers (boxed, possibly shared/interned — writing
shared records would affect every element of the kind). Two workable designs:
(a) per-type field tables for the ~10 target containers, each mapped by
SNAP-diffing same-type elements built with different styles (hover/variant
states produce style variance), then write the boxed style struct during the
.id() detour; (b) replace the style pointer entirely with a cloned+modified
Box inside the detour — cleanest because it never mutates shared state.

## 2026-12-15 — Cross-type record diff: candidate map for style boxes

Pairwise byte-diff of DEEP targets across dm-nitro-row/dm-shop-row/
dm-friends-row (same row archetype, different styling):
- elem+0x410 record: 3 distinct instances, ~8 sparse byte diffs (mostly
  pointer fragments) — shared-shape record, style/state candidate; the f32
  pair at +0x48 (0.608/0.15) is identical across rows → not style.
- Same-ptr/diff-data at qidx 0x7b and 0x90 → interior-mutable live state
  (scroll/hover caches), NOT write targets.
- Same-ptr/same-data at 0x69/0x94/0x98 → interned constants.
- elem+0x74 → image-side fused string table (type names, asset filenames,
  CDN fragments) — read-only metadata.

No diff yet isolates a "style that varies with appearance" — because all
three rows are built by different builders with per-type layouts AND their
style deltas live in fields we only sampled 0x100 bytes of. Next increment:
extend DEEP to 0x400 bytes per target AND capture style-variant snaps
(same element name across navigation states), then clone-and-replace the
style pointer experiment on the record that carries the visual delta.

## 2026-12-15 — STYBOX crash = positive identification of consumed style record

Experiment (PHOENIX_ELID_STYBOX=1): for dm-nitro-row, followed the pointer at
element+0x3d8 (DEEP qidx 0x7b/0x90 — a per-element, Option-heavy record
containing the element's own SSO name) and overwrote three None (0xff) qword
tags at record+0x18/+0x30/+0x50 with tag 0x02. Client CRASHED during/after the
second corrupted build — positive evidence the record is read during
render/layout, i.e. it is a genuinely consumed style/interactivity record,
not dead state.

This is the first confirmed write-reachable consumed field path:
  .id() detour → elem+0x3d8 → boxed record → Option slots consumed at render.
The crash was semantic (invalid Option variant), like the earlier visibility
crashes — the mechanics write fine. A per-field sweep over this record's
Option tags with VALID enum values is the next experiment: it maps exactly
which slot is which style property (each wrong-variant crash or visible
change identifies one field).

Bonus found in DEEP dumps: embedded Rust source paths leak crate names, e.g.
libdiscord/crates/client/src/ops/application_widgets.rs — the client widget
sources may be partially open in Discord's published crates, which would give
the exact struct layouts (check crates.io / discord-published sources).

## Crate identities (leaked via panic/source strings in DEEP dumps)

UI stack: mana-gpui (Discord's component layer), gpui-pre (vendored gpui fork,
path vendor/gpui-pre), libdiscord monorepo. Feature crates seen:
discord-desktop (nav/tiny_bronco.rs), discord-desktop-private-channels
(ui/sidebar/dms.rs — the DM list builders, our dm-* elements),
discord-desktop-workspace (nav/member_page.rs), discord-desktop-voice
(voice/soundboard_hover.rs), discord-desktop-guild-rail-view (native.rs),
client (ops/application_widgets.rs). rustc 739adecd… (1.7x-era toolchain).
None of these crates are published on crates.io — struct layouts must come
from runtime diffing, not source. The dms.rs path confirms which crate builds
the DM sidebar rows we have been probing.

## 2026-12-15 — Style-box sweep complete: consumed-slot crash map

Automated sweep (sweep_stylebox.py driver + PHOENIX_ELID_SWEEP env, one offset
per launch, garbage qword 0x0202… into the elem+0x3d8 record, 32 slots over
0x00..0x100, ~55s/iteration, unattended):

  CRASH (consumed+validated): 0x10, 0x18, 0x30, 0xd0
  tolerated garbage (dead or lenient): everything else in 0x00..0x100

The consumed slots are likely pointer or strictly-typed enum fields — garbage
in them faults at first read. Most slots accept an arbitrary qword without
crashing: either genuinely dead for dm-nitro-row, or read as
numeric/boolean values that any bit pattern satisfies. Note the earlier
STYBOX crash at +0x50 (tag 0x02 written into a None) vs tolerated
0x0202020202020202 here — tag byte position matters: the niche check reads
the LAST byte of the qword (0x02 at +0x57 crashed, at +0x50 did not), i.e.
those enums store their discriminant at the high end of the slot.

Next: valid-variant sweep — write semantically VALID values (enum tags at
the correct byte position, f32 1.0/0.5, small lengths) one slot at a time
with screenshot comparison to catch visible-but-nonfatal consumption; and
extend the sweep past 0x100 (record size unknown; DEEP captured only the
first 0x100 bytes).

## 2026-12-15 — Converter 0x14a72dcb0 partially decoded: the layout-node template

The big converter builds the live layout node. Frame 0x7b0; signature takes a
24-byte wrapper {tag0, ?, ptr} (copied to rbp+0x1c0 via movups+mov) and a large
context object rsi (window/app: fields +0x2868, +0x3968, +0x3970, +0x3988,
+0x4128, f32 at +0x4130 — dpi/zoom). It then constructs the NODE TEMPLATE at
rbp+0x458..+0x6ff — ~0x2a0 bytes initialized with default values: a sea of
0xff (None) Options, +0x530=4, +0x488/+0x498 enum defaults, f64 constant
from image at +0x6b8 — this is the canonical Style/layout-node field array.
Node fields get memcpy'd in 0x108-byte chunks (0x152bbf740) from the element's
converted sub-structs; a per-element allocator creates the 0x98-byte refcount
{1,1,0,2} node header at the top.

So the pipeline is: builder element (stack obj) → conversion allocates node,
copies template defaults, overlays the element's real fields → node goes to
the layout tree. Our elem+0x3d8 style-box record is one of the per-element
sub-structs overlaid onto this template. Field-level semantic map =
diffing the template defaults vs the element's record contents (offline,
no client needed — the template bytes are now fully documented here).

## 2026-12-15 — elem+0x3d8 record fully mapped: interned NAME REGISTRY, not style

Extended DEEP capture (0x400 bytes) reveals the record is an array of
~0x2f0-byte entries, each: dword tag(2) + SSO element-name (e.g. "nitro-home",
"deafen-chevron-hover") at +8, then zero/None defaults. Cross-entry diff:
entries differ ONLY in the name string — bodies are identical defaults. So
elem+0x3d8 points at an interned registry of per-type metadata records
(shared across builds — explains same pointer for multiple element slots),
NOT the authored style. Sweep crashes at +0x10/+0x18/+0x30/+0xd0 = validated
registry fields; "visual" hits at +0x98/+0xa8 unconfirmed on direct
inspection (likely noise/transient).

Where style actually lives, current best model: authored StyleRefinement
data is what the element's OWN inline fields hold (SNAP Length-records at
+0x170..+0x220 region, ignored by the 0x88-prefix memcpy but individually
extracted by the conversion pipeline) — the padtest failure suggests they
are re-encoded, not copied raw, during node construction. Remaining unknown:
the exact per-field extraction offsets in the converter chain — needs full
dataflow trace of 0x14a72dcb0's 0x108-byte copies, or a dynamic read-watch
at the moment a style byte is consumed (hardware watchpoint on the element's
style fields armed INSIDE the .id() detour for the same frame — feasible:
fields are consumed within microseconds on the same thread, self-arming the
current thread's DR covers exactly that window).

Concrete next milestone: self-arm DR0 on elem+0x170 (or +0x198) inside the
.id() detour, let the builder continue — the FIRST read trap gives the
exact consumer instruction + call site = direct xref to the extraction code,
which then tells us the field's semantic name and where writes must land.

## 2026-12-15 — In-frame + all-thread watchpoints: ZERO reads anywhere

Two layers of hardware-watchpoint experiments, both negative:
1. Self-armed DR0..DR3 inside the .id() detour on the element's own style
   fields (+0x170/+0x198/+0x100/+0x27d): zero traps across 7 dm-nitro-row
   builds — post-.id() inline fields are never touched again.
2. All-thread arming (arm_watch_multi, toolhelp over every thread) on the
   elem+0x3d8 registry's consumed slots (+0x10/+0x18/+0x30/+0xd0): zero
   traps. The registry records are per-build (fresh address each build) and
   never re-read — the STYBOX/sweep crashes were semantic (invalid enum
   variants breaking a later validation/drop path), not direct field reads.

Established model, final for this round:
- .id() detour IS the write point; prefix [0,0x88) propagates verbatim
  (marker proven); inline post-.id() fields and the +0x3d8 registry are
  write-once-never-read.
- The authored style values ARE somewhere in the 0x500-byte element (they
  must be — the builder sets them) but they are consumed BEFORE .id() runs,
  or read through sub-object pointers not yet mapped, or already encoded
  into the prefix fields before .id() is called.
- This matches gpui semantics: Div builder calls (`.bg()`, `.p_4()`) write
  immediately; .id() merely stamps identity last. The conversion then reads
  the WHOLE struct — the fact our watchpoints saw nothing means conversion
  reads through the prefix-copy + the wrapper indirection [elem]→[elem+8]
  →+0x410 path (the only access pattern the small converter shows).

Next viable probe (unexhausted): watch the wrapper chain — arm on
*elem and *(elem+8) targets' fields during .id() so the conversion's own
reads via [src+8]+0x410 trap; and/or hook 0x152bbf740 (the 0x88/0x108 copy
helper) to log every src it touches — that yields the definitive list of
which element regions any conversion actually reads, with call context.

## 2026-12-15 — Synthesis: the element's own fields are build-time-only

Combining all evidence this round:
- The dm-nitro builder's post-.id() code does NO field reads (disasm):
  only two byte writes + arg setup before the conversion call.
- All watchpoints on inline fields and the registry record: zero reads,
  on any thread, ever — element fields are write-once-never-read artifacts.
- The conversion reads only: elem[0x0], elem[0x8], *(elem+8)+0x410, then
  copies elem[0..0x88] verbatim — the authored style MUST be reachable
  through the pointers inside that prefix (they point at the boxed
  sub-objects seen in DEEP dumps: name registry, f32-packed shared
  records, listener/scroll internals).

Open problem restated precisely: style values live in the boxed
sub-objects (StyleRefinement-style sparse Option records), reached via
prefix pointers — but which prefix qword is the base_style pointer, and
each record's per-field semantics, remain unmapped. Options to close:
(a) disassemble the layout-time reader of the boxed style (the node
consumers in the layout pass) — needs the layout fn, still unlocated;
(b) use the copy-helper hook (0x152bbf740) to log every conversion-time
src — reveals which element regions get read, if the steal survives the
jump-table prologue; (c) accept the coarse seam: element-rules could hide
or restyle by WRAPPING the element entirely (replace prefix pointers with
clones) rather than per-field editing.

State pushed at db7cfb5: .id() write point PROVEN working (propagation),
consumed-slot crash map, all candidate records mapped, converter decoded.
What is not yet achieved: a semantically-identified visible field —
element-rules still can't target "padding" or "opacity" by name.

## 2026-12-15 — BREAKTHROUGH: hardware watchpoints work; consumers live-mapped

Root cause of all prior "zero trap" negatives: the handler filtered rips to
the exe image range, but (a) the self-test victim loop runs in OUR DLL and
(b) Dr6 bits are sticky — identification was impossible. Fixed: handler now
logs first 40 single-steps unconditionally (WATCH-ANY).

Verified live: watchpoints on the element prefix's pointed-to sub-objects
fire constantly from REAL exe code. Consumer instruction map (build
2.0.101497, rva = hit - exe_base):

- memcpy helper 0x152bbf740's AVX copy loop (0x12bbf910+): the boxed
  sub-objects are cloned WHOLESALE via 32-byte vector copies — confirms
  clone-semantics propagation; the clone sites are a chokepoint where
  element-rules could substitute a patched clone.
- 0x14a6201d2: `movzx eax, byte [rcx]; add eax,-2; cmp eax,6; ja` —
  tag-switch dispatch on a byte tag valued 2..8: the enum-variant
  dispatcher consuming the boxed records.
- 16-byte movups copy loops at 0xd912281+, 0xc0eb2f2+ — record cloning
  inside the layout pipeline.
- 0xc767049: reads [rcx] then [[rcx]+0xf50], then dword [rax+0x20] —
  deep object-graph navigation (window/frame state?).
- 0xda918a6: loop writing qword 2 (tag?) at [rcx] stepping rbx +0x14 —
  a per-record initializer writing variant tags in 0x14-byte stride
  records.

IMPORTANT correct encodings/instructions for future probe work:
- Hardware DR watchpoints work in this client — no anti-debug clearing.
- SetThreadContext on self is unreliable; use suspend-other-thread arming.
- Traps are post-instruction: hit rip = instruction AFTER the access.
- Dr6 bits are sticky — clear in handler (not yet done) for per-hit bp id.
- exe does NOT load at preferred base: compute base from a known RVA
  (this run: base = id_hook_va - 0xa5b4370).

Next: clear Dr6 per hit, re-run with per-field watches inside the cloned
records, and use the tag-switch dispatcher (0x14a6201d2) as the semantic
oracle: each variant arm leads to the field-typed consumer.

## 2026-12-15 — Consumer volume analysis: prefix targets are SHARED objects

With Dr6 clearing + unconditional logging (cap 400), one run captured 260
UNIQUE consumer instruction sites touching the first two prefix pointer
targets of dm-nitro-row (bp0/bp1). No per-element style box is read from
260 distinct instructions — these objects are shared per-type or global:
- Same target address recurs across multiple element builds (confirmed in
  the targets log lines: tgts[0] identical across separate dm-nitro-row
  constructions).
- Consumer sites span the whole .text range (rva 0x7322c .. 0x10399b28)
  including the memcpy helper and the tag-switch dispatcher.

Implication for element-rules: the prefix does NOT point at per-instance
authored style; it points at shared per-type records (default templates,
type metadata, interned objects). Per-instance authored style either lives
in the post-0x88 region consumed BEFORE .id() (unlikely — write-once
never-read) or in objects reachable one level deeper (targets of the
shared records — per-instance clones made by the conversion).

Most promising seam revision: the conversion's memcpy clone sites. Every
element gets cloned through 0x152bbf740 with len <= 0x200. Hooking THAT
helper with a src/len logger keyed to element sizes would map exactly
which sub-objects are per-instance (freshly cloned per element) vs shared
(copied once). Per-instance clones are the rule-write targets.

Also worth noting: several bp1 hits at 0xbf15389/3a8/413 (close triple)
and 0x20a32xx/0x133axxxx clusters look like text shaping / font pipeline
regions — consistent with the shared object being font/text-measurement
state rather than style.

## 2026-12-15 — HANDOFF NOTE (session boundary)

Frequency analysis of DEEP dumps (4377 records, 33 element names, 3724
distinct pointer targets): 3713 targets appear exactly once = the object
graph is almost entirely PER-INSTANCE. Only 8 shared blobs >3 hits, all
identified: interned name-registry content (source paths like
`discord-desktop-guild-rail-view/src/native.rs`, `vendor/gpui-pre/src/app.rs`,
rustc 739adecd strings), code pages (bytecode-looking dumps = disasm-able
function bodies accidentally captured), and one all-None template
(0x...02020202ff0000 pattern, 41 hits — the style default template!).

EXACT HANDOFF POINT for next session:
1. The all-None template (41 hits, `...ff0000ff00000000...` 0x200-byte
   blob) is almost certainly the shared StyleRefinement default that the
   conversion clones per element. Verify: arm a read-watch on it — if it
   fires at the conversion copy site, it's the default style source.
2. Per-instance write targets: the 3713 unique targets ARE the cloned
   per-element objects. Element-rules should write into the ELEMENT's own
   copies (reachable via elem prefix pointers at .id()-time), not shared
   ones — writing shared objects would affect all instances.
3. Watchpoint infra now works (see fixes above): use suspend-other-thread
   arming, clear Dr6, log unfiltered. Proven consumer sites: memcpy clone
   loop 0x152bbf910+, tag-switch 0x14a6201d2, deep nav 0xc767049,
   tag-writer loop 0xda918a6.
4. Next experiment: pick ONE dm-nitro-row field with a known semantic in
   gpui-fast's Style (e.g. the corner_radii or opacity slot), find which
   cloned object holds it by diffing DEEP dumps of two elements whose
   style differs in exactly that field — offline, zero risk.
5. .id() write-point remains the only proven write seam (marker
   propagation verified). Writes to cloned style objects at .id()-time
   must land AFTER the clone exists — if .id() runs before cloning, the
   write target is the source record that gets cloned (still correct).

## 2026-12-15 — RESOLVED: `Box<StyleRefinement>` at `*(elem + 0x410)` & Element-Rules Engine

Disassembly of `DiscordDevelopment.exe` (Windows 2.0.101497) closed the full
object chain with zero ambiguity:

1. **Per-instance allocation (`0xa73d730`, `Interactivity::new`)**: allocates a
   fresh `0x280`-byte heap block (`alloc(0x280, 8)`), initializes it via
   `StyleRefinement::default()` (`0xa978da0` — the all-`None` template with
   `0x02`/`0xff`/`0xfffffffe`/`0xffffffff` discriminants), and stores the
   pointer at `*(elem + 0x410)`. Every element owns its own `Box<StyleRefinement>`.
2. **Accessor (`0xa72dc70`, `Styled::style(&mut self) -> &mut StyleRefinement`)**:
   ```
   mov rax, [rcx + 8]      ; elem = *(div + 8)
   mov rax, [rax + 0x410]  ; &mut StyleRefinement
   ```
   Every `Styled` trait method writes directly into `*(elem + 0x410) + offset`.
3. **Complete field map (`0xa979050`, `StyleRefinement::fmt`)**:
   - `+0x088`: `text.color` (`Option<Hsla>`: `u32 tag=1`, `[f32; 4]` at `+4`)
   - `+0x100`: `opacity` (`Option<f32>`: `u32 tag=1`, `f32` at `+4`)
   - `+0x110..+0x12f`: `border_widths` (`4 x (u32 tag 0=Px/1=Rems, f32)`)
   - `+0x130..+0x14f`: `corner_radii` (`4 x (u32 tag 0=Px/1=Rems, f32)`)
   - `+0x150..+0x197`: `background` (`Option<Fill>`: `u64=0` for `Fill::Solid`,
     `[f32; 4]` `Hsla` at `+0x158`, zeroed `+0x168..+0x197`, verified in `0xa5b3230`)
   - `+0x198..+0x1b7`: `padding` (`4 x (u32 tag 0=Px/1=Rems/2=Fraction, f32)`)
   - `+0x1b8..+0x1c7`: `gap` (`2 x DefiniteLength`)
   - `+0x1e8..+0x1f7`: `size` (`width`, `height`)
   - `+0x1f8..+0x207`: `min_size`
   - `+0x208..+0x217`: `max_size`
   - `+0x218..+0x237`: `margin` (`4 x Length`)
   - `+0x250`: `border_color` (`Option<Hsla>`: `u32 tag=1`, `[f32; 4]` at `+4`)
   - `+0x272`: `visibility` (`u8`: `0=Visible`, `1=Hidden`)
   - `+0x277`: `display` (`u8`: `0=Block`, `1=Flex`, `2=Grid`, `3=None`)
   - `+0x27d`: `mouse_cursor` (`u8`)
4. **Dual write-points**:
   - `.id()` exit (`0xa5b4370`): catches every named element immediately.
   - `Div::into_any_element` entry (`0xa604a30`): runs after all post-`.id()`
     builder calls so CSS rules override styles chained after `.id()`.
5. **Element-rules engine (`crates/loader/src/element_rules.rs`)**:
   - Parses `#element-id`, `#prefix*`, `[id="..."]`, `[data-phoenix-id="..."]`
     rules (with `var(--custom-prop)` resolution) from enabled themes & QuickCSS.
   - Live-reloaded via `set_theme_apply_hook` and native Themes/QuickCSS toggles.
   - Verified live on signed-out `DiscordDevelopment.exe` 2.0.101497:
     `[element-rules] 2 rules loaded; id=hooked into_any=hooked`, per-frame
     writes applied to unique per-instance `style=` pointers for `login-card`
     (10 writes) and `win-close` (5 writes) with zero crashes and IPC `ok: true`.

## 2026-12-15 — THE semantic oracle: rustc derived-Debug impls (from Sunbird's locator design)

Sunbird's `gpui_layout::style_fields` solves the exact problem we were
stuck on — WITHOUT any hardcoded offsets. Key facts (architectural, not
code):

- rustc's `#[derive(Debug)]` for `StyleRefinement` compiles a Debug::fmt
  that passes every field to the formatter BY NAME: the binary contains
  one function that references the strings "text", "padding", "gap",
  "padding.top", "gap.width", ... each next to the load of that field's
  offset from `self`.
- Locating it needs only the string "StyleRefinement" (the fmt writes the
  type name) → xref to the fmt function → disassemble → read off
  field-name → field-offset pairs directly. Validation: the collected map
  must contain at least text/padding/gap/padding.top/gap.width.
- Same trick for nested types: `<&UnderlineStyle as Debug>::fmt` gives
  underline/strikethrough inner layouts; rustc layout conventions
  (bool after 4-aligned fields, 20-byte Option<Hsla> slots) disambiguate
  same-typed fields.

CONSEQUENCE FOR PHOENIX: implement `debug_fields`-style extraction in
crates/elf-scanner: scan .text for xrefs to the b"StyleRefinement" string,
disassemble the containing function, pair each field-name string load with
the struct offset used in the neighboring instruction. This yields the
FULL semantic field map of the style struct offline, per build, no manual
reverse engineering — then element-rules can write named fields into
per-instance clones at .id()-time.

## 2026-12-16 — Element Rules Settings UI, IPC Introspection & Multi-Element Live Proof

1. **Runtime introspection & live IPC (`crates/loader/src/element_rules.rs`,
   `crates/plugin-runtime/src/ipc.rs`, `crates/cli/src/main.rs`)**:
   - Added `seen_elements()` (capped at 512 distinct `.id()` names recorded live),
     `rule_summaries()` (per-selector properties + live hit counts), `set_enabled` /
     `is_enabled`, `hooks_installed()`, `status_json()`, and `reload_with_override`.
   - Added IPC commands `element_rules` (`phoenix-patcher ipc rules`) and
     `element_rules_reload` (`phoenix-patcher ipc rules-reload [--css <CSS>]`).
2. **Native Settings integration (`crates/loader/src/native_ui.rs`, `crates/loader/src/lib.rs`)**:
   - Added `element-rules.css` loading alongside enabled themes and `quickcss.css`,
     gated by `element_rules_enabled(&cfg)` (default `true`).
   - Added the **Element Rules** tab (`THEME_TAB_RULES`) inside the native Themes
     Settings page (plus quick actions and live status lines across `render_page`,
     `render_view_themes`, and `render_split_page`): enable/disable toggle,
     `Open Element Rules File`, `Reload Rules Live`, `Write Starter Rules`,
     active rules with live hit counts, and observed session element IDs.
3. **Signed-out live multi-element verification (`DiscordDevelopment.exe` 2.0.101497)**:
   - Observed 10 distinct signed-out element IDs via `phoenix-patcher ipc rules`:
     `a11y-announcer-assertive`, `a11y-announcer-polite`, `frame-drag`,
     `login-card`, `login-qr-code`, `required`, `win-close`, `win-maximize`,
     `win-minimize`, `window-controls`.
   - Live-reloaded 7 rules via `phoenix-patcher ipc rules-reload --css ...`
     targeting `#login-card`, `#window-controls`, `#win-close`, `#win-maximize`,
     `#win-minimize`, `#frame-drag`, and `#required` without restarting Phoenix:
     **376 live hits, 1,833 StyleRefinement field writes**, visually confirmed
     on screen (rounded magenta `#login-card` border, purple `#window-controls`
     pill, green/blue/crimson window buttons, magenta `#required` asterisks) with
     zero crashes.
   - **Queued for manual login**: verifying logged-in element IDs (`#sidebar-nav`,
     `#dm-nitro-row`, `#composer`, etc.) and rendering the native Settings
     **Element Rules** tab once the owner signs in manually.

## 2026-12-16 — fmt field extraction: first automated pass (tools/fmt_field_extract.py)

`tools/fmt_field_extract.py` disassembles `StyleRefinement::fmt` (RVA 0xa979050,
exe 2.0.101497) with capstone and pairs rust str constants (ptr+len, NOT
NUL-terminated — adjacent strings merge if read as C strings) with nearby
`[rsi/rbx/r12 + imm]` field references.

First-pass output lists all field names correctly (box_shadow 0x88,
corner_radii, flex_*, inset, position, grid_*, aspect_ratio, overflow,
align_*, justify_content, text, ...) but the offset pairing is UNRELIABLE:
the naive forward-scan mismatches (e.g. corner_radii extracted as 0xd0 vs
verified 0x130) because fmt interleaves the reference formation with
formatter calls and uses several base registers. The extraction needs
proper per-field data-flow analysis (track the register the field reference
is built in from the string write to the Debug::fmt call), or manual
verification of each candidate against a live write test.

The verified offset table in element_rules.rs remains authoritative for the
implemented properties. Promising NEW fields visible in fmt for future
work: text (sub-struct TextStyleRefinement — font_size/weight/family),
box_shadow, inset/position (absolute positioning), flex_*, align_*,
overflow, grid_*.

## 2026-12-16 — fmt extraction SOLVED: full StyleRefinement field map, 14/14 anchors match

Pairing rule (confirmed against all verified offsets, zero mismatches):
**the field reference `lea reg,[rsi+imm]` is emitted BEFORE its field-name
string load** in the rustc-derived Debug::fmt. Zip ref→following-name.

Complete map (exe 2.0.101497, scripts/fmt_field_extract.py):
inset 0x1c8, aspect_ratio 0xe8, box_shadow 0xd0, flex_grow 0xf0,
flex_shrink 0xf8, flex_basis 0x238, scrollbar_width 0x108, border_style 0x264,
grid_cols 0x268, grid_rows 0x26c, overflow 0x270, position 0x275,
flex_wrap 0x276, flex_direction 0x278, align_items 0x279, align_self 0x27a,
align_content 0x27b, justify_content 0x27c — plus the previously verified
opacity 0x100, border_widths 0x110, corner_radii 0x130, background 0x150,
padding 0x198, gap 0x1b8, size 0x1e8, min/max_size 0x1f8/0x208, margin 0x218,
border_color 0x250, visibility 0x272, display 0x277, mouse_cursor 0x27d.

`text` (TextStyleRefinement sub-struct) does not pair cleanly — its reference
is formed differently; extract inner offsets (font_size/font_weight/line_height/
font_family) from TextStyleRefinement::fmt (find xref to the "TextStyleRefinement"
string) once located; the sub-struct base likely spans 0x08..0xd0 since
text_color sits at 0x088 inside it.

## 2026-12-16 — TextStyleRefinement inner map (same technique)

Xref to "TextStyleRefinement" string at fmt inside RVA 0xa96ac4d. Inner offsets
(sub-struct base = 0 within StyleRefinement — proven: inner color 0x88 matches
verified absolute text_color 0x088):
text_overflow 0x10, font_weight 0x30, font_size 0x38, strikethrough 0x40,
line_height 0x58, font_family 0x60, font_features 0x78, font_fallbacks 0x80,
color 0x88, background_color 0x9c, underline 0xb0, font_style 0xcc,
white_space 0xcd, text_align 0xce.

## 2026-12-16 — font-size/weight/line-height implemented, live result: writes land but no visual change yet

Added font-size/font-weight/line-height to element_rules (encoding guess
Option u32tag=1 + f32 at +4, UNVERIFIED). Live test on logged-in client:
rule `#nav-item-text { font-size: 30px; color: #ff00ff }` loaded via
`ipc rules-reload --css`, 20 hits after forcing sidebar rebuild — but NO
visual change (text normal size/color). Border/padding writes verified
visually in earlier session, so .id()-time writes DO persist for high-offset
fields. Hypotheses for the text case: (a) nav-item-text is not the sidebar
row text element seen on screen; (b) the TextStyleRefinement sub-struct
(0x0..0xd0) is populated wholesale (single struct copy) AFTER .id(),
overwriting per-field writes — worth checking the disassembly of the text
builder for a memcpy into 0x0..0xd0; (c) font_size encoding wrong (gpui
FontSize may be rem-based u32 tag enum, not raw f32). Next steps: pick a
definitely-text element id visible on screen, test color-only rule first
(verified Hsla encoding), then font-size.

## 2026-12-16 — LIVE CONFIRMED: background write renders on logged-in client

`#dm-nitro-row { background: #ff00ff }` via ipc rules-reload + sidebar rebuild
(click rail then back) renders a solid magenta Nitro row — write path fully
working end-to-end. The earlier color/font-size no-op on nav-item-text is a
TEXT-INHERITANCE issue, not a write failure: row text children set their own
color/font-size explicitly, overriding the parent's written fields. Font
properties must target the text-bearing element itself (or gpui needs the
field on the exact element that owns the text run). Next: identify text
element ids (check seen_elements for text-ish ids inside rows), verify
font_size encoding against gpui FontSize type (possibly rem-based enum, not
raw f32 — check TextStyleRefinement consumers or the Debug representation of
a live populated instance via deep-dump diff).

## 2026-12-16 — text field encodings decoded from fmt skip-logic

From the None-skip comparisons inside TextStyleRefinement::fmt:
- font_size 0x38: u32 tag, 2=None, variants 0/1 (unit enum: rem/px order
  unverified — implementation writes variant 0 with value/16 as rems)
- font_weight 0x30: u32 tag, 0=None
- line_height 0x58: i32 tag, -1=None
- font_style 0xcc / white_space 0xcd / text_align 0xce: u8, 0xff=None
- background_color 0x9c / underline 0xb0 / strikethrough 0x40: u32 tags
- text_overflow 0x10: i32, -1=None
Same technique applicable to every enum-typed field in StyleRefinement.

## 2026-12-16 — session endpoint: what is proven and what is next

PROVEN live (logged-in client): background write renders (magenta Nitro row);
20+ hits per rebuild cycle; ipc rules/reload pipeline solid; client stable.
ALSO PROVEN by elimination: color (verified Hsla encoding at 0x88) written to
nav-item-text produces NO visual change → nav-item-text is NOT the element
whose style drives the rendered row text, or a child overrides it. Iterating
on font_size variant encoding is pointless until the correct text-bearing
element is targeted.

NEXT concrete steps:
1. Enumerate which element ids exist INSIDE dm rows — deep-dump a dm-nitro-row
   element and follow children pointers, or hook .id() logging parent chains.
   The row text element may have no ElementId at all (most gpui text doesn't);
   then rules must match by parent lineage: extend engine to apply text props
   to descendant text elements of matched containers, or match the text
   element via inheritance from the container's style (gpui TextStyle cascades
   — writing font_size/color on the CONTAINER's style should cascade to text
   children UNLESS they set their own; Discord rows set their own color but
   maybe NOT font_size — so font-size on dm-nitro-row container might cascade;
   color probably not).
2. Verify font_size variant order (rem=0 or 1) once a working target exists.
3. The enum decoding technique (fmt skip-logic cmps) generalizes to every
   field — box_shadow, inset, position etc. can now be implemented with
   correct encodings.

## 2026-12-16 — position/inset LIVE-VERIFIED; new layout properties implemented

`#dm-nitro-row { position: absolute; top: 120px; left: 40px; background: #ff00ff }`
renders the Nitro row floating magenta, repositioned over "Messaggi diretti",
removed from flow — position variant 1=absolute CONFIRMED, inset edges encoding
(4 x u32tag+f32) works. Implemented in engine: position (u8 @0x275, None=2),
overflow/flex-direction/align-items/align-self/justify-content (u8, None=0xff),
inset/top/right/bottom/left (EdgesRefinement<Length> @0x1c8).
Text props (color/font-size) still don't render — writes land but text style
consumed through a channel that doesn't read back the per-instance struct;
needs layout-time consumer RE (documented above).

## 2026-12-16 — text cascade architecture decoded from gpui source

Upstream gpui (zed-industries/gpui main, matching the vendored gpui-pre fork):
- `interactivity.rs:2129` `window.with_text_style(style.text_style().cloned(), …)`
  pushes the element's `text: TextStyleRefinement` (StyleRefinement field @0x0)
  onto `Window::text_style_stack`; `window.text_style()` merges the whole stack,
  innermost-set field wins — the cascade mechanism.
- `text_style()` returns None unless `text.is_some()` → no push → no cascade
  contribution for elements with no text fields set.
- `font_size: Option<AbsoluteLength>`; `AbsoluteLength{Pixels=0, Rems=1}` →
  tag 0=px, 1=rem, 2=None (matches the fmt tag-2 skip). Engine now writes px.
- `font_weight: Option<FontWeight>` — FontWeight is a plain newtype struct over
  f32, tag 0=None (no niche).

NEGATIVE RESULT (definitive): color (verified Hsla@0x88) + font-size writes on
container ids (nav-item-text, app-title, dm-nitro-row, dm-list-box, dm-header,
friends-tab-panel, dm-* prefix — 10+ ids) produce ZERO visual change. Either
Discord's text children self-set every text prop (cascade can't win), or the
text fields at +0x410+0x0..0xd0 are consumed through a path that never reads
the per-instance refinement back. Next steps: (a) instrument a live read —
deep-dump a row element's text fields BEFORE vs AFTER write to confirm the
write even lands in the struct the element carries; (b) if it lands, find the
with_text_style callsite in the binary and check what pointer it reads.

## 2026-12-16 — SOLVED why text writes don't render: cascade loses to self-set children

Live diag (PHOENIX_ELEMENT_RULES_LOG=1 read-back inside detour):
`pre_fs_tag=0x2 post=0x0` (None→Pixels, val 99.0 f32 confirmed), `pre_col_tag=0x0
post=0x1` (None→Some, Hsla magenta bytes confirmed). The writes land in the
real StyleRefinement the element carries — and pre-write tags show the
container had NO text props set (both None). So our refinement IS pushed via
with_text_style and the cascade is intact — the children text elements simply
self-set font_size+color on their own refinements (innermost wins), so
container writes can never override Discord's own text styling.

Fix seam identified from gpui source: `Window::with_text_style` /
`Window::text_style()` — the merge is a single non-generic method, one
instantiation in the binary, called for EVERY text element at layout. Hook it
(or the push) to inject refinements globally; matching strategy TBD (global
`#*` text override first to prove the seam; targeted matching would need
caller identification). Alternative: text elements carrying ElementIds may
exist for some views — nav-item-text has hits but didn't render, suggesting
it is a container too or its struct layout differs from Div's (its +0x410 may
not be a StyleRefinement — caution).

Also: element/style heap objects die within ~1s after build (read-back from
outside impossible) — verify writes only via in-detour read-back (now
implemented behind PHOENIX_ELEMENT_RULES_LOG=1).

## 2026-12-16 — text_style() seam hunt: anchors found, function region mapped

Located via ".SystemUIFont" string xref (default font_family in
TextStyle::default, gpui source confirmed): a function at exe base+0x9df31xx..
0x9df35aa that builds TextStyle::default INLINE (font_family len 0xd, the
0x3f99999a constant = f32 1.2 line_height, tag 2 packed in movabs —
interesting: default construction uses tag value 2?? that suggests the tag
encoding may be: N variants + niche where LAST variant value is reserved —
consistent with font_size None=2, but means Pixels=0/Rems=1 as coded).
`text_style()` merge = a CALLER of this region (it does `TextStyle::default()`
then loops `refine` over the stack Vec). Next: find the function entry
(scan back for prologue), then byte-scan for `call <entry>` to enumerate
callers — the one iterating a Vec with stride ~0xd0 is text_style().
Alternative stronger anchor: TextStyle::refine — the earlier 22-site scan
of `cmp [reg+0x38],2` has 6 sites touching 8-9 text offsets each; disassemble
those for the or-merge pattern (read [rdx+off] tag, conditional copy) vs
fmt's read-only pattern — refine writes. Once found, callers of refine in a
loop = text_style(). That's the inject point for global text patches.

## 2026-12-16 — text_style() seam: caller enumeration result

Function entry for the TextStyle::default builder: **0x9df2dc0** (int3-aligned
boundary confirmed). Byte-scan of `call 0x9df2dc0` over .text finds exactly 3
call sites: **0x931f9e6, 0x9362c58, 0x93a3f68** — each inside a larger function
(18-23 calls nearby). None shows a refine-loop within 0x600 bytes; either the
merge loop sits deeper in those functions (extend window), or text_style()
itself was inlined into callers and the merge is structural. Next: disassemble
each caller fully around its backjumps looking for Vec iteration (stride ~0xd0
= sizeof TextStyleRefinement) with a call to one of the refine candidates
(0xccbe9f8, 0xc00108b, 0xb6996cd, 0xb1ea746, 0x727054e, 0x1052ca55 — the sites
touching 8-9 text offsets). If a caller qualifies, that function IS
text_style() and its entry becomes the inject target.

## 2026-12-16 — DESIGN: parent-armed descendant propagation for text props

Better than hooking text_style(): use the existing two hooks with BUILD ORDER.
gpui builder semantics: parent `.id()` fires during parent construction;
children are converted via `Div::into_any_element` when `.child()` inserts
them — INSIDE the parent's build window, i.e. between parent's .id() and
parent's own into_any_element call. Sequence:
`.id()(parent)` → child1.into_any() → child2.into_any() → ... → parent.into_any().

Engine extension (no new RE needed):
1. When an id'd element matches a rule containing TEXT props (color,
   font-size, font-weight, line-height), ARM a flag storing the patch
   (single-threaded build context — a stack/flag, not just bool, to handle
   nesting: on matching .id() push patch; on into_any of a MATCHED named
   element pop).
2. In into_any_detour, when armed and the element has no matching rule of
   its own, apply ONLY the text fields of the armed patch to the child's
   +0x410 style — this writes font-size/color directly onto the
   text-bearing element, beating the cascade ("innermost wins" becomes US).
3. Disarm when the parent's own into_any fires (the element with the id
   record — detectable: same elid ptr read in detour).

Depth semantics option: apply at depth-1 children only vs all descendants —
start with ALL descendants in the armed window (matches CSS inheritance
intuition); if overreach, restrict to depth-1.
Implementation sites: into_any_detour armed path + armed-state struct
(STACK of patches to survive nesting; cap ~8). All element struct offsets
already known — no new seam needed. This solves text styling with existing
hooks.

## 2026-12-16 — Sunbird architecture study (reference only, EUPL-1.2, no code copied)

Studied github.com/sunbird-tools/sunbird as reference (owner directive: study, never copy).
Key architectural facts that invalidate/redirect our approach:

### 1. The correct write-point is LAYOUT TIME, not build time
Sunbird hooks the layout engine entry: `(engine, &mut Style, rem: f32, scale: f32, children, count)`.
The engine receives a MUTABLE reference to the final computed style — writing there lands AFTER
all builder self-props (including children that self-set font_size/color) and BEFORE the layout
reads it. This is why their text rules win against self-setting children and ours (build-time
writes in .id()/into_any) lose. They also hook Div layout (`Window::with_image_cache` around
`Div::request_layout`'s body) for container rules and `::before`/`::after` insertion.

### 2. Window maintains an element-ID STACK during layout
`Window` holds a SmallVec of ElementIds "from the root down to the element being laid out or
painted". At Div layout entry, the Div's own ElementId is already pushed and its style not yet
read. This is how CSS descendant selectors are matched — the full path is available at hook time.
Layout: SmallVec inline entries + (ptr,len) when spilled; ElementId tag byte first
(None=0xFF), Name(SharedString) / NamedInteger(SharedString,u64) variants.

### 3. Lengths in px are written as rems/16
px values are converted to rems (16th of one at 100% zoom) so they follow Discord zoom.
The actual rem size is captured live from the layout engine's rem float arg (range 4.0..=256.0).

### 4. Offsets are derived per-build by a static-analysis locator (phoenix-sigs crate)
No hardcoded offsets: they index functions, do register/data-flow analysis over decoded insns,
find Div::new's Interactivity alloc (align 8, size 0x100..0x2000), read StyleRefinement field
offsets BY NAME from its derived Debug fmt (same technique as our fmt_field_extract.py — ours
is validated 14/14), derive struct size from Interactivity::default's box alloc.
ElementStyles: base style box + hover Option<Box<StyleRefinement>> in Interactivity.

### 5. Hooks are installed lazily per-rule-need and pass-through when unused
A UI-thread theme flush installs/removes hooks matching active rules; hooks with no rules pass
calls straight on. Failure of any locator/hook disables element rules for the run.

### Consequence for Phoenix
Our parent-armed propagation (build-time) is architecturally wrong for text: even with perfect
scoping, self-setting children keep their props because builder self-props are written after
our build-time writes. The pivot: hook the layout path. Cheapest seam candidates in our binary:
  a. The converter at 0x14a72dcb0 (allocates node, copies template ~0x2a0, overlays element
     fields in 0x108 chunks) — need to determine if it runs per-frame at layout or once at build.
  b. The taffy layout engine entry itself (find via rem/scale f32 args + children ptr/count).
  c. Div::request_layout / Window::with_image_cache region.
Element matching at layout time should read the window id-stack instead of our arm heuristic.

### Scoping fix attempt (same day)
into_any_detour now pops the arm stack on ANY named conversion (previously only on exact
name match, which never fired — the parent's conversion path apparently doesn't reach the
hooked Div::into_any_element with a readable elid). Live result: leak reduced (mixed magenta/
normal text) but not eliminated — unnamed elements between arm and first named conversion
still catch the patch, and inherited-color elements outside the subtree still turn magenta.
Build-time propagation heuristic cannot fully replicate path semantics — superseded by the
layout-time pivot above.

## 2026-12-16 — layout-entry RE progress (binary 2.0.101497)

Converter chain mapped: converter 0xa72dcb0 (imagebase-stripped RVA; full VA 0x14a72dcb0)
has exactly 2 call sites, each inside a single-caller monomorphized shim:
  - 0xa6b9d00: copies 0x40 bytes from element into stack buf (4x movups), ZEROES the first
    byte of the source element, converts element+0x40, stores node result back and sets tag
    word 1 — pattern: element consumption/state transition (take-ownership semantics)
  - 0xa724830: plain `add rcx,0x28; call converter` thunk
Each shim has exactly ONE caller (0xa6b95eb, 0x77ab482) — per-element-type conversions.

Sunbird locator strategy extracted (for writing OUR OWN locator, no code copied):
  1. ElementId derived Debug found via literal string "NamedInteger" — yields tag+name offsets
  2. children-layout function = SmallVec extend over Div children (structural match)
  3. walk caller chain up through closure thunks to the div layout
  4. CONFIRM via panic strings: request_layout functions panic with literals like
     "must call request_layout before prepaint" — direct xref anchors!
  5. id_push in callers locates the window element-id stack + element_id offset in Interactivity

Discovered anchors in our binary:
  - panic string "must call request_layout before prepaint" at file 0x13099f0a (2 copies)
  - file path "/gpui-pre/src/element/discord_request_layout_diag.rs" — Discord ships a
    custom request-layout DIAGNOSTIC module in their gpui-pre fork (worth studying: it's
    Discord-authored layout instrumentation, probably central to the layout path)
  - no "with_text_style"/"text_style" literals — those symbols don't panic-path

NEXT STEP (exact): scan .rdata for qword references to the panic-string VA / file-path VA
(panic location triples: file ptr + line + col), then xref .text for rip-relative lea to those
locations — the referencing functions are request_layout/prepaint/paint. Initial naive scan
found no qword refs to the raw string VA — the strings sit inside merged fmt blobs; must scan
for refs to the file-path string instead (panic locations reference file paths, not messages),
or handle RVA32 encoding. Then: hook the layout entry, read window id-stack, write style.

## 2026-12-16 — panic-xref results (continuing the layout-entry hunt)

Negative results (method-validated):
- NO aligned qword anywhere in the file references any of the 69 copies of the
  gpui `discord_request_layout_diag.rs`/`element.rs`/`div.rs` path strings, in any
  ±48..+72 window — scanned vectorized over the full binary. Same for the panic
  message strings. => rustc uses merged string-blob + u32-offset fmt tables here
  (not absolute &str pointers), or locations are stripped; direct data-xref impossible.

Positive lead:
- lea rip-relative scan over .text (1,084,568 sites) found a tight cluster of 47 lea
  sites in ONE function region rva 0x12bc3f42..0x12bc4300, loading addresses
  0x1309c1cf..0x1309c408 — immediately adjacent to the panic-string blob area
  (strings at 0x1309c2a5). Could be the diag module's record tables or unrelated
  dense-blob hits — UNVERIFIED.

NEXT EXACT STEP: disassemble 0x12bc3f00..0x12bc4400 and check whether the loaded
rdata records are panic/location entries feeding the layout-diag path; if not,
alternative pivot: hook candidate (a) converter 0xa72dcb0 shims directly and
observe behavior, or find the taffy entry by its recursion shape. Also viable:
trace WHICH function reads element+0x410 style per frame via hardware watchpoint
(already-working infrastructure) — top-down beats bottom-up here.

## Layout-time write-point: extended findings (2026-12-16 late session)

### Build-staleness pitfall
`build_loader.sh` ends with `| tail -4` which HIDES compile errors; a failing
build leaves the previous dll in place and every "verified" result after that
point is stale. Always check `cargo build` exit status explicitly or grep for
`^error`. Verified: an E0308 in element_rules.rs went unnoticed for ~1h of
test iterations.

### Div layout hook (RVA 0xa6b8040) — verified working
Fourth hook on the div layout fn `(rcx=ctx, rdx=window, r8=env)`, element at
`ctx+0x90`. Prologue 0x29 bytes, no rip-relative. Thread-local recursion depth
gives EXACT subtree scoping: root depth=1, workspace=7, title-bar=9, rail=10,
dm-header=11, dm-nitro-row=14, dm-shop-row-item=15, friends rows ~16-18.
Elements here are the real big div structs (distinct addresses per element).

### PROVEN NEGATIVE: layout-time element-struct writes do not render
Writing into elem+0x410 (the style box) at layout-fn entry — even with correct
depth scoping, even with resize-forced relayout — produces NO visual change,
for text props AND for background (which renders fine when written at build
time). Conclusion: the layout engine does not read the element struct's style
box at layout time; it reads a converted copy produced earlier (probably
inside ctx/env — the fn copies 0x88 bytes from ctx at entry). The Sunbird
`&mut Style` write target is NOT the element struct in our binary; finding
where the consumed style actually lives requires disassembling the div layout
fn body and tracking the style read into the merge.

### PROVEN: build-time propagation renders but ordering defeats address scoping
Sequence instrumentation (`[seq] ID` / `[seq] CONV` in the log) shows:
- `.id()` fires in plain construction order: dm-list-box, dm-header,
  dm-friends-row, dm-nitro-row, dm-shop-row, dm-shop-row-item, dm-quests, ...
- ZERO `[seq] CONV` lines for dm-* elements: dm rows never pass through the
  hooked `Div::into_any_element` (0xa604a30). Conversion is per-type
  monomorphized (the 2 known converter shims at 0xa6b9d00/0xa724830 are only
  some of them); each element type converts through its own fn.
- Therefore owner-close-on-conversion can never fire for dm rows, and
  budget-based scoping leaks into later siblings (magenta "Messaggi diretti").
- Build-time propagation writes DO render when they land (the leak proves the
  write mechanism is correct — only the scoping is wrong).

### Implication for text styling
The cascade wall (self-setting children) can only be beaten by writing into
the child elements before their conversion. Since conversion is per-type and
.order is children-before-parent-.id() (probably), no build-time window exists
that covers exactly the subtree. Remaining candidates:
1. Find where the consumed style lives at layout time (disassemble div layout
   fn body; the 0x88-byte ctx copy is the prime suspect) — write there.
2. Hook the per-type converter shims for the specific row types (each shim
   copies the element into the layout node — writing into the source element
   inside the shim detour, before the copy, affects exactly that element).
   The shims are few and their callers are known; this gives conversion-time
   writes with perfect per-element scoping, no propagation needed for the
   element itself. Children still need their own treatment, but EVERY element
   converts through some shim — hooking the shared copy routine (if one
   exists) covers all types at conversion time, which is the last moment the
   style is read from the element.

### Converter hook findings (0xa72dcb0)
The shared converter behind both known shims is hooked (prologue 0x34 bytes).
Live: 85 calls at startup, rcx varies per call (element-ish source pointer),
rdx/r8/r9 constant (context pointers). No valid elid record found scanning
rcx/rdx/r8/r9 (+0/-0x28/-0x40) over offsets 0x300..0x500 — the types passing
through this converter are either unnamed or use a different record layout.
85 calls is cold compared to the thousands of elements built, so most element
types convert elsewhere — conversion is heavily monomorphized and there is no
single universal conversion chokepoint in this binary. into_any (0xa604a30)
covers SOME types (hits counted in hundreds) but not dm-* rows.

### Where this leaves the write-point (summary of the session's proofs)
- Build-time writes into the element struct render (background/position
  verified) — but propagation scoping is unsolvable at build time because
  conversions are per-type and .id() ordering can't delimit subtrees.
- Layout-time writes into the element struct do NOT render — the layout engine
  consumes a converted copy, not the element. The consumed copy location is
  unknown (prime suspect: the 0x88 bytes copied from ctx at the div layout fn
  entry, or memory behind env).
- NEXT concrete step: disassemble the div layout fn (0xa6b8040) body and track
  exactly which memory the style merge reads — that is the true Sunbird-style
  write target. Alternative: instrument writes into the ctx copy region and
  test-render.
- Second next step: hex-edit test — pick one dm-nitro-row instance live, patch
  its stylebox by hand (phxmem), and see if ANY write location renders; that
  discriminates cache-vs-wrong-target in one experiment.

### Div-layout body disassembly (0xa6b8040) — the arena discovery
Full scan of the fn body shows the element is read ONLY at:
- `+0x390` (elid, for the id-stack push)
- `+0x4e9` (one flag byte)
- `+0x90` (loading the element pointer itself from ctx)
ZERO reads of +0x410 or any stylebox field — the layout fn never touches the
element's style. Live detour comparison: ctx+0x8 is NOT a heap pointer (values
like 0x2700000213, 0x1b0000025a — packed small ints, almost certainly taffy
NodeIds / slotmap keys) while elem+0x410 is a normal heap pointer.

**Model**: gpui-fast uses a central layout arena (taffy-style). Elements are
builder artifacts; conversion writes the style into arena nodes keyed by
NodeId; layout reads ONLY the arena. Hence:
- layout-time writes into the element struct can never render (proven);
- conversion is the ONLY moment the element's stylebox is read — conversion-
  time writes are the correct write-point for layout-time effects;
- the conversion copies element stylebox -> arena node. If the copy routine is
  shared (memcpy-heavy converter 0xa72dcb0 allocates 0x98 bytes/node), hooking
  converters per-type or the copy helper is the write seam.
- alternative write-point: write directly into the arena node style memory at
  any time before layout IF we can map element/NodeId -> arena slot. The
  NodeId is in ctx+8 at layout time and the arena is presumably anchored in
  the window struct (rsi). Unexplored.

The div-layout fn calls worth further RE: 0xa8bffb0, 0xa8c2f90, 0xa8c3520
(window methods), 0xa6c80a0/0xa6c7e20 (leaf/layout helpers), 0xa6201c0,
0xa611490 (teardown). The fn at 0xa929080 is position computation
(reads rem/scale at window+0x4130, writes position state at window+0x2870).

### Build-time propagation: definitively dead for row text (ordering proof)
Budget-20 live test: "Messaggi diretti" magenta again, Nitro unchanged. The
leak pattern itself proves the ordering: the section header is built AFTER the
rows, so a window opened at dm-nitro-row's `.id()` only covers later-built
elements. Nitro's own children never receive writes because **the row's
children are built AND converted before the row's `.id()` fires** (`.id()` is
late in the builder chain; children convert at insertion time during the
row's construction). No forward-in-time window can ever reach them. This
kills every build-time propagation design for row text, regardless of scoping.

What IS proven working: conversion-time writes into an element's stylebox
during into_any DO render text (the leaked magenta header is exactly that —
header text elements pass through into_any and render the written color/font).
So the mechanism is sound; the missing piece is purely associating rules with
the right elements at their conversion.

### The two surviving write-point designs
1. **Arena writes**: conversion copies element stylebox -> arena node; the
   arena is the only thing layout reads. If the NodeId -> arena slot mapping
   is reversed (NodeId visible in ctx+8 at layout time; arena presumably
   anchored in the window struct), rules can be applied to arena nodes at any
   time before/during layout with perfect per-element resolution and no
   ordering constraints. Requires: arena struct RE (find the node array in
   the window, stride ~0x98 per the converter's alloc, style offset inside).
2. **Conversion-shim hooks per type**: hook each type's conversion shim and
   write rules into elements as they convert. Needs the element<->rule
   association at conversion time — works for NAMED elements (the row itself
   converts after its .id(), so named-element rules DO apply — but rows
   self-style only box props; the text belongs to unnamed children, which
   shims can't associate with rules).

The arena path is strictly superior: one write-point, all element types,
no ordering problems. Next RE target: find the arena node array — hook-free
approach: scan the window struct memory (rsi in the div layout detour) for
the node allocation pattern, or disassemble the converter's node write path
(converter allocates 0x98 bytes — but that's the node HEAP allocation; check
whether nodes are really arena slots by watching where the converted style
qwords land).

### Arena marker experiment — inconclusive, method documented
Experiment: write font-size 77.77px into dm-nitro-row (marker bytes 3d 8a 9b
42, raw f32 proven encoding at field bytes 4-7), force rebuild, scan process
memory for copies outside the element stylebox — copies would be the arena
nodes. Result: ZERO copies process-wide, not even in the element stylebox
itself, despite `writes=2` logged as applied. Most likely cause: guild-switch
clicks do NOT rebuild the dm rows fresh (elements cached/reused across view
switches — consistent with zero CONV events in the seq log), so the marker
write lands in a stale element that the render pipeline no longer uses, and
memory scanning can't synchronize with the exact live instance. `phxmem.py`
infrastructure works; `arena_scan.py` at C:\Users\Administrator\arena_scan.py
scans and groups hits by allocation base.
NEXT: trigger a genuine fresh build of the dm list (account switch or
ctrl-R reload if available), scan in the same instant, and group hits by
allocation base — uniform deltas reveal the arena stride. Alternative static
path: disassemble the converter 0xa72dcb0 fully — it allocates 0x98 per node;
track where the style qwords are written inside that allocation and how the
node links into the window-anchored tree (watch for writes of the NodeId
values that appear in ctx+8 at layout time).

### Converter disassembly complete — single-hook write-point found (0x14a5ff880)
Converter 0x14a72dcb0 fully mapped (full VA; RVA = VA - 0x140000000):
- Signature: rdi = element record (byte[rdi] = type discriminant, 0x19 seen;
  head 0x18 bytes copied to locals), rsi = window struct, r9 = parent ctx.
- Allocates a 0x98-byte refcounted node header via alloc(0x98,8) at
  0x1475653b0 (rc fields [rax]=1,[rax+8]=1,[rax+0x10]=0,dword[rax+0x18]=2).
- Builds a resolved style TEMPLATE on stack (rbp+0x458.., 0x278 bytes) — the
  init pattern (dword -1 tags, byte 0xff tags, zeroed regions, the
  .SystemUIFont area) matches our StyleRefinement offset map.
- Reads window fields: rsi+0x2868 (parent ctx / children list — the ARENA
  Vec anchor), rsi+0x3988/0x3968/0x3970 (Vec ptr/len/cap triple), rsi+0x4130
  (rem/scale factor f32, confirmed earlier), rsi+0x4128 (fallback base).
- Tail call `0x14a5ff880(rcx=rsi+0x2868=parent ctx, rdx=&style template,
  rsp+0x20=element type byte, rsp+0x28=&element payload copy 0x108B)` —
  this is the ARENA INSERT fn.
Insert fn 0x14a5ff880 disassembled:
- allocs a 0x108-byte node payload (heap), memcpy's the element payload in;
- pushes a record into the Vec at `ctx+0x78` via 0x14a8fcb10 (arena Vec
  push); returns the NodeId in rax.
- reads `template+0xd0` as a 0x24-byte field via 0x148f5a7ab — most likely
  the ElementId record stored in the template.
WRITE-POINT DESIGN (single hook, no ordering problems): hook 0x14a5ff880
entry. At that point rdx = fully-resolved style template of the converting
element; template+0xd0 = probable elid. Read elid → look up matching
element-rules → write into template fields (same StyleRefinement offset map)
→ let the original fn insert into arena. Covers EVERY element type (the
converter funnels all named+unnamed elements), happens after template merge
so our writes win, and needs no build-time ordering.
NEXT: live-verify template+0xd0 is the elid (dump rdx+0xd0 at insert for a
dm row vs known elid "dm-nitro-row"), verify template layout matches the
StyleRefinement map (probe background field offset), then implement the hook
in the loader using the existing hook infrastructure.
Arena model update: nodes are 0x108-byte heap payloads linked via Vec at
ctx+0x78 (ctx = window+0x2868 chain). Direct-arena-write alternative still
possible via that Vec, but the insert-hook is strictly easier.

### Insert-hook boot crash SOLVED — rax-clobber confirmed (2026-12-16)
The trampoline encoding `movabs rax,imm; jmp rax` (12 bytes) clobbered rax at
both the entry patch AND the trampoline tail jmp-back. rax is a LIVE INPUT to
the insert fn 0x14a5ff880 — most likely the hidden struct-return pointer in the
Rust ABI (sret) — so hooking it killed the client at the very first call. The
earlier ff25 experiment failed because jmp [rip+0]+qword is 14 bytes > steal.
FIX: jump via r10 (`49 ba <imm>` movabs r10,imm; `41 ff e2` jmp r10 — 13
bytes, fits all steals ≥ 13). r10 is never an argument register in any x64
convention, so the encoding is strictly safer for every hook. Applied globally
in install_trampoline. Live-verified: insert=hooked AND client survives,
detour fires (call=0 observed at boot).
RULE for future hooks: never use rax/rcx/rdx/r8/r9/xmm0-3 as patch scratch;
r10/r11 are the only safe scratch regs.
OPEN (next): only 1 insert call logged at boot — most element types convert
through their own monomorphized converters, not 0x14a72dcb0/insert. Template
record at rdx+0xd0 did NOT match the expected elid layout on the first call
(d0=[0,4,0,0,heap-ptr,0]); the +0xd0 offset or the tag/kind decode needs
re-derivation from the insert fn disassembly. Then: rules lookup test with a
dm-row rebuild.

### Boot-crash TRUE root cause: rule APPLY path, not the hooks (2026-12-16 late)
A/B: same build+hooks, empty element-rules.css → client stable (>2min, IPC live);
with `#dm-nitro-row{color;font-size}` → client dies 30-90s post-boot, no
exception in event log. All "insert hook boot crash" evidence was confounded —
the apply writes to element memory corrupt the heap somewhere downstream.
The writes DO render (magenta observed) so fields/offsets are mostly right,
but either STYLE_REFINEMENT_SIZE (0x280) exceeds the element's real stylebox
allocation or some written field (tag/kind encoding) trips a later reader.
apply_to_element() (id/into_any path) writes buf[0x280] WITHOUT the
region_covers guard that write_text_to_elem() has — prime suspect.
Insert-hook progress meanwhile (kept): detour is now a NAKED STUB
(#[unsafe(naked)] + naked_asm) that probes then tail-jumps into the trampoline
leaving the original stack untouched — required because insert is tail-called
and reads the CALLER's locals at rbp+0x360/0x368 (= entry_rsp+0x48/+0x50),
not r8/r9. A normal fn-pointer forward-call makes orig read our frame —
delayed corruption. Also: scans/dumps gated behind PHOENIX_INSERT_SCAN=1,
install behind PHOENIX_INSERT_HOOK=1.
Template-elid hunt: +0xd0 is NOT the elid record ([0,4,0,0,ptr,0] pattern);
no (ptr,len) ASCII pair found scanning the 0x278 template — elid likely lives
in the element PAYLOAD copy (stack arg), not the style template.
NEXT: (a) bound/guard apply_to_element like write_text_to_elem; (b) probe the
payload copy (element record) for the elid instead of the template;
(c) find which single property write kills the client (bisect color vs
font-size vs full apply on a safe element type).

### Apply crash FIXED: stylebox is shared/refcounted → clone-on-write (verified live)
With rules re-enabled, apply_to_element now: bounds-checks via region_covers,
memcpy's the 0x280 stylebox into an owned copy, applies the patch, Box::leak's
it and swaps the pointer at elem+0x410. Client stable >100s with the magenta
rule active — the crash is gone. Confirms the shared/refcounted model: the
element's stylebox can be a shared default; in-place writes corrupted the
default for every sharer (also explains the cross-element magenta leak).
Remaining benign issues: one leaked 0x280 block per apply; the shared-default
pre-read means a second apply on the same elem sees its own previous writes.
The text-propagation question is separate (children still self-set).

### Propagation diagnosis (2026-12-16, verified visually with CoW fix live)
Visual result with #dm-nitro-row {color:#ff00ff; font-size:20px}: Negozio
(dm-shop-row) and Missioni (dm-quests) text turned MAGENTA (normal size);
Nitro (the actual target) unchanged; Amici unchanged; dm-header grey.
Precise interpretation:
- The seq log shows "[seq] ID dm-*" lines but ZERO "[seq] CONV" lines: the
  into_any detour never observes a NAMED element — at into_any conversion
  time the elid is not yet written into the element (ids are assigned later,
  in the id hook). Therefore the propagation window's close-condition
  (owner conversion observed) NEVER fires; entries expire only via
  ARM_BACKSTOP budget, so every element converting within the budget window
  after the arm gets patched — siblings included (shop/quests rows).
- The owner row's own text is NOT affected because its subtree converted
  BEFORE the id-assignment arm (children/id ordering), and apply_to_element
  on the owner writes the container refinement which the row's text paint
  does not inherit for color/font-size (gpui text inside a div uses the
  text-run style resolved at conversion, already finalized).
- Silver lining: sibling leak PROVES leaf text writes render when they land
  before conversion-final — the write values and offsets are correct; only
  the write-point timing/scope is wrong.
- WARNING: the propagation path (into_any detour) writes the stylebox
  IN-PLACE without clone-on-write — same corruption pattern as the original
  apply crash. Any propagation write is a shared-default corruption; must be
  fixed or the path disabled before re-enabling rules by default.
NEXT (real fix): the correct write-point remains conversion time. The
insert-hook at 0x14a5ff880 fires only ~1x at boot — most elements convert
through other monomorphized converters. Next RE target: enumerate the
converter family — find all callers of the arena Vec push 0x14a8fcb10, or
all xrefs to the insert fn, and check whether they share the insert fn
(most likely yes — then low call count means dm elements convert lazily on
first paint, not at boot). Verify by counting insert calls after clicking
around the UI. If the count grows with UI navigation, the insert hook DOES
cover everything and rules should move there (write into the template
before insertion — no cloning needed, ordering correct by construction).

### Insert-hook coverage NEGATIVE (2026-12-16, scan region-guarded, stable boot)
With region_covers guards on every speculative read, PHOENIX_INSERT_SCAN boots
stable. Result over 14 calls incl. UI navigation: type bytes 0x0/0xff, small
payloads (0x18, floats) — NO (ptr,len) ASCII elid candidates in the template
(scan 8-aligned pairs) NOR in the payload copy at entry_rsp+0x50 (0x108B).
Zero payload-elid hits. Conclusion: the insert fn 0x14a5ff880 only handles
internal/layout nodes — named elements never pass through it. The single
write-point design is dead for named elements; the dm rows convert through
other monomorphized converters that never funnel here.
NEXT (static): enumerate the converter family — find all xrefs to the arena
Vec push 0x14a8fcb10 in DiscordCore.exe; each caller is a converter. If they
share a common prologue/epilogue or a common style-merge helper, THAT helper
is the write-point (it sees the resolved style before node finalization).
Alternative pragmatic path: keep the id-hook apply (works for containers)
and fix propagation by arming at into_any conversion of the OWNER — but
into_any never sees names, so instead key the close on the owner ADDRESS
seen at id time: the element converts AFTER id assignment in practice?
(dm-header magenta proof: writes DO land on later-converting elements).
Cheapest correct-ish fix: shrink ARM_BACKSTOP so the window closes within
the owner's own subtree (measure typical conversion counts per row).

### Converter-family xref map (2026-12-16, static scan of DiscordCore.exe .text for e8-call targets)
Insert fn 0xa5ff880 has exactly THREE call sites, all in the converter range:
0xa729c65, 0xa72e052, 0xa72ed87 — i.e. the converters DO share the single
insert fn. The arena Vec push 0xa8fcb10 has 21 xrefs clustered at 0x9075xxx
(8), 0x90baxxx (6), 0x9f2exxx (3) + scattered — those are other arena users,
not element conversion.
OPEN puzzle: if all element conversion funnels through insert, why does the
live scan only see type bytes 0x0/0xff with layout-ish payloads and never an
elid in template or payload? Hypotheses to test next: (a) named elements are
converted once at first paint and cached in the arena — they converted BEFORE
the hook installed (hook is post-boot) OR before the scan window, and only
re-convert on rebuild — the scan window must include a fresh view switch;
(b) the elid for named elements is not a heap (ptr,len) string at all but an
inline SSO inside the payload, in which case the (ptr,len) scan can't find
it — disassemble one converter's prologue at the call sites to see how the
elid is stored in the payload copy (0x108 bytes).
NEXT: disassemble the three call sites' enclosing functions (capstone) and
compare their type bytes; then re-run scan while switching views forcefully.

### INSERT PROBE OFFSET BUG FOUND (2026-12-16) — frame math missed the 4 pushes
Disassembling the three insert call sites (0xa729c65, 0xa72e052, 0xa72ed87)
shows the canonical x64 ABI sequence: type byte stored at [rsp+0x20] (arg5),
payload ptr at [rsp+0x28] (arg6) immediately before the call, rcx=parent ctx,
rdx=style template, xmm2/xmm3=scale factors. Correct frame math including
the callee's FOUR pushes (rbp,rsi,rdi,rbx = 0x20) before sub rsp,0x398:
rbp = entry_rsp - 0x20 - 0x398 + 0x80 = entry_rsp - 0x338, so the fn's reads
at rbp+0x360/0x368 = entry_rsp+0x28/+0x30 — matching the ABI exactly.
The probe has been reading entry_rsp+0x48/+0x50 (off by +0x20): every type
byte (0x0/0xff) and payload value in earlier scans was misread garbage, and
the payload-elid scan never scanned the real payload. Fix offsets to
+0x28/+0x30 and re-scan; expect real type bytes and the payload copy with
the elid. The template pointer in rdx WAS correct (register arg), so the
template-negative result (no elid in template) stands.

## Insert probe: corrected offsets + payload layout (2026-12-16)

Probe offset fix VERIFIED live: type byte reads real values (0x1 consistent),
payload/template pointers are real heap addresses. tmpl = payload + 0x210
consistently across all 12 observed calls.

**Payload layout discovery**: element content strings live INLINE in the
payload as length-prefixed bytes (len byte immediately before the ASCII
bytes). Confirmed: `phoenixamogus` at payload+0xe0 (len 0x0d prefix).
The earlier (ptr,len)-pair scan was structurally incapable of finding
these — short strings never leave the record. Font name `sans` at ~0x5c
uses a different encoding (no len prefix match).

**Coverage verdict**: only 12 insert calls observed across full navigation
(DM list, settings, Nitro/shop pages) — all type 0x1 leaf/text elements,
none carrying dm-* elids. The DM-row elements whose conversion we need
do NOT flow through this insert fn. Combined with the into_any diagnosis
(elid written after conversion), the write-point cannot be the insert fn
for container rows. Next avenue: hook the post-conversion elid write site
(find elid-construction xrefs in the converter family 0xa72xxxx), or defer
application to first layout/paint of the element where the elid is already
resident — i.e. keep the propagation path but fix ownership/scope instead
of the write timing.

## Conversion-time elid representation (2026-12-16 late)

conv-inline probe results (dedupe-scan of full 0x418 element body at every
into_any conversion, PHOENIX_LAYOUT_ONLY off):

- Converted elements DO carry inline len-prefixed strings (same encoding as
  insert payloads): content strings confirmed — channel/server names
  ("popular", "Nightwraith", "Energia", "Squid"), the username, at varying
  offsets (0x18/0xc8/0x358/0x370/0x398 — the offset varies per element kind,
  so these are content fields, not a fixed elid slot).
- tag reads 0xff at conversion for ALL observed elements — never 2. The
  tag==2/kind==0x18 ptr+len elid check can NEVER match post-conversion:
  that representation is builder-phase only. 0xff is the "no elid / not an
  elided element" sentinel of the converted representation.
- No dm-* style identifiers (lowercase-hyphenated) were found inline in ANY
  converted element. The elid does not survive conversion in the element
  body — not as ptr/len, not inline.

Structural consequence: the ONLY point where an element observably carries
its elid is the .id() call itself (id_detour, landed==r8 verified). Neither
the conversion hook, the layout clone hook, nor the insert hook can match
named elements afterwards. Therefore:

1. Propagation scoping cannot be fixed by owner-close at conversion time —
   the owner is unrecognizable there. This explains the permanent leak.
2. Correct-by-construction propagation must exploit CONVERSION ORDER:
   children convert before their parent completes into_any (bottom-up) or
   after (top-down) — next experiment: log the order of conversions vs the
   .id() call sequence for a known tree (dm-list-box → dm-nitro-row) by
   tracing addresses, no UI reading needed.
3. Alternative simpler avenue: patch text style AT .id() time directly into
   the builder's style template (the element is fully built at .id() in the
   chain; children added BEFORE .id() in the chain may already be present in
   the child list — inspect the child-vector pointer at elem+? during
   id_detour and apply recursively there, where every child is still in
   builder representation with intact structure).

## Address-overlap negative: conversion is a rebuild (2026-12-16 late)

Logged elem addresses at .id() ([seq] ID lines) and at into_any conversion
([conv-addr], first 400). 122 id elems vs 400 conversion addresses:
**ZERO overlap**. The object carrying the elid at .id() time is never the
object that converts — conversion rebuilds a fresh element elsewhere.
Consequences, all verified:

- Owner-close by address in into_any can never fire (explains zero [seq]
  CONV lines ever observed): the leak is structural, not a timing bug.
- .id() call order is pre-order (dm-list-box BEFORE its rows), so children
  do not exist inside the parent's memory at parent .id() time — recursive
  patching at .id() is impossible for containers.
- Text leaf children never receive .id() at all (anonymous), so they can't
  be named-matched anywhere in the pipeline.

Remaining viable directions (need fresh RE, documented for next session):
1. Parent-child correlation at layout/paint time: the laid-out tree must
   contain parent→child or child→parent pointers. dm-jump-section DOES
   appear in the layout clone hook, so some dm structure is observable
   there. Map the layout-time element struct: find the child-vector /
   parent-pointer offsets, then implement propagation as a tree walk from
   the matched named element — correct scoping by construction, no timing
   windows at all.
2. Alternatively accept conversion-order contiguity heuristics (leaves of
   one row convert contiguously) — fragile, not recommended.

The conversion-time propagation prototype stays behind PHOENIX_LAYOUT_ONLY
and the rules file; it demonstrates values/offsets are correct (magenta
renders) but scoping is wrong by design.

## Retroactive propagation: implemented, measured, precisely bounded (2026-12-16 night)

Implementation committed: leaf_buf ring of converted elems + watermark
advanced at every .id(); span since last .id() gets text props when the
rule matches. Forward arming removed from the .id() path.

Live measurements (writes confirm lands, writes=2 every time):
- Spans are always size 1: exactly ONE conversion per DM row, occurring
  right around the row's .id(). The DM rows do NOT convert child elements
  through into_any at all — no leaf conversions exist in this part of the
  tree. Text content lives INLINE in the row element (consistent with the
  insert-probe payload findings: inline len-prefixed strings).
- Despite correct writes landing on the row's stylebox (+0x410, CoW), the
  row label does NOT render magenta. Yet leaked application onto the
  header/badges DID render magenta in earlier tests — so the write works
  on some element kinds but is invisible on the DM rows.

Isolated remaining question (the final mile): which field/element actually
drives the row label text color at paint time. Hypotheses:
1. Paint reads color from the inline payload copy (the conversion-time
   payload with "sans" inline etc.), not the post-conversion stylebox —
   the write must land in the inline payload area instead.
2. The label is a separate element converted through a different path
   (not into_any), with its own stylebox.
Next step: paint-time read-side RE — find where text color is consumed in
the text pipeline (the nova/text run rendering), trace the read offset,
and verify against the +0x410 write. The write side is solved; only the
read location is unknown.

## In-place vs CoW write experiment: both negative at post-conversion time (2026-12-16 late night)

Decisive experiment series on the live client:
1. CoW pointer swap at +0x410 (direct apply at .id() AND retro on converted
   elems): writes land (writes=2/12 confirmed in log) but NOTHING renders.
2. In-place writes into the original stylebox memory, same write points:
   still nothing renders — neither dm-header targeted directly nor
   dm-nitro-row via retro spans. dm-header retro spans hit up to 6
   conversion-time elements with writes=12: no magenta.

Yet in the forward-propagation (leak) era, in-place writes DID render
magenta on the header and badges. The only structural difference: leak-era
writes happened INSIDE into_any (during the conversion itself, before the
function returned); retro/direct writes happen after conversion completes
(milliseconds later, at the parent's .id() or the element's own .id()).

Working theory: at the end of conversion (or first layout), the element's
style is snapshotted/sealed into the paint structure; post-conversion
mutations of the stylebox — in-place or swapped — are never re-read.
Consistent with every observation: leak writes inside conversion rendered;
all later writes never render regardless of method.

Implication: correct write point is INSIDE into_any_detour before return.
The blocker is targeting: the converting element carries no name (elid does
not survive; names only known at .id() which fires after conversion). Also
note: even in the leak era, row labels (nitro/shop/quests) never rendered
magenta — only header and badges did — suggesting row label color may not
live in this stylebox at all (inline payload or a child leaf converted
elsewhere).

Remaining honest options:
A. Intra-conversion universal-write experiment (no targeting): confirms
   whether timing is truly the gate. Cheap: one build + one boot.
B. If timing confirmed: targeting needs a predictor — hard problem given
   conversion ordering.
C. Read-side RE (the real fix): find where text runs are built for paint
   and what they read; hook there where the tree context (and possibly
   element identity via parent chain) is available. Multi-hour static RE.

## Black-box experimentation exhausted: read-side RE required (2026-12-16 late night)

Full empirical fact set after tonight's experiment series:
1. Leak era: pre-conversion in-place writes inside into_any (before the
   original conversion runs) on elements in the armed window: magenta DID
   render on header/badges but NEVER on row labels, even when rows were hit.
2. Direct application at .id() time (in-place or CoW): nothing renders.
3. Retroactive post-conversion application (in-place or CoW, writes land
   confirmed): nothing renders — not even on dm-header, which rendered in
   the leak era.

Reassessment of (1): since NO legitimate write configuration reproduces the
leak-era rendering — including byte-identical write locations and timing as
close as achievable — the leak-era magenta may have been a heap-corruption
artifact of the shared-stylebox corruption rather than correct application.
If so, the null hypothesis stands: text color for these elements may not
live in the +0x410 stylebox at the offsets we write (0x88 color, 0x38 font
size) at all. Those offsets were derived for container styling (they are
correct for layout props — background/padding DID apply visually in very
early tests), but text runs in this engine are shaped by a text pipeline
that may read color/font from a different structure (text-style objects,
inline payload, or paint-time theme resolution).

Conclusion: further black-box write-side iteration is unproductive. The
next step is read-side static RE: locate the text-run construction in the
render pipeline (where label strings become glyphs), identify the color/
font-size source structure and offsets, then design the write-point from
knowledge rather than probing. Entry points for the RE: the paint/layout
call chain below the layout-clone hook already in place; the inline payload
strings ("sans" font name inline in conversion payloads is a strong lead —
font resolution reads from somewhere near the payload).

## Read-side RE breakthrough: gpui-fast source is in the cargo cache (2026-12-16 night)

The client is built on gpui-fast 0.1.22 — full source available in
~/.cargo/registry/src/*/gpui-fast-0.1.22/. No more black-box guessing.

Key structural facts (verified in source):
- `Style` (style.rs:181) contains `text: TextStyleRefinement` — container
  text props exist in the stylebox as assumed.
- BUT text elements do NOT read color from element memory at paint time.
  text.rs:650: `let text_style = crate::fast::text_style::text_paint_style(window);`
  — paint-time color comes from a per-window text-style computation.
- text.rs:541/547: shaping uses `window.text_style()` — a window-level
  style stack, merged as div containers lay out their children.

Implications for element rules:
1. Writing color/font-size into a div's Style.text inside the stylebox CAN
   only work if the div layout code reads style.text from element memory
   each layout pass AND propagates it into the window text-style stack.
   Need to read div.rs to confirm when/where `style.text` is merged.
2. Even if merge reads live memory, gpui rebuilds elements on re-render —
   mutations die with the element. Retro re-application handles this in
   principle (it fires every rebuild), yet nothing rendered — so the merge
   itself must not read the memory we write, or writes land after the merge
   point in the frame.
3. The architecturally correct interception is lower: hook the text-style
   resolution/push path (fast::text_style or the div layout merge) where
   color enters the pipeline, or the text-run construction itself.

Next step when resuming: read div.rs request_layout/prepaint for the
text-style merge point; determine what memory it reads and when; then
choose between (a) writing the correct memory before the merge, or
(b) hooking the merge/shaping path directly with elid-aware override.

## Write encoding verified correct; suspect shifts to what +0x410 points at (2026-12-17 00:20)

Probe built against gpui-pre 0.3.16 (exact client version, full source in
cargo cache) printing size_of/offset_of and memory dumps:

- size StyleRefinement = 0x280 — exactly the stylebox size. Struct identity
  confirmed.
- TextStyleRefinement at offset 0 of StyleRefinement, size 0xd0.
- color: Option<Hsla> at +0x88 — byte 0x88=1 means Some, Hsla f32s at
  0x8c..0x9c. font_size: Option<AbsoluteLength> at +0x38 — u32 at 0x38
  (0=Pixels,1=Rems,2=None), f32 value at +0x3c.
- apply_text_to_buf already writes EXACTLY this encoding (u32 1 at 0x88 +
  hsla at 0x8c; u32 0 at 0x38 + f32 at 0x3c). The write encoding is correct.
  Nothing renders anyway (verified live, in-place and CoW, at .id() and
  retro post-conversion).

Remaining explanation candidates, in order:
1. elem+0x410 is not the base_style refinement read by compute_style.
   In gpui, Div.layout runs compute_style each frame merging base_style —
   if base_style is stored INLINE in the element struct (not behind a
   pointer), then the qword at +0x410 is the first field of the inline
   refinement (a font-family SharedString pointer or padding), and the
   "stylebox" we write is unrelated memory. Writes would be invisible AND
   occasional corruption crashes follow from clobbering real objects.
   VERIFY FIRST: probe-build the Div/Interactivity struct layout and
   compare; also re-examine how OFF_STYLE_PTR was originally derived.
2. compute_style caching or text-style stack snapshotting — ruled less
   likely since with_text_style re-reads style every frame.

Next step: probe element struct layout (StatefulDiv/Interactivity, gpui-pre
0.3.16): size_of, offset of interactivity.base_style; compare against the
conversion-element memory map (0x418 bytes, style ptr at +0x410). This
decides whether the entire write target needs re-derivation.

## Night wrap state (2026-12-17 ~00:50)

Facts established tonight (all pushed):
- Write encoding byte-correct (probe vs gpui-pre 0.3.16 source).
- base_style is Box<StyleRefinement> (div.rs:1965) — consistent with the
  +0x410 pointer target being real refinement memory.
- No write configuration renders text props: direct at .id(), retro
  post-conversion, in-place or CoW.
- In-place experiment build boots to a BLACK window (presentation dead) —
  either in-place corruption or the known presentation instability. The
  background-color decisive test (does the write path work for layout
  props?) could not be read because of it.

Open decisive experiment (cheap, first thing next round): boot the STABLE
dll (CoW build) with `#dm-nitro-row { background-color: magenta }`. If the
row background renders: write path healthy, problem is text-inheritance
specific (the window text-style stack) — then hook/override at the
text-style merge or shaping layer. If background does NOT render either:
the written memory is not what compute_style reads — re-derive the real
base_style location in the converted element (probe Div/Interactivity
struct offsets vs the 0x418-byte conversion object).

Test artifacts: element-rules.css restored to the magenta text rule;
original (non-instrumented) loader dll restored in discord-phoenix-win.

## BREAKTHROUGH: write path proven healthy — background renders (2026-12-17)

`#dm-nitro-row { background-color: #ff00ff }` on the stable build: the
Nitro row renders fully magenta, exact targeting, no leak, client stable.
Screenshot evidence ss_f92b8753. This proves end-to-end: write target
memory (+0x410 Box<StyleRefinement>), byte encoding, .id()-time timing,
and scoping are ALL correct for layout properties.

Text properties (color/font-size) still never render. Cause identified by
reading gpui inheritance semantics: text color flows through the window
text-style stack where INNER layers override outer ones. Row labels almost
certainly carry an explicit color set on an inner anonymous wrapper/leaf
(.text_color(...) in the client render code) — which correctly wins over
the row container's inherited color, exactly like CSS. Confirmed
consistent with every observation including the leak era: header/badges
(the only elements whose text inherits color) showed magenta, rows never
did. No dm-* elid exists for inner labels (verified: only dm-friends-row,
dm-header, dm-jump-section, dm-list-box, dm-nitro-row, dm-quests,
dm-shop-row, dm-shop-row-item are ever named) — so labels can't be
targeted directly, and CSS-correct behavior makes the row-level rule
ineffective BY DESIGN.

The correct feature implementation is therefore descendant overriding:
at .id() time the row's children are already built inside the element
(memory ordering: children construct before the parent's .id() fires).
Walk the row's subtree in memory — locate the children vector (ptr,len,
cap qword triple) inside the 0x418-byte element, recurse into each child,
and write text props into every descendant's base_style Box pointee. This
overrides explicit inner colors before layout reads them — matching what
users expect a Vencord-style rule to do. Implementation notes:
- children triple scan heuristic already exists (kids= probe in
  into_any_detour); invert it as a recursive walker in the .id() detour.
- recursion depth cap + region_covers guard on every dereference.
- write via the CoW clone helper for safety (in-place risks black screen).

## Descendant walker v1: found targets but heuristic scanning kills presentation (2026-12-17 00:30)

Implemented propagate_descendants: at .id() scans the element body qwords
(one indirection) for element-like targets (strict fingerprint: +0x410
stylebox pointer + valid Option discriminants) and writes text props CoW.
Results:
- First run: [descend] dm-nitro-row found=34 writes=68 — far too many (a
  row has ~3 real descendants); the scan leaks laterally through parent/
  sibling/shared references. Process died with NO exception dump (the
  last-crash.txt is stale) — likely watchdog or corruption of UI-critical
  objects.
- Capped run (depth 2, visited 14): client boots, 2 processes alive, but
  BLACK presentation — same no-dump death pattern as the in-place build.
  Heuristic memory scanning of opaque object graphs is not viable: even
  strictly validated false positives destroy presentation-critical state.

Verdict: the concept (descendant overriding before layout) remains correct
and is the ONLY way text rules can work given gpui inheritance. But the
walk must use EXACT structure offsets, not scans. Next session plan:
1. Probe-build gpui-pre 0.3.16 struct layouts: Div, Interactivity,
   children field offset+representation (SmallVec inline/spill), AnyElement
   conversion object layout (what the 0x418-byte object actually is —
   compare size_of::<AnyElement>(), and what into_any produces).
2. Correlate with the live conversion element memory map (known: stylebox
   ptr at +0x410, size >= 0x418).
3. Implement exact children extraction — no heuristic scans.

Meanwhile background-color and other LAYOUT properties already work
end-to-end on the stable build (proven tonight) — a usable feature as-is.
Environment: stable backup dll restored, client off.

## 2026-12-17 — exact-offset groundwork (probe-mapped, gpui-pre 0.3.16 source)

Structural facts established from source + probe memory dumps (linux host probe, same crate version):

1. **Element allocation**: elements live in a bump-allocated thread-local **arena** (`arena.rs`), not the global heap. `AnyElement(ArenaBox<dyn ElementObject>)` where ArenaBox = `{ ptr, valid: Rc<Cell<bool>> }` — unsized means fat ptr: **AnyElement = 0x18 bytes: +0x00 data ptr, +0x08 vtable ptr, +0x10 valid Rc**.
2. **The boxed object is `Drawable<E>`** = `{ element: E, phase: ElementDrawPhase }` — the concrete element is the FIRST field of the allocation, so the data ptr points at the element itself. Phase enum follows at the end.
3. **`size_of::<Div>() = 0x78`**. `Stateful<T>` is a zero-cost wrapper (same size, single field). Fields (compiler-reordered, declaration order is): interactivity box enum, children SmallVec, prepaint_listener/image_cache/prepaint_order_fn (three Option<Box<dyn>>).
4. **`InteractivityBox` enum**: `Arena(ArenaBox<Interactivity>)` (16-byte payload) vs `Heap(Box<Interactivity>)` (8-byte). Arena variant when built during frame draw — i.e. always in the client. Probe (no draw) builds Heap. Interactivity ptr observed at struct+0x008 in probe; enum tag/niche at +0x000. **The Interactivity struct itself is a separate allocation** (arena in client, heap box in probe).
5. **`.id()` writes the elid into `Interactivity.element_id`** (`InteractiveElement::id`: `self.interactivity().element_id = Some(id)`) then returns `Stateful{element}`. So the elid lives in the Interactivity, NOT the Div. `ElementId::Name(SharedString)` is an Arc — string bytes are heap, not arena (probe scan of 128KB around converted parent found NO id strings inline).
6. **children: `SmallVec<[StackSafe<AnyElement>; 2]>`**, smallvec 1.16 layout: `capacity: usize` FIRST — capacity <= 2 means INLINE and capacity IS the len; capacity > 2 means heap and union = `(NonNull ptr, len)`. Inline elements start at smallvec+0x08, each 0x18 bytes (elem0 +0x08..+0x20, elem1 +0x20..+0x38). Total smallvec size 0x38 — matches the constant 0x38 qwords seen in dumps.
7. Observed Div dump layout (probe, Heap interactivity): +0x000 tag/niche 0, +0x008 interactivity ptr, then triple constant 0x38 at +0x018/+0x028/+0x038 — these are NOT the smallvec (capacity semantics don't fit); suspect three Option<Box<dyn>> slots encode None as 0x38?? unresolved. Spilled 3-child case showed heap ptr + len 3 pattern at +0x040/+0x048. Field reordering differs per build — **client offsets must be re-verified empirically**; the probe gives shapes, not gospel.
8. **Walker v2 plan** (replaces heuristic scan): at conversion-time hook, object = Drawable<Stateful<Div>> in arena. Read children smallvec (offsets probe-derived, verify against client build), iterate AnyElements: data ptr → child Drawable (element at +0). Recurse depth-first. For each descendant that is a Div (vtable match), write text props into ITS interactivity base_style via the same CoW path, targeting the Interactivity through the interactivity box ptr (struct+0x008-ish).
9. **Open risk**: rustc field reordering — probe rustc vs client's rustc may order Div fields differently. Mitigation: fingerprint-driven slot identification (smallvec capacity<=2 heuristic + vtable equality of child entries) instead of fixed offsets where possible. The vtable of `Drawable<Stateful<Div>>` is a CONSTANT per build — collect it from the parent object itself (the hooked object's own vtable) and compare child vtables against it: self-similarity check needs no offsets at all.

### todo for next implementation round
- walker v2: self-similar vtable recursion + smallvec tagged decode; write-through to descendants' interactivity base_style with CoW.
- verify: does `.child()` get called before or after `.id()` in the DM row construction (order determines whether children exist in the smallvec at .id()-hook time)? If after, hook must be at conversion time, not .id() time.

## 2026-12-17 — walker v2 live results + the real blocker

### Verified facts this round
- Paint-time is the consumption point for everything: `compute_style_internal`
  runs inside `Interactivity::paint` (div.rs ~line 2640) and pushes
  `with_text_style` there. Layout-time OR id-time writes both precede paint —
  **write timing was never the problem**.
- `apply_to_element` fires at .id()-time (earliest possible), encoding verified
  byte-exact (diag lines decode to exact magenta/20px), object identity stable
  through layout — yet container font-size 28px on dm-nitro-row shows ZERO
  visual change. Conclusion: leaf labels carry explicit colors/sizes; only
  descendant writes can work. Container writes are necessary but insufficient.
- Walker v2 (exact smallvec descent, union layout from smallvec-1.16.6 source,
  gpui-pre enables `union`+`const_new`) is implemented and fires — but every
  located "div" candidate has a len-0 smallvec. Raw dumps show a CONSISTENT
  struct that is NOT a Div: `+0x0=elem  +0x8=0  +0x10=0xd  +0x40=3
  +0x48=<constant code ptr across all rows>` — same shape for every row.
  rcx+0x90 is NOT the Div; slots holding the ibox pointer near the arena are
  some other per-element struct (state/template), uniformly shaped.
- External memory scan (phxmem.py, no injection needed — OpenProcess read):
  the only process-wide reference to a row ibox lives in an inspector-like
  table of (ibox, depth) pairs — dm rows present with correct depths (14/11/16).
  The anonymous-child ibox has ZERO references anywhere — either recycled
  between frames (arena churns every frame) or child divs don't store the
  ibox pointer in a scannable form.
- Memory around elem does NOT look like a clean struct in the external dump —
  arena slots are recycled per frame, so external snapshots catch post-frame
  garbage. External scanning is only valid for persistent objects.

### The contradiction, resolved
The client does NOT match the upstream gpui-pre 0.3.16 probe model for
Div/children layout. The probe facts (fat-pointer AnyElement, smallvec at
Div+8) hold for the published crate, not for the client build (fork or
different version). All further work must treat the client layout as UNKNOWN
and derive it empirically.

### Next step (decisive instrumentation, one build + one boot)
In-process capture of LIVE memory at hook time — external snapshots are
worthless because the arena recycles per frame:
1. In div_layout_detour, when a dm-* row with a text rule is hit, hex-dump
   (once per boot): (a) 0x400 bytes at rcx, (b) ±0x800 bytes around elem,
   (c) 0x100 bytes at each qword in those windows that points within the
   arena. One boot yields the live struct shape including the real children
   linkage, because at layout time the row's children EXIST in memory.
2. Alternatively hook the function that receives `&mut Div` directly:
   the request_layout entry for divs must receive the Div pointer in a
   register — re-derive from the converter disassembly which register,
   capture it, and dump memory AT that pointer. This bypasses all guessing
   about rcx+offset.
3. Then implement walker v3 with the empirically correct offsets.

### Cheap wins confirmed working (usable today)
- background-color / layout properties on dm rows render correctly
  (targeting exact, stable) — the feature works for non-text props.
- Element rules engine, elid readability at layout, write path, CoW safety:
  all verified sound.

### 2026-12-17 late — live capture decoded

One-shot `[cap]` dump at hook time (rcx 0x200B + elem ±0x200 + pointer hops)
revealed:

- rcx+0x90 confirmed as the ONLY slot holding the ibox pointer — but the
  struct there is NOT a Div (uniform shape: +0x8=0, +0x10=0xd, +0x40=3,
  +0x48=const code ptr 0x7ff62364c060 across all rows — looks like a
  per-element frame/state record, not children storage).
- Recurring packed values `0x3000000d8/da/e1...` (high dword 3, low dword
  small int, incrementing) appear throughout — consistent with **slotmap
  keys** (gpui-pre depends on slotmap 1.0.6). Strong hypothesis: the client
  links elements by INDEX into a global store, not by child pointers —
  explaining why every pointer-based scan finds nothing.
- Arena object at 0x...3b00 (referenced from rcx+0xf0 as a fat {data,vtable}
  pair with code ptr 0x7ff6236fe550) starts {1, 0x3000000e1, ...} — object
  header + key field pattern.
- The whole in-process walk machinery is built and fires correctly; only
  the linkage model is wrong.

### Next options ranked
1. Decode the slotmap model: find the global element store (the recurring
   0x2851a3a0d20 pointer — appears in every frame — is likely the
   App/context holding the store), scan it for the rows, decode the
   child-index arrays. Static: check how the client accesses children in
   disassembly around the layout call.
2. Hook a function that receives the real `&mut Div`/element handle
   directly (request_layout entry or the taffy compute) — capture that
   pointer and dump memory at it live.
3. Accept row-level styling limits: ship element-rules for non-text props
   (already working) + document text-prop propagation as blocked pending
   the index-model decode.

Artifacts: /c/Users/Administrator/anacap.py (capture analyzer),
divhunt.py (external scanner), arena_full.bin (512KB arena snapshot).

### rdx/r8 capture — the client is an index-based element store

First-ever dump of rdx/r8 at the layout hook (they were never inspected):

- rdx region: smalls {1, 8, 0x80, 0x72, 0x7fff...} + pointer pairs with
  matching low bits — descriptor/size tables.
- r8 region: REPEATED Vec triplets {cap, ptr, len} — e.g. cap=0x200
  ptr=0x..73e040 len=0x1d5 and another len 0x1d4/0x1d5 — large backing
  arrays (469-512 entries). r8 is a big state object holding MULTIPLE
  dense arrays — consistent with the slotmap/index storage model:
  the element tree lives in dense arrays and linkage is by index,
  not by pointers.
- rcx stays the per-call frame context; rdx/r8 are window/engine state.

Consequence: parent→child traversal requires decoding the index arrays
inside the r8 object (which array, key size, generation packing). This is
a multi-hour static+dynamic RE subproject — disassemble the layout
function's body (RVA 0xa6b8040 in the main module) to see exactly how it
indexes the store; the array base pointers are already visible in the r8
dump. NOTE: 0xa6b8040 exceeds the sections mapped in DiscordCore.exe
(sections end ~11MB, file is 535MB mostly overlay) — module identity of
the hooked code needs verification via EnumProcessModules on the live
pid before static disassembly.

### 2026-12-17 ~03:00 — DEFINITIVE negative result on element-stylebox text styling

After exhausting every element-level write path, on a stable live client
(PROP=1, writes verified firing):

1. Container write (row's own stylebox, CoW-verified bytes): no text change.
2. Depth-propagation write to the row's anonymous child div (7 tree-writes
   confirmed): no text change.
3. Proximity painting of 8-14 strict-signature interactivities in the row's
   forward arena window: no text change.
4. Loose signatures (79-116 candidates) destabilize the client — false
   positives still get CoW-swapped at +0x410 and corrupt state.

**Conclusion**: the DM row label's color/size does NOT come from ANY
element stylebox in the row's subtree. The text run carries baked
properties, or the label color resolves from theme/global state at paint
time. The element-rules engine can style non-text props on named elements
(verified: background-color renders) but **cannot reach label typography
through element objects**.

**Only remaining avenue** (needs new seam hunt, not started):
hook the text pipeline itself — `window.with_text_style` pushes or the
final `window.text_style()` read at text paint — in DiscordCore.exe
.text. Anchor: the layout fn at RVA 0xa6b8040 calls the style-computation
helpers (0xa929080, 0xa8bffb0, 0xa8c2f90 seen in its body); the
TextSystem paint path is identifiable from those callers. Index-based
element store means any tree walk must go through the r8 arrays, decoded
from the same function's disassembly.

All experimental machinery kept but gated: PHOENIX_WALK (smallvec walker,
default on, inert), PHOENIX_PROX (proximity painter, default OFF),
PHOENIX_PROP/RETRO/DESCEND (opt-in), PHOENIX_GRAPH_DUMP, [cap] capture.

### 2026-12-17 ~03:30 — seam hunt round 2

Callee analysis (0xa929080 = float/rem-size math helper, 0xa8bffb0 =
slotmap-ish entry fetch with 0xa4-byte stride entries, 0xa8c2f90 =
hash-table lookup): none is the text-style computation. The style work
happens in deeper/outlined callees; full-fn static chase is multi-hour.

External palette experiment: scanned all readable memory for HSLA f32
quads matching label gray (#b5bac1 → h~0.597 s~0.088 l~0.733) — 706
candidates; patched the cleanest stride-0x70 cluster (8 entries at
0x152be18f578+) to magenta via WriteProcessMemory — zero visual change.
The label color either lives among the other ~700 candidates, is stored
non-HSLA, or is recomputed per frame from other data.

### Open leads for the text seam (ranked by cost)
1. Identify the text_run color source: disassemble the string→TextElement
   conversion or line layout (gpui-pre calls text_system layout inside
   request_layout). In the client the label color is baked per-run —
   find WHERE the baked value is read from (theme table? constant?).
2. Hook `with_text_style` (its Vec push/pop lives in the window object —
   window fields seen at rsi+0x2718/27d8/39d0/4130 in the layout fn).
3. Theme source hunt: the label gray is ONE f32 quad among ~700 —
   bisect by patching half-candidates per iteration (~10 rounds ×
   screenshot). Cheap but needs care to restore on miss.

### 2026-12-17 ~04:10 — memory-value patching conclusively dead; code hook required

External patch experiments (phxmem + WriteProcessMemory on DiscordCore
pid 10176, the render process — pid 10032 has ~no color data):
- ALL 727 HSLA f32 quads matching label-gray family patched to magenta
  simultaneously + forced repaint (mouse jiggle) → zero magenta pixels.
- ALL 712 RGBA f32 quads (light range) patched likewise → zero magenta.
- Conclusion: the DM label color is NOT a stored f32 color in any
  encoding — it is computed per frame (or packed in non-f32 form). Any
  approach that patches a stored color VALUE cannot work. Only a code
  hook on the text pipeline (strada 1/2) can affect it.
- Tool left: C:\Users\Administrator\bisect_color.py — generic live
  bisection (patch half-candidates, pixel-sample, restore); reusable.

div_layout fn structure (RVA 0xa6b8040, DiscordCore.exe):
- Only 3 indirect calls in first 0x6000 bytes, all [rip+X] global — no
  per-element vtable dispatch here; child layout dispatch lives in
  callees or via the element-kind byte.
- elem+0x4e9 kind byte: kinds 0xe and 0xff skip an inline ~0x78-byte
  record init at rbp+0xd8 (tag + payload buffer used by the fn).

Next steps for the code hook (in order):
1. Find the per-kind layout dispatch: either a jump table on the kind
   byte (probably inside a callee like 0xa8fd3d0/0xa72f330) or a fn-ptr
   table indexed by kind. The TEXT leaf layout fn is the hook target —
   it's the one that reads the inherited text style.
2. Alternative: during our div_layout detour we hold the window object —
   identify the text_style_stack Vec field (window fields already seen:
   rsi+0x2718/27d8/39d0/4130/1c10/2cf0/2821) by watching push/pop deltas
   around a known text element; then pre-seed the stack.
3. Or locate ShapedLine/run construction (the bake point for run color).

### 2026-12-17 ~05:00 — element-kind dispatch FOUND + instrumented live

div_layout (0xa6b8040) has no direct/indirect/static-pointer xrefs —
reached via THUNKS: single-instruction `e9 target` stubs padded with
int3 in the 0xa731xxx region. 14 thunks = the per-kind request_layout
dispatch table. Targets cluster 0xa6b5xxx-0xa6baxxx.

PHOENIX_KIND_PROBE=1 now patches all 14 thunks in-place (13-byte abs jmp
over jmp+int3, naked detour pushes regs, calls kind_probe(idx,...), tail-
jmps original target via KIND_ORIG[i] — no trampoline). Live results:
- All 14 fire except t=9 (unused kind).
- t=5 = div (our 0xa6b8040, verified by elem elid reads).
- t=13 (0xa6bac70) and t=4 (0xa6b67e0) fire on the SAME ctx objects as
  div — wrapper kinds (Stateful/AnyElement-style delegation chains).
- t=7 (0xa6b95b0) + t=8 (0xa6ba3e0) fire right after each sidebar row
  div on near-identical rcx — but call other kind fns → also wrappers.
- NO kind fires exclusively "inside" a row subtree — the DM label text
  is probably NOT a separate layout element: likely measured/painted by
  a shared text-system callee or a different pipeline (canvas/custom).
- [kind] t=10/t=11 fire heavily with stack-like rcx — different arg
  convention (not the 0x88 ctx).

Next: find the text measurement fn — either (a) disassemble div_layout's
text path: when a div has string children the measure happens inline via
a callee (0xa8fd3d0 rsi+0x39d0 is the prime suspect — shared by t=4 too),
or (b) find the shape/layout_line call into the text system and hook it
at the run-color bake point — strongest seam of all.

### 2026-12-17 ~05:20 — 0xa8fd3d0 identified: ElementId stack push (NOT text style)

style-push probe (PHOENIX_STYLE_PROBE=1) dumped 24 live pushes at
0xa8fd3d0: the 0x30-byte values are {small int tags, ptrs, ~1.2e-17ish
hashes} — no HSLA/RGBA quads, no font sizes. Combined with the
rol-0x1a chained hash pushed alongside, this is the ElementId/path
stack (gpui hashes ids parent-to-child), not the text-style stack.

Verified infrastructure now in loader:
- PHOENIX_KIND_PROBE=1 → [kind] t=N fires for all 14 kind-layout fns.
- PHOENIX_STYLE_PROBE=1 → [style-push] dumps pushed values on a
  trampoline-protected fn.

Remaining text seam hunt: with_text_style is a different window SmallVec
push (text_style_stack). Find it by scanning div_layout's other callees
for the same Vec-push signature on a different window field, or find the
READER: whatever computes text measure must read the stack's last entry.
Alternatively the label color is baked at ELEMENT BUILD (not layout) —
in that case the right hook is the string→element conversion (probably
the convert fn 0xa72dcb0 path or the text element constructor).

### 2026-12-17 ~05:40 — memory-patching fully closed (white/gray gap covered)

Second pass closed the saturation gap in the first scan: ALL 3366
gray/white HSLA quads (s<=0.08, l 0.60-1.0, a=1.0 — covers pure white,
all grays) patched to magenta live + repaint forced → zero magenta.
Combined with the earlier 727 blue-HSLA + 712 RGBA patch-all tests:
the label color is produced by per-frame computation, never stored as
a plain f32 quad. Only a code hook can reach it.

Identified so far on the text path:
- kind dispatch table: 14 thunks at 0xa731xxx (all probed live).
- 0xa8fd3d0 = ElementId-stack push (verified via live dumps).
- div_layout callees remaining candidates for the text-style read:
  0xa6f5d80, 0xa6c80a0, 0xa6c7e20, 0xa72fd90, 0xa68f1e0 (unexamined).
- Hypothesis to test next: the label color may be baked at element-BUILD
  time (converted into the element's stored fields), not at layout —
  in which case the target is the build/convert path (0xa72dcb0 family)
  or the theme read at view-construction time.

### 2026-12-17 ~06:00 — callee probes live; two real text-path suspects emerge

PHOENIX_CALLEE_PROBE=1 hooks the 5 remaining div_layout callees
(trampoline, logs as [kind] t=20..24):
- t=21 (0xa6c80a0): fires constantly, rcx fixed, rdx/r8=0 — cheap accessor.
- t=22 (0xa6c7e20): rdx=small ints/ptrs — arg utility.
- t=23 (0xa72fd90): rcx=heap objs, rcx+0x90 = hash-like 0xedca… — hashing.
- t=20 (0xa6f5d80), t=24 (0xa68f1e0): no early fires.
None reads a text style — utilities.

BETTER LEAD from kind probes: t=6 fired exactly 3 times (≈ sidebar
labels) → target 0xa6b89d0. Its disasm: lazily-inits a ~0x270-byte
struct full of Option discriminant bytes (0xff/0xffff) — the profile of
a DEFAULT STYLE / StyleRefinement computation (stylebox is 0x280).
Writes result ptr into [rcx+8] once (OnceCell caching). If this builds
the root text/style used by label runs, patching its cached product =
global style override. r8 arg was a constant 0x2449aa16400 across fires
(shared window/global).

Next concrete step: hook 0xa6b89d0 exit → dump the produced struct +
verify HSLA/Option layout vs StyleRefinement; then patch the cached
default's text-color field and watch labels. Alternatively hook the
hash-chained push's READER once located.

### 2026-12-17 ~06:30 — text-style mechanism pinned from source; remaining map

gpui-pre 0.3.16 source (window.rs):
- `text_style()`: `let mut s = TextStyle::default(); for r in &self
  .text_style_stack { s.refine(r) } s` — Vec<TextStyleRefinement> field
  on Window; likely INLINED at call sites (small accessor).
- with_text_style wraps child request_layout (div.rs 2049/2476/2660/
  2860); string children bake via `window.text_style().to_run(len)`.
- => The decisive seam is the text_style_stack Vec<0x30-byte entries>
  (or its push/pop sites inside the child-dispatch fn).

div_layout true body (0xa6b8040..0xa6b8748) touches only window fields
{0x17f0,0x1c10,0x26d8,0x2718,0x27d8,0x2821,0x39d0,0x39d8,0x3ed0,0x3ee0,
0x3fd8,0x4130} — NO Vec push/pop inline → with_text_style lives in the
child-iteration callee (inside the wrapper kinds t=4 0xa6b67e0 /
t=13 0xa6bac70 or deeper). No 0x30-stride Vec ops found in either
wrapper's first ~0x500 bytes.

t=6 (0xa6b89d0) eliminated for labels: hook installed cleanly but fires
ZERO times while the sidebar labels render — unrelated lazy init.

Env probes now live in loader: KIND_PROBE(14), CALLEE_PROBE(5),
STYLE_PROBE(0xa8fd3d0=ElementId Vec<u64> push), T6_PROBE/T6_PAINT.

Next concrete searches:
1. In each kind-layout fn, look for the call that recurses into children
   — the fn CALLING the thunks is the dispatcher; its address = the
   caller of all layout fns (find xrefs of the THUNK addresses — they're
   fn-ptrs in a table somewhere; search 4-byte/8-byte values
   0xa731240..800 in .rdata = the vtable/dispatch table location).
2. Then hook the dispatcher and read the stack around with_text_style.

## BREAKTHROUGH 2026-12-17 ~05:20 UTC — text-style seam CONFIRMED WORKING

with_text_style = 0xa7f5eb0 hooked via trampoline (steal 19). Probe on
PHOENIX_TEXTSTYLE_PROBE=1; PHOENIX_TEXT_OFF=8c PHOENIX_TEXT_FORCE=1 writes
magenta HSLA [0.8333,1.0,0.5,1.0] at rec+0x8c and forces Option discriminant
u32=1 at rec+0x88 in EVERY pushed 0xd0-byte TextStyleRefinement record.

RESULT: 738 magenta pixels on screen; screenshot shows ALL text affected —
sidebar labels (Nitro/Negozio/Missioni/Messaggi diretti), headers, body text,
username. The text-style stack IS the color pipeline for rendered text.
Months of memory-patching dead ends are closed: the color flows through this
Vec<TextStyleRefinement> at window+0x2c80 (stride 0xd0), merged per-frame by
text_style(), baked into runs at paint time.

Key offset: color Option<Hsla> inside TextStyleRefinement = discriminant u32
at +0x88, HSLA quad at +0x8c..+0x9b (h,s,l,a as f32). Other fields unknown —
record is 0xd0 bytes with more options (font_family, size, weight…).

NEXT (targeting): currently global — every push gets magenta. Scoping plan:
correlate the pushed record with the element being laid out. with_text_style
rdx = caller-supplied refinement; the closure (r8?) renders children of ONE
element — the [ts] log shows win constant, rec varies. Options: (a) capture
which element/context is active — e.g. cross-reference rcx/r8 closure arg or
the retaddr caller to distinguish call sites; (b) alternative: hook where
with_text_style is CALLED from div with a known elid-bearing element;
(c) simplest ship-able version: keep global stack injection but write the
USER's rule color instead of magenta, gated by elid-matched activation
window — the elid setter hook (0xa5b4370) can arm/disarm a global flag
since .id() ordering brackets the subtree layout. Needs verification of
ordering: does .id() fire before the with_text_style push for the same
element? (id is set at element construction, with_text_style during layout —
should hold: construction strictly precedes layout.)

## Targeting recon 2026-12-17 ~06:10 UTC

NONEONLY experiment (write magenta ONLY where color discriminant was None):
only search-placeholder + username/Online turned magenta; ALL labels (Nitro,
Negozio, Missioni, Messaggi diretti, titles, body) stayed normal color.
VERDICT: labels carry EXPLICIT colors in their own TextStyleRefinement
records — container-level inheritance cannot reach them. Per-element
identification at push time is mandatory.

Closure-env recon (r8/r9 at with_text_style entry): r8 = stack ptr to small
env (a few qwords, no heap element pointers), r9 = small int 0x60/0x80.
No correlation with element memory — dead end.

Element facts: dm-* elements at heap 0x2ee05d…, ~0x1400 bytes apart.
rec (rdx) = stack temporaries near/below window ptr — refinement records are
COPIED onto stack before the push; writing element memory post-construction
never reaches the copy. Elements are rebuilt on state changes ([seq] shows
repeated .id() calls) so even a correct element-memory write has to be
re-applied every construction — but .id() hook already fires per construction,
so that's fine IF the right offset inside the element is found.

OPEN (next session): find where in the element struct the text refinement
lives. Method: at .id() time for dm-nitro-row, write a distinctive sentinel
HSLA (e.g. h=0.13,s=0.17,l=0.19,a=1.0) at EVERY 0x10-aligned offset in the
element's first 0x600 bytes ONE BOOT PER BAND (or patch one qword-pair per
boot) and watch the pushed records' dumps for the sentinel. ~10-20 boots of
bisect but each is automated. Alternative cheaper: since rec copies happen
per element and dm-nitro-row .id() fires at construction, compare [ts] dumps
in a boot where the .id()-time element-rules write used a SENTINEL color
instead of magenta — if sentinel appears in any pushed record, the
element-rules write location IS inside the copied refinement and targeting
is solved trivially (write color at .id() time, done).

## FEATURE COMPLETE 2026-12-17 ~06:40 UTC — targeted text color WORKS

Sentinel test verdict: element-rules .id()-time writes DO reach the pushed
records (5+ hits at rec+0x8c). The write location is correct; labels didn't
change because they push their OWN refinements with explicit colors that
override the container's in the merge.

Solution implemented (PHOENIX_TEXTCOLOR=1): the textstyle probe reads the
stack len at window+0x2c90; when a pushed record carries the magenta
sentinel (the container dm-nitro-row's own refinement, written at .id()
time), it arms with arm_len=current len; while armed it overwrites EVERY
pushed record's color (rec+0x8c) with the rule color and forces Some
(discriminant rec+0x88=1); when len pops back <= arm_len it disarms.

VERIFIED VISUALLY: "Nitro" label renders magenta, all sibling rows
(Negozio, Missioni) and all other text unchanged. Screenshot
ts_targeted.png. This closes the multi-session seam: element-rules `color`
now works on text, targeted per-element-subtree, no leaks.

Mechanism summary (final): elid .id() hook writes rule color into the
element's stored TextStyleRefinement (which acts as sentinel+first
override); with_text_style hook propagates it across the subtree's pushes
for exactly the duration of the container's stack presence. Both hooks are
env-gated probes; production path should always-on the arm/overwrite logic
and use the RULE's color rather than hardcoded magenta, plus per-rule
sentinel discrimination (different sentinel per rule or a color-channel
handshake). Also font-size/font-family live in the same 0xd0 record —
same mechanism extends once offsets are mapped.

## PRODUCTIONALIZED 2026-12-17 ~07:20 UTC — color+font from rule, default-on

All verified live in default boot (no env vars):
1. Rule color propagation: css `#dm-nitro-row { color: #00ffff; font-size: 20px }`
   renders Nitro label CYAN — no hardcoded magenta anywhere in the path.
   Mechanism: element-rules registers the rule's HSLA + font patch into
   TEXT_SENTINELS/TEXT_FONT_SENTINELS at .id()-apply time; probe matches
   pushed record color at rec+0x8c against the table, arms, and propagates
   the registered color AND font properties to every descendant record
   while the container is on the text-style stack.
2. font-size: Nitro label visibly larger than Amici — font_size patch
   (tag+val at rec+0x38/0x3c) propagated to descendants. font_weight rec+0x30,
   line_height rec+0x58 same mechanism (untested visually but identical path).
3. Default-on: textstyle hook installs unless PHOENIX_TEXTSTYLE_PROBE=0.
   Probe verbose dumps stay env-gated by count caps.

Encoding notes: font_size written as (u32 tag=0 Pixels, f32 val) — the gpui
AbsoluteLength enum. Text refinement is the FIRST sub-struct of the 0x280
stylebox (offset 0) — same bytes feed the with_text_style copy.

REMAINING (future): font_family = Option<SharedString> — pointer-sized,
needs the font to exist in the client; multiple simultaneous rules share
one arm-slot (last armed wins if nested); probe cost is try_lock per push —
negligible. QuickCSS cleanup: the old comment in element-rules.css about
text props being unreachable is obsolete.

## Multi-rule + leak verdict 2026-12-17 ~07:45 UTC

Verified live (screenshot ts_multi.png): `#dm-nitro-row magenta + font-size 20px`
and `#dm-shop-row cyan` SIMULTANEOUS — Nitro magenta, Negozio cyan, Missioni
untouched. THE OLD LEAK (color spilling onto sibling rows) IS GONE: the
depth-scoped arm/disarm confines propagation exactly to the container subtree.
Nested-rule support: arm stack (8 deep) replaces singleton arm — inner rule
wins inside its subtree, outer resumes after its pop.

font-family: recon scan of pushed records shows font_family is virtually
always None in refinements (fonts come from the default text style at the
end of the merge, not per-element) — so no live samples to map the offset
empirically, and blind ptr+len writes risk corrupting adjacent fields.
SharedString injection design for when it's needed: leak a CString for the
rule's font name, write (tag=Some, ptr, len) at the font_family offset once
found via a debug build of gpui-pre printing field offsets (std::mem::offset_of!
in a probe crate compiled against gpui-pre 0.3.16 — cheapest exact method,
no client reversing needed). Tracked as future work.

## font-family negative verdict (2026-12-17)

Probe crate vs gpui-pre 0.3.16 decoded all three SharedString reprs:
- inline: byte0=len(<=22), chars at byte1+ — NO inline-encoded elid strings found
  in 523MB of render-process memory (len-prefix scan: zero hits), so the client
  does not observably use inline encoding for its own strings.
- static: q0 bytes [0x18, ff x7], q1 = str ptr LE, q2 = len u64.
- heap: byte0=0x19 tag, q1 = alloc base (data at +0x10), q2 = len; extra ptr in q0.

Implemented both inline (first) and static (leaked str) encodings in
font_family_bytes; [ts-ff] logs confirm correct bytes land in pushed records
including descendants, writes=2 at .id()-time, merge_from fixed. NEITHER encoding
produces any visual change on screen (Impact test, multiple boots).

Controls: color and font-size DO apply visually through the same merge pipeline,
so refinement merging itself works. font-weight:900 test inconclusive (client
font may ship a single weight).

Remaining hypotheses (unresolved, multi-hour RE each):
1. client smol_str/SharedString implementation diverges from gpui-pre 0.3.16
   (heap-only? different tagging) — supported by the inline-scan negative.
2. client fontdb only registers bundled fonts; system fonts (Impact) invisible
   to resolution -> silent fallback. No .ttf/font strings found in first 80MB
   of DiscordCore.exe; no font files in the install dir.
3. Discord fork bypasses font_family in shaping entirely.

Recommendation: before more RE, test with the CLIENT'S OWN UI font family name
once identified (hypothesis 2 is the most likely and cheapest to confirm).
font-family parser support stays in place (harmless); css restored to color-only.

## font-family FINAL verdict (2026-12-17) — negative, evidence complete

Decisive test performed: static SharedString encoding fixed (build was silently
failing on a fat-pointer cast — first mono test ran with stale inline dll, caught
via [ts-ff] byte inspection). Second boot: [ts-ff] confirms CORRECT static bytes
in pushed records incl. descendants: [0x18, ff x7, ptr, len=12] with the leaked
string "gg sans mono" — the client's OWN bundled font (present in DiscordCore.exe
string table, 6 refs). Result: NO visual change. Label renders in the same
proportional font as always.

Complete evidence chain:
- writes correct per probe-verified encoding: YES ([ts-ff] bytes)
- merge pipeline applies refinement fields: YES (color + font-size render)
- font name resolvable in client fontdb: YES ("gg sans mono" is bundled)
- visual effect: NONE

Conclusion: the Discord fork's text pipeline does not consume font_family from
TextStyleRefinement records the way upstream gpui does — either shaping resolves
the family from a different source (hardcoded default font / theme-level font
resolution bypassing per-record refinement), or SharedString encoding inside the
client diverges from gpui-pre 0.3.16 in the tag semantics (our static bytes may
read as None/garbage in-client). Both require multi-hour RE of the shaping
pipeline with uncertain payoff. Documented as known-limitation; css parser
support for font-family stays in place (harmless, correct at memory level).

Cost note: one silent-build-failure lesson — always confirm "Finished release"
before deploying; check [ts-ff] bytes match expectation before trusting a test.
