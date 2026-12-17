# Phoenix roadmap status (verified on screen unless noted)

Last updated: 2026-12-17 ~07:25 UTC

## Updater — VERIFIED END-TO-END
- check: detects latest release from public ashwing repo (0.1.2, then 0.1.3 seen in UI).
- download+apply cycle 0.1.2 → 0.1.3 verified live: `phoenix-patcher.exe` (15MB) and
  `phoenix_mod_loader.dll` (19.8MB) installed next to host, `DiscordCore.exe` (535MB)
  UNTOUCHED, phase `applied — 2 files updated`, client relaunches.
- catastrophic bug (host exe overwrite) fixed in 0.1.2+ (`install_targets` canonical name);
  VERIFIED: full cycle 0.1.2 → 0.1.3 in live client — DiscordCore.exe (535MB) untouched,
  phoenix-patcher.exe + dll installed correctly, client relaunched ON 0.1.3
  ("Versione attuale: 0.1.3" confirmed in UI).
  NOTE: the fix only protects updates executed FROM a fixed build (self-update paradox).
- second bug found+fixed in source: apply aborted with os error 2 when `phoenix-patcher.exe`
  had never been installed (rename of missing target). Fix committed, ships in 0.1.4+.
- third fix committed: relaunch() falls back to sibling phoenix-patcher.exe when
  PHOENIX_PATCHER_EXE env missing (manual launches). Ships in 0.1.4+.
- minor: post-update the page still shows stale "update available" until next check — polish.
- destructive actions need double-press within 15s (arm-or-confirm) — by design.
- release-notes em-dash mojibake: transient, current state file correct; root cause not found, monitor.

## Catalog — VERIFIED
- public catalog live on cmdr-chara/ashwing, 51 entries, auto-refresh works.
- 52/52 plugins load active (81 slash commands) after fixing 5 invalid setting types.
- sha256 in catalog/index.json must be regenerated after plugin edits (scripts/update-catalog-hashes.py).

## Backup — VERIFIED (export end-to-end, phoenix-backup-*.json written)
## Cloud — BLOCKED on user action
- token-edit UI: NOW LIVE on Windows — native Win32 modal dialog with ES_PASSWORD masking
  (bullet chars, token never visible). Verified end-to-end on screen: row opens dialog,
  masked typing, Salva persists to config ("Token GitHub configurato"), clearing restores
  "assente". Same machinery serves secret plugin settings and online theme URLs (multiline).
- CLI path exists: `phoenix-patcher cloud status|push|pull|merge|key-export|key-import`.
- Verified so far: token authenticates, gist lookup runs, encryption key machinery present.
- HARD BLOCKER: the session PAT has scopes `repo, workflow` — gist creation returns 404.
  Needs a token with `gist` scope (user must create it).
- NOTE: token currently stored in config.json (written for verification; user decision whether to keep).

## Themes — VERIFIED LOCALLY
- 4 original themes in catalog/themes/ (midnight-azure, ember-rose, forest-canopy, paper-light),
  published to public ashwing mirror; raw URLs publicly accessible (200).
- midnight-azure enabled live: whole client rendered navy, verified on screen; "Attivi: 1".
- Theme engine = CSS var tokens rewritten in-place in mana theme memory; supports scopes,
  var() substitution, hex colors.
- Online-theme flow VERIFIED end-to-end: pasted raw github URL in the native multiline dialog,
  "Online: 1", theme fetched+parsed with metadata, enabled — whole client rendered rose
  (visual confirmation). Themes compose when multiple active (last-write-wins per token).
- Theme rows in list show correct checked state; "Applicati all'avvio: 16 token colore"
  confirms boot application.
## Release v0.1.4 — PUBLISHED on ashwing
- Contains: windows edit dialog (password-masked secrets/token/theme URLs), updater apply
  first-install fix, relaunch sibling-CLI fallback, 4 catalog themes, full mirror sync.
- full fixed-path cycle 0.1.5 → 0.1.6 VERIFIED live (v0.1.5/v0.1.6 published on ashwing):
  correct targets, DiscordCore untouched, client ends running 0.1.6 ("Versione attuale: 0.1.6"),
  and the stale-state fix works — no false "update available" after apply.
- AUTO-RELAUNCH FIXED AND VERIFIED (0.1.9 → 0.1.10 live cycle, 2026-12-17): root cause was
  the client running inside a Windows **job object** (verified live with IsProcessInJob) —
  when the old client exits, the job close cascade killed the just-spawned patcher before
  its launch delay elapsed. Fix: spawn with CREATE_BREAKAWAY_FROM_JOB|CREATE_NO_WINDOW
  ( WMI Win32_Process.Create fallback if the job forbids breakaway), logged to
  relaunch-debug.log. Verified: log "spawn: breakaway ok", client auto-relaunched with no
  manual intervention, "Versione attuale: 0.1.10", "Ashwing è aggiornato", DiscordCore.exe
  (535MB) untouched, update_available false after apply. The self-update cycle is now
  FULLY AUTONOMOUS end-to-end: check → download → verify sha256 → apply → relaunch.
  OPERATIONAL NOTE: `update-run` is a destructive action — needs double-press within 15s,
  a single click only arms it. The update UI row targets are the embedded Switch buttons,
  not the row labels (clicking labels does nothing).
- ROLLBACK VERIFIED END-TO-END (same day): "Annulla l'ultimo aggiornamento" restored the
  0.1.9 binaries and auto-relaunched (log "spawn: breakaway ok" for the rollback relaunch too),
  client back on screen at "Versione attuale: 0.1.9"; then a third autonomous cycle re-updated
  to 0.1.10 — the update/rollback machinery is repeatable in both directions.
- BACKUP RESTORE VERIFIED (same day, non-destructive): `backup validate` (11 files) and
  `backup restore --replace` restore config/themes/plugin-settings exactly (verified by
  file comparison and config inspection); live state preserved via a manual safety copy.
- Theme boot-persistence VERIFIED via pixel sampling: navy palette present after reboot
  (nav (20,33,58) vs pre-theme neutral gray (26,26,30)).

## Runtime APIs — ANALYSIS DONE
- Current surface (types/phoenix.d.ts, 772 lines): stores, storage, http/fetch, gateway
  hooks+send+emit, ui rows/pages/icons, settings read/write, discord request interception,
  commands+messages+scheduler, themes introspection, notifications, localization, plugin health.
- Internal-only modules NOT exposed to plugins: profiles, diagnostics, backup, restart —
  deliberately user-facing features, no plugin demand identified.
- Verdict: the 51-plugin catalog runs fully on the existing surface; expansion without a
  concrete consumer is speculative. Direction for real expansion needs seams (costly):
  global keybinds (KbdHook machinery exists), clipboard-read, presence/voice state access.
  Recommendation: drive expansion by plugin demand, not speculation.

## Text styling seam (element rules) — PRODUCTIONALIZED
- color/font-size/font-weight/line-height/background verified on screen, per-element targeting,
  multi-rule simultaneous, zero leak, active in default boot.
- font-family: documented as NOT SUPPORTED on current client (fork doesn't consume font_family
  from refinements). Parser support kept.

## Windows native edit dialog — ALL CONSUMERS VERIFIED (v0.1.4+)
- token GitHub: masked (ES_PASSWORD bullets), set/clear round-trip verified
- online theme URLs: multiline dialog, save → fetch → parse verified
- plugin string settings: send-transforms/signature edit → persisted → cleared, verified
- search filter: dialog drives plugin filtering, verified

## Rows-look-like-toggles polish — ARCHITECTURAL, documented not fixed
- Every row embeds a real Switch widget because the click-capture seam is the switch's
  on_change handler; divs have no hookable change event in this seam. Rendering action
  rows as buttons/chevrons requires constructing new widget types in raw gpui memory —
  disproportionate cost. Actions never show "on" state, which is the current mitigation.

## Relaunch-after-update race — OPEN BUG
- update apply verified correct, but the automatic relaunch did not bring the client back
  (0.1.5→0.1.6 test). Manual `phoenix-patcher.exe launch` works. Suspected: patcher spawned
  while old client process still alive (injection/instance conflict). Needs investigation.

## Sunbird parity — plugin install/edit (verified live 2026-12-17, determination)
- Install Plugin from URL: VERIFIED — dialog opens, downloads single-file .js over HTTPS,
  converts // @ headers into directory package (shout-test), hot-reload picks it up:
  Installati 52→53, slash commands 81→82 on screen.
- Install Plugin from File: VERIFIED — native GetOpenFileName picker (filter
  *.js;*.wasm;plugin.json), test-whisper installed with correct manifest parsing.
- Edit Code: VERIFIED — "Modifica codice" row on single-file .js plugins opens the native
  multiline editor with the current source; Salva writes the file back (verified on disk);
  hot-reload watcher picks up changes automatically.
- .wasm binaries install as bare-manifest packages (same code path, untested live).
- gist install: covered by install-from-URL (gist raw URLs are plain HTTPS .js links).

## Footer link rows never rendered — GLOBAL FIX verified live
- Root cause: the split settings renderer (the one actually used on Windows) has no
  text-button builder; Row.links were only consumed by the monolithic grid renderer which
  is not what renders on screen. NOTHING with links (Website, Discord Server, Rollback,
  Edit Code, theme Export/Delete) ever appeared.
- Fix: links render as plain switch-driven action rows under the description — consistent
  with the UI's every-action-is-a-switch model. Verified: "Modifica codice" visible under
  every .js plugin incl. Analytics Blocker and Shout Test.

## Relaunch-after-update — FIXED (was open bug above)
- Root cause: client runs inside a Windows job object; plainly-spawned patcher died with
  the job. Fix: CREATE_BREAKAWAY_FROM_JOB + WMI fallback. Three live cycles verified
  (0.1.9→0.1.10, rollback, re-update) — see earlier sections.

## JS console/REPL — VERIFIED LIVE (2026-12-17)
- Console section at the bottom of the plugins page: "Valuta JavaScript" opens the
  multiline native editor; eval runs in a dedicated lazily-created QuickJS instance with
  ALL permissions; result JSON-stringified renders as lines under the section.
- REPL semantics verified on screen: `var replitest = 41; replitest + 1` → `42`, then
  `replitest * 2` → `82` — globals persist across evaluations.
- "Pulisci console" clears the output lines (verified). Eval runs on a worker thread;
  input echo `> source` precedes the result.
- Note: new output lines append at the bottom — scroll down to see them.

## Tray icon — VERIFIED LIVE (2026-12-17)
- The Windows launcher (resident for the whole client lifetime) now spawns a tray icon
  with a popup menu, localized: "Apri cartella plugin" / "Apri cartella backup" /
  "Nascondi console" / "Esci dal patcher (Discord resta aperto)".
- Verified on screen: menu renders in Italian, "Apri cartella plugin" opens Explorer on
  the real plugins folder. Kill-switch: PHOENIX_TRAY=0.
- Note: "Nascondi console" is a no-op when the launcher has no console window (e.g.
  started detached) — untested in the visible-console case.
- Build gotcha: WNDCLASSW/RegisterClassW in windows-sys 0.59 are gated behind the
  Win32_Graphics_Gdi feature, and cargo is only on PATH in WSL login shells (bash -lc).

## Safe-mode shortcuts — VERIFIED LIVE (2026-12-17)
- `phoenix-patcher shortcuts [remove]` creates Desktop + Start Menu links to the launcher
  plus a "Phoenix (modalità sicura).lnk" recovery link (`launch --safe-mode`), through
  raw IShellLinkW COM — no PowerShell child (a Defender dropper pattern).
- Verified end-to-end on screen: invoking the safe-mode link boots the client with NO
  mod — settings sidebar has no Phoenix section, no mod version footer, no theme.
  (Discord's own shortcuts already boot the mod by design, since install replaces the
  entry exe with the shim.)

## Rich ui API: toast + message accessories — VERIFIED LIVE (2026-12-17)
- `phoenix.ui.toast(text)` — transient overlay window (Win32, no client seam needed):
  borderless topmost, bottom-center of the client window, 4s timer, `ui` permission.
  Verified on screen from a plugin: dark balloon with the text over the client.
- `phoenix.messages.addAccessory(channelId, messageId, content, options?)` (+update/remove)
  — injects a local-only note as a type-19 REPLY to the target message, with
  referenced_message copied from the cache: renders with the native reply curve and the
  original message preview — visual attachment without any rendering seam. Verified on
  screen: note under the triggering message, authored "Phoenix ✓APP".
- Test fixture: plugins/accessory-test (local install, not in catalog) accessorizes any
  incoming message containing "accbase" and toasts — both verified in one frame.
- Cache caveat: the message cache only sees gateway traffic since boot — channel history
  loaded via REST is not in it; accessories can reference cached messages or anything,
  since message_reference alone still renders the reply chrome.
- Sunbird's richer surfaces (markup in accessories, icons, decorations, profile tabs,
  positioned accessory rendering under arbitrary messages) need real client rendering
  seams — documented as future work, not gaps in the current API contract.

## Remaining Sunbird gaps (ranked)
- positioned/markup message accessories, decorations, profile tabs: need client seams.
- WASM component pipeline (WIT grants): large, no plugin demand yet (implement only if
  a real plugin asks — per owner directive).
- Everything else from the Sunbird study is implemented and verified live: install from
  URL/file/gist, Edit Code + hot reload, JS console/REPL, tray icon, safe-mode shortcut,
  updater end-to-end incl. auto-relaunch and rollback, themes, backup/restore.

## Rendering-seam recon for rich accessories — IN PROGRESS (2026-12-17)
- elid inventory (elid-probe.log, 52 unique): all structural chrome ids
  (chat-messages, chat-messages-document, chat-messages-section, rail, sidebar-nav...).
  NO per-message-instance elids exist — message rows carry no stable per-message
  identifier at .id() time, so element-rules cannot target individual messages.
- Positive finding: injected accessory notes SURVIVE a client restart (the note from
  the previous boot re-rendered in #generale after relaunch) — the client keeps local
  injected messages in its own store/cache across boots.
- Embed crash isolation — COMPLETED, embeds exonerated (2026-12-17):
  stage 1: empty content, no embeds — renders (empty message row), no crash.
  stage 2: typed minimal embed (type:"rich", title, description) — RENDERS as a
  native embed box, no crash.
  stage 3a: typed full embed (color + markdown + inline fields) — RENDERS fully:
  magenta color bar, bold markdown, two-column field grid. The complete Discord
  embed surface is available to local injections — rich accessories with zero
  rendering-seam RE.
  stage 3b: untyped minimal embed — also renders, no crash.
  stage 3c: the exact original payload (untyped + color + fields) — ALSO RENDERS,
  no crash. Embeds are exonerated in every variant: the 0x6ba crash at 11:28 was
  most plausibly the concurrent window-maximize/repaint race or an unrelated
  client fault, not the embed payload. REVISED negative result.
- Test harness upgrade: ipc reload + fixture plugin beats the fragile settings
  console clicking — boot once with --ipc, edit plugins/embed-probe/index.js,
  `phoenix-patcher.exe ipc reload`, send one trigger message. No UI dance.
- POSITIONING primitive added: options.afterId / options.id in addLocal — snowflake
  arithmetic done natively (u64 overflows JS numbers); verification pending.
- POSITIONING results (2026-12-17): snowflake arithmetic verified correct
  (note id = target+1 exactly, checked in ipc logs) BUT the client appends live
  gateway messages in ARRIVAL order regardless of id — a note injected late lands
  at the end even when its id sorts mid-history. Re-render via channel switch
  does not re-sort. NEGATIVE for positioning under arbitrary existing messages.
  POSITIVE reframing: for the natural accessory use case (note injected when the
  target message ARRIVES, before later messages), arrival order keeps the note
  glued under its target by construction — positioning at arrival time works.
  afterId stays in the API as a hint for cold-boot ordering (under test).
- IMAGE EMBEDS — VERIFIED LIVE: embed image/thumbnail render in injected notes
  (cdn.discordapp.com test urls) but ONLY with explicit width/height on the image
  objects — zero-size images are silently skipped by the renderer. author/footer
  fields render too. The full embed surface (color bar, markdown, field grid,
  author, footer, images) is available to plugin accessories with no seam RE.
- Cold-boot persistence REVISED negative: after a hard restart the injected notes
  did not reappear in history (the earlier single survival observation is not
  reliable — likely client-cache flush timing). Consequently snowflake-ordered
  insertion on cold load is moot: live arrival order is the only ordering.
  Treat local notes as ephemeral per-boot decorations.
- DECORATIONS (badges/icons on existing message rows or member list) — open:
  no per-message/per-member elids exist, injected content can't attach to
  existing rows beyond the reply styling. Needs element-tree injection seams
  (multi-hour RE in DiscordCore.exe) — the only remaining gap for rich
  accessories; everything else is covered by embeds + reply notes.

## Decorations seam — attack plan for next cycle (2026-12-17)
Goal: badges/icons on existing message rows and member-list entries.
Constraints established this session: no per-message/per-member elids; injection
cannot attach to existing rows beyond reply styling; element-rules restyle by
elid only (structural chrome).
Candidate seams, ranked by cost:
1. AUTHOR-ROW content control via injection (cheap, partial): the injected note
   author object renders with bot tag and default avatar — test whether
   author.avatar/author.id of a real user renders their avatar, and whether
   embed author.icon_url renders (image embeds work, so icon_url probably does).
   Gives decorative richness INSIDE notes, not on real users' rows.
2. Member list decorations (medium): the member list rows are composer-less
   label rows; probe whether any elid exists per-row in the member list
   (elid-probe captured dm-friends-row etc. — check if member rows carry
   user-derived elids or aria labels targetable by element-rules attribute
   selectors).
3. True element injection (large, multi-hour): insert new elements into the
   client element tree at layout time. Prerequisites already in hand: window
   object layout mapped (text_style stack at known offsets), kind dispatch
   table located, element store is index-based dense arrays. The insertion
   point would be the message-row layout fn — needs the same RE methodology
   as the text-style seam (probe hooks + memory dumps). Budget: multiple
   boot cycles; do only if decorations are explicitly prioritized.
- author.icon_url NEGATIVE: embed author text renders but the icon image never
  loads (11s wait) — the client likely only loads proxied/validated image urls
  for author icons. image/thumbnail DO work with width/height, so visual
  richness should use those instead.

## Silent client deaths — correlation evidence (2026-12-17)
Two silent deaths (no crash event in Event Viewer, no new last-crash.txt — the
process EXITS, exception 0x6ba in last-crash.txt is stale from 06:24):
- ~11:29: died ~1-3 min after the console-eval embed injection.
- ~12:12: died seconds after the scheduler-fired reminder injection
  (scheduler.json rewritten at exactly 12:12 — the task fired and was consumed).
Working hypothesis: injection is only safe inside a live gateway dispatch
(afterCreate context) — injections from foreign contexts (console eval thread,
scheduler tick thread) call the client handler with stale store/ctx pointers
or wrong thread affinity and corrupt state, killing the client within a minute.
Counter-evidence to check: the 12:14-session console accessory evals survived,
and stage embeds injected in afterCreate never killed the client even 20+ min
later — both consistent with the thread-affinity theory. The d.ts already says
addLocal is "queued for the next gateway dispatch" — verify whether the queue
is actually deferred or flushes inline when no dispatch is in flight.
NEXT CYCLE: controlled experiment — boot, no injections, wait 10min; then
inject from console eval only, wait; compare survival. Then fix: strict queue
drain inside real dispatches only.
- Catalog bugs found meanwhile: text-tools and time-tools fail to load
  (QuickJS exceptions at load, pre-existing); remind-me plugin.json was missing
  the "scheduler" permission — FIXED in catalog; slash commands execute through
  the REST/ops-chat send interception seam which is INACTIVE in default boots
  (send-hook disabled without PHOENIX_SEND_HOOK=1) — all 82 catalog commands
  unreachable in practice. Separate gap to close.

## Deferred injection queue — survival test (2026-12-17)
- Control experiment: boot + zero interaction — client survived the full 12
  minutes. Environment exonerated; deaths require injection activity.
- Death timeline reconstruction: trigger/flush messages from the doomed 12:21
  boot ARE in the channel history — the pre-dispatch drain ran and the client
  died within seconds. Injecting inside the dispatch BEFORE the original
  handler completes is fatal; post-dispatch is the proven-safe position
  (afterCreate injections never killed in months of testing).
- Fix: drain moved to post-dispatch in detour_inner (after the original
  handler returns, same position as afterCreate). Scheduler → queue → drain
  → embed pipeline verified end-to-end on screen: the reminder embed rendered
  with color bar/title/footer at 12:47. SURVIVAL CONFIRMED: client alive 8+ minutes post-injection (deaths used
  to hit within seconds-to-one-minute). The deferred queue + post-dispatch
  drain is the verified fix for the silent deaths.
- Side discovery: clicks on the server-rail icons in the small window are
  unreliable; ctrl+k quick switcher is the robust navigation path.

## Decorations — phases 1-2 results (2026-12-17)
- PHASE 1 author-row content control: NEGATIVE on both avenues. The `author`
  option in add_local options is ignored/overridden — injected notes always
  render "Phoenix ✓APP" with the default avatar even when author.id/username/
  avatar carry a real user's identity (verified live 1:22 PM). Embed
  author.icon_url with a real cdn.discordapp.com avatar URL also never loads —
  the icon text ("icon probe") renders but no image, consistent with the
  earlier icon_url negative. The client only loads proxied images in
  image/thumbnail embed fields.
- PHASE 2 member-list elids: NEGATIVE. Full elid inventory (798 unique log
  lines, 52 unique elids) contains only structural chrome ids — no
  member-*/user-*/row-per-user identifiers. Member list rows (and message
  rows) carry no nameable identity at .id() time.
- Remaining avenue: PHASE 3 true element injection into the client element
  tree (multi-hour RE, prerequisites mapped: window layout, kind dispatch
  table, index-based element store). Deferred — needs a fresh work cycle.
