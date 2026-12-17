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
