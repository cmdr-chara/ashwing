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
- OPEN ISSUE (being fixed in 0.1.9): automatic relaunch after update. Root cause FOUND
  on 2026-12-17: the client runs inside a Windows **job object** (verified live with
  IsProcessInJob). When the old client exits, the job close cascade kills the just-spawned
  patcher before its 3s launch delay elapses. Evidence chain: relaunch() ran (client exited
  cleanly, no crash written), manual `phoenix-patcher.exe launch --delay-ms` works perfectly,
  but the patcher never survived in the update flow. Also discovered: `update-run` is a
  destructive action — needs double-press within 15s, single clicks only arm it.
  FIX (in tree): spawn with CREATE_BREAKAWAY_FROM_JOB|CREATE_NO_WINDOW; if the job forbids
  breakaway, fall back to WMI Win32_Process.Create via powershell (service outside the job)
  with a 1500ms pre-exit grace delay; outcomes logged to relaunch-debug.log in config root.
  Verification chain: 0.1.8 running (updated binaries verified working) → publish 0.1.9 →
  update from UI → client must come back up on 0.1.9 with NO manual intervention.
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
