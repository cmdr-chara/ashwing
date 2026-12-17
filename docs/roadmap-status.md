# Phoenix roadmap status (verified on screen unless noted)

Last updated: 2026-12-17 ~05:45 UTC

## Updater — VERIFIED END-TO-END
- check: detects latest release from public ashwing repo (0.1.2, then 0.1.3 seen in UI).
- download+apply cycle 0.1.2 → 0.1.3 verified live: `phoenix-patcher.exe` (15MB) and
  `phoenix_mod_loader.dll` (19.8MB) installed next to host, `DiscordCore.exe` (535MB)
  UNTOUCHED, phase `applied — 2 files updated`, client relaunches.
- catastrophic bug (host exe overwrite) fixed in 0.1.2+ (`install_targets` canonical name);
  NOTE: the fix only protects updates executed FROM a fixed build — updating from a buggy
  0.1.1 still misbehaves (self-update paradox, inherent).
- second bug found+fixed in source: apply aborted with os error 2 when `phoenix-patcher.exe`
  had never been installed (rename of missing target). Fix committed (tolerate missing target);
  NOT yet in any released binary (will ship in 0.1.4+). Verification used a manually staged CLI.
- destructive actions need double-press within 15s (arm-or-confirm) — by design.
- release-notes em-dash mojibake: transient, current state file correct; root cause not found, monitor.

## Catalog — VERIFIED
- public catalog live on cmdr-chara/ashwing, 51 entries, auto-refresh works.
- 52/52 plugins load active (81 slash commands) after fixing 5 invalid setting types.
- sha256 in catalog/index.json must be regenerated after plugin edits (scripts/update-catalog-hashes.py).

## Backup — VERIFIED (export end-to-end, phoenix-backup-*.json written)
## Cloud — NOT verified (needs github_token in config.json; token-edit UI flow exists on
   updater+cloud pages: press row → type → draft → save. AES-256-GCM secret gist design.)

## Themes — OPEN: only 2 test themes local, online catalog empty. Real themes needed.
## Runtime APIs — OPEN: expansion not started.

## Text styling seam (element rules) — PRODUCTIONALIZED
- color/font-size/font-weight/line-height/background verified on screen, per-element targeting,
  multi-rule simultaneous, zero leak, active in default boot.
- font-family: documented as NOT SUPPORTED on current client (fork doesn't consume font_family
  from refinements). Parser support kept.
