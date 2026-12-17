# Ashwing

Ashwing brings plugins, themes, profiles and encrypted cloud sync to Discord Phoenix. Manage them in **User Settings → Ashwing**.

Previously called Phoenix Patcher. The `phoenix-patcher` command, configuration directory and `phoenix` plugin API keep their existing names. No migration is needed.

## Features

- **Plugins** — QuickJS and WebAssembly plugins with a typed API: incoming and outgoing gateway hooks, Discord REST request interception, composer commands and hooks, persistent automation scheduling, storage, HTTP access, native modules, notifications, dynamic settings and settings UI rows. Manifest-declared permissions are enforced by the runtime.
- **Plugin lifecycle** — dependency, conflict, circular-dependency, compatibility, platform, minimum-loader and required-plugin validation; catalog updates keep backups and support rollback.
- **Themes** — structural validation, import/export, local CSS/JSON token themes and online theme URLs, applied live, plus QuickCSS.
- **Online catalog** — one-tap plugin install, update, rollback and update-all rows inside the client, with startup refresh, actionable update notifications and opt-in automatic plugin updates. Shipped plugins cover analytics blocking, read receipts, link cleaning, send guards, mention/content filtering, message retention, presence, reaction and voice-state control, keyword watching, automation reminders, commands and WebAssembly.
- **Updater** — release checks and in-app self-update with mandatory SHA-256 sidecar verification and automatic relaunch. Cryptographic authenticity signing is not yet implemented.
- **Crash-loop recovery** — boots that die inside the first 15 seconds are counted; after two in a row the launcher forces safe mode (stock client) until `phoenix-patcher recovery clear`.
- **Backup & restore** — versioned selective backup archives with SHA-256 verification, preview, merge/replace restore, pre-restore safety backups and opt-in daily automatic backups.
- **Cloud sync** — AES-256-GCM encrypted settings bundle in a GitHub Gist. On Windows the machine-local key and newly written GitHub token are DPAPI-protected; on macOS both use the login keychain. Exported transfer keys still require a secure channel.
- **Profiles** — capture, activate, duplicate, rename, delete, import and export profiles through CLI or the native overview.
- **Notifications and diagnostics** — persistent notification centre and sanitized diagnostics export; secrets, tokens, cookies and Discord payloads are excluded or redacted.
- **Settings pages** — Ashwing, Plugins, Themes, Updater, Changelog, Cloud, Backup & Restore render natively inside User Settings. Notifications and diagnostics are native overview sections on Linux/Windows and internal tabs in the single macOS host page.

## Quick start

```text
cargo build
./target/debug/phoenix-patcher check                 # scan the Discord binary
./target/debug/phoenix-patcher launch --ipc          # launch the client with the mod loader
```

The client path defaults to `%USERPROFILE%\discord-phoenix-win\DiscordDevelopment.exe` on Windows and `~/discord-phoenix/bin/discord-phoenix` elsewhere. Override it with the `PHOENIX_DISCORD_BINARY` environment variable or per-invocation flags: `phoenix-patcher check <BINARY>` / `phoenix-patcher launch --binary PATH`.

## Commands

| Command | Purpose |
| --- | --- |
| `check` | scan the binary and report seam coverage (`check <BINARY>` or `PHOENIX_DISCORD_BINARY`) |
| `launch` | launch the client (`--safe-mode`, `--ipc`, `--proxy`, `--binary PATH`, `--loader PATH`) |
| `ipc status/logs/plugins/reload` | talk to the loader inside a running client |
| `plugins catalog/install/update/health/rollback` | browse, install, validate and update catalog plugins |
| `themes list/validate/palette/import/export` | inspect and transfer local theme files |
| `update` | check and apply patcher updates |
| `backup export/validate/restore/latest` | create, verify and restore selective backup archives |
| `profiles list/capture/activate/duplicate/rename/delete/export/import` | manage local configuration profiles |
| `notifications list/mark-read/mark-all-read/clear/dnd` | inspect and manage the notification centre and preferences |
| `scheduler list/cancel` | inspect or cancel persistent plugin automation tasks without printing payloads |
| `diagnostics print/export` | inspect or export sanitized diagnostics |
| `recovery` / `recovery clear` | inspect or clear the safe-mode latch |
| `cloud status/push/pull/merge/key-export/key-import` | inspect, transfer or conservatively merge encrypted cloud-sync data |

## Plugin development

See [docs/plugin-api.md](docs/plugin-api.md). Drop a folder with `plugin.json` and the entry file into the platform config directory (`%APPDATA%\phoenix-patcher\plugins\` on Windows, `~/.config/phoenix-patcher/plugins/` on Linux) or publish it in `catalog/plugins/`. Catalog plugins are loaded by the repository harness without a Discord client.

## Platform status

Linux x86_64 is the reference platform; Windows and macOS share the runtime, catalog, updater, recovery and permissions through common crates. Windows is the priority target for native settings integration. Feature details and honest renderer limitations live in [docs/parity-matrix.md](docs/parity-matrix.md).
