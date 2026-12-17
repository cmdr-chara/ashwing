# Architecture

Ashwing is a Rust workspace. The design goal is a small amount of
platform-specific binary seam code feeding shared, testable Rust crates.

## Crates

| Crate | Responsibility |
| --- | --- |
| `phoenix-patcher-cli` | User-facing commands: check, launch, plugin/theme/backup/profile/notification/diagnostic/cloud/updater operations. |
| `phoenix-mod-loader` | In-process loader injected into Discord Phoenix. Finds renderer seams, injects settings rows/pages, applies CSS colour tokens, hosts IPC. |
| `phoenix-plugin-runtime` | Shared plugin runtime and data services: QuickJS, WASM ABI, manifests, lifecycle validation, config, settings validation, profiles, backup, notifications, diagnostics, localization, themes. |
| `phoenix-catalog` | Online plugin catalog cache, install/update and pre-update rollback copies. |
| `phoenix-cloud` | Encrypted cloud synchronization through a secret GitHub Gist. |
| `phoenix-updater` | Release check/download/apply logic and changelog retrieval. |
| `phoenix-gateway` | Gateway frame interception and registry scanning. |
| `phoenix-elf-scanner` | ELF/PE/Mach-O byte-pattern scanners used by `check` and the loader. |

## Process model

```text
phoenix-patcher CLI
  ├─ scans Discord Phoenix before launch
  ├─ starts/injects phoenix-mod-loader
  └─ talks to the loader over local IPC

inside Discord Phoenix
  ├─ native settings injection uses Discord/GPUI builder functions in-process
  ├─ plugin runtime loads JS/WASM plugins outside the UI render path
  ├─ inbound gateway hooks observe after handlers or modify/drop events before handlers
  └─ CSS colour-token patcher rewrites Phoenix theme colours in memory
```

The UI is rendered inside Discord Phoenix's own User Settings. No external
window, WebView, HTML frontend, Qt, Electron or overlay application is used.

## Data layout

Windows uses `%APPDATA%\\phoenix-patcher\\`; Linux uses the XDG config
equivalent. The important entries are:

```text
config.json          schema-versioned runtime configuration
plugins/             installed plugins
plugins/.backups/    last pre-update copy of catalog plugins
themes/              local themes
themes/online/       downloaded online themes
storage/             per-plugin persistent data
profiles/            named configuration profiles
backup/              versioned backup archives
cache/               catalog/changelog/update caches
logs/                runtime and diagnostics inputs
quickcss.css         user QuickCSS
scheduler.json       persistent plugin-owned automation queue
cloud-key.hex        local AES-256 key for cloud sync
```

Configuration writes are atomic temporary-file-plus-rename operations. A
corrupt `config.json` is preserved as a `.broken-*` file and the last backup
copy is tried before falling back to defaults.

## Error isolation

- Plugin manifests are validated before loading.
- Dependency, conflict, circular-dependency and compatibility failures prevent
  activation but do not stop unrelated plugins.
- Plugin invocations are isolated behind the QuickJS/WASM host boundary.
- The launcher watchdog counts early crashes and latches safe mode after the
  configured threshold.
- Panics in loader callbacks are caught at the callback boundary where Rust
  unwinding is available; binary seam violations remain inherently unsafe and
  are documented as such.

## Security boundary

Plugins never receive arbitrary process-memory access. They receive the typed
`phoenix` API and only the capabilities declared in the manifest. Current
permission keys are `http`, `storage`, `gateway`, `notifications`, `ui` and
`scheduler`. Unknown permissions are rejected during manifest validation.

The cloud payload is encrypted before upload. Diagnostics and profile export
redact secret-shaped keys recursively.
