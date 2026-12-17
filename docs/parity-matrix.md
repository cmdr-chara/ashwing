# Platform Parity Matrix

Tracks feature parity across desktop platforms. New features must land in shared code (`crates/plugin-runtime`, `crates/gateway`, `crates/catalog`, `crates/updater`, `crates/cloud`, most of `crates/loader/src/native_ui.rs`) or be ported to each platform adapter in the same push series.

Legend: ✅ verified live · 🟡 implemented or unit-tested, not verified live · 🟠 partial · ❌ missing · n/a not applicable

## Core pipeline

| Feature | Linux x86_64 | Windows x86_64 | macOS arm64 |
| --- | --- | --- | --- |
| Binary scanner | ✅ ELF | ✅ PE | ✅ Mach-O |
| Loader injection | ✅ `LD_PRELOAD` | ✅ `CreateRemoteThread`/`LoadLibraryW` | ✅ `DYLD_INSERT_LIBRARIES` |
| Loader attach + IPC | ✅ | ✅ | ✅ |
| Plugin runtime (QuickJS/WebAssembly) | ✅ | ✅ | ✅ shared crate |
| User Settings injection | ✅ | ✅ | ✅ one host sidebar page with internal tabs |
| Native switches write config | ✅ | ✅ | ✅ |
| Theme live apply/remove | ✅ | ✅ | ✅ Mana colour tokens; no full CSS engine |
| Backup export/import actions | ✅ | ✅ | ✅ shared backend; archive backend added after the last live pass |

## Runtime, plugin and settings features

| Feature | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Gateway event hooks | ✅ | ✅ | 🟡 observer-dispatch hook implemented; broader coverage not live-verified |
| Outgoing gateway send hooks | 🟡 enqueue entry-detour implemented; live validation pending | 🟡 raw serializer/enqueue hooks experimental | 🟡 rustls plaintext websocket seam with typed `gateway-send:<op>` plus raw `gateway-send:frame` hooks; live validation blocked |
| Outgoing Discord REST request interception | ❌ transport seam missing | ❌ transport seam missing | 🟡 rustls plaintext write/write_vectored seam after forcing ALPN to HTTP/1.1; inbound observation and buffered mutation verified live |
| Local-only gateway/message injection | ❌ no central observer snapshot | ❌ no central observer snapshot | 🟡 synchronous in-hook dispatch plus queued injection before the next real gateway event |
| Plugin permissions | ✅ | ✅ shared enforcement | ✅ shared enforcement |
| Persistent automation scheduler | 🟡 shared runtime/tests + CLI | 🟡 shared runtime/tests + CLI | 🟡 shared crate |
| Typed dynamic plugin settings | 🟡 shared crate/UI write path | 🟡 shared crate/UI write path | 🟡 shared crate/UI write path |
| Plugin UI rows/buttons/selects/inputs | ✅ shared code | ✅ verified live | 🟡 canonical renderer wired; live validation blocked |
| Plugin dependencies/conflicts/required plugins | 🟡 shared crate/UI/CLI | 🟡 shared crate/UI/CLI | 🟡 shared crate/UI/CLI |
| Plugin platform gating and minimum loader versions | 🟡 shared crate/catalog | 🟡 shared crate/catalog | 🟡 shared crate/catalog |
| Notifications API and centre | 🟡 backend + overview section | 🟡 backend + overview section | 🟡 shared backend |
| Localization EN/IT | 🟠 partial tables/fallback | 🟠 partial tables/fallback | 🟠 partial tables/fallback |
| Read-only local cache SQL | 🟡 shared crate | 🟡 shared crate | 🟡 shared crate |
| Plugin-bundled native modules | 🟡 shared crate | 🟡 shared crate | 🟡 shared crate |

## Catalog, themes, backup, sync and recovery

| Feature | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Plugin catalog install/update/update-all | ✅ | 🟡 rows render; private-repo fetch needs token | 🟡 shared rows/actions wired |
| Catalog hash pinning, zip packages, rollback backup | 🟡 shared crate | 🟡 shared crate | 🟡 shared crate |
| Theme validation/import/export/delete/restore/palette | 🟡 shared crate/CLI/UI | 🟡 shared crate/CLI/UI | 🟡 shared crate |
| Updater check/download/apply | ✅ | ✅ rename-swap verified end-to-end | 🟡 transactional CLI rollback; no published macOS asset test |
| Updater SHA-256 sidecars | 🟡 required | 🟡 required | 🟡 required |
| Changelog rows | ✅ | ✅ | 🟡 shared page/actions wired |
| Backup archive export/validate/restore | 🟡 CLI/backend/native actions, selective exports and opt-in daily backups | 🟡 shared backend/native actions | 🟡 shared backend/native actions |
| Local profiles | 🟡 CLI/backend + overview | 🟡 CLI/backend + overview | 🟡 shared backend |
| Sanitized diagnostics | 🟡 CLI/backend + overview | 🟡 CLI/backend + overview | 🟡 shared backend |
| AES-256-GCM cloud payload | 🟡 shared crate | 🟡 shared crate | 🟡 shared crate |
| Cloud key export/import | 🟡 CLI | 🟡 CLI | 🟡 CLI |
| Cloud key protection at rest | 🟠 plaintext file/chmod only | 🟡 DPAPI-protected local key | 🟡 login-keychain protected local key |
| GitHub token protection at rest | 🟠 plaintext config, owner-only permissions | 🟡 DPAPI-protected on new writes; legacy plaintext readable | 🟡 login-keychain protected on new writes; legacy plaintext readable |
| Diagnostics memory reporting | 🟡 RSS via `/proc` | 🟡 RSS via Windows process memory API | 🟡 resident size via `proc_pid_rusage` |
| Cloud merge | 🟡 baseline three-way merge; recursive per-key JSON merge and deletion propagation | 🟡 shared crate | 🟡 shared crate |
| Automatic cloud sync | 🟡 opt-in 15-minute merge while client runs | 🟡 opt-in 15-minute merge while client runs | 🟡 opt-in 15-minute merge while client runs |
| Crash-loop recovery | ✅ verified live | 🟡 wired in launcher; live test pending | ✅ verified live: two crashed boots latch safe mode (stock client, loader inert, no IPC); `recovery clear` restores injection |
| Auto-relaunch preserving injection | ✅ `LD_PRELOAD` survives respawn | ✅ re-invokes patcher CLI | 🟡 re-invokes patcher CLI; untested live |
| Localization EN/IT | 🟠 partial tables/fallback | 🟠 partial tables/fallback | 🟠 shared crate |
| Settings text input | ✅ Linux XKB seam | Win32 dialog for non-secret fields, plugin search verified live, other edits pending | 🟡 scoped local NSEvent monitor; startup verified, typing validation pending |
| Updater | ✅ | ✅ previously verified | 🟡 wired; no published macOS asset test |
| Signed updater authenticity enforcement | ❌ not complete | ❌ not complete | ❌ not complete |

## Native UI page status

| Page/section | Linux | Windows | macOS | Notes |
| --- | --- | --- | --- | --- |
| Ashwing / Overview | ✅ previous seam verification; new sections 🟡 | ✅ First Light and action icons in EN/IT, Tab and Shift+Tab across the six grid actions | ✅ host page; newer sections 🟡 | Also hosts notifications, profiles, diagnostics and advanced controls. |
| Plugins | ✅ previous seam verification; new validation 🟡 | ✅ previous seam verification; new validation 🟡 | ✅ internal tab; newer validation 🟡 | Detail pages, catalog rows, typed settings. |
| Themes | ✅ previous seam verification; validation 🟡 | ✅ previous seam verification; validation 🟡 | ✅ internal tab; validation 🟡 | Colour-token engine, not full CSS. |
| Updater | ✅ | ✅ | 🟡 internal tab | Release authenticity/signing incomplete. |
| Changelog | ✅ | ✅ | 🟡 internal tab | Real GitHub release data only. |
| Cloud | 🟡 | 🟡 | 🟡 internal tab | Encryption implementation is compile/test validated, not live-account validated. |
| Backup & Restore | 🟡 | 🟡 | 🟡 internal tab | Archive backend, selective export, validation, merge/replace restore and automatic-backup controls implemented; live validation pending. |
| Notifications as separate page | ❌ | ❌ | 🟡 internal tab | Linux/Windows donor-page/sidebar limitation; macOS uses an internal tab. |
| Diagnostics as separate page | ❌ | ❌ | 🟡 internal tab | Linux/Windows donor-page/sidebar limitation; macOS uses an internal tab. |

## Sunbird API survey (concept parity, independent implementation)

Sunbird's public plugin API surface was inventoried for concepts only; no code or declarations were copied. Statuses mean implemented in Ashwing unless marked partial or blocked. The prohibition on Discord login/REST automation governs development and verification against real accounts, not which client-side plugin APIs may exist; client hooks remain roadmap capabilities wherever a native seam can be verified.

| Sunbird capability | Ashwing status |
| --- | --- |
| `gateway` before/after hooks with replace/drop/pass | ✅ `phoenix.gateway.before/after`, inbound events |
| `phoenix.on(sig)` post-handler observation | ✅ `phoenix.gateway.after/on` (`gateway-after:*` topics) |
| `dispatch`/`enqueue` — inject synthetic gateway events into the client | 🟡 macOS observer-dispatch implementation plus experimental Windows/Linux registry injection; live validation pending |
| `gateway.onSend` — outgoing frame interception | 🟡 macOS rustls plaintext seam with typed `gateway-send:<op>` plus raw `gatewaySend.onSend` frames (Identify/Resume never exposed); Windows serializer detour and Linux enqueue detour experimental; live validation pending |
| `messages.addLocal/updateLocal/deleteLocal` phantom messages | 🟡 local cache plus queued macOS observer injection; Windows/Linux direct injection is used when no queued observer seam exists; live validation pending |
| `messages.onSend` — composer send interception | 🟡 macOS covers real sends through the rustls REST plaintext seam (live-verified rewrite/drop incl. multipart/chunked); the ops submit jump-table hooks on Windows/Linux and the macOS future-boxing glue hook are **probe-verified dormant on Windows** (real sends take the REST layer); ops hooks stay installed as harmless — **Windows/Linux REST layer hunt closed negative**: the router/record pipeline is telemetry-only and the HTTP serializer strings are blob-composed (no static xrefs) — **Windows composer-tap live-verified**: keyup-level observation dispatches exact draft content as messages:send/commands:invoke with **full drop parity via resident kbdhook** (Enter eaten at low level, IPC verdict, replay-on-pass; PHOENIX_COMPOSER_TAP=1, auto-started by `launch`; see seam-recon-notes) — **macOS composer tap implemented and live-validated**: the NSEvent key monitor sees Return before the client, so keydown-time drop eats the key directly with no companion process; shadow tracking, exact-content dispatch, pass/drop verdicts, commands:invoke discrimination and Escape cancellation validated live on the unauthenticated client via the IPC harness; real-composer Enter validation stays owner-only |
| `messages.onEmojiPick/onStickerPick` picker interception | 🟠 sticker ids in message-create REST payloads can be blocked on macOS; picker seams missing |
| `commands.register` slash commands with options/subcommands | ❌ command registration seam missing; observation side implemented on Windows and Linux via ops-chat submit seam (`phoenix.commands.onInvoke`, experimental drop, same dormancy caveat) plus macOS REST `commands.onInvoke` observation; registering new commands still blocked |
| `discord.request/get/post/...` authenticated API client | ❌ authenticated-request seam missing; implementation wanted once the pipeline seam is verified |
| `discord.onRequest/onResponse` request interception | 🟡 outgoing macOS REST interception with route/header/body mutation, inbound observation/mutation and experimental synthetic replies; synthetic delivery can be delayed because the HTTP reader cannot be woken directly; Windows/Linux pipeline seam missing; auth/MFA/token endpoints excluded in Sunbird too |
| `discord.authorize` OAuth2 screen | ❌ seam missing; lower priority |
| `sleep(ms)` promise timer | ✅ non-blocking QuickJS Promise timer |
| `onUnload(cleanup)` | ✅ JS reverse-order callbacks and WASM `phoenix_onunload` |
| `onAccountSwitch` | ✅ cache-derived current-user change notifications |
| `fetch` arbitrary HTTP | ✅ async Promise wrapper plus synchronous curl bridge, permission-gated |
| `storage` persistent per-plugin JSON | ✅ proto-safe transactional storage with delete/keys/clear |
| `settings.define` schema and live values | 🟠 shared JS/WASM dynamic settings schema, persisted values and declarative `visibleIf`; callbacks and predicate visibility remain JS conveniences |
| `settings.set` validated writes | ✅ manifest and dynamic schema settings in JS/WASM, same validation/clamping as UI edits |
| `settings.requestRestart/cancelRestart` | ✅ shared restart-request backend |
| `stores.sql` read-only cache SQL | 🟡 read-only SQLite implementation with authorization limits; live cache verification pending |
| Settings rows/pages in native settings | ✅ canonical `phoenix.ui` rows/pages on the Plugins page |
| Header/composer/account buttons and chat decorations | ❌ outside-Settings view-tree seams missing |
| `themes` apply/list/setCss/reload/quickCss | 🟠 Mana colour-token engine and metadata APIs; no full CSS engine |
| `fonts` family replacement | ❌ text-system hook seam missing |
| `spotify` keep-playing/idle activity | ❌ niche presence seam missing |
| `native.load/call` native modules | ✅ implemented for trusted plugin-bundled libraries with SHA-256 and owner isolation |
| `bridge` Android host modules | n/a desktop-first project |
| Plugin updates with minimum-version gating | ✅ catalog compatibility checks, hash pinning and rollback backups |
| Log capture | ✅ plugin logs through runtime/IPC |

Phoenix also ships capabilities outside Sunbird's surveyed API: persistent cross-restart automation scheduling, WebAssembly plugins, dependency/conflict/platform gating, quarantined uninstall/restore, selective backup archives, local profiles, encrypted cloud sync, catalog rollback/update-all, crash-loop recovery, persistent notification center actions, sanitized diagnostics and manifest-enforced permission denial.

## Platform notes

### Windows

- Injection is external, so the patcher CLI exports `PHOENIX_PATCHER_EXE` into the Discord process environment and `relaunch()` re-invokes the CLI instead of the bare binary.
- Updater self-replacement uses rename-aside because Windows forbids deleting a running exe/dll but allows renaming it.
- Release assets use `.exe`/`.dll` extensions.
- Gateway scan copies non-executable PE sections and registers `.text` ranges from the in-memory image; the 256 MiB cap applies only to copied regions.
- MSVC Build Tools are required for Rust linking.
- Search and non-secret edits use a Win32 dialog with explicit confirmation. Windows handles keyboard input within the dialog. Inline editing and the token editor remain unavailable.
- Development 2.0.101497 still needs a clean launch and a ten-minute stability check. The reported transient `phoenix_mod_loader.dll not found` dialog remains unresolved.
- The send dispatcher was reported as `MISS` on 2.0.101497. Earlier results for other input paths do not establish support for that dispatcher.

### Linux

- Reference platform for input capture because the XKB seam exists and is scoped to patcher fields.
- Wayland input behavior is not equivalent and is not claimed.

### macOS

- Settings use one reusable native sidebar entry; Overview, Plugins, Themes, Backup, Updater, Changelog, Cloud, Notifications and Diagnostics are internal tabs rendered by `macos_ui`.
- The gateway hook prefers the observer-dispatch helper over the narrower message-callback seam. Seam offsets are cached per executable build.
- Text fields use a scoped local NSEvent key monitor plus explicit Save/Cancel controls; the X11 keyboard tap used on Linux is not applicable to the native macOS backend.
- Updater assets must be named `libphoenix_mod_loader-macos-aarch64.dylib`.
- Relaunch goes back through `phoenix-patcher launch` so `DYLD_INSERT_LIBRARIES` is reconstructed instead of relying on environment inheritance through a shell.
- `phoenix-patcher check` resolves every native seam offline on Mach-O: settings hooks, gateway observer dispatch, ops submit glue, and the rustls plaintext transport (write/write_vectored/reader) — the offline vtable scan matches the runtime resolver exactly (identical slide-adjusted addresses).
- The ops submit glue emits `messages:send` without kind discrimination: the future's byte at `+0xa71` is the poll state-machine stage (values 0..3), not an op kind, so `commands:invoke` cannot be separated at the glue; command submits arrive as `messages:send` and the REST seam covers command observation.

## Shared tests

Cross-platform logic must be covered in the owning crate's unit tests so a regression on one platform fails everywhere:

- `crates/updater`: version parsing/compare, release asset names, checksum sidecars and rollback.
- `crates/gateway`: registry walk over synthetic memory images.
- `crates/catalog`: index parsing/filtering, checksum and package validation, rollback.
- `crates/plugin-runtime`: permissions, wildcard subscriptions, UI rows, WebAssembly plugins, settings, notifications, backup archives/pruning, profiles, theme-watch snapshots and hot-reload snapshot filtering.
- `crates/cloud`: encrypted payload roundtrip, credential exclusion and conservative merge behavior.

## Known cross-platform gaps vs Sunbird

- Synthetic REST response delivery is delayed because the HTTP reader cannot be woken directly; uncommon compressed response encodings remain wire-only, and buffered mutation is capped.
- Visual slash-command autocomplete and composer emoji-picker hooks; transport-level commands and text send/edit hooks exist.
- UI injection beyond settings rows: full sidebar pages, menus and buttons in chat UI.
- Signed catalog indexes and signed updater releases.
- Cloud sync full conflict resolution/CRDT; baseline deletion propagation and recursive per-key JSON merging exist.
- Plugin-initiated Discord API request authorization is intentionally absent while automated Discord account/API actions are prohibited.
- Linux/Windows outgoing gateway and REST transport seams.

## Verification rule

Compilation and unit tests prove implementation, not live renderer behavior. A ✅ is reserved for features exercised in a running Discord Phoenix client. Because automated Discord login/API actions are prohibited, live verification must be performed manually by the owner in the normal client.
