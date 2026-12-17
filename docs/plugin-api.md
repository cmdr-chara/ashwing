# Ashwing Plugin API

Plugins are plain JavaScript (QuickJS, ES2020-ish) living in
`~/.config/phoenix-patcher/plugins/<id>/` with bounded memory, stack and
execution budgets so infinite loops fail instead of blocking the client. Each
plugin has two files:

- `plugin.json` — the manifest
- `index.js` — the entry point named by the manifest

## Manifest

```json
{
  "id": "my-plugin",
  "name": "My Plugin",
  "version": "1.0.0",
  "entry": "index.js",
  "description": "Shown in the Plugins page.",
  "author": "Example Author",
  "website": "https://example.invalid/plugin",
  "invite": "discord-invite-code",
  "warning": "Optional warning shown before use.",
  "enabled": false,
  "restart": true,
  "minPhoenix": "0.1.0",
  "platform": ["desktop", "macos-arm64"],
  "category": "utility",
  "dependencies": [],
  "conflicts": [],
  "min_patcher_version": "0.1.0",
  "required": false,
  "hooks": ["gateway"],
  "tags": ["messages"],
  "settings": [
    {
      "key": "enabledLogging",
      "name": "Enable Logging",
      "description": "Log events.",
      "type": "boolean",
      "default": true
    }
  ]
}
```

`type` is one of `boolean`, `string`, `number`, `integer`, `select`,
`multi_select`, `color`, `keybind`, `file`, `directory`, `text_area`,
`secret`, `slider`, `button` or `section`. Boolean settings render as
switches; selects use a native cycle control; scalar editable settings use the
patcher text capture where a platform input seam exists. Values reach the
plugin through `phoenix.getConfig()` after runtime validation. `button` and
`section` are metadata/layout kinds until a native custom-button seam exists.

Optional setting fields include `min`, `max`, `step`, `placeholder`,
`visible_if` and `requires_restart`.

`select` settings list their choices in `options` and cycle to the next
choice on each click:

```json
{
  "key": "level",
  "name": "Log Level",
  "type": "select",
  "default": "all",
  "options": [
    { "label": "All events", "value": "all" },
    { "label": "Messages only", "value": "messages" }
  ]
}
```


`author`, `website`, `invite` and `warning` are optional metadata rendered in
the plugin list. `restart` also changes behavior: enabling/disabling the plugin
or editing one of its manifest settings writes the change but skips the live
plugin reload, then shows a relaunch row in the Plugins page until Phoenix
restarts. `enabled: false` makes a plugin opt-in: it stays off after install
until the user switches it on, and that explicit choice is remembered separately
from plugins the user disabled. `minPhoenix` is a dotted numeric loader version;
packages requiring a newer loader are not loaded, and catalog installs reject
them before replacing the existing copy. `minSunbird` is accepted as a
compatibility alias for ported packages. `website` is shown only for HTTPS
links. `invite`
may be a full Discord invite URL or just its code. `platform` may be one string
or an array. Supported selectors are `desktop`, `macos`, `linux`, `windows`,
and OS/CPU forms such as `macos-arm64`; `mobile` never matches the desktop
runtime. Omit it to run everywhere. A plugin whose selectors do not match the
current client stays unloaded and reports `unsupported platform` in status.

## Permissions

Plugins declare capabilities in `plugin.json` and the runtime denies everything not declared:

```json
"permissions": ["http", "storage", "gateway", "gateway-send", "discord", "messages", "commands", "native", "notifications", "ui", "scheduler", "themes"]
```

- `http` — `phoenix.http`/`phoenix.httpJson`/`phoenix.fetch` network access. Without it the call returns or rejects with `{error}`.
- `storage` — `phoenix.storage` persistence. Without it writes are dropped (logged) and reads see an empty store.
- `gateway` — `phoenix.on("gateway:*")` event hooks, local gateway injection and read-only `phoenix.stores.sql` cache access. Without it gateway events never reach the plugin and store queries throw.
- `gateway-send` — `phoenix.gateway.onSend` outgoing websocket command hooks. The broader `hooks` grant covers incoming gateway hooks, outgoing send hooks and Discord REST hooks.
- `discord` — `phoenix.discord.onRequest` outgoing Discord REST hooks, `phoenix.discord.onResponse` response observation and `phoenix.discord.interceptResponse` response mutation. Authentication and OAuth paths are never exposed.
- `messages` — local message cache access, message send/edit/sticker hooks, raw submit events and local-only message injection. It is also accepted for transport-level slash-command registration because those commands execute by rewriting message sends.
- `themes` — `phoenix.themes` access, including theme listing and mutating operations such as apply, clear, overlay CSS, reload and opening the themes directory.
- `commands` — transport-level slash-command registration and raw native slash-command invoke events. Without it `commands:*` events never reach the plugin; registration also accepts `messages` for compatibility.
- `native` — load and call native libraries bundled inside the plugin directory. Without it native operations throw a permission error.
- `notifications` — `phoenix.notifications` persistent notification-center writes and this plugin's own notification action events.
- `ui` — `phoenix.ui` row/page registration, clipboard writes and this plugin's own UI row events. Without it UI registration, copies and row events are denied.
- `scheduler` — persistent delayed/repeating automation events. Without it schedule calls return `{error}` and scheduler subscriptions are denied.

Lifecycle hooks need no permission. Unknown permission names are rejected during
manifest validation.


### Native modules

With the `native` permission a plugin can load a native library shipped inside
its own plugin directory. The path is relative, cannot escape the plugin
directory, and the SHA-256 must match exactly:

```js
const library = phoenix.native.load("lib/module.dylib", "<64 hex chars>");
const answer = phoenix.native.call(library, "transform", "input");
```

The export ABI is synchronous and intentionally small:

```c
size_t transform(const unsigned char *arg, size_t len,
                 unsigned char *out, size_t out_cap);
```

`out_cap` is 65536 bytes. Return the byte count written, or `SIZE_MAX` for an
empty/`undefined` result. Returning more than `out_cap` reports the required
size as an error instead of truncating silently. Optional exports
`int phoenix_native_init(void)` and `void phoenix_native_unload(void)` are
honored; a nonzero init status rejects the library. Native handles belong to
the loading plugin, cannot be called by another plugin, and are invalidated
when the plugin unloads. The library image itself remains mapped for process
safety. `load` and `call` are synchronous in this implementation.

Native code has full process privileges. Only enable it for trusted plugins;
the permission is displayed in the Plugins page like the other capabilities.

## The `phoenix` global

```js
phoenix.log("hello");                 // line in the runtime log (ipc logs)
phoenix.getConfig();                  // object of the plugin's current settings
phoenix.on(topic, fn);                // raw subscribe; a trailing * is a prefix filter
phoenix.on(phoenix.gateway.messageCreate, fn); // after-observer for a typed gateway event
phoenix.hook(phoenix.gateway.messageCreate, { before, after });
phoenix.off(topic, fn);               // remove one registration of fn
phoenix.once(topic, fn);              // subscribe until fn handles one event
phoenix.onUnload(fn);                 // cleanup before disable/reload removes the runtime
phoenix.storage.get(key, fallback);   // persistent per-plugin storage
phoenix.storage.set(key, value);      // writes through to disk
phoenix.storage.remove(key);          // delete one key, true when it existed
phoenix.storage.delete(key);          // alias of remove
phoenix.storage.keys();               // stored keys
phoenix.storage.clear();              // erase the whole plugin store
phoenix.onUnload(fn);                 // cleanup before unload/reload, reverse order
phoenix.host.os();                    // host operating system
phoenix.host.arch();                  // host CPU architecture
phoenix.host.version();               // patcher runtime version
phoenix.host.language();              // UI language
phoenix.storage.all();                // copy of the whole store (serialized store cap: 1 MiB)
phoenix.pluginId;                     // the manifest id
phoenix.platform;                     // "linux", "windows" or "macos"
phoenix.log.info("objects", { ok: 1 }); // debug/info/warn/error are also available

const res = phoenix.http(url, opts);  // synchronous HTTP via system curl
// opts: { method, headers: {name: value}, body, timeout (s, max 60) }
// res:  { status, body } or { error }
const res2 = phoenix.httpJson(url, opts); // same, plus res.json (parsed body or null)
const res3 = await phoenix.fetch(url, opts); // Promise-shaped API, res3.ok/status/text()/json()
```

`phoenix.http` blocks the plugin runtime thread for the duration of the
request, so keep timeouts short and avoid calling it inside high-frequency
gateway handlers. `phoenix.fetch` dispatches the curl request on a worker and
resolves the promise back through the plugin runtime event loop, so it does not
block gateway or UI event handling. `phoenix.sleep(ms)` uses the same async
completion path and resolves without blocking the runtime thread. Non-string
fetch bodies are JSON-encoded with a default `content-type: application/json`
header.


Subscriptions are exact by default; `phoenix.on("gateway:*", fn)` receives
every gateway event. `phoenix.off` removes one registration of the same
function and `phoenix.once` unsubscribes after the first matching event. The
host skips unsubscribed topics before entering the plugin runtime, so
high-frequency events do not cross threads when no plugin asked for them.

Some event namespaces are owner-scoped. `ui:<pluginId>:<key>` and
`notification-action:<pluginId>:<actionId>` can only be subscribed by the
owning plugin and require the corresponding `ui` or `notifications`
permission. Scheduler events require `scheduler`, and internal async reply
topics are limited to their owning plugin. Subscription removal is tracked per
plugin, so one plugin cannot unsubscribe another plugin's events.

## UI injection: `phoenix.ui`

Plugins can contribute their own rows to the Plugins settings page. Rows are
persisted by the runtime in `plugins/<id>/ui.json` and rendered under the
plugin's manifest rows on every platform (the rendering is shared code, so a
row registered once appears on Linux, Windows and macOS alike). Row keys are
limited to 128 bytes without control characters, at most 256 rows are persisted
per plugin, and serialized row state is capped at 512 KiB.

```js
phoenix.ui.addRow({
  key: "verbose",            // unique within the plugin
  label: "Verbose logging",
  description: "Log everything.",
  type: "switch",            // "switch" (default) | "button" | "text" | "select" | "input"
  checked: false             // initial state for switches
});
phoenix.ui.updateRow("verbose", { checked: true });   // patch label/description/checked
phoenix.ui.removeRow("verbose");
```

Clicks are delivered back to the plugin on the topic `ui:<pluginId>:<key>`:

```js
phoenix.on("ui:" + phoenix.pluginId + ":verbose", (ev) => {
  // switch rows: ev = { type: "switch", checked: <new state> }
  // button rows: ev = { type: "button" }
  return { action: "pass" };
});
```

For switch rows the loader flips `checked` in `ui.json` before dispatching, so
the page repaints immediately; the event tells the plugin to react (persist its
own state, start/stop behaviour). Button rows fire the event only. Text rows
are passive labels. Because `addRow` rewrites the row on every boot, read your
persisted state first and pass it as `checked` (see `hello-phoenix`).

Input rows (`type: "input"`) open the native field editor when clicked. They
accept `inputType: "text" | "number" | "secret"`, `multiline` and an initial
`value`; saving dispatches `{type: "input", value}`. Secrets are masked in the
row description and editing status. On macOS a scoped local NSEvent monitor
feeds printable keys, editing keys and Command+V only while a patcher field is
focused; startup installation is verified, while end-to-end typing validation
remains pending.

Select rows declare `options` and `value`; each click cycles the value, persists
it and dispatches `{type: "select", value}`:

```js
phoenix.ui.addRow({
  key: "mode",
  label: "Mode",
  type: "select",
  options: [
    { value: "all", label: "All events" },
    { value: "messages", label: "Messages only" }
  ],
  value: phoenix.storage.get("mode", "all")
});
```

`phoenix.ui.addPage({ key, title, description, icon })` inserts a titled group header
in the row list; rows registered after it visually belong to that page. This is
the supported answer to custom pages: real sidebar pages would each consume a
donated stock panel per platform, so they stay a patcher feature.

```js
phoenix.ui.addPage({ key: "tools", title: "My Plugin Tools", icon: "plugins" });
phoenix.ui.updateRow("tools", { icon: "themes" });
phoenix.ui.updateRow("tools", { icon: null }); // remove the icon
```

`icon` is optional. Use `ashwing`, `plugins`, `themes`, `updater`, `changelog`,
`cloud` or `backup`. With the `ui` permission, `phoenix.ui.iconSvg(name)`
returns the bundled `currentColor` SVG (otherwise `null`). Passing that exact
SVG back also works. Only the name is stored in `ui.json`. Paths, URLs and
other markup are not loaded: registration falls back to a text header and
an invalid icon update leaves the existing header unchanged.

The current native settings renderers display the header text only. Page
icons do not change the icons in Discord's User Settings sidebar.

`phoenix.ui.openUrl(url)` opens `discord://` links directly. `http://` and
`https://` links require the plugin's `http` permission; other schemes,
control characters and oversized URLs are rejected. `phoenix.ui.copy(text)`
copies up to 1 MiB to the system clipboard through the platform clipboard
helper and returns whether the copy succeeded. Clipboard access requires the
`ui` permission.


## Dynamic settings

`phoenix.settings.define(schema)` creates Settings rows and returns a live values
object. Supported types are `switch`, `select`, `multiselect`, `text`, `secret`, `number`, `button` and `notice`; values
persist in `plugin-settings/<id>.json` independently of the optional
`storage` permission and survive catalog updates. Cloud sync uploads non-secret
dynamic settings but keeps `secret` values local. Secret setting values are
replaced with `[redacted]` in plugin log lines, including values assigned through
the returned settings object. A setting can declare `visibleIf: "otherKey"` to
hide its row unless that other dynamic setting is truthy; the same declarative
condition works in JavaScript and WASM and applies to generated multiselect
option rows. JavaScript plugins may instead pass `visibleIf(values)`: the
predicate receives a snapshot of the values object and is re-evaluated whenever
a dynamic setting changes. Number settings accept finite `min`, `max` and
positive `step` metadata; values written through the UI or the live object are
clamped to the declared range. Select and multiselect UI writes are limited to
declared options, and text/secret writes are bounded to 4096 characters.
`phoenix.settings.requestRestart()` adds the plugin to
the native Relaunch Phoenix row; `cancelRestart()` withdraws that request.

```js
const settings = phoenix.settings.define({
  enabled: {
    type: "switch",
    title: "Enabled",
    default: true,
    onChange(value) { phoenix.log.info("enabled " + value); }
  },
  mode: {
    type: "select",
    title: "Mode",
    visibleIf: "enabled",
    options: [
      { value: "fast", label: "Fast" },
      { value: "slow", label: "Slow" }
    ],
    default: "fast"
  },
  prefix: {
    type: "text",
    title: "Message prefix",
    default: "",
    multiline: false,
    onChange(value) { phoenix.log.info("prefix changed"); }
  },
  retries: { type: "number", title: "Retries", default: 2, min: 0, max: 5, step: 1 },
  flags: {
    type: "multiselect",
    title: "Flags",
    options: [{ value: "a", label: "A" }, { value: "b", label: "B" }],
    default: ["a"],
    onChange(values) { phoenix.log.info(values.join(",")); }
  },
  token: { type: "secret", title: "API token" },
  apply: {
    type: "button",
    title: "Apply defaults",
    onPress() { settings.enabled = true; }
  },
  note: { type: "notice", title: "Restart may be required" }
});

// Read when needed; assigning a switch/select updates the row without calling
// its onChange, matching Sunbird's assignment semantics.
if (settings.enabled) phoenix.log.info(settings.mode);
```

Multiselect settings render one switch row per option and read back in option
order. Text and number input uses the same native field editor as manifest
settings; macOS uses the scoped local NSEvent capture path.


## TypeScript declarations

`types/phoenix.d.ts` declares the current JavaScript API, including typed
gateway hooks, dynamic settings, storage, HTTP, UI rows and lifecycle cleanup.
Reference it from a plugin or copy it beside the plugin entry:

```js
/// <reference path="./phoenix.d.ts" />
```

The runtime is plain JavaScript; TypeScript is only an authoring convenience
and plugin entries still need to be JavaScript at install time.

## WebAssembly plugins

Plugins can also be WebAssembly modules (wasmi runtime, same permissions
model). Modules are capped at 16 MiB, linear memory at 32 MiB, and each guest
entry point receives a bounded fuel budget so infinite loops trap instead of
blocking the client. Point the manifest entry at a `.wasm` binary or a `.wat`
text file:

```json
{ "id": "my-wasm-plugin", "entry": "plugin.wat", "permissions": ["storage", "gateway"] }
```

ABI v1 — pointers are guest memory offsets, strings are UTF-8 `(ptr, len)`:

**Required exports:** `memory`, `phoenix_alloc(size: i32) -> i32`.
**Optional exports:** `phoenix_init()` (runs once at load — subscribe and
register rows there), `phoenix_free(ptr, len)` (called on event buffers after
dispatch), `phoenix_onunload()` (cleanup before the instance is unloaded or
reloaded; failures are ignored), `phoenix_on_event(topic_ptr, topic_len,
payload_ptr, payload_len) -> i32` (return `0` = pass, `1` = drop; modify is not
part of v1).

ABI v2 adds optional `phoenix_on_event2(topic_ptr, topic_len, payload_ptr,
payload_len, buf, cap) -> i32`. The host allocates a 1 MiB output buffer before
the call. The guest writes a JSON hook result there and returns its byte length:
`{"action":"drop"}` or `{"action":"modify","payload":...}`. Return `0` or a
negative value to pass unchanged. When both exports exist, v2 is used.

**Imports (`env` namespace):**
- `phoenix_log(ptr, len)` — line in the plugin log.
- `phoenix_subscribe(ptr, len)` — subscribe a topic; trailing `*` is a prefix
  filter (`gateway:*` covers every gateway event). Gateway topics require the
  `gateway` permission.
- `phoenix_config(buf, cap) -> i32` — settings JSON into buf; returns the
  length needed, nothing written when over cap.
- `phoenix_settings_set(req_ptr, req_len, buf, cap) -> i32` — validate and
  persist one manifest or dynamic setting; same `{ok:true}`/`{error}` reply shape
  as `phoenix.settings.set` for JavaScript plugins.
- `phoenix_settings_values(buf, cap) -> i32` — current dynamic settings values
  JSON into buf; empty object without `ui`.
- `phoenix_settings_define(req_ptr, req_len, buf, cap) -> i32` — define dynamic
  settings from the same JSON schema shape accepted by JavaScript
  `phoenix.settings.define`; returns `{ok:true,values}` or `{error}`. Requires
  `ui` because it creates settings rows.
- `phoenix_host(buf, cap) -> i32` — host metadata JSON (`os`, `arch`,
  `runtimeVersion`, `language`, plugin lifecycle data and enabled themes).
- `phoenix_themes(req_ptr, req_len, buf, cap) -> i32` — same theme operations
  as `phoenix.themes` (`list`, `enabled`, `apply`; requires `themes`),
  `clear`, `set_css`, `quick_css`, `reload`, `supported`).
- `phoenix_restart(req_ptr, req_len, buf, cap) -> i32` — same restart request
  JSON as JavaScript (`request`, `cancel`, `list`).
- `phoenix_language(buf, cap) -> i32` and
  `phoenix_translate(key_ptr, key_len, buf, cap) -> i32` — live host language
  and centralized UI-string lookup.
- `phoenix_native(req_ptr, req_len, buf, cap) -> i32` — same native-module JSON
  bridge as `phoenix.native` (`load` with SHA-256 verification, then `call`);
  requires the `native` permission.
- `phoenix_open_url(ptr, len) -> i32` — validated URL open; `http(s)` requires
  `http`, `discord://` does not. Returns 0 on success, -1 when denied/failed.
- `phoenix_copy_text(ptr, len) -> i32` — clipboard write requiring `ui`;
  returns 0 on success, -1 when denied/failed.
- `phoenix_storage_get(key_ptr, key_len, buf, cap) -> i32` — same buffer
  convention; -1 when denied or absent.
- `phoenix_storage_set(key_ptr, key_len, val_ptr, val_len) -> i32` — 0 ok, -1
  denied; values are JSON (or stored as a plain string when not parseable).
- `phoenix_storage_remove(key_ptr, key_len) -> i32`, `phoenix_storage_clear()`
  and `phoenix_storage_keys(buf, cap) -> i32` — owned-key deletion, erasure and
  JSON key listing with the same `storage` permission gate.
- `phoenix_http(req_ptr, req_len, buf, cap) -> i32` — same request JSON as
  `phoenix.http`; requires the `http` permission.
- `phoenix_messages(req_ptr, req_len, buf, cap) -> i32` — same query JSON as
  the local message bridge (`list`, `get`, `channels`, `add_local`,
  `update_local`, `delete_local`); requires the `messages` permission.
- `phoenix_commands(req_ptr, req_len, buf, cap) -> i32` — same shared command
  registry JSON as the JavaScript bridge (`register`, `unregister`, `list`).
  Registration requires `commands` or `messages`; command execution remains in
  guest code and registrations are removed when the module unloads.
- `phoenix_gateway_enqueue(req_ptr, req_len, buf, cap) -> i32` — same synthetic
  gateway-event JSON as `phoenix.enqueue`; requires `gateway` or `hooks`.
- `phoenix_gateway_dispatch(req_ptr, req_len) -> i32` — synchronous client-local
  gateway dispatch from inside a gateway hook, matching `phoenix.dispatch`;
  returns 0 on success and -1 when unavailable or denied.
- `phoenix_stores(req_ptr, req_len, buf, cap) -> i32` — same query JSON as
  `phoenix.stores.sql` wrapped as `{op:"sql",query,args}`; requires the
  `gateway` or `hooks` permission.
- `phoenix_schedule(req_ptr, req_len, buf, cap) -> i32` — same JSON request
  and response as `phoenix.scheduler.schedule`; requires `scheduler`.
- `phoenix_schedule_cancel(ptr, len) -> i32` — cancel a scheduler task owned
  by this plugin: 0 cancelled, 1 not found, -1 denied/error.
- `phoenix_schedule_list(buf, cap) -> i32` — JSON list response; requires
  `scheduler`. Due tasks arrive as ordinary `scheduler:<topic>` event
  subscriptions.
- `phoenix_notify(ptr, len)` — write a notification-center JSON object;
  returns 0 on success, -1 when denied or malformed; requires `notifications`.
- `phoenix_ui_row(ptr, len)` — upsert a validated settings row JSON (same
  shape as `phoenix.ui.addRow`) into the Plugins page; requires `ui`.
- `phoenix_ui_page(ptr, len)` — upsert a validated header row from
  `{key,title,description,icon}` (same optional icon as `phoenix.ui.addPage`); requires `ui`.
- `phoenix_ui_update(ptr, len)` — patch an existing row from a JSON object
  containing `key` plus updated fields (same effect as `phoenix.ui.updateRow`);
  requires `ui`.
- `phoenix_ui_remove(ptr, len)` — remove a row by key; requires `ui`.

Dynamic settings defined through `phoenix_settings_define` use the canonical
schema keys (`switch`, `select`, `multiselect`, `text`, `secret`, `number`,
`button` and `notice`). The host validates defaults, persists values in
`plugin-settings/<id>.json`, writes the settings rows, removes stale rows when
the definition changes, and applies later UI events to the persisted values in
the same option order as JavaScript dynamic settings. Functions such as
`onChange`, `onPress` and predicate-function `visibleIf` cannot cross the
JSON-only WASM ABI; the guest can subscribe to the same
`ui:<pluginId>:settings:<key>` events when it needs change notifications.
Declarative string `visibleIf` conditions are part of the shared schema and do
cross the ABI. Secret values follow the same local-only cloud-sync
redaction because they are stored in the canonical dynamic-settings files.

`catalog/plugins/wasm-heartbeat/` is a commented `.wat` demo implementing the
full ABI: subscriptions with a prefix filter, a UI row whose clicks arrive as
`ui:<pluginId>:<key>` events, and in-guest event counting. Production plugins
would typically be written in Rust and compiled to `wasm32-unknown-unknown`;
only the ABI above matters to the host.

## Additional typed namespaces

The JavaScript runtime also exposes these read-mostly namespaces:

```js
phoenix.logger.debug/info/warning/error(message);
phoenix.settings.get(key, fallback);
phoenix.settings.set(key, value);     // validated write to a manifest or dynamic setting
phoenix.settings.all();
phoenix.events.on(topic, fn);
phoenix.events.off(topic, fn);
phoenix.events.emit(topic, payload);       // dispatches inside this plugin runtime
phoenix.localization.language();
phoenix.localization.translate(key);
phoenix.plugins.self();
phoenix.plugins.list();                    // lifecycle metadata, no mutation access
phoenix.themes.enabled();                  // enabled theme file names
```

`phoenix.events.emit` is not a host-wide broadcast bus and does not mutate other
plugins; it invokes handlers registered in the same plugin runtime. Theme access
requires the `themes` permission because several operations mutate user-owned
theme state. `phoenix.settings.set` can write settings declared by the same
plugin in its manifest or through `settings.define`. Manifest values are
validated against the manifest type, options and numeric range before being
persisted to `config.json`, exactly like a user edit in the settings UI.
Dynamic values are validated against the active schema, clamped numeric values
like UI edits, persisted to `plugin-settings/<id>.json` and synchronized back
to their rows. Undeclared keys and invalid values return `{error}` instead of
throwing. Writes are load-modify-save on shared configuration (last write
wins), so high-frequency state belongs in `phoenix.storage`, not settings.

`phoenix.commands` is implemented through the real message-send transport seam;
it is not a visual Discord autocomplete integration. `phoenix.messages.onSend`
uses that high-level REST transport seam, while `phoenix.messages.onSubmit`
exposes the lower-level Windows ops-chat submit dispatcher described below.
`phoenix.dialogs` requires a real Discord modal/dialog seam and remains absent
until that seam is verified. These are roadmap capabilities, not rejected ones:
they ship when the native seams are identified and verified, and until then they
stay absent rather than being represented by nonfunctional placeholders.

## Persistent scheduler

Plugins with the `scheduler` permission can persist delayed or repeating
automation events in `%APPDATA%\phoenix-patcher\scheduler.json` (or the
platform-equivalent config root). Tasks survive client restarts and are
delivered only to the plugin that created them, while that plugin is loaded.

```js
const result = phoenix.scheduler.schedule({
  id: "one-shot",             // optional; same plugin+id replaces an existing task
  topic: "reminder",          // letters, digits, '-', '_' and '.' only
  delay_ms: 10_000,           // or at_ms; maximum 31 days in the future
  payload: { message: "hi" }  // JSON payload, capped at 16 KiB
});
phoenix.scheduler.after(10_000, "reminder", { message: "hi" });
phoenix.scheduler.every(60_000, "tick", {});      // minimum repeat: 1 second
phoenix.scheduler.cancel("one-shot");
phoenix.scheduler.list();

phoenix.scheduler.on("reminder", (event) => {
  // event = { id, plugin, topic, payload, run_at_ms, repeat_ms }
});
```

The scheduler is real infrastructure for automation, not a Discord message-send
API. It can drive any capability the plugin already has (notifications, HTTP,
storage, observation logic). It does not bypass permission checks and cannot
make a disabled/unloaded plugin execute. Payloads are persisted as JSON on the
local machine; never place tokens, cookies, credentials or private message
contents in them.

## Notifications

Plugins with the `notifications` permission can write persistent entries to the
notification center:

```js
phoenix.notifications.info("Title", "Body text");
phoenix.notifications.success("Title", "Body text");
phoenix.notifications.warning("Title", "Body text");
phoenix.notifications.error("Title", "Body text");
phoenix.notifications.progress("Title", "Body text", 50);
phoenix.notifications.actionRequired("Title", "Body text");
phoenix.notifications.notify({
  title: "Title",
  body: "Body text",
  severity: "info",
  category: "plugin",
  progress: 50
});
```

`progress` is clamped to `0..100` and shown in the notification center. An
unread notification with the same category, plugin, title and body is updated
in place, so progress notifications can advance without filling the center. The
structured `severity` values are `info`, `success`, `warning`, `error`,
`progress` and `action_required`.

A notification may include up to three actions:

```js
phoenix.notifications.notify({
  title: "Update ready",
  severity: "action_required",
  actions: [{ id: "restart", label: "Restart" }]
});

const off = phoenix.notifications.onAction("restart", (event) => {
  // event: { notificationId, actionId, title, category }
  off();
});
```

Action buttons are rendered next to the notification in the native settings UI
and dispatch only inside the originating plugin runtime.

These are persistent center entries, not Discord-native transient toasts. The
API returns `true` when the notification was accepted and `false` when denied.
Secrets must never be placed in notification bodies.

## Event topics

### `gateway:<event>`

Every Discord gateway event the client handles is dispatched to plugins as
`gateway:` plus the lowercased event name — `gateway:message_create`,
`gateway:typing_start`, `gateway:presence_update`, … The payload is the raw
event JSON already parsed into an object.

The handler's return value controls what the client sees:

```js
phoenix.on("gateway:message_create", (data) => {
  return null;                          // pass the event through unchanged
  // return { action: "drop" };         // the client never sees the event
  // return { action: "modify", payload: data };  // client sees payload instead
});
```

The lower-level topic is still available for exact control. Prefer
`phoenix.gateway.before` for new plugins because it maps `false` and replacement
objects to the same actions. After the original handler completes, the loader
also dispatches `gateway-after:<event>` with `{payload, ok}` for observation.
Plugins without the `gateway` permission receive neither topic.

Available events are the live registry of the running build (181 on
2.0.101497), including `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE`,
`MESSAGE_REACTION_ADD`, `TYPING_START`, `PRESENCE_UPDATE`, `READY`,
`READY_SUPPLEMENTAL`, `GUILD_CREATE`, `CHANNEL_CREATE`, `INTERACTION_CREATE`,
`USER_SETTINGS_PROTO_UPDATE`, `SESSIONS_REPLACE` and the rest of the dispatch
set. Install the *Gateway Inspector* plugin from the online catalog to watch
them live.


### Typed gateway hooks

`phoenix.gateway` exposes typed hook-point objects for common events:
`ready`, `userUpdate`, `messageCreate`, `messageUpdate`, `messageDelete`,
`messageDeleteBulk`, `guildCreate` and `guildEmojisUpdate`. Other registry
events can be wrapped with `phoenix.gateway.event("typingStart")` (camelCase or
snake_case both normalize to the gateway event name). Convenience wrappers are
also available: `phoenix.gateway.before(event, fn)`,
`phoenix.gateway.after(event, fn)` and `phoenix.gateway.on(event, fn)` accept
either a typed signal object or an event name. `phoenix.messages.beforeCreate`,
`afterCreate`, `beforeUpdate` and `afterUpdate` are shorthand for the common
message events.

```js
phoenix.hook(phoenix.gateway.messageCreate, {
  before(message) {
    if (message.content.includes("secret")) return false; // drop
    message.content = message.content.replace("bad", "good");
    // mutated objects are re-serialized even without an explicit return
  },
  after(message, ok) {
    phoenix.log.info("client saw", message.id, ok);
  }
});

phoenix.on(phoenix.gateway.messageCreate, (message, ok) => {
  // observation-only after hook
});
```

`before` runs before the client observer/handler. Returning `false` drops the
event, returning a payload replaces it, and mutating the object in place also
replaces it. It may return a Promise; delivery to Phoenix waits without
blocking the plugin runtime, and rejection drops the event. `after` and
`phoenix.on(sig, fn)` run after the hooked client
code with the payload it saw; they cannot modify it. On Linux/Windows `ok` is
the native handler result. On macOS the observer-dispatch seam does not expose
a per-handler result, so `ok` is currently always `true`.

The older string form `phoenix.on("gateway:message_create", fn)` remains a raw
before-hook using `{action: "drop"|"modify"}` results. Use the typed form for
new plugins.

### Outgoing gateway commands

With the `gateway-send` permission (or the broader `hooks` grant), `phoenix.gateway.onSend(op, fn)` hooks an
outgoing websocket command by numeric opcode before it is serialized into TLS.
The payload is the command's `d` object. Mutating it in place or returning a
replacement payload rewrites the command; returning `false` drops it. The
handler may return a Promise, with rejection dropping the frame. The returned
function unsubscribes the hook.

```js
const off = phoenix.gateway.onSend(3, (presence) => {
  if (presence.status === "invisible") return false;
  presence.activities = [];
});
off();
```

Authentication opcodes are never exposed: opcode 2 (`IDENTIFY`) and opcode 6
(`RESUME`) always pass through untouched because they contain credentials. On
macOS the hook uses the Rustls plaintext-write seam before websocket frames are
encrypted. It is compile/unit-tested but not live-validated, and because the
seam is transport-level it should be treated as experimental until live gateway
validation is possible with a replacement account. Rewritten frames are replayed through rustls until the replacement is fully consumed, so length changes remain contained inside the original write call.

Windows also exposes the lower-level `phoenix.gatewaySend.onSend(fn)` raw
serializer hook. It fires after the client serializes an outbound frame and
before websocket enqueueing:

```js
phoenix.gatewaySend.onSend((event) => {  // requires "gateway-send"
  // event = { frame, ctx }; frame is serialized JSON text
  if (event.frame.includes('"op":3')) {
    return { action: "drop" }; // experimental cancellation
  }
});
```

This raw hook is separate from `phoenix.gateway.onSend(op, fn)`: it observes
serialized JSON rather than a typed mutable `d` payload. On Windows its drop
verdict blanks the frame before enqueueing, using the serializer template seam
documented in `docs/seam-recon-notes.md`. On macOS the same topic is dispatched
at the rustls plaintext seam: the frame hook runs before the typed
`gateway-send:<op>` hook, a drop verdict consumes the masked frame before
encryption, and a modify verdict re-masks the replacement frame (the typed hook
then observes the modified frame). Both remain experimental until owner-side
live validation. WebAssembly plugins can
subscribe to `gateway-send:frame` with `gateway-send`.



### Synthetic gateway events

With the `gateway` permission, `phoenix.dispatch(sig, payload)` synchronously
feeds a client-local event to Phoenix's own observers while a macOS gateway
hook is running. Plugin hooks are skipped for that nested dispatch, the call
returns whether delivery happened, and it returns `false` outside a live hook
or on unsupported platforms.

`phoenix.enqueue(sig, payload)` queues a
client-local gateway event for Phoenix observers. It is delivered immediately
before the next real gateway dispatch on platforms with a central observer seam
(currently macOS). Like local message injection it never reaches Discord, does
not re-enter plugin hooks, returns `false` where unsupported, and updates the
message cache when it is a message event. Payloads must be JSON objects.

```js
phoenix.enqueue(phoenix.gateway.messageDelete, {
  id: messageId,
  channel_id: channelId
});
```

With the same `gateway` permission, `phoenix.gateway.emit(name, payload)` uses a
platform's direct inbound-handler seam when one exists. Windows currently has
an experimental implementation that reuses the store/context captured from the
last real dispatch, so it returns `false` before the first live event and only
for events present in the hooked registry. `enqueue`/local message insertion
fall back to this seam automatically when no queued observer seam exists.

### Discord state and REST requests

`phoenix.discord.me()` resolves to the current user object cached from
`READY`/`USER_UPDATE`/`CURRENT_USER_UPDATE`, or `null` before gateway sync. It
never makes a network request. Message send/edit hook contexts expose its id as
`ctx.currentUserId`. `phoenix.onAccountSwitch(handler)` runs when that cached
user id changes, including the first sync, and returns an unregister callback.

With the `discord` permission, `phoenix.discord.onRequest(filter, handler)`
intercepts complete outgoing Discord API requests on macOS before rustls
encrypts them. Filters are evaluated in the runtime before JavaScript is
entered:

```js
const off = phoenix.discord.onRequest(
  { method: "POST", pathSuffix: "/messages" },
  (req) => {
    const body = req.json();
    if (!body) return;
    body.content = body.content.trim();
    return { body };
  }
);
off();
```

`filter` supports `method`, `pathPrefix`, `pathSuffix` and `pathIncludes`;
paths are API-relative with `/api/vN` and the query stripped. `req.target`
keeps the original versioned target and `req.query` the raw query string. Return `false` to
drop a request or return a modification object. `body` replaces a UTF-8 body;
`bodyBase64` supplies exact binary bytes and takes precedence. `method` can
select another hooked standard HTTP method, `path` and `query` can rewrite the
request target, and `headers` can add, replace or delete non-sensitive
headers. Phoenix keeps host, session, framing and encoding headers under its
control and rejects rewrites to `/auth` or `/oauth2`. For multipart form
requests the exposed body is the `payload_json` part and binary file parts are
preserved. Session headers are not exposed, and `/auth/*` and `/oauth2/*`
never reach plugins. Chunked request bodies are decoded for the hook and
reframed as identity `Content-Length` requests when rewritten; content-encoded
bodies still pass through unchanged. Requests split across plaintext writes
are buffered per connection (up to 2 MiB and four seconds) until complete.
Handlers may return a Promise; the network thread
waits without occupying the plugin runtime thread, and the request is dropped
after 60 seconds or when the Promise rejects. Experimental synthetic responses
are described below. Response mutation is separate and opt-in through
`interceptResponse`. When several interceptors defer the same
request, the first completion wins; synchronous rewrites from later plugins
survive an asynchronous pass but cannot be reapplied after an asynchronous
rewrite. Dropping a request preserves any pipelined
bytes after it.

`phoenix.discord.onResponse(filter, handler)` observes complete inbound REST
responses on macOS when they can be correlated with a hooked outgoing request:

```js
phoenix.discord.onResponse({ method: "GET", pathPrefix: "/channels/" }, (res) => {
  if (res.status >= 400) phoenix.log.warn(res.method, res.path, res.status);
});
```

The response object exposes the correlated `method`, `path`, `target` and
`query` plus `status`, `statusText`, lower-case `headers`, a best-effort UTF-8
`body`, and `json()`. Chunked transfer coding is decoded. gzip, deflate,
Brotli and Zstandard bodies are decoded on a best-effort basis with a 4 MiB
output cap; other binary encodings remain in wire form. When the decoded body
is not valid UTF-8, `bodyBase64` carries the exact bytes. Response handlers are observation-only;
return values are ignored.
Responses without a correlated request are never exposed, which also keeps
`/auth/*` and `/oauth2/*` traffic outside the plugin API.

An `onRequest` handler may return `{ response: { status, statusText, headers,
body } }` (`bodyBase64` is also accepted for exact binary bytes) to consume
the request and inject a synthetic HTTP/1.1 response into the rustls plaintext
queue on macOS. This is experimental: Phoenix cannot wake
the HTTP reader directly from the TLS plaintext write seam, so delivery can be
delayed until the connection is polled for another reason and is not guaranteed.
Use it for local mocks where latency is acceptable, not for latency-sensitive
request/response flows. Invalid or oversized definitions fall back to sending
the original request.

```js
phoenix.discord.onRequest({ method: "GET", pathPrefix: "/test" }, () => ({
  response: {
    status: 200,
    headers: { "content-type": "application/json" },
    body: { ok: true }
  }
}));
```

`phoenix.discord.interceptResponse(filter, handler)` mutates complete inbound
REST responses on macOS. Phoenix forces rustls ALPN to HTTP/1.1 so this seam
sees parseable HTTP instead of HTTP/2 frames. When a subscribed response is
split across TLS records, Phoenix temporarily withholds the partial plaintext
in patcher-owned memory, leaves rustls' input queue empty so the remainder can
arrive, and reinserts the complete stream before the client sees it. Wire
bodies are capped at 2 MiB, decoded bodies at 4 MiB for the handler, and
replacement bodies at 2 MiB; larger or unsupported binary payloads pass
through once buffering ends.

```js
phoenix.discord.interceptResponse({ method: "GET", pathPrefix: "/channels/" }, (res) => {
  const body = res.json();
  if (!body) return;
  body.censored = true;
  return {
    status: 200,
    headers: { "x-phoenix-plugin": "yes" },
    body
  };
});
```

Return `undefined`/`null` to pass, a string as a replacement body, or an object
with `status`, `statusText`, `headers` and `body`. Object bodies are
JSON-serialized. Header values may be strings or arrays; `null` deletes a
header. Phoenix controls framing and content encoding: chunked, gzip,
deflate, Brotli and Zstandard bodies are decoded for the handler and modified
responses are reframed as identity `Content-Length` responses. `bodyBase64` in
a returned modification supplies exact binary bytes and takes precedence over
`body`. Handlers may return a Promise; the transport waits at most two
seconds, then passes the original response. Returning `false` drops the
response from the client after the server has already processed the request;
use this only for local filtering because the request may hang or time out.
Synthetic responses are the experimental `onRequest` feature described above.
Subscribed responses are delayed until complete so hooks always see the full
body; do not intercept latency-sensitive long-lived downloads.

### Local cache SQL

With the `gateway` permission, `phoenix.stores.sql(query, ...args)` runs a
single read-only SQLite query against Phoenix's local `cache.sqlite`/`cache.db`
store and resolves to rows as objects (at most 10,000). Arguments bind to `?` as
SQLite values. Blob values are returned as `{type:"blob",hex}`.

```js
for (const row of await phoenix.stores.sql("select id, content from messages limit 10")) {
  phoenix.log.info(row.id, row.content);
}
```

The SQLite authorizer permits only SELECT/READ/FUNCTION/RECURSIVE actions;
writes, schema changes, ATTACH, PRAGMA and transactions throw. Lookup prefers
the most recently modified `cache.sqlite` under the platform libdiscord store
root. `PHOENIX_STORE_DIR` overrides that root for tests and portable installs.
This API is synchronous like the rest of the desktop QuickJS bridge.

### Theme control

With the `themes` permission, `phoenix.themes` exposes the patcher's `.css`,
`.theme.json` and `.json` theme files. `enabled()` reads the live user-enabled
list rather than a startup snapshot:

```js
if (phoenix.themes.supported()) {
  const themes = phoenix.themes.list();       // {id, name, description, authors, active}[]
  phoenix.themes.apply("midnight.css");        // persists and reapplies live when possible
  phoenix.themes.setCss(":root{--accent-color:red}"); // plugin-owned overlay
  phoenix.themes.clear();
  phoenix.themes.reload();
  const css = phoenix.themes.quickCss();
}
```

Theme application is owned by the calling plugin: it does not erase the user's
own enabled themes, and `clear()` removes only that plugin's applied theme.
Plugin themes and `setCss` overlays are both removed when the plugin unloads,
restoring the user's previous theme selection. Phoenix's native renderer still
supports colour-token substitution only, not full browser CSS. JSON themes are
normalized to those colour tokens when they use canonical `--token` keys or the
documented bare Phoenix token names. `setCss` writes
under `plugin-css/<plugin>.css` and cannot overwrite the user's QuickCSS.
`openThemesDir()` opens the themes directory in the platform file manager and
returns whether spawning that command succeeded.

### Local message cache

With the `messages` permission, `phoenix.messages` reads a bounded cache of
client-visible messages (up to 100 per channel and 256 channels). It is updated
from `MESSAGE_CREATE`, `MESSAGE_UPDATE`, `MESSAGE_DELETE` and
`MESSAGE_DELETE_BULK` after plugin before-hooks, so dropped or modified events
are reflected accurately.

```js
const recent = phoenix.messages.list(channelId, 20); // oldest-to-newest slice
const one = phoenix.messages.get(channelId, messageId); // object or null
const channels = phoenix.messages.channels();          // cached channel ids
```

During a `before`/raw gateway hook the current event is not in the cache yet;
use a typed `after` hook when the plugin needs the message as the client saw it.
The cache itself is read-only. With the same `messages` permission, plugins can
also queue local-only client messages. Nothing is sent to Discord; payloads are
injected into Phoenix's observer dispatch immediately before the next real
gateway event, so delivery is asynchronous and unsupported platforms return
failure instead of an id/`true`.

```js
const id = phoenix.messages.addLocal(channelId, "note", {
  author: "Phoenix",
  guildId,
});
phoenix.messages.updateLocal({ id, channel_id: channelId, content: "edited" });
phoenix.messages.deleteLocal(channelId, id);
```

`addLocal` accepts `author`, `guildId` and `embeds` options and returns the
generated snowflake id, or an empty string when local injection is unavailable
(for example when macOS had to use the callback fallback). These synthetic
events do not re-enter plugin hooks, but they do update the local cache after
Phoenix observers consume them. WebAssembly modules use the same query JSON
through the `phoenix_messages` import below.

With the same `messages` permission, `phoenix.messages.onSend` hooks ordinary
text messages sent through Discord's REST message endpoint. The runtime uses a
narrow transport filter (`POST` paths ending in `/messages`), so the plugin
does not receive unrelated REST traffic and does not need the broader `discord`
permission. Return a string to replace the message, `false` to cancel it, or
nothing to pass it unchanged. `ctx.channelId` is parsed from the endpoint and
`ctx.reply(text)` queues a local-only reply in that channel.

```js
phoenix.messages.onSend((text, ctx) => {
  if (text === "shrug") return "¯\\_(ツ)_/¯";
  if (text.includes("@everyone")) return false;
});
```

`phoenix.messages.onEdit` applies the same string/`false`/void contract to
complete JSON `PATCH` message-edit requests and adds `ctx.messageId`:

```js
phoenix.messages.onEdit((text) => text.replace("teh", "the"));
```

`phoenix.messages.onStickerPick` observes sticker ids in the same complete
message-create JSON body before it is sent. Returning `true` blocks the
message; anything else leaves it unchanged. The handler may return a Promise,
with rejection treated as blocking the sticker send. This transport hook cannot change
Discord's picker UI or Nitro locking.

These transport-level hooks cover complete JSON message creates and edits.
Multipart attachment creates are also covered when they carry `payload_json`
and fit the transport buffer (currently 2 MiB); plugins see and can replace the
JSON payload while binary file bytes are preserved but not exposed. Larger or
unbounded streaming uploads, slash-command preprocessing inside Discord's own UI
and emoji picker hooks remain outside them. `onSend` and `onEdit` may return a
Promise; the network write waits without blocking the plugin runtime, and
rejection drops the message.

### Raw submit hook (Windows, experimental)

`phoenix.messages.onSubmit` is a lower-level companion to `onSend`. On Windows
the loader locates the client's ops-chat submit dispatcher (a jump-table switch
on the op kind byte at `[op+0xa71]`), identifies send-family arms by their
reference to the send-failure marker string, and swaps those table entries for
trampolines that route through `messages:send` before the original arm runs:

```js
phoenix.messages.onSubmit((event) => {  // requires "messages" permission
  // event = { kind, kindByte, content, candidates, op }
  //   kind       — jump-table index of the submit variant
  //   kindByte   — discriminant byte read from the op object
  //   content    — best-effort text extraction (first candidate)
  //   candidates — every plausible UTF-8 field found in the op object
  //   op         — op object address, for correlation/debugging
  if (event.content.includes("secret")) {
    return { action: "drop" }; // experimental: cancels the submission
  }
  // return nothing to let the message through
});
```

Text extraction is heuristic: the op layout is not fully mapped, so `content`
may be empty or catch adjacent fields; `candidates` exposes everything found.
Drop verdicts return early from the dispatcher, which mirrors cancelling but is
unverified against every UI path. The seam is Windows-only so far and cannot
rewrite message content. Prefer the high-level `onSend` API where the REST
transport seam exists. WebAssembly plugins subscribe to `messages:send` with
the same permission.

### Slash commands

`phoenix.commands.register` creates transport-level slash commands on top of
the narrow message-send hook. Registration requires the `commands` permission
(or `messages` for compatibility); it is rejected without one, and no unrelated
REST traffic enters the plugin.

```js
phoenix.commands.register({
  name: "shrug",
  description: "Send a shrug",
  execute() {
    return "¯\\_(ツ)_/¯";
  }
});

phoenix.commands.register({
  name: "upper",
  options: [{ name: "text", type: "text", required: true }],
  execute(args, ctx) {
    return ctx.options.text.toUpperCase();
  }
});
```

Returning a string or `{content}` replaces the outgoing message; `execute` may
return a Promise for either shape. Returning nothing or `false` sends nothing;
`ctx.reply(text)` can queue a local-only response. Quoted words count as one option value, the final
`text` option consumes the rest of the line, and integer/number/boolean,
choice, range, length, mention/snowflake, subcommand and basic group parsing is
validated before `execute`. Option and subcommand definitions are validated at
registration: unique lowercase names, known types, at most 25 entries, valid
choices and non-inverted ranges. Names are global across loaded plugins and duplicates
are rejected. `phoenix.commands.list()` returns every loaded plugin's
registrations, including bounded option/subcommand metadata for introspection
and settings display; the registration function returns an unregister callback, and
unload cleanup removes registrations automatically. The native Plugins settings
page lists the first registered commands, and `phoenix-patcher ipc commands`
returns the full live registry as JSON.

Discord's visual slash-command autocomplete/picker is not injected yet, so
commands are typed manually as `/name args`. Attachment options and native
Discord interaction objects remain unsupported.

Plugins with `commands` can also observe native slash-command submissions
through `phoenix.commands.onInvoke`. On Windows the loader classifies ops-chat
submit arms that reference the "Slash Command" marker; on macOS the REST
plaintext seam reconstructs chat-input invocations from outbound
`/interactions` requests. Both route `commands:invoke` before the original
submission continues:

```js
phoenix.commands.onInvoke((event) => {
  // event = { kind, kindByte, command, candidates, op }
  if (event.command.includes("experimental")) {
    return { action: "drop" }; // experimental cancellation
  }
});
```

This raw hook observes built-in commands alike. On Windows it uses the same
heuristic text extraction and early-return drop caveats as
`phoenix.messages.onSubmit`; on macOS it exposes `source: "rest"` and bounded
interaction metadata (`interaction.name`, `commandId`, `commandType` and
`options`). It does not provide complete native Discord interaction objects or
autocomplete registration. WebAssembly plugins can subscribe to
`commands:invoke` with the `commands` permission.

### Runtime topics

- `lifecycle:ready` — fired once when the runtime finishes loading plugins.
- `phoenix:session`, `phoenix:window`, `phoenix:game_mode`,
  `phoenix:appearance`, `phoenix:presence`, `phoenix:voice`, `phoenix:network`,
  `phoenix:startup` — classified lines of the client's own log. These are
  observation-only; returning `drop`/`modify` has no effect on them.


### Local network proxy topics

When launched with `--proxy`, the patcher sets `HTTP_PROXY`/`HTTPS_PROXY` to its
local proxy and exposes two topics:

- `net:connect` — every HTTPS CONNECT tunnel before it opens. Payload:
  `{host, port}`. Return `drop` to refuse the tunnel, or
  `modify` with a replacement `host`/`port`.
- `http:request` — plain HTTP requests. Payload includes `method`, `url`,
  `host`, `port`, `path`, redacted `headers`, `body` (up to 256 KiB) and
  `body_truncated`. Return `drop` to block it, or `modify` with a replacement
  `path`, replacement `body`, and/or `add_headers` object. The proxy rewrites
  `Content-Length` after a body change. Requests over 4 MiB or using chunked
  transfer encoding are forwarded without plugin inspection so large uploads
  are never truncated.

Sensitive headers (`authorization`, cookies, proxy authorization and Discord's
super-properties header) are redacted before the payload reaches plugins.
HTTPS traffic inside a CONNECT tunnel is end-to-end TLS and remains opaque:
the proxy can decide or redirect the tunnel, but cannot inspect or edit HTTPS
REST request bodies without a TLS-intercepting certificate.

## Distribution

The online catalog at `catalog/index.json` in this repo lists installable
plugins. To add one, put its files under `catalog/plugins/<id>/` and add an
entry:

```json
{
  "id": "my-plugin",
  "name": "My Plugin",
  "version": "1.0.0",
  "description": "What it does.",
  "path": "catalog/plugins/my-plugin",
  "files": ["plugin.json", "index.js"],
  "permissions": ["storage", "gateway"],
  "sha256": {
    "plugin.json": "<lowercase hex>",
    "index.js": "<lowercase hex>"
  }
}
```

Entries can also ship one pinned zip package instead of individual files. Set
`files` to a single archive name such as `"my-plugin.zip"`; the archive must
contain `plugin.json` either at its root or inside one top-level directory.
Extraction rejects path traversal, symlinks and archives over 256 MiB unpacked
(64 MiB per file), while the catalog SHA-256 still pins the exact archive.

Users install plugins from the Plugins page (*Install …* rows) or with
`phoenix-patcher plugins fetch <id>`, and update them with
`phoenix-patcher plugins update [id]`. The catalog `permissions` array is shown
before install and must match the downloaded `plugin.json` exactly. `sha256` is
required, pins every downloaded file, and can be regenerated with
`scripts/update-catalog-hashes.py`. The installer also verifies that the
manifest id matches the catalog id, that the manifest entry exists, and that
permissions/settings are consistent before copying anything into the real
plugin directory. Updating keeps the previous copy in `plugins/.backups/<id>`;
`phoenix-patcher plugins rollback <id>` restores it. Use
`phoenix-patcher plugins validate <dir>` for the same package checks while
authoring a plugin. `phoenix-patcher plugins uninstall <id>` moves an installed
package to the hidden `plugins/.trash` directory and preserves plugin settings
and storage; required plugins and plugins with installed dependents cannot be
uninstalled. `plugins restore <id>` restores the newest quarantined copy when
the plugin is no longer installed.
