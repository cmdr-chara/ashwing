# Plugin Development

Plugins live in `<config>/plugins/<id>/` and contain a `plugin.json` manifest
plus the entry file. JavaScript plugins run in QuickJS; WebAssembly plugins
use the versioned `wasmi` ABI described in `docs/plugin-api.md`.

## Manifest shape

```json
{
  "id": "example",
  "name": "Example",
  "version": "1.0.0",
  "entry": "index.js",
  "description": "What the plugin does.",
  "author": "Author",
  "category": "utility",
  "dependencies": ["other-plugin"],
  "conflicts": ["incompatible-plugin"],
  "min_patcher_version": "0.1.0",
  "required": false,
  "permissions": ["storage", "gateway", "http", "notifications", "ui", "scheduler"],
  "hooks": ["gateway"],
  "tags": ["messages"],
  "settings": []
}
```

Only include permissions the plugin actually uses. Unknown permission names
are rejected. `scheduler` is required for `phoenix.scheduler`; it persists
plugin-owned delayed/repeating events but is not a Discord message-send
capability. Dependency and conflict ids are validated across the installed
set before activation.

## Settings

Every setting needs a unique `key`, a `type`, a `default` and user-facing
`name`/`description` text. Example:

```json
{
  "key": "mode",
  "type": "select",
  "name": "Mode",
  "description": "Choose which events are logged.",
  "default": "all",
  "options": [
    { "label": "All", "value": "all" },
    { "label": "Errors", "value": "errors" }
  ]
}
```

Numeric settings may declare `min`, `max` and `step`. Text settings may use
`placeholder`. `visible_if` names another setting that must be truthy for the
setting to appear. `requires_restart` tells users that hot reload is not
enough.

Types with real validation today are boolean, string, number, integer,
select, multi-select, color, keybind, file, directory, text area, secret,
slider, button and section. Button/section are metadata/layout declarations;
there is not yet a native GPUI control seam that executes custom button
callbacks.

## Runtime API

See `docs/plugin-api.md` for exact API details. The principal namespaces are:

- `phoenix.log`
- `phoenix.getConfig`
- `phoenix.on` / `phoenix.off`
- `phoenix.storage`
- `phoenix.http` / `phoenix.httpJson`
- `phoenix.notifications`
- `phoenix.ui` rows/buttons/pages
- `phoenix.logger`, `phoenix.settings`, `phoenix.events`
- `phoenix.localization`, `phoenix.plugins`, `phoenix.themes` read-only metadata
- gateway hooks for plugins with the `gateway` permission

`phoenix.commands` and `phoenix.dialogs` are deliberately absent until real
renderer/chat seams exist; they are not replaced with placeholders.

Plugins must not assume access to process memory, Discord credentials,
arbitrary files or unrestricted OS APIs. Those capabilities are intentionally
outside the plugin security model.

## Error handling

Throwing or returning malformed data from a hook marks that plugin hook call
as failed but must not crash the host. Runtime load failures are displayed on
the plugin detail page and in diagnostics. Plugins should catch expected
network errors and avoid tight retry loops.

## Local development loop

1. copy the plugin folder into `<config>/plugins/<id>`;
2. run `phoenix-patcher plugins health` for lifecycle validation;
3. reload runtime plugins with `phoenix-patcher ipc reload` when a client is
   running;
4. inspect `phoenix-patcher ipc logs` and the plugin detail page;
5. validate settings changes through the native settings UI.

Catalog plugins are installed through `phoenix-catalog`. Updating a catalog
plugin creates `plugins/.backups/<id>`; `phoenix-patcher plugins rollback <id>`
restores that pre-update copy.
