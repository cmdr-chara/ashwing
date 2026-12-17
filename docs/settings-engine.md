# Settings Engine

Ashwing uses a schema-versioned JSON configuration rooted at
`config.json` in the existing `phoenix-patcher` config directory.

## Stored data

`RuntimeConfig` contains:

- enabled/disabled plugin ids;
- per-plugin settings;
- patcher settings such as themes, QuickCSS and update preferences;
- IPC/proxy addresses;
- active profile name;
- machine-local credentials such as the GitHub token.

Unknown JSON fields are preserved where practical so newer versions do not
silently destroy forward-compatible data.

## Atomic writes and recovery

Writes use a temporary file in the destination directory followed by rename.
This avoids torn JSON files when the process crashes during a write.

On load failure:

1. the malformed file is preserved as a `.broken-*` copy;
2. the loader tries the backup copy when present;
3. defaults are used only if recovery is impossible.

The recovery path is deliberately conservative: it does not overwrite user
data before preserving evidence.

## Typed plugin settings

Manifest settings are validated by `settings_engine` before saving. Supported
kinds include:

- `boolean`
- `string`
- `number`
- `integer`
- `select`
- `multi_select`
- `color`
- `keybind`
- `file`
- `directory`
- `text_area`
- `secret`
- `slider`
- `button` / `section` metadata types

Validation covers JSON type, select/multi-select membership, integer/finite
number checks, inclusive `min`/`max` ranges and hex colors. Unknown keys are
preserved but reported as validation issues so forward-compatible plugin data
is not discarded.

`visible_if` controls whether a setting is shown. `requires_restart` is
surfaced in the detail UI. Secrets are masked in the native UI and redacted
from diagnostics/profile/cloud export paths.

## Lifecycle validation

`plugin_manager` analyzes all discovered plugins before activation and checks:

- dependency presence;
- declared conflicts;
- circular dependency chains;
- minimum patcher version compatibility;
- required plugins;
- malformed manifests.

Blocked plugins remain visible with an error state instead of disappearing.
Bulk enable/disable uses the same validation and returns skipped ids.

## Secrets

`RuntimeConfig::sanitized_clone` recursively removes keys whose names contain
token/secret/password-shaped terms. Cloud synchronization additionally strips
secret-shaped fields before encrypting the sync payload. The GitHub token is
never copied into cloud payloads, backups intended for transfer, diagnostics
or profile exports. New config writes protect it with Windows DPAPI or the
macOS login keychain where available and fail closed if that protection fails;
Linux config files are owner-only (`0600`). Plaintext legacy values remain
accepted as a migration path.

## Localization

`localization` currently provides an English fallback and a partial Italian
table. The lookup order is requested language → English → raw key. Full UI
coverage is not complete; untranslated strings are a known gap rather than a
hidden fallback feature.
