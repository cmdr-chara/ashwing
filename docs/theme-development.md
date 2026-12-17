# Theme Development

Themes are `.css`, `.theme.json` or `.json` files in `<config>/themes/`;
downloaded online themes live in `<config>/themes/online/`. JSON themes expose
colour-token variables under keys such as `colors`; metadata may use `name`,
`description`, `author`/`authors` and `version`.

## Important capability limit

Discord Phoenix does not expose a general CSS engine to the patcher. Phoenix
Patcher extracts supported colour variables and writes them into Phoenix's
native colour/theme memory. Selectors, layout rules, fonts, animations and
most ordinary CSS do not restyle arbitrary Discord UI. They are parsed for
validation/import handling but ignored by the colour-token application layer.

Supported tokens are primarily variables in families such as:

- `--background-*`
- `--text-*`
- `--brand-*`
- `--accent-*`

The exact number of tokens applied at startup is shown on the Themes page.

## Metadata header

Themes may use comment metadata compatible with common client-mod themes:

```css
/**
 * @name Ember Dark
 * @description Phoenix Ember dark palette.
 * @author Phoenix
 * @version 1.0.0
 * @website https://example.invalid
 * @invite abcdef
 */
```

The native list uses name, description, author, website and invite metadata
when present.

## Validation

`phoenix-patcher themes validate <file>` checks:

- maximum size (512 KiB);
- control characters;
- balanced `{}` blocks outside comments/strings;
- unterminated comments and strings;
- import count (maximum 32);
- extracted colour-token palette entries.

Validation is structural and capability-oriented. It is not a full CSS parser
and does not prove that a selector would work in Discord, because arbitrary
selectors are outside the current engine.

Invalid themes remain visible but are tagged invalid, cannot be enabled from
the native UI and are skipped by the colour-token loader.

## Online themes

The Online Themes tab accepts one HTTPS URL per line. Downloaded files are
stored under `themes/online/`. `@import` dependencies are cached with a depth
limit. Optional mode prefixes can restrict application to a subset supported
by the loader; unsupported CSS remains ignored.

## Import/export

```text
phoenix-patcher themes import <file.css|file.theme.json> [--replace]
phoenix-patcher themes export <name.css|name.theme.json> <directory>
phoenix-patcher themes delete <name.css|name.theme.json>
phoenix-patcher themes restore <name.css|name.theme.json>
phoenix-patcher themes list
phoenix-patcher themes validate <file.css|file.theme.json>
phoenix-patcher themes palette <file.css|file.theme.json>
```

`palette` prints the first extracted token/value pairs. The native Themes page
also includes a short palette summary in each valid theme description.

Import validates before copying and writes through a temporary file. The native
Import Theme Folder action applies the same validation to `.css` and `.json`
files placed in `theme-imports/`. Export refuses invalid themes instead of
spreading broken files. The native theme row
Export action writes under `theme-exports/`; nested online themes are flattened
to names such as `online__example.css`. Delete moves the
theme into `.trash/themes`, disables it and keeps a recoverable copy; restore
puts the newest deleted copy back without re-enabling it.

## QuickCSS

QuickCSS is a single user-controlled `quickcss.css` applied after enabled
themes. It is intended for colour-token overrides, not full Discord layout
modification. See `docs/quickcss.md`.
