# QuickCSS

QuickCSS is stored as `quickcss.css` in the Ashwing config directory
and is applied after enabled themes.

## Current implementation

The native Themes page can create/open the file and toggle whether it is
applied. The file itself is edited in the user's normal text editor. This is
deliberate: there is currently no reliable Discord Mana/GPUI multiline code
editor seam.

QuickCSS participates in the same structural validation as themes. If the
file has unbalanced blocks, unterminated strings/comments or forbidden control
characters it is skipped rather than partially applied.

## What works

### 1. Colour variables

Use colour variables understood by Phoenix's native theme memory, for example:

```css
:root {
  --background-base-lowest: #120b08;
  --background-base-low: #1d100b;
  --text-strong: #ffe8d6;
  --brand-500: #ff6b35;
}
```

Only variables that map to Phoenix colour tokens are applied. The Themes page
reports how many tokens were applied at startup.

### 2. Element Rules (`#element-id` / `#prefix*` per-instance GPUI restyling)

On Windows Discord Phoenix (2.0.101497), enabled themes, `quickcss.css`, and the
dedicated `element-rules.css` file also support per-instance GPUI
`StyleRefinement` rules targeting Phoenix element IDs:

- **Selectors:** `#element-id`, `#prefix*`, `[id="..."]`, `[data-phoenix-id="..."]`, comma-separated lists.
- **Properties:** `background-color`, `color`, `border-color`, `border-width`,
  `border-radius`, `padding`, `margin`, `gap`, `width`, `height`, `min-width`,
  `max-width`, `opacity`, `display` (`block|flex|grid|none`), `visibility`
  (`visible|hidden`), `cursor`, plus `var(--token)` references.
- **Native Settings UI:** Themes -> **Element Rules** tab provides an
  enable/disable toggle, `Open Element Rules File`, `Reload Rules Live`,
  `Write Starter Rules`, active rule hit counts, and the list of live observed
  element IDs in the current session.
- **IPC / CLI:** `phoenix-patcher ipc rules` inspects active rules, live hit
  counts, and observed element IDs; `phoenix-patcher ipc rules-reload [--css <CSS>]`
  reloads rules live without restarting Phoenix.

Example (`element-rules.css` or `quickcss.css`):

```css
#login-card {
  border-radius: 24px;
  border-width: 2px;
  border-color: #ff2a85;
}

#win-close {
  background-color: #e11d48;
  border-radius: 8px;
}
```

## What does not work

The following are outside the current engine even if they are valid CSS:

- descendant/child combinators or class selectors (`.foo > .bar`);
- pseudo-classes and pseudo-elements (`:hover`, `:focus`, `::before`);
- custom fonts/font loading;
- animations and transitions;
- JavaScript or remote executable behavior;
- live editing conveniences such as line numbers, syntax highlighting,
  search/replace, undo/redo, inline validation, preview and history inside
  Discord settings.

Those editor features are explicitly documented as blocked on a native editor
component seam. They are not represented by fake controls in the UI.

## Applying changes

Theme/QuickCSS colour tokens and Element Rules can be reapplied live without
restarting Phoenix (via Settings toggles, `Reload Rules Live`, or
`phoenix-patcher ipc rules-reload`). Some token sets and platform states may
still require restarting Phoenix. The UI copy remains conservative: if live
reapplication fails, restart the client.

## Safety

Do not paste secrets into QuickCSS. It is included in backups and cloud sync
as user configuration data. Remote `@import` content is cached with a depth
limit, but users should treat remote CSS as untrusted input and prefer local
copies for sensitive machines.
