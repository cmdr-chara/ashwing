# Component Library Inventory

This inventory records the Discord Phoenix/GPUI capabilities currently used
by Ashwing and the seams that provide them. It is intentionally a
capability inventory, not a claim that every Discord Mana component is
available.

## Confirmed primitives

| Primitive | Used for | Status |
| --- | --- | --- |
| Settings sidebar entry insertion | Ashwing page entries | Implemented through User Settings injection seam. |
| Split page renderer | Fallback page content | Implemented when split-renderer seam resolves. |
| GPUI view/div/text builders | Headings, body copy, status text | Implemented. |
| Switch constructor and change handler | Plugin/theme/boolean settings | Implemented where the switch constructor seam resolves. |
| Button/pill-style clickable rows | Actions, catalog install/update, backup, cloud, diagnostics | Implemented in the styled renderer; fallback may represent actions as rows. |
| Card/panel grouping | Overview, plugin details, notification/profile/diagnostic sections | Implemented in styled renderer. |
| Horizontal and vertical flex columns | Layout of cards and rows | Implemented. |
| Text input | Search, theme URLs, typed settings and profile rename | Linux uses scoped keyboard input. Windows opens a Win32 EDIT dialog for non-secret fields. In-client verification is pending. |

## Settings icons

The [SVG reference set](icons/) uses 20-unit canvases, 2-unit margins and
`currentColor`. The runtime bundles the seven navigation SVGs for plugin
page headers (`phoenix.ui.iconSvg`). The native renderers still show only
the header text; Discord's sidebar does not consume plugin header icons.
The six quick action SVGs use stable action names. The styled renderer
uses the client's own filled-button icons when available. Reload uses
`Refresh`; relaunch uses `Power` or `Restart`, or just its text label when
neither is available. On Windows the split overview rasterizes the six
bundled SVGs into the reserved gaps beside the native action labels.
The host controls retain keyboard focus and handle activation.

## Not currently available as reliable seams

| Component | Consequence |
| --- | --- |
| Native multiline code editor | QuickCSS is edited as `quickcss.css` in the user's editor; there is no embedded line-numbered editor. |
| Discord-native modal/dialog system | Destructive or risky operations use conservative defaults and notifications instead of modal confirmations. |
| Native toast API | Notifications are persisted in the notification center and overview; no transient Discord-native toast seam is claimed. |
| Native select dropdown | Select settings use a cycle control rather than a dropdown. |
| Native slider | Slider values are edited numerically through text input where available. |
| Native color picker | Color values are typed and validated as hex colors. |
| Native file picker | File/directory settings are typed paths; no picker seam exists. |
| Native tab control | Theme tabs use patcher-built buttons/sections, not a confirmed Mana tab seam. |
| Native virtualized list | Long lists are filtered and bounded by rendering-cost heuristics, but true GPUI virtualization is not exposed. |

## Scanner coverage

`phoenix-patcher check` reports whether the binary contains the seams needed
for:

- User Settings injection;
- split panel renderers;
- GPUI builders;
- switch constructors/handlers;
- final native-page readiness.

A passing generic binary scan is not enough: the native-pages readiness line
must also be `READY`.

On Windows, `split chrome` reports `OFF` for experimental styled tiles.
The independent inline artwork line reports `OFF` without split builders
or `n/a` when the anchors can only be checked in a running settings page.
The offline check cannot verify that a bitmap is on screen.
The experimental renderer from the design branch has an unresolved startup
crash. Core readiness requires a usable switch path as well as text builders.
If a layout operation returns an empty view, Themes stops composing the view.
A failed action control omits its accompanying hint.

## Rule for future work

Do not imitate missing Discord components with lookalike mock controls. If a
component seam cannot be resolved, either use a simpler real primitive that
performs the action or document the feature as blocked. Nonfunctional visual
placeholders are not acceptable in production UI.
