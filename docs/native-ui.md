# Native UI

The main interface is injected into Discord Phoenix's original User Settings
sidebar. It is not a separate application and does not use HTML, a WebView,
Qt, Electron or an external overlay.

## Pages

The sidebar exposes these patcher pages when the renderer seams are found:

- Ashwing / Overview
- Plugins
- Themes
- Updater
- Changelog
- Cloud
- Backup & Restore

The styled overview groups Notifications, Profiles, Diagnostics and Advanced
controls into native sections rather than separate sidebar entries. The split
overview shows the active profile and notification status, but does not have
the full profile manager or diagnostics controls. macOS uses one donor sidebar entry and
exposes Notifications and Diagnostics as internal tabs. This is a renderer/
donor-page limitation, not an external replacement.

## Rendering paths

There are two in-client renderers:

1. **Styled GPUI renderer** — uses the richer builder representation when the
   required constructors and component seams resolve. It renders cards,
   headings, sections, buttons, switches, plugin detail pages, searchable
   plugin/theme rows, catalog rows, notification/profile/diagnostic sections
   and theme tabs.
2. **Split-panel fallback** — uses the narrower donor/render seam set when the
   styled path is unavailable. It preserves the core pages and switches but
   has fewer layout primitives.

The compact overview header shows the active profile, loaded/total plugins and
the number of themes enabled in settings. The installed version appears as
plain text at the bottom of the overview, not as a control. The styled
renderer groups the header in one card, followed by a two-row, three-column
action grid. The split renderer uses text and spacing.

The [overview reference](design/ashwing-settings-reference.png) uses
[First Light](design/ashwing-first-light.png) as the background of the entire
header above Quick Actions. The 2880 × 600 artwork scales to 1344 × 280 in
the reference, preserving its 24:5 aspect ratio. The title, active profile
and counts are separate, localized text on the dark left side. The phoenix
on the right stays visible when the profile or language changes.

`phoenix_plugin_runtime::ui_icons::FIRST_LIGHT_PNG` provides the artwork.
On Windows the split overview uses non-interactive Win32 windows
for the header and six action icons. UI Automation supplies the text
and viewport positions on a worker thread. The UI thread owns the
decorative controls and clips them to the scroll pane. Only a visible,
active window on this thread can register an overview timer. The first
timer callback rechecks the window before starting the layout observer.
Page changes and stale samples remove the artwork.
The underlying text and controls remain available if the page lacks
these positions or the image cannot be drawn. The header uses the
current localized title, profile and counts.
The older [Dawn SVG](ashwing-dawn.svg) is a different illustration.

In Phoenix, both standard and layered child windows were invisible on
screen even though Win32 reported seven positioned controls with valid
bitmaps. On hosts using `WS_EX_NOREDIRECTIONBITMAP` the fallback uses
separate owned popup windows for the banner and icons. They are disabled,
click-through and non-activating. The images are anchored to the overview
and clipped to the intersection of the scroll pane and client area.
The timer removes the popups when their owner loses the foreground or
the sampled client bounds no longer match. Standard windows continue
to use child controls. The fallback passed an isolated Win32 test.
Its appearance over the Phoenix GPU surface still needs verification.

For optional diagnostics, `PHOENIX_ARTWORK_TRACE=1` appends fixed
lifecycle messages to `overview-artwork.log` in the settings directory.
The messages record timer registration, first dispatch, layout availability,
positioning and failures. The positioning marker confirms Win32 accepted
the operations. Check the visible result on screen.

Plugin errors appear above the client preferences
only when the runtime reports failures. Missing runtime data is marked
unavailable. Client settings, Updates, and Backup and sync use the same stored settings
as the individual pages. Do Not Disturb hides notification previews on the
styled overview while preserving unread counts. The split overview uses the same six action IDs in the same order as the styled
grid. Its native action rows use momentary switches and disappear if a handler
cannot be built. Notifications follow Backup and sync. The styled Updater,
Changelog, Cloud and Backup pages group status in a card above the actions.
The split overview uses rows in place of the styled grid. If settings cannot be
read, the overview displays recovery instructions instead of editable defaults.
Layout, focus and pointer input still need verification in the Windows client.

Plugin filters operate on installed plugins,
keeping their settings together; catalog and maintenance entries are separate.
The theme filters distinguish enabled themes and downloaded online themes.
Filters only affect the current session, not the scope of bulk actions.
Long lists have independent switches to show all results.

On the split Plugins page, **Show settings** controls only the visibility of
that plugin's details. It does not enable the plugin or write its configuration.
Plugins with no visible rows have no disclosure switch. Where text input is
available, search matches words in any order across the plugin's name, ID,
author, tags, description and visible setting rows. Spaces, hyphens and
underscores are interchangeable. Matching groups expand during search; clearing
the query restores the previous per-plugin visibility.

Search is local. It ignores case and accents, ranks exact names ahead of
prefixes, metadata and descriptions, and accepts one typo or transposed pair
for words of five or more characters in names and metadata. Saved setting
values are not indexed. Limits apply after ranking.

On Windows, **Search by keyword** offers up to eight common words from installed
plugin names and catalog package IDs when at least two distinct plugins share
a word. Every selected word must match. Turning off the keyword filter restores
the full list without losing the selection. **Filter by tags** restricts
installed plugins to any selected tag. Neither control requires text entry.
The counts for installed plugins and catalog installs/updates are separate;
catalog maintenance actions remain visible even when no package matches.

Both paths run inside the Discord Phoenix process. If a seam is missing, the
page degrades or is disabled and `phoenix-patcher check` reports the missing
seam.

## Plugin details

Selecting a plugin opens an in-page detail view with:

- name, description, version, hooks and runtime status;
- runtime error text when loading failed;
- typed settings;
- DataStore summary;
- actions to open the plugin folder or clear storage.

Settings are typed. Boolean values use switches. Select values expose an inline
list of real option buttons (with the cycle action retained as a fallback for
long lists). Textual and numeric values use the patcher text-field capture
where the platform has a keyboard seam. Secret values are masked in the UI.
`visible_if` controls conditional visibility, numeric ranges and select
options are validated before saving, and `requires_restart` is displayed.
Each `multi_select` option has its own switch, not a dropdown. Changes use
the option value rather than its position, preserve other selections, and
respect the setting's and plugin's restart requirements.

## Input model

Linux has an XKB-based key capture path for patcher-owned fields. It supports
printable Unicode keysyms, backspace, enter, escape and Ctrl+V paste through
the X clipboard. It is scoped: key capture is active only while a patcher
field is focused, and captured text is not written to logs.

macOS uses a local AppKit key-down monitor. It handles printable characters,
backspace, enter, escape and Command+V only when `wants_keys` says a patcher
field owns the keyboard; every other event is returned unmodified to Phoenix.
The monitor installation is verified in a running client, while end-to-end
typing validation still needs an owner-logged-in account.

On Windows, select **Search Plugins**, **Search Themes** or a supported edit
action to open a Win32 dialog. Search confirms a new filter. Save commits a
setting, profile name or list of theme links. Cancel, Esc and the close
button discard the edit. The dialog accepts up to 64 characters for one
line and 8192 for multiline fields. Windows handles text input while the
dialog is open. Plugin secrets are read-only and the GitHub token editor
is unavailable. Profile renaming requires the styled profile manager.

The Windows tests exercise the dialog callback with a local fixture.
Searching for a plugin and refreshing the filtered list were verified in
Development 2.0.101497. Focus return and the other edits still need verification.

## Refresh and reactivity

Rows are regenerated after configuration changes and at a bounded interval to
avoid scanning plugin/theme directories every frame. Runtime operations that
can block (catalog refresh, cloud sync, update download) run on worker
threads and then mark the UI dirty. Destructive actions such as import, cloud
pull, disable-all, update install and clearing plugin storage use an inline
two-step confirmation window: the first activation arms the control and the
second activation within 15 seconds executes it. Cancellation of arbitrary
in-flight jobs is not yet a general capability.

## Accessibility state

The UI inherits Phoenix/GPUI rendering for focus and pointer input where the
seams expose it. Implemented patcher-level behavior includes keyboard
operation of editing fields on Linux, non-secret error text, high-contrast
friendly plain-text status and reduced motion avoidance (no custom animated
effects). Screen-reader labels, complete focus traversal and platform HiDPI
verification are not yet verified and must not be treated as complete.
