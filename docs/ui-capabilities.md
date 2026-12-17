# UI Capabilities and Limits

This document separates implemented behavior from renderer-limited behavior.
It should be updated whenever a new seam is discovered or a platform is
verified live.

## Implemented in the native settings UI

- Native sidebar entries for the main patcher pages.
- Runtime overview with plugin counts, IPC status and live logs.
- Plugin list with search, tag/status filters, switches, authors, tags and
  update/install/rollback rows from the catalog and restore rows for quarantined plugin packages.
- Plugin detail pages with lifecycle status, errors, typed settings and
  DataStore summary.
- Bulk enable/disable actions that respect dependencies, conflicts,
  compatibility and required plugins.
- Theme list with metadata, validation state, palette summary, online-theme
  management, validated import-folder scan, per-theme export, QuickCSS entry point and live colour-token application.
- Updater status, release notes, check/download/apply actions.
- Cloud upload/download/merge actions and encrypted-sync status.
- Backup full/selective export, latest-backup validation, merge restore and replace restore.
- Persistent notification center display with per-item read, mark-all, clear
  and Do-Not-Disturb controls; duplicate unread notifications are suppressed.
- Profile list/capture/activate/duplicate controls.
- Diagnostics summary and export action.
- Safe-mode/recovery status where available.

## Partially implemented

| Capability | Current state |
| --- | --- |
| Localization | EN/IT tables cover the split filters, six quick actions, overview preferences and counts. Some older actions and dynamically composed details remain in English. |
| Reactive jobs | Network work is threaded and UI refreshes are dirty-flag driven; unified cancellation/progress for all jobs is incomplete. |
| Notifications | Persistent center, dedupe and Do-Not-Disturb preference exist; transient native toasts do not. |
| Notifications actions | Interactive action buttons exist; native updater/catalog actions run directly and plugin actions dispatch back to their owning plugin. |
| Profiles | Capture/activate/duplicate/delete/export/rename/import exist in backend/CLI and native UI. |
| Diagnostics | Sanitized report/export include RSS memory on Windows/Linux; per-component timings remain partial and macOS memory uses resident size. |
| Accessibility | Windows provides a keyboard-accessible dialog for non-secret fields. A full focus and screen-reader audit is pending. |
| Performance | Folder scans are cached briefly and rows are bounded by filters; true virtualization is unavailable. |

## Renderer-limited or missing

- Embedded QuickCSS editor with line numbers, syntax highlighting,
  search/replace, undo/redo and preview.
- Separate sidebar pages for Notifications, Diagnostics and Advanced.
- Native modal confirmation dialogs.
- Native select dropdowns, sliders, color pickers and file pickers.
- Native transient toasts.
- Inline Windows editing and secret-field editing.
- Chat/message-area UI injection outside settings.
- Complete RTL layout support.

## Platform-specific input status

| Platform | Pointer/switch input | Text input |
| --- | --- | --- |
| Linux X11 | Implemented through the native renderer seams | Implemented through scoped XKB interception |
| Windows | Implemented through the native renderer seams | Win32 dialog for search, theme links, profile rename and non-secret plugin fields. Plugin search confirmed in the client. |
| macOS | Implemented for settings rows and verified live | Scoped local NSEvent capture implemented; typing validation pending |

## Windows Development 2.0.101497

The Windows split overview displayed First Light and the six action icons
in Italian and English. On the DirectComposition surface, separate
click-through windows follow the host labels. Scrolling clips the images,
switching pages removes them and returning to the foreground restores
them on the overview. The host handles clicks and keyboard input.
In the Italian grid, Tab reached all six switches in visual order,
Shift+Tab traversed them in reverse and Space activated Relaunch Discord.

The isolated dialog tests cover confirmation, cancellation and Unicode text.
The client test confirmed that searching for `emote` returned one plugin
and displayed the Italian filter message. Focus return, cancellation and
multiline edits still need client verification. The experimental split chrome
startup crash is independent of the Win32 overview artwork.
The transient `phoenix_mod_loader.dll not found` report and the
message dispatcher `MISS` also remain open.

## Verification rule

Compilation does not count as runtime verification. A feature can only be
marked verified after it has been exercised in a running Discord Phoenix
client on the relevant platform. Automated Discord account/API actions are
explicitly out of scope and prohibited.
