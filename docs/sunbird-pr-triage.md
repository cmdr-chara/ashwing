# Sunbird PR triage — what is portable to Phoenix and what is blocked

Study-only reference (EUPL-1.2): https://github.com/sunbird-tools/sunbird/pulls
Nothing copied; implementations in Phoenix are our own. Ordered by value.

## Already covered by Phoenix (no work needed)

- **#746 foreground session user to plugins** — Phoenix already exposes the
  logged-in user as `phoenix.discord.me()` (Promise of the user object),
  captured from the `READY` gateway event and refreshed on
  `current_user_update`/`user_update`. Verified by
  `messages::tests::ready_event_populates_current_user`. Plugins should use it
  instead of hardcoding account ids.

## Portable now (seams exist) — candidates

- **#698 text-replace link rewrites** — our `text-replace` plugin already
  rewrites arbitrary text in/out once the outbound seam lands; inbound rules
  work on gateway messages today. No extra work beyond the outbound seam.

## Blocked on the layout/conversion write-point (element styling)

- **#731/#730 color user mentions in the message box** — needs per-element
  style writes in the chat view tree. Exactly what the element-rules engine
  will enable once the conversion-time write-point lands.
- **#723 pronouns next to names** — needs (a) passive observation of
  `GET /users/{id}/profile` responses (no response seam on native Windows)
  and (b) UI injection into message headers (blocked as above).
- **#696 voice participants in muted-server tooltips** — needs tooltip UI
  injection. Gateway voice events are already observable; the display side is
  what is missing.
- **#748 image sections in JS desktop pages** — needs the native-page image
  renderer; our native settings UI could grow this, medium effort.

## Blocked on the outbound seam (composer/submit interception)

- **#692 incoming live translator** — inbound observation exists; writing the
  translated echo back needs local echo injection (exists as infrastructure,
  untested end-to-end) plus an external translation API (privacy review
  needed — message content leaves the machine).
- **#725 add-attachments**, **#672 magnet-links**, **#734 quick-mention** —
  all composer/outbound dependent.
- **#668 quick erase** — requires Discord REST calls. Out of scope by owner
  rule (no REST).

## Blocked on missing native UI primitives

- **#722 ui.prompt(title, text)** — one-line text modal for plugins. Needs a
  modal primitive in our injected native UI. Worth having once the native UI
  layer grows dialogs; medium effort, high plugin value.
- **#750 composer buttons / floating panels**, **#749 Windows caption brand**,
  **#747 native GIF picker actions** — desktop integration seams we do not
  have.

## Security note — #724 (credential scrubbing)

Sunbird scrubs password/MFA/token fields from plugin-visible request hooks.
Phoenix's native Windows runtime does not intercept REST requests at all, so
the equivalent exposure does not exist today. If a request seam is ever added,
it MUST ship with the same rule: never expose `/auth/*`, `/oauth2/*`,
`/users/@me*` bodies carrying password/token/mfa fields to plugin hooks.

## Not applicable

#751 (wallpaper crate), #711 (Russian i18n), #709/#710/#669/#693 (installer/
update shell), #742 (ghost buttons), #738 (their plugin test harness), #706
(mobile APIs), #729 (copy-user-urls — needs user context menus).
