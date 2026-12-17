# Troubleshooting

## Start with the binary check

```text
phoenix-patcher check
phoenix-patcher check <path-to-DiscordDevelopment.exe> --json
```

The important result is `native pages: READY`. Generic anchors passing is not
enough. If split renderers, GPUI builders or switch constructors are missing,
the Phoenix build differs from the reference build and the scanner needs new
patterns or offsets.

## Ashwing appears in the sidebar but pages are missing

This usually means the User Settings seam resolved but the split panel
renderer seam did not. Collect:

- exact Phoenix version;
- binary SHA-256;
- output of `phoenix-patcher check --json`;
- platform and architecture.

Do not test by logging into Discord through API automation. Manual client
login by the owner is the only acceptable live-account path.

## Client crashes repeatedly

Inspect recovery state:

```text
phoenix-patcher recovery
```

The launcher counts early crashes and latches safe mode after repeated
failures. After fixing the cause, clear the latch:

```text
phoenix-patcher recovery clear
```

## Plugin does not enable

Run:

```text
phoenix-patcher plugins health
```

Look for missing dependencies, declared conflicts, circular dependencies,
incompatible patcher versions or malformed manifests. Required plugins cannot
be disabled.

## Plugin loads but cannot use network/storage/gateway

Check the manifest permissions. Relevant keys are `http`, `storage`,
`gateway`, `notifications`, `ui` and `scheduler`. Permission enforcement is
intentional; do not bypass it. Scheduled tasks execute only while the owning
plugin is loaded; they do not send Discord messages or perform account actions.

## Theme has no visible effect

Remember the engine applies colour tokens, not arbitrary CSS selectors.
Check:

```text
phoenix-patcher themes list
phoenix-patcher themes validate <file>
```

If validation is invalid, fix the structural CSS issue. If validation passes
but the theme uses mostly selectors/layout rules, the limitation is expected.

## Text fields do not accept input on Windows

This is a known missing safe keyboard seam. Do not install global keyboard
hooks as a workaround. Use switches/buttons or edit the underlying config/CSS
files directly.

## Cloud pull cannot decrypt

The target machine needs the same `cloud-key.hex` as the machine that pushed
the payload. Transfer it with:

```text
phoenix-patcher cloud key-export <file>
phoenix-patcher cloud key-import <file>
```

If the wrong key was imported, `cloud-key.backup.hex` may contain the previous
local key.

## Diagnostics

Use:

```text
phoenix-patcher diagnostics print
phoenix-patcher diagnostics export
```

Diagnostics are sanitized, but review the report before sharing. Do not add
tokens, cookies, private messages, email addresses or full authenticated
requests when asking for help.
