# Security

## Threat model

Ashwing runs inside the Discord Phoenix process and modifies behavior
through binary seams. The main assets are:

- Discord account credentials and session data (never touched intentionally);
- GitHub PAT used for gist/updater access;
- plugin storage and user configuration;
- cloud-sync encryption key;
- integrity of plugin/theme/update code paths.

## Hard rules

- Never log in to Discord through REST/API or automate Discord account actions
  in development, testing or patcher tooling. This constraint governs how the
  project is verified, not what plugin APIs may exist: client-side hooks are
  legitimate modding capabilities once their native seams are verified.
- Never expose or log tokens, cookies, session data, private messages, email
  addresses, full authenticated requests or secret values.
- Never bypass platform security controls or Discord account protections.
- Never install a global keylogger-style input hook. Patcher input capture
  must be scoped to patcher-owned fields.
- Never claim a mock or nonfunctional control is a real native component.

## Plugin sandbox boundary

Plugins execute in QuickJS or WASM with a typed host API. They do not receive
arbitrary memory access, direct credential access or unrestricted OS access.
QuickJS memory, stack and execution are capped; WASM module size, linear memory
and per-call fuel are capped so simple resource-exhaustion plugins fail instead
of monopolizing the client. Manifest permissions gate network, storage,
gateway events, persistent scheduler automation, notifications and UI row
injection.

This is meaningful isolation for ordinary plugins, but it is not a complete
hardware/OS sandbox. Users should install only plugins they trust.

## Secrets handling

- The GitHub token is stored locally in `config.json` and masked in UI. New writes use DPAPI on Windows (`dpapi:` prefix) or the login keychain on macOS (`keychain:` marker), and saving fails closed rather than silently writing plaintext if protection fails; plaintext legacy values remain readable for migration. On Linux the config file is written with owner-only `0600` permissions, but OS secret-service storage is still unavailable.
- Diagnostics use recursive secret redaction.
- Profiles use sanitized configuration copies and preserve current machine
  credentials on activation.
- Backups use sanitized configuration data.
- Cloud payload encryption is AES-256-GCM; secret-shaped keys are additionally
  stripped before encryption. Plaintext legacy gists are readable only through
  the explicit `pull-legacy` migration command, and incoming remote tokens or
  gist ids are never imported.
- `cloud-key.hex` is machine-local. It is not synced and must be transferred
  manually if another machine needs access. New keys use the same fail-closed
  DPAPI/keychain protection policy on Windows and macOS.

## Automation boundary

The scheduler persists only plugin-owned automation tasks and dispatches them
back to the same plugin. It cannot run disabled plugins and does not grant a
Discord message-send or API-write capability. Scheduler payloads are included
in explicit local backups but intentionally not in cloud sync, because copying
live timers across machines could execute duplicate automations. Payloads are
local JSON, not an encrypted secret store, so plugins must not persist tokens,
cookies, credentials or private message contents in them.

Message-send, slash-command, outgoing gateway and authenticated
request-interception APIs remain absent until native seams are identified;
Ashwing does not expose fake APIs for them and must not automate
account actions.

## Input capture

Linux input capture uses scoped XKB interception. It is active only when a
patcher field is focused and does not write typed content to logs. There is no
Windows equivalent yet; implementing a global low-level hook that records all
input would violate the project security rules. Until a safe Windows seam
exists, pseudo-text inputs are hidden rather than presented as functional.

## Update integrity

The updater validates platform asset names and uses atomic replacement where
the OS permits it. Signed release verification is not complete; users should
treat updater authenticity as a partial implementation until release signing
is published and enforced.

## Binary seam risk

The loader writes to memory owned by Discord Phoenix after pattern scanning.
Incorrect seams can crash the client. The watchdog and safe-mode latch reduce
the impact, but this risk cannot be eliminated without a supported extension
API. Scanner changes must be validated against the exact Phoenix build.

## Reporting

Security-sensitive bugs should not be posted with secrets or personal data.
Use sanitized diagnostics and redact file paths/account identifiers before
sharing logs.
