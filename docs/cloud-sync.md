# Cloud Sync

Cloud sync stores a single encrypted payload in a secret GitHub Gist owned by
the user's GitHub account. It is intended for settings, themes, QuickCSS,
plugin storage and profiles — not Discord credentials.

## Security model

- Payload file: `phoenix-sync.enc.json`.
- Encryption: AES-256-GCM.
- Key: random 32-byte machine-generated key stored as `cloud-key.hex` in the
  Ashwing config directory. On Windows the stored key is protected with
  DPAPI for the current user (`dpapi:` prefix); on macOS it is stored in the
  login keychain with only a `keychain:` marker in the file. Exported transfer
  keys remain raw hex because they must be importable on another machine/user.
- GitHub authentication: classic PAT with `gist` scope stored locally as
  `github_token` in `config.json`. New writes use DPAPI on Windows or the
  login keychain on macOS; Linux remains owner-only plaintext until
  secret-service integration exists.
- The GitHub token and `cloud_gist_id` are removed before syncing.
- Secret-shaped keys (`token`, `secret`, `password` in the key name) are
  recursively removed before encryption as data minimization.

A secret Gist is not treated as encryption by itself. The encrypted payload is
the security boundary; the gist only stores ciphertext.

## Key transfer

Every machine needs the same `cloud-key.hex` to decrypt the payload. Export
and import it explicitly over a secure channel:

```text
phoenix-patcher cloud key-export <file>
phoenix-patcher cloud key-import <file>
phoenix-patcher cloud key-storage
```

`key-storage` reports whether the configured key is keychain-protected,
DPAPI-protected, plaintext or missing. The exported key decrypts all synced
data. Do not upload it to the gist, send
it through Discord, or store it in a repository. Importing a key preserves the
previous local key as `cloud-key.backup.hex`, protected with the same platform mechanism when available.

The key file is chmod `0600` on Unix. macOS uses the login keychain and Windows
uses DPAPI; neither is a hardware-backed keychain, and new key writes fail
closed rather than falling back to plaintext. On Linux the key remains a
plaintext local file until OS secret-service integration exists; protect it
accordingly.

## Operations

```text
phoenix-patcher cloud status
phoenix-patcher cloud push         # upload local state; creates the gist if needed
phoenix-patcher cloud pull         # download encrypted remote state
phoenix-patcher cloud pull-legacy  # one-time explicit plaintext migration
phoenix-patcher cloud merge        # conservative two-way sync
phoenix-patcher cloud auto [on|off]  # inspect or control the 15-minute client-side merge
```

The native Cloud page exposes Upload, Download, Merge and an opt-in Automatic
Cloud Sync switch. When enabled, Phoenix runs `merge` every 15 minutes while
the client is open. After the first successful sync Phoenix keeps a local
baseline and uses a three-way merge: unchanged files deleted on either side are
removed, remote-only additions are copied in, arrays are unioned and JSON object
keys are merged recursively. Inside those objects a key changed on only one side
takes that side's value; keys changed on both sides keep the local scalar value,
non-JSON file conflicts keep the local file, and deletion-versus-edit conflicts
keep the edited copy. Without a baseline the merge is additive. This is
deterministic, but it is not a full CRDT or interactive conflict-resolution
system.

Pull and merge decrypt the payload, validate its format version and write files
atomically. Only `push` may create a missing gist; pull/merge/status fail closed
instead of treating absence as an empty remote. Incoming `github_token` and
`cloud_gist_id` values are always discarded, while existing local values are
preserved when restoring `config.json`. Synced configuration is schema-validated
before writing, the previous config is copied to `config.backup.json`, unknown
or unsafe sync file names are ignored, and concurrent cloud operations are
serialized with a best-effort local lock. Before either operation mutates managed
files, their previous syncable contents are copied to `cloud-pre-pull-backup/`
without credentials.

## Legacy migration

Older plaintext gist files are not silently accepted by normal `pull`, `merge`
or `status`: silent downgrade to unauthenticated plaintext is disabled. Run the
explicit command `phoenix-patcher cloud pull-legacy` once only if you trust the
legacy gist contents, then run `push`. A successful push deletes legacy files in
the same gist update that uploads `phoenix-sync.enc.json`.

## Offline/error behavior

Network operations use `curl` with HTTPS enforcement and timeouts. The bearer
token is passed through curl's stdin config rather than the process argument
list. Errors are stored in cloud state and surfaced in the notification center.
Automatic sync uses the same merge operation and reports failures in the
notification center. No retry loop or background daemon is currently implemented.
