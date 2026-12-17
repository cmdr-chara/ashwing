# Backup and Restore

Backups are versioned JSON archives stored under `<config>/backup/` by
default. They are designed for user configuration transfer and recovery, not
for copying credentials.

## Contents

A backup can contain:

- `config.json` after credential redaction;
- QuickCSS;
- local and online theme files;
- plugin configuration and plugin storage;
- profiles.

Archives contain a manifest with format version, creation time, file list,
sizes and SHA-256 hashes.

Automatic Daily Backups can be enabled in the native Backup page. At startup Phoenix writes a full backup when the newest archive is over 24 hours old and keeps the newest 10 archives.

## Commands

```text
phoenix-patcher backup export [file] [--no-config] [--no-plugin-settings] [--no-themes] [--no-quickcss] [--no-storage] [--no-profiles]
phoenix-patcher backup validate <file>
phoenix-patcher backup restore <file> [--replace]
phoenix-patcher backup latest
```

The native Backup & Restore page exposes full or selective exports and latest-backup validation plus merge/replace restore. The page can also reveal the backup folder. Selective exports cover settings only, themes plus QuickCSS, or plugin data.
CLI validation prints the archive manifest and detects corrupted or missing
entries before restore.

## Restore behavior

Validation checks the JSON structure, expected files and SHA-256 hashes.
Paths are constrained to the backup archive format; absolute paths, drive
qualifiers and `..` traversal are rejected.

Before restore, the current configuration is copied into a pre-restore backup
when possible. Restore supports merge behavior by default; `--replace` is the
explicit destructive mode. The user must choose replacement deliberately.

## Credential handling

The backup writer does not intentionally include Discord credentials, session
tokens, cookies or the GitHub token. Secret-shaped configuration keys are
redacted. Plugin authors can nevertheless store arbitrary data in plugin
storage, so users should inspect backups before sharing them publicly.

## Migration

Archives carry a format/schema version. Future migrations must preserve old
archives and either upgrade them explicitly or refuse with a clear error.
Silent data loss is not acceptable.

## Failure handling

- corrupt archive: validation fails before mutation;
- partial write: atomic file writes prevent torn destination files;
- failed restore: pre-restore backup remains available;
- unknown future format: restore must refuse rather than guessing.
