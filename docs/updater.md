# Updater and release pipeline

The in-app updater (Updater page / `phoenix-patcher update`) downloads release
binaries from GitHub Releases of this repository and swaps them in next to the
running CLI.

## Asset naming contract

`crates/updater` derives the expected asset names from the platform target
(`<os>-<arch>`):

| target | CLI asset | loader asset |
| --- | --- | --- |
| linux-x86_64 | `phoenix-patcher-linux-x86_64` | `libphoenix_mod_loader-linux-x86_64.so` |
| windows-x86_64 | `phoenix-patcher-windows-x86_64.exe` | `libphoenix_mod_loader-windows-x86_64.dll` |
| macos-aarch64 | `phoenix-patcher-macos-aarch64` | `libphoenix_mod_loader-macos-aarch64.dylib` |

Every asset needs a `<asset>.sha256` sidecar (`<hex>  <name>`); the updater
requires it and verifies it before moving a download from its `.unverified`
staging name into place. A missing or malformed sidecar is treated as a failed
update, not as an optional warning. `apply` verifies the same sidecar again
before replacement, so a staged file changed after download is rejected. This contract is covered
by unit tests in `crates/updater` (`release_file_names_are_platform_correct`,
`asset_names_match_this_platform`), so a rename breaks tests on every platform.

Download URLs must be HTTPS URLs on `github.com`, `api.github.com` or a
`*.githubusercontent.com` release host; token-bearing requests are not made to
arbitrary hosts present in release metadata. SHA-256 sidecars provide integrity
checking for corrupted or mismatched downloads. They are not a complete authenticity signature because anyone able
to alter the release assets could also alter the sidecars. A signing key and
signature verification policy are still required before updater authenticity
can be considered complete.

## Cutting a release

On a Linux machine (WSL works) with the mingw cross toolchain and `gh`:

```
scripts/release.sh 0.2.0
```

This builds Linux and Windows assets, generates sidecars and creates the
release tagged `v0.2.0` against `determination`. macOS assets are built and uploaded on Apple Silicon with:

```
scripts/release-macos.sh 0.2.0
```

The script uses the asset names in the table, writes sha256 sidecars, and
uploads to the existing release or creates it when the platform-specific Linux
release job has not run yet.

Before tagging, bump `[workspace.package] version` in the root `Cargo.toml` —
the running build reports `CARGO_PKG_VERSION` and the updater only offers
strictly newer versions.


## Automatic checks

Phoenix checks GitHub Releases at client startup by default, at most once every
24 hours, and writes a notification when a newer version is available. The
notification includes a Download & Install action; Phoenix never downloads or
installs automatically. Disable or re-enable the check from the Updater page or with:

```text
phoenix-patcher update auto [on|off]
```

## Platform swap behaviour

- Linux: the running binary is unlinked first and the staged copy written in
  its place; the old inode survives in running processes.
- Windows: a running exe/loaded dll cannot be deleted, so the old binary is
  renamed aside (`*.old`) and the staged copy takes its path. The update
  applies on the next launch; the in-app flow relaunches Phoenix automatically.
- macOS uses the same unlink-first swap as Linux and expects the loader asset to be a `.dylib`.
- The loader update never affects already-injected processes.
- The Updater page rollback row or `phoenix-patcher update rollback` restores the `*.old` backups written by the
  last apply. Backups are kept in place, so the rollback can be repeated if a
  restart is interrupted.
- Update network requests pass the bearer token through curl's stdin config,
  not through the process argument list.
