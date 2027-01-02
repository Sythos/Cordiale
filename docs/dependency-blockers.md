# Dependency report

This file records the Cargo packages that stay behind their newest release.
It also records the duplicate versions and the audit results.
No patch or override forces a newer version.

Report date: 2 January 2027.
Described state: the full `cargo update` of issue #1284.
Its base is commit `f8369a706bd482af68221229d30be8d8e114beee` of `main`.

This report is a snapshot. A later change of `Cargo.lock` or of a manifest can make it old.
All sections describe the current state, unless the title says "Historical".
The graph includes all targets and all features, with normal, build and dev dependencies.

## Commands

```
cargo metadata --locked
cargo tree --locked --target all --all-features -e normal,build,dev -d
cargo tree --locked --target all --all-features -e normal,build,dev -i <crate>
cargo update --dry-run --verbose
cargo info <crate>
cargo audit
cargo audit --ignore RUSTSEC-2024-0436
```

Tools: Cargo 1.85.1 and `cargo-audit` 0.22.1.

## Results

- `cargo metadata --locked` passes. `Cargo.lock` agrees with the manifests.
- `cargo update --dry-run` finds 0 packages to lock to newer compatible versions.
- No crate stays at an older compatible version.
- The update gives 135 packages a new version. It adds 8 packages and removes 12 packages.
- The lock file has 814 packages, with the two Cordiale crates.
- Some of the packages need a newer Rust version than 1.85.1. CI uses the stable toolchain.

Main changes of the update:

| Package | Old | New |
| --- | --- | --- |
| `slint`, `slint-build`, `i-slint-*` | 1.19.0 | 1.19.1 |
| `serde_json` | 1.0.157 | 1.0.158 |
| `ctap-hid-fido2` | 3.7.0 | 3.8.0 |
| `accesskit_unix` | 0.24.1 | 0.24.2 |
| `accesskit_winit` | 0.34.2 | 0.34.3 |
| `aws-lc-rs` | 1.19.0 | 1.20.0 |
| `aws-lc-sys` | 0.47.0 | 0.48.0 |
| `flate2` | 1.1.11 | 1.2.0 |
| `hpke` | 0.15.2 | 0.15.3 |
| `http` | 1.5.0 | 1.6.0 |
| `hyper` | 1.12.0 | 1.13.1 |
| `keyring-core` | 1.0.1 | 1.1.1 |

`flate2` 1.2.0 adds `sirocco` 0.4.3 and `adler32furious` 0.1.3 to the lock file.
They are optional. No enabled feature builds them.

## Direct dependencies

All direct requirements allow the newest stable release, except the `symphonia05` requirement.

Cordiale keeps `symphonia` `^0.5.5` as `symphonia05`, together with `symphonia` `^0.6`.
The 0.5 series decodes MP4 audio that 0.6 refuses.

## Blocked paths

| Blocked release | Parent crate and constraint |
| --- | --- |
| `resvg` and `usvg` 0.51 for Slint | `i-slint-core` 1.19.1: `resvg` `^0.49.0` |
| `parley` 0.14.0 | `i-slint-core` 1.19.1: `^0.12.0` |
| `skrifa` 0.50.0 for Slint | `i-slint-core` and `i-slint-compiler` 1.19.1: `^0.44` |
| `typed-index-collections` 4.0.0 | `i-slint-compiler` 1.19.1: `^3.2` |
| `winit` 0.31 (beta only) | `i-slint-backend-winit` 1.19.1: `^0.30.2` |
| `sctk-adwaita` 0.12.0 | `winit` 0.30.13: `^0.10.1` |
| `zbus` 6 | `i-slint-backend-winit` 1.19.1: `^5.14.0`; `accesskit_unix` 0.24.2: `^5.19`; `dark-light` 3.0.0, `secret-service` 5.2.0 and `zbus-secret-service-keyring-store` 1.0.1: 5.x |
| `atspi` 0.30.0 | `accesskit_unix` 0.24.2: `^0.29` |
| `secret-service` 6.0.0, `zbus-secret-service-keyring-store` 2.1.1 | `keyring` 4.2.0: store `^1` |
| `windows` 0.101 for other crates | `cpal` 0.18.2, `i-slint-*`, `fontique` 0.12.0, `accesskit_windows`, `skia-safe` 0.157.0, `wgpu-hal`: 0.62; `sysinfo` 0.40.5: `<0.63`; `iana-time-zone` 0.1.65: `windows-core` `<=0.62` |
| `skia-safe` 0.159.0 (accepts `windows` 0.101) | `i-slint-renderer-skia` 1.19.1: `^0.157.0` |
| `alsa` 0.12.2 | `cpal` 0.18.2: `^0.11` |
| `deadpool` 0.13.1 | `wiremock` 0.6.5 (dev only): `^0.12.2` |
| `num-bigint` 0.5.1 | `num` 0.4.3, `num-rational` 0.4.2 and `der-parser` 10.0.0: `^0.4` |
| `xml-rs` 1.0.0 | `gl_generator` 0.14.0: `^0.8` (used by `glutin` 0.32.3) |

Cordiale needs the `unstable-winit-030` feature of `slint`.
Thus a `winit` 0.31 beta does not replace 0.30.

## Duplicate versions

`resvg` and `usvg` have two versions: 0.49.0 for Slint and 0.51.0 for Cordiale.
The table shows the parent of each older version.

| Crate (versions) | Parent of the older version |
| --- | --- |
| `base64` (0.22.1, 0.23.1) | `wiremock` (dev only) |
| `bitflags` (1.3.2, 2.13.4) | `winit` 0.30, `symphonia` 0.5 |
| `block2` (0.5.1, 0.6.2), `objc2` (0.5.3, 0.6.5), `objc2-app-kit`, `objc2-foundation`, `objc2-ui-kit` (0.2.2, 0.3.2) | `winit` 0.30, `accesskit_macos`, `accesskit_ios` |
| `calloop` (0.13.0, 0.14.5), `calloop-wayland-source` (0.3.0, 0.4.2), `smithay-client-toolkit` (0.19.2, 0.20.0) | `winit` 0.30, `sctk-adwaita` 0.10.1 |
| `core-foundation` (0.9.4, 0.10.1) | `winit` 0.30 |
| `foldhash` (0.1.5, 0.2.0) | `hashbrown` 0.15.5 |
| `getrandom` (0.2.17, 0.4.4) | `ring` (`ctap-hid`) |
| `hashbrown` (0.14.5, 0.15.5, 0.16.1, 0.17.2) | `rowan`, `petgraph`, `clru` and `gpu-allocator` |
| `jni-sys` (0.3.1, 0.4.1) | `ndk` 0.9.0 |
| `linux-raw-sys` (0.4.15, 0.12.1), `rustix` (0.38.44, 1.1.7) | `calloop` 0.13 and `winit` 0.30 |
| `miniz_oxide` (0.8.9, 0.9.1) | `png` 0.18.1 |
| `nom` (7.1.3, 8.0.0) | `x509-parser` (`ctap-hid`), `cexpr` |
| `phf`, `phf_shared` (0.13.1, 0.14.0) | `emojis` 0.9.1 |
| `read-fonts` (0.41.0, 0.47.0), `skrifa` (0.44.0, 0.50.0) | `i-slint-core`, `i-slint-compiler`, `fontique`, `harfrust`. The newer version comes from `swash` 0.2.11. |
| `redox_syscall` (0.4.1, 0.5.18, 0.9.5) | `winit` 0.30, `parking_lot_core`, `softbuffer` |
| `rustc-hash` (1.1.0, 2.1.5) | `naga`, `rowan` |
| `smol_str` (0.2.2, 0.3.7) | `winit` 0.30 |
| `strum`, `strum_macros` (0.27.2, 0.28.0), `zerocopy`, `zerocopy-derive` (0.7.35, 0.8.66) | `rusty_av1d` 1.3.0 |
| `symphonia` and `symphonia-*` (0.5.5, 0.6.1) | `cordiale-ui` (`symphonia05`) |
| `syn` (2.0.119, 3.0.15) | many macro crates |
| `synstructure` (0.13.2, 0.14.0) | `asn1-rs-derive` |
| `thiserror`, `thiserror-impl` (1.0.69, 2.0.32) | `calloop` 0.13, `ndk`, `smithay-client-toolkit` 0.19 |
| `tiny-skia`, `tiny-skia-path` (0.11.4, 0.12.0) | `sctk-adwaita` 0.10.1 |
| `unicode-width` (0.1.14, 0.2.3) | `ctap-hid-fido2` 3.8.0, then `pad` 0.1.6 |
| `windows` and `windows-*` (0.62.x family, 0.101.0) | the `windows` row in "Blocked paths", and `iana-time-zone` |
| `windows-link` (0.2.1, 0.100.0, 0.101.0) | 0.2.1: `windows-core` 0.62, `windows-sys` 0.61, `chrono`, `libloading`, `gethostname`, `parking_lot_core`. 0.100: `jni` 0.22.5 (`^0.100`) |
| `windows-sys` (0.52.0, 0.59.0, 0.61.2, 0.101.0) | 0.52: `winit` 0.30, `glutin`, `glutin_egl_sys`, `ring`. 0.59: `rustix` 0.38. 0.61: many crates, for example `mio`, `socket2`, `arboard`, `rfd` and `zbus` |

Some duplicates are in `Cargo.lock` only, because no enabled feature builds them:

- `windows-sys` 0.48.0 (from `io-lifetimes` 1.0.11, through `udev` 0.9.3)
- `hermit-abi`
- `objc2-metal`, `objc2-quartz-core` and `objc2-uniform-type-identifiers`
- `windows-targets` and the `windows_*` target crates

## Audit results

Advisory database: 1729 advisories, commit `4aa6f0f06` of 1 January 2027.

`cargo audit --ignore RUSTSEC-2024-0436` is the CI command.
It finds no vulnerability and no yanked version.
It gives these warnings, and it passes:

| Warning | Package | Path |
| --- | --- | --- |
| `RUSTSEC-2026-0543` (unmaintained) | `chrono` 0.4.46 | `cordiale-ui` and `i-slint-core` |

`cargo audit` without the option also reports `RUSTSEC-2024-0436` for `paste` 1.0.15.
The only path is `cordiale-ui`, then `rusty_av1d` 1.3.0, then `paste`.

## Audit ignores

All ignores in `.cargo/audit.toml` are "unmaintained" notices with no patched version.
Each package is still in `Cargo.lock`, so each ignore still applies.
This table gives the current cause and the review trigger.

| Advisory and package | Current cause | Review trigger |
| --- | --- | --- |
| `RUSTSEC-2025-0141`, `bincode` 2.0.1 | An optional feature of `typed-index-collections` 3.5.0 (from `i-slint-compiler`). `cargo tree` does not build it. | `i-slint-compiler` accepts `typed-index-collections` 4, or `cargo tree` shows `bincode`. |
| `RUSTSEC-2026-0192`, `ttf-parser` 0.25.1 | `winit` 0.30, `sctk-adwaita`, `ab_glyph`, `owned_ttf_parser`. Also a dev dependency of `cordiale-ui`. | Slint leaves `sctk-adwaita` 0.10, and the font test no longer needs `ttf-parser`. |
| `RUSTSEC-2026-0441`, `pin-utils` 0.1.1 | `spin_on` 0.1.1, from `i-slint-renderer-skia`, `slint-build` and `slint-macros` 1.19.1. | Slint drops `spin_on`, or `spin_on` drops `pin-utils`. |
| `RUSTSEC-2026-0370` to `0372`, `zvariant`, `zbus_names`, `zvariant_derive` | `zbus` 5.19.3 and `atspi` 0.29.0, from `i-slint-backend-winit`, `accesskit_unix` 0.24.2, `dark-light` 3.0.0 and `keyring` 4.2.0 (through `secret-service`). | A new release of one of these parents. Remove the ignores when all of them use `zbus` 6. |

## Historical decisions

These items explain earlier states. They are not current work.

- The report of 25 December 2026 listed `rusty_vp9` 0.3.0 as behind 0.4.0. The manifest now requests `0.4`, and the lock file has 0.4.0.
- That report listed `rusty_h264-decoder` 0.17.4. The manifest now requests `1.0`, and the lock file has 1.0.0.
- That report listed `tokio` 1.55.0 as an allowed update. The lock file now has 1.55.1.
- The report of 26 December 2026 listed `tower-http` 0.7.1 as blocked by `reqwest` 0.13.5. `reqwest` 0.13.6 uses 0.7.1.
- An earlier update of 2 January 2027 set `zbus` 5.19.3 and `zvariant` 5.15.3. It fixed RUSTSEC-2026-0724, 0740, 0741 and 0752.
- `owned_ttf_parser` 0.25.3 does not build with `ab_glyph` 0.2.32. The lock file has `ab_glyph` 0.2.33.

## How to continue

1. Run the commands in "Commands".
2. Run `cargo info <crate>` for each parent crate in "Blocked paths".
3. When a parent crate has a new release, update the package in `Cargo.lock`.
4. Change a manifest requirement only if the new release is outside it.
5. Update this file and the comments in `.cargo/audit.toml`.
6. Write the new report date and the described commit.
