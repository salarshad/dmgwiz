DmgWiz
======
[![CI](https://github.com/salarshad/dmgwiz/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/salarshad/dmgwiz/actions/workflows/main.yml)
[![crates.io](https://img.shields.io/crates/v/dmgwiz)](https://crates.io/crates/dmgwiz)

DmgWiz lets you extract raw filesystem data from compressed and encrypted DMG files. It started as a [dmg2img](http://vu1tur.eu.org/tools/) clone but has more features and is more secure due to the Rust programming language.

- Support for ADC, zlib, bzip2, LZFSE and ULMO (XZ/LZMA) compression
- Support for encrypted DMGs (AES-128 and AES-256)
- Runs on Windows, Linux, macOS

DmgWiz is both a CLI tool and a Rust crate so it can be integrated into other projects.

**[Download Linux binaries from this fork's releases](https://github.com/salarshad/dmgwiz/releases/latest).**
Choose `linux-x86_64` or `linux-aarch64` to match `uname -m`. Each archive
contains both `dmgwiz` and `dmgfuse`. Download `SHA256SUMS` alongside the
archive and run `sha256sum --ignore-missing -c SHA256SUMS` before extracting.
The binaries are built on Ubuntu 22.04; mounting also needs FUSE as described below.

Maintainers: set both Cargo package versions and update their lockfiles on `main`,
then select **Actions → Publish Linux release → Run workflow** on `main`.
The workflow publishes `v<version>` from the selected commit. It never runs on
pushes, pull requests, or tags and does not replace an existing release.

CLI Usage
---------

    dmgwiz [OPTIONS] <COMMAND>

    Commands:
      info     Print DMG partitions
      extract  Extract single or all partitions
      decrypt  Decrypt DMG
      help     Print this message or the help of the given subcommand(s)

    Global options (must be placed before subcommand):
      -q, --quiet       Only print errors
      -v, --verbose...  Level of verbosity (multiple allowed)
      -h, --help        Print help
      -V, --version     Print version

**info**

    dmgwiz info [OPTIONS] <INPUT>

    Arguments:
      <INPUT>  Input file to read

    Options:
      -p, --password <PASSWORD>  Password for encrypted DMGs
      -h, --help                 Print help

**decrypt**

    dmgwiz decrypt --password <PASSWORD> <INPUT> <OUTPUT>

    Arguments:
      <INPUT>   Input file to read
      <OUTPUT>  Output file

    Options:
      -p, --password <PASSWORD>  Password for encrypted DMGs (required)
      -h, --help                 Print help

**extract**

    dmgwiz extract [OPTIONS] <INPUT> <OUTPUT>

    Arguments:
      <INPUT>   Input file to read
      <OUTPUT>  Output file

    Options:
      -p, --password <PASSWORD>    Password for encrypted DMGs
      -n, --partition <PARTITION>  Partition number (see info command). By default all partitions will be extracted.
      -h, --help                   Print help


Read-only FUSE mount (experimental)
-----------------------------------

This fork adds `dmgfuse`, a separate Linux FUSE frontend. It exposes a DMG as
`disk.img` (the whole disk, including its partition map) and one `N-name.img`
file per partition. Reads decrypt and decompress data on demand; no complete
decrypted image is written to disk.

This is an **image layer**, not an APFS or HFS+ filesystem implementation.
To browse the files inside a partition, use an appropriate filesystem driver
on top of its `.img` file.

### Build

Use a current stable Rust toolchain and a C build toolchain for the native
compression and vendored OpenSSL dependencies. Linux needs FUSE enabled,
an accessible `/dev/fuse`, and the `fusermount3` helper (typically provided
by the `fuse3` package). Containers must be explicitly configured for FUSE;
root inside a container alone is not sufficient.

```sh
cargo build --release --locked --manifest-path dmgfuse/Cargo.toml
```

The existing `dmgwiz` CLI and library still build without FUSE. `dmgfuse` is a
separate crate and is not included in the root build.

### Mount

Create an empty mount directory and start the frontend in the foreground:

```sh
mkdir -p "$HOME/mnt/dmg"
./dmgfuse/target/release/dmgfuse image.dmg "$HOME/mnt/dmg"
```

For an encrypted image, supply its password with `DMGFUSE_PASSWORD` or
`-p PASSWORD`. In Bash, this avoids putting the password in shell history or
command-line arguments:

```bash
read -rsp 'DMG password: ' DMGFUSE_PASSWORD
printf '\n'
export DMGFUSE_PASSWORD
./dmgfuse/target/release/dmgfuse encrypted.dmg "$HOME/mnt/dmg"
unset DMGFUSE_PASSWORD
```

The command runs until the mount is unmounted from another terminal.
Environment variables and decrypted memory can still be inspected by
appropriately privileged processes; this is not a secure-memory guarantee.
Only the mounting user has access by default.

In another terminal, inspect the image files:

```sh
ls -l "$HOME/mnt/dmg"
file "$HOME/mnt/dmg/"*.img
```

**HFS+ (Mac OS Extended).** Install the read-only
[hfsfuse](https://github.com/0x09/hfsfuse) driver and mount the HFS+ partition
as the **same user** that started `dmgfuse`. Select the `Apple_HFS` image from
the listing above; the index varies by image. For an image with no partition
map, the whole `disk.img` is the HFS+ volume and can be used instead.

```sh
mkdir -p "$HOME/mnt/hfs"
hfsfuse -o ro "$HOME/mnt/dmg/4-disk_image_Apple_HFS_4.img" "$HOME/mnt/hfs"
ls -la "$HOME/mnt/hfs"
fusermount3 -u "$HOME/mnt/hfs"
```

For a local example, use `tests/input_hfsj_aes128.dmg` with its public test
password `test123`. Its partition filename is the one above, and the mounted
volume contains `hello.txt`.

`dmgfuse` does not replay HFS+ journals. If `hfsfuse` reports a dirty journal,
obtain a cleanly unmounted image or repair a separate copy on macOS; do not
expect a forced read-only mount to show a consistent filesystem.

**APFS.** Install [apfs-fuse](https://github.com/sgan81/apfs-fuse) separately
and mount the APFS partition as the same user. The example filename below
matches this repository's `tests/input_aes256.dmg` fixture; choose the
appropriate filename from `ls` for your image.

```sh
mkdir -p "$HOME/mnt/apfs"
apfs-fuse -o ro "$HOME/mnt/dmg/4-disk_image_Apple_APFS_4.img" "$HOME/mnt/apfs"
ls "$HOME/mnt/apfs/root"
```

Unmount the filesystem layer before the image layer:

```sh
fusermount3 -u "$HOME/mnt/apfs"
fusermount3 -u "$HOME/mnt/dmg"
```

### Encrypted HFS+ compatibility

On Linux, **34 v2 password-encrypted DMGs** were mounted through `dmgfuse`
and `hfsfuse`. For 25 generated by `hdiutil` on macOS 26.7.2, the entire
mounted disk, the HFS+ partition, and the payload files matched macOS SHA-256
references. These included journaled HFS+, case-sensitive HFSX, nested files,
Unicode names, symlinks, and an image with both a certificate and a password
(unlocked using the password). For nine older public samples, a file in
each volume matched an independent 7-Zip reference and both mounts rejected writes.

| Decrypted layout | Encryption tested | Result |
| --- | --- | --- |
| UDIF with GUID Partition Table: UDRO, UDZO (zlib), UDBZ (bzip2), UDCO (ADC), ULFO (LZFSE), ULMO (XZ/LZMA) | AES-128, AES-256 | Disk, partition, and payload match macOS |
| UDIF with Apple Partition Map | AES-128, AES-256 | Files readable |
| UDZO with MBR or no partition map | AES-256 | Disk, partition, and payload match macOS |
| Raw Apple Partition Map, including UDRW | AES-128, AES-256 | Files readable; one journaled sample required read-only inspection of a dirty volume |
| Raw GUID Partition Table (512-byte sectors) | AES-128, AES-256 | Files readable |
| Raw HFS+ volume without a partition map | AES-128 | Files readable |

Raw read/write images need not have a UDIF `koly` trailer. For those images,
the reader recognizes an HFS+ volume header, either directly or inside an HFS
partition. `disk.img` preserves the partition map and the original bytes between
partitions; the latter appear as `Disk_data` regions in the image mount.
This does not make arbitrary raw disks or sparse images supported.

To repeat the two-layer mount test, obtain the named fixtures from the
[pinned public sample set](https://github.com/openwall/john-samples/tree/a2f3a3ed7819ce94f8280b0bbfc23ba576817cce/Apple_DMG),
unzip `aj_dmg_enc.zip` in that directory, and run
`python3 tests/hfs_mount.py /path/to/Apple_DMG` after building `dmgfuse`.
The script uses published fixture passwords; it never downloads images or
modifies them. Only the known dirty test fixture is inspected with `--force`.

To reproduce the Apple-generated matrix, run `sudo python3 tests/hfs/generate.py
/path/to/new-fixtures` on macOS (root is needed to hash attached raw devices).
Copy the output directory to Linux and pass it to `python3 tests/hfs_mount.py`
with Python 3.11 or newer. The additional `.sparseimage` is a negative test,
not part of the 34 supported DMGs. A small generated AES-128 HFS+ fixture is
also checked against its macOS disk hash by `cargo test` without FUSE or network access.

### Limits

- Read-only; no image modification or filesystem write support.
- Supports v2 password-encrypted AES-128 and AES-256 images with legacy 3DES
  or AES-192 password-key wrapping. Certificate-only unlocking, v1 encryption,
  sparse images, and sparse bundles are not supported.
- Compressed chunks are decoded in full and up to 16 are cached. Memory use
  depends on chunk sizes; raw chunks are read directly. Concurrent reads share
  one reader and are serialized.
- DMG checksums are not verified. The frontend is experimental and should only
  be used with trusted images; it does not harden every existing image parser.
- The FUSE frontend is tested on Linux, not Windows or macOS.

Crate Usage
-----------

DmgWiz can also be used as a crate in other Rust projects. Please see the [API Documentation](https://docs.rs/dmgwiz) and `main.rs` for examples how to use it.

Support for encrypted DMGs can be disabled to reduce the compilation time and amount of C code. To do this, add the `default-features = false` option in your `Cargo.toml`:&nbsp;
```TOML
[dependencies]
dmgwiz = {version = "0.2", default-features = false}
```

For random access in this fork, use `DmgWiz::partition_extent(index)` to obtain
a partition's disk-relative byte offset and length, then consume the image
with `DmgWiz::into_disk_reader()`. The returned `DiskReader` implements
`Read + Seek` over the decompressed disk and exposes its byte size via `len()`.
For encrypted inputs, wrap the source in `EncryptedDmgReader` first, as the
existing CLI does. Partition and chunk extents are checked when the disk
reader is constructed; decompression errors are reported when data is read.

Changelog
---------

2.0.0
- First fork release after upstream 1.1.1. Includes the read-only `dmgfuse` frontend,
  random-access disk reads, and expanded encrypted HFS+ image support.
- Linux releases include both tools for x86-64 and ARM64.

1.1.1
- Bump quick-xml to 0.42.0
- Bump openssl to 0.10.81

1.1.0
- Made XML parsing more robust by ignoring trailing garbage data.

1.0.0
- Refactored CLI so that the argument order or more intuitive: First global options (verbose, quiet), then subcommand, then options.

0.2.4
- Fixed parsing of XML with plist 1.5

0.2.3
- Fixed handling of DMGs with a non-null value in blkx_table.data_offset

0.2.2
- Reverted to buffer-based decoding for LZFSE

0.2.1
- Removed temporary buffers for decompression

0.2.0
- Added support for comment chunks
- Added `CFName` as fallback in case the `Name` attribute is not set
- Separated crypto support in a feature (enabled by default)

0.1.0
- Initial release

References
----------
- [dmg2img](http://vu1tur.eu.org/tools/)
- [Demystifying the DMG File Format - Jonathan Levin](http://newosxbook.com/DMG.html)

TODO
----
- verify checksums in DMG
