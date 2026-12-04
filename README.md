DmgWiz
======
[![CI](https://github.com/salarshad/dmgwiz/actions/workflows/main.yml/badge.svg?branch=main)](https://github.com/salarshad/dmgwiz/actions/workflows/main.yml)
[![crates.io](https://img.shields.io/crates/v/dmgwiz)](https://crates.io/crates/dmgwiz)

DmgWiz lets you extract raw filesystem data from compressed and encrypted DMG files. It started as a [dmg2img](http://vu1tur.eu.org/tools/) clone but has more features and is more secure due to the Rust programming language.

- Support for ADC, zlib, bzip2, LZFSE and ULMO (XZ/LZMA) compression
- Support for encrypted DMGs (AES-128 and AES-256)
- Runs on Windows, Linux, macOS

DmgWiz is both a CLI tool and a Rust crate so it can be integrated into other projects.

Install and use the Linux release
---------------------------------

Each [Linux release](https://github.com/salarshad/dmgwiz/releases/latest) contains
two executables: **`dmgwiz`** inspects, decrypts, or extracts an image to disk;
**`dmgfuse`** exposes the disk and its partitions on demand through a read-only mount.
Neither prebuilt executable requires Rust, Cargo, a C compiler, or OpenSSL development packages.

### Prerequisites

| What you want to do | What you need |
| --- | --- |
| Run either v2.0.0 binary | 64-bit Linux (`uname -m` must be `x86_64` or `aarch64`), glibc **2.34 or newer**, `libgcc_s.so.1`, and `liblzma.so.5`. Ubuntu 22.04 and Debian 12 meet the glibc requirement. The archives are not native Alpine/musl builds. |
| Mount with `dmgfuse` | In addition, kernel FUSE support, read/write access to `/dev/fuse`, and the `fusermount3` helper. **FUSE is not required for `dmgwiz`.** |
| Browse files inside a mounted partition | Install a filesystem reader for the volume: [hfsfuse](https://github.com/0x09/hfsfuse) for HFS+, or [apfs-fuse](https://github.com/sgan81/apfs-fuse) for APFS. Neither is needed to read the raw `.img` files. |

Check your architecture with `uname -m` and your glibc version with
`getconf GNU_LIBC_VERSION`. On Ubuntu/Debian, install the runtime libraries
and the tools used in the download example:

```sh
sudo apt update
sudo apt install libc6 libgcc-s1 liblzma5 curl ca-certificates tar gzip coreutils
```

Only if you want to mount images:

```sh
sudo apt install fuse3
command -v fusermount3 && test -r /dev/fuse && test -w /dev/fuse && echo "FUSE available"
```

If that check fails, verify that FUSE is enabled and your user can access the
device. In a container the host must also expose `/dev/fuse` and permit FUSE mounts;
installing `fuse3` inside the container alone is not enough.

### Download, verify, and install

Run this in an **empty download directory**. It selects the archive for your CPU,
verifies its checksum before extracting, and installs both commands for your user:

```sh
(
  set -e
  version=v2.0.0
  bundle="dmgwiz-${version}-linux-$(uname -m)"
  url="https://github.com/salarshad/dmgwiz/releases/download/${version}"
  curl -fLO "$url/$bundle.tar.gz"
  curl -fLO "$url/SHA256SUMS"
  sha256sum --check --ignore-missing SHA256SUMS
  tar -xzf "$bundle.tar.gz"
  mkdir -p "$HOME/.local/bin"
  install -m 755 "$bundle/dmgwiz" "$bundle/dmgfuse" "$HOME/.local/bin/"
)
export PATH="$HOME/.local/bin:$PATH"
dmgwiz --version
dmgfuse --version
```

Both should report `2.0.0`. Add the `export PATH=...` line to your shell profile
if you want the commands available in new terminals. To run without installing,
use `./dmgwiz` or `./dmgfuse` from inside the extracted directory instead.

### Use the executables

Replace `image.dmg` with your input path. Choose new output filenames:
`extract` and `decrypt` overwrite existing output files.

```sh
dmgwiz info image.dmg                       # List partition numbers and names
dmgwiz extract image.dmg disk.img           # Write the entire raw disk
dmgwiz extract -n 4 image.dmg partition.img # Use a partition number from info
```

For an encrypted image, `extract -p` decrypts and extracts in one command.
Use `decrypt` instead if you want the **decrypted container**, which may still be
compressed. This Bash example avoids typing the password into shell history;
`dmgwiz` still receives it as a process argument that other processes may see.

```bash
read -rsp 'DMG password: ' pw; printf '\n'
dmgwiz info -p "$pw" encrypted.dmg
dmgwiz extract -p "$pw" encrypted.dmg disk.img
# Alternative to extract: dmgwiz decrypt -p "$pw" encrypted.dmg decrypted.dmg
unset pw
```

To access the image without writing a full plaintext copy, use `dmgfuse`
instead. See [Mount](#mount) for plain and encrypted examples, browsing HFS+
and APFS files, and unmounting.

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

### Build from source (optional)

Skip this step if you installed the release executables. To build `dmgfuse`
from a source checkout, use a current stable Rust toolchain and a C build
toolchain for the native compression and vendored OpenSSL dependencies:

```sh
cargo build --release --locked --manifest-path dmgfuse/Cargo.toml
export PATH="$PWD/dmgfuse/target/release:$PATH"
```

The existing `dmgwiz` CLI and library still build without FUSE. `dmgfuse` is a
separate crate and is not included in the root build.

### Mount

Create an empty mount directory and start the frontend in the foreground:

```sh
mkdir -p "$HOME/mnt/dmg"
dmgfuse image.dmg "$HOME/mnt/dmg"
```

For an encrypted image, supply its password with `DMGFUSE_PASSWORD` or
`-p PASSWORD`. In Bash, this avoids putting the password in shell history or
command-line arguments:

```bash
read -rsp 'DMG password: ' DMGFUSE_PASSWORD
printf '\n'
export DMGFUSE_PASSWORD
dmgfuse encrypted.dmg "$HOME/mnt/dmg"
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
hfsfuse -o ro,uid="$(id -u)",gid="$(id -g)" \
  "$HOME/mnt/dmg/4-disk_image_Apple_HFS_4.img" "$HOME/mnt/hfs"
ls -la "$HOME/mnt/hfs"
fusermount3 -u "$HOME/mnt/hfs"
```

The `uid`/`gid` options make the files appear to be **owned by you**. Without them,
files from macOS disk images usually show the owner stored on the volume, often uid 99.
Sandboxed applications such as the Ubuntu **snap of VLC** then cannot open them.
See [Files open in some apps but not others](#files-open-in-some-apps-but-not-others).

For a local example in a source checkout, use `tests/input_hfsj_aes128.dmg` with its public test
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
apfs-fuse -o ro,uid="$(id -u)",gid="$(id -g)" \
  "$HOME/mnt/dmg/4-disk_image_Apple_APFS_4.img" "$HOME/mnt/apfs"
ls "$HOME/mnt/apfs/root"
```

Unmount the filesystem layer before the image layer:

```sh
fusermount3 -u "$HOME/mnt/apfs"
fusermount3 -u "$HOME/mnt/dmg"
```

### Files open in some apps but not others

If text and image files open but videos do not open in VLC, check
whether VLC is a snap (`snap list vlc`). Ubuntu's App Center installs VLC as a snap.
Its `home` permission only allows the app to open files in your home folder
that are **owned by your user**. Other applications can still read the same
files through their `r--` permissions for other users. The `dmgfuse` image
files are already owned by you; the filesystem layer is not unless you mount
it with `uid`/`gid`.

Check the owner shown for the files:

```sh
ls -ln "$HOME/mnt/hfs"
```

If the third column is not your user ID (`id -u`; often 99 for HFS+ disk
images or 501 for APFS), unmount and remount only the filesystem layer with
`-o ro,uid="$(id -u)",gid="$(id -g)"` as shown above. `dmgfuse` can stay mounted.
With `sudo`, the kernel log can confirm the snap block:

```sh
sudo dmesg | grep 'apparmor="DENIED"' | grep -i vlc
```

Alternatively, install the unconfined package with `sudo apt install vlc` and
run `/usr/bin/vlc`. This affects permissions only: `dmgfuse` delivers identical
bytes to all applications.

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

Publishing a Linux release
--------------------------

Maintainers: set both Cargo package versions and update their lockfiles on `main`,
then select **Actions → Publish Linux release → Run workflow** on `main`.
The workflow publishes `v<version>` from the selected commit. It never runs on
pushes, pull requests, or tags and does not replace an existing release.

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
