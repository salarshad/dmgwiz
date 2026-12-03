#!/usr/bin/env python3
"""Create encrypted HFS+ UDIF test images and macOS reference data.

Run on macOS as root, because raw disk devices are hashed:

    sudo python3 tests/hfs/generate.py OUTPUT_DIR

The images and reference data are written to OUTPUT_DIR. The script does not
modify the repository.
"""

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import unicodedata

PASSWORD = "test123"
VOLUME = "DMGWIZHFS"

FORMATS = ["UDRW", "UDRO", "UDZO", "UDBZ", "ULFO", "UDCO", "ULMO"]
MATRIX = (
    [
        dict(name=f"gpt_hfsj_{fmt.lower()}_aes{bits}", fs="HFS+J",
             layout="GPTSPUD", format=fmt, encryption=f"AES-{bits}")
        for fmt in FORMATS
        for bits in (128, 256)
    ]
    + [
        dict(name=f"{layout.lower()}_hfsj_udzo_aes256", fs="HFS+J",
             layout=layout, format="UDZO", encryption="AES-256")
        for layout in ("SPUD", "MBRSPUD", "NONE")
    ]
    + [
        dict(name=f"gpt_{tag}_udzo_aes128", fs=fs, layout="GPTSPUD",
             format="UDZO", encryption="AES-128")
        for tag, fs in (("hfs", "HFS+"), ("hfsx", "HFSX"),
                        ("jhfsx", "Case-sensitive Journaled HFS+"))
    ]
    + [
        dict(name="gpt_hfsj_udzo_aes256_certificate", fs="HFS+J",
             layout="GPTSPUD", format="UDZO", encryption="AES-256",
             certificate=True),
        dict(name="gpt_hfsj_udzo_aes256_hfscompression", fs="HFS+J",
             layout="GPTSPUD", format="UDZO", encryption="AES-256",
             hfs_compression=True),
        dict(name="gpt_hfsj_udzo_aes256_srcfolder", fs="HFS+J",
             layout="GPTSPUD", format="UDZO", encryption="AES-256",
             srcfolder=True),
        dict(name="gpt_hfsj_sparse_aes256", fs="HFS+J", layout="GPTSPUD",
             format="UDSP", encryption="AES-256", sparse=True),
        # Small images intended to be committed as test fixtures.
        dict(name="small_gpt_hfsj_udzo_aes128", fs="HFS+J",
             layout="GPTSPUD", format="UDZO", encryption="AES-128",
             small=True),
        dict(name="small_spud_hfs_udro_aes256", fs="HFS+", layout="SPUD",
             format="UDRO", encryption="AES-256", small=True),
    ]
)


def run(args, password=None, check=True):
    data = None if password is None else password.encode() + b"\0"
    proc = subprocess.run(args, input=data, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"{' '.join(args)} failed ({proc.returncode}): "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    return proc


def retry(args, password=None, attempts=5):
    for attempt in range(attempts):
        try:
            return run(args, password)
        except RuntimeError:
            if attempt == attempts - 1:
                raise
            time.sleep(2 + attempt * 2)


def detach(target):
    for attempt in range(5):
        if run(["hdiutil", "detach", target], check=False).returncode == 0:
            return
        time.sleep(2)
    run(["hdiutil", "detach", "-force", target])


def make_source(root, small):
    os.makedirs(os.path.join(root, "nested", "deeper"))
    with open(os.path.join(root, "hello.txt"), "w") as f:
        f.write("hello from an encrypted HFS+ image\n")
    with open(os.path.join(root, "nested", "deeper", "deep.txt"), "w") as f:
        f.write("nested file\n" * 100)
    with open(os.path.join(root, "unicode-caf\u00e9-\u00fc.txt"), "w") as f:
        f.write("unicode filename\n")
    with open(os.path.join(root, "compressible.txt"), "w") as f:
        f.write("compressible text for HFS compression\n" * 4096)
    os.symlink("hello.txt", os.path.join(root, "link-to-hello"))
    if not small:
        with open(os.path.join(root, "random.bin"), "wb") as f:
            f.write(os.urandom(3 * 1024 * 1024 + 123))
        with open(os.path.join(root, "zeros.bin"), "wb") as f:
            f.write(bytes(2 * 1024 * 1024))


def manifest(root):
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames + filenames):
            path = os.path.join(dirpath, name)
            rel = unicodedata.normalize("NFC", os.path.relpath(path, root))
            if os.path.islink(path):
                entries.append(dict(path=rel, type="symlink",
                                    target=os.readlink(path)))
            elif os.path.isdir(path):
                entries.append(dict(path=rel, type="dir"))
            else:
                digest = hashlib.sha256()
                size = 0
                with open(path, "rb") as f:
                    for block in iter(lambda: f.read(1 << 20), b""):
                        digest.update(block)
                        size += len(block)
                entries.append(dict(path=rel, type="file", size=size,
                                    sha256=digest.hexdigest()))
    return sorted(entries, key=lambda e: e["path"])


def hash_device(dev):
    raw = dev.replace("/dev/disk", "/dev/rdisk")
    digest = hashlib.sha256()
    size = 0
    with open(raw, "rb", buffering=0) as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def disk_info(dev):
    info = plistlib.loads(run(["diskutil", "info", "-plist", dev]).stdout)
    return {k: v for k, v in info.items()
            if isinstance(v, (str, int, bool))}


def build_image(spec, workdir, outdir, certificate):
    name = spec["name"]
    small = spec.get("small", False)
    size = "4m" if small else "24m"
    src = os.path.join(workdir, f"{name}-src")
    make_source(src, small)

    ext = ".sparseimage" if spec.get("sparse") else ".dmg"
    image = os.path.join(outdir, name + ext)
    enc = ["-encryption", spec["encryption"], "-stdinpass"]
    if spec.get("certificate"):
        enc += ["-certificate", certificate]

    if spec.get("srcfolder"):
        retry(["hdiutil", "create", "-srcfolder", src, "-fs", spec["fs"],
               "-volname", VOLUME, "-format", spec["format"], *enc, image],
              PASSWORD)
        return image
    if spec.get("sparse"):
        retry(["hdiutil", "create", "-size", size, "-fs", spec["fs"],
               "-layout", spec["layout"], "-volname", VOLUME, "-type",
               "SPARSE", *enc, image], PASSWORD)
        return image

    base = os.path.join(workdir, f"{name}-base.dmg")
    retry(["hdiutil", "create", "-size", size, "-fs", spec["fs"], "-layout",
           spec["layout"], "-volname", VOLUME, "-type", "UDIF", base])
    mnt = os.path.join(workdir, f"{name}-rw")
    os.mkdir(mnt)
    retry(["hdiutil", "attach", "-nobrowse", "-noverify", "-noautoopen",
           "-mountpoint", mnt, base])
    try:
        ditto = ["ditto"]
        if spec.get("hfs_compression"):
            ditto.append("--hfsCompression")
        run(ditto + [src, mnt])
    finally:
        detach(mnt)
    retry(["hdiutil", "convert", base, "-format", spec["format"], *enc,
           "-o", image], PASSWORD)
    return image


def reference(image, workdir, name):
    proc = run(["hdiutil", "imageinfo", "-plist", "-stdinpass", image],
               PASSWORD, check=False)
    info = plistlib.loads(proc.stdout) if proc.returncode == 0 else {}
    mnt = os.path.join(workdir, f"{name}-ro")
    os.mkdir(mnt)
    attach = plistlib.loads(retry([
        "hdiutil", "attach", "-plist", "-readonly", "-nobrowse",
        "-noverify", "-noautoopen", "-stdinpass", "-mountpoint", mnt, image,
    ], PASSWORD).stdout)
    entities = attach["system-entities"]
    whole = min((e["dev-entry"] for e in entities), key=len)
    try:
        devices = []
        for entity in sorted(entities, key=lambda e: e["dev-entry"]):
            dev = entity["dev-entry"]
            size, digest = hash_device(dev)
            devices.append(dict(
                dev=dev,
                whole=dev == whole,
                content_hint=entity.get("content-hint"),
                mounted=entity.get("mount-point") is not None,
                size=size,
                sha256=digest,
                diskutil=disk_info(dev),
            ))
        files = manifest(mnt)
    finally:
        detach(whole)
    return dict(
        format=info.get("Format"),
        partitions=info.get("partitions", {}).get("partitions", []),
        encryption=info.get("Encryption", info.get("encryption")),
        devices=devices,
        files=files,
    )


def plist_safe(value):
    if isinstance(value, dict):
        return {k: plist_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plist_safe(v) for v in value]
    if isinstance(value, bytes):
        return value.hex()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    args = parser.parse_args()
    if sys.platform != "darwin":
        sys.exit("this generator requires macOS hdiutil")
    if os.geteuid() != 0:
        sys.exit("run as root so raw disk devices can be hashed")

    outdir = os.path.abspath(args.output)
    os.makedirs(outdir, exist_ok=False)
    workdir = tempfile.mkdtemp(prefix="dmgwiz-hfs-")
    certificate = os.path.join(outdir, "certificate.cer")
    pem = os.path.join(workdir, "certificate.pem")
    run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", os.path.join(workdir, "key.pem"), "-out", pem,
         "-subj", "/CN=dmgwiz HFS test", "-days", "2"])
    run(["openssl", "x509", "-in", pem, "-outform", "DER", "-out",
         certificate])

    results = dict(
        password=PASSWORD,
        macos=run(["sw_vers", "-productVersion"]).stdout.decode().strip(),
        images=[],
    )
    for spec in MATRIX:
        result = dict(spec)
        print(f"==> {spec['name']}", flush=True)
        try:
            image = build_image(spec, workdir, outdir, certificate)
            result["file"] = os.path.basename(image)
            result["bytes"] = os.path.getsize(image)
            result["reference"] = reference(image, workdir, spec["name"])
            result["status"] = "ok"
        except Exception as err:  # keep generating the rest of the matrix
            result["status"] = "error"
            result["error"] = str(err)
            traceback.print_exc()
        print(f"    {result['status']}", flush=True)
        results["images"].append(result)

    with open(os.path.join(outdir, "reference.json"), "w") as f:
        json.dump(plist_safe(results), f, indent=2, sort_keys=True)
    shutil.rmtree(workdir)
    if any(image["status"] != "ok" for image in results["images"]):
        sys.exit("one or more fixtures failed to generate; see reference.json")


if __name__ == "__main__":
    main()
