//! Read-only FUSE driver for (encrypted) DMG files built on the dmgwiz crate.
//!
//! The mountpoint contains `disk.img` (the whole decrypted + decompressed disk) and one
//! `<n>-<name>.img` file per partition. Blocks are decrypted/decompressed lazily on read.
//! The partition files can then be handed to a filesystem driver (e.g. `mount -o loop`
//! for HFS+, `apfs-fuse` for APFS, `hdiutil attach` on macOS).

use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::process;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use clap::{arg, Command};
use dmgwiz::{DiskReader, DmgWiz, EncryptedDmgReader, Error, Verbosity};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, Generation, INodeNo, LockOwner,
    MountOption, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, Request,
};

trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

const TTL: Duration = Duration::from_secs(3600);
const ROOT: u64 = 1;

struct Entry {
    name: String,
    offset: u64,
    size: u64,
}

struct DmgFs {
    disk: Mutex<DiskReader<BufReader<Box<dyn ReadSeek>>>>,
    /// inode of entries[i] is i + 2
    entries: Vec<Entry>,
    mtime: SystemTime,
    uid: u32,
    gid: u32,
}

impl DmgFs {
    fn entry(&self, ino: INodeNo) -> Option<&Entry> {
        self.entries
            .get(usize::try_from(u64::from(ino).checked_sub(2)?).ok()?)
    }

    fn attr(&self, ino: INodeNo) -> Option<FileAttr> {
        let (kind, perm, nlink, size) = if u64::from(ino) == ROOT {
            (FileType::Directory, 0o555, 2, 0)
        } else {
            (FileType::RegularFile, 0o444, 1, self.entry(ino)?.size)
        };
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: self.mtime,
            mtime: self.mtime,
            ctime: self.mtime,
            crtime: self.mtime,
            kind,
            perm,
            nlink,
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            flags: 0,
            blksize: 4096,
        })
    }
}

impl Filesystem for DmgFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let found = match u64::from(parent) {
            ROOT => self
                .entries
                .iter()
                .position(|e| OsStr::new(&e.name) == name),
            _ => None,
        };
        match found.and_then(|i| self.attr(INodeNo(i as u64 + 2))) {
            Some(attr) => reply.entry(&TTL, &attr, Generation(0)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.attr(ino) {
            Some(attr) => reply.attr(&TTL, &attr),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(entry) = self.entry(ino) else {
            return reply.error(Errno::ENOENT);
        };
        if offset >= entry.size || size == 0 {
            return reply.data(&[]);
        }
        let mut buf = vec![0; (entry.size - offset).min(size as u64) as usize];
        let mut disk = match self.disk.lock() {
            Ok(disk) => disk,
            Err(err) => {
                eprintln!("dmgfuse: reader lock failed: {}", err);
                return reply.error(Errno::EIO);
            }
        };
        let res = disk
            .seek(SeekFrom::Start(entry.offset + offset))
            .and_then(|_| disk.read_exact(&mut buf));
        match res {
            Ok(()) => reply.data(&buf),
            Err(err) => {
                eprintln!(
                    "dmgfuse: read of {} at {} failed: {}",
                    entry.name, offset, err
                );
                reply.error(Errno::EIO)
            }
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if u64::from(ino) != ROOT {
            return reply.error(Errno::ENOTDIR);
        }
        let dots = [
            (ROOT, FileType::Directory, "."),
            (ROOT, FileType::Directory, ".."),
        ];
        let files = (self.entries.iter().enumerate())
            .map(|(i, e)| (i as u64 + 2, FileType::RegularFile, e.name.as_str()));
        for (i, (ino, kind, name)) in dots
            .into_iter()
            .chain(files)
            .enumerate()
            .skip(offset as usize)
        {
            if reply.add(INodeNo(ino), i as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }
}

fn die(msg: impl Display) -> ! {
    eprintln!("dmgfuse: {}", msg);
    process::exit(1);
}

fn main() {
    let matches = Command::new("dmgfuse")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Expose a DMG disk and its partitions as lazy, read-only image files")
        .arg(
            arg!(-p --password <PASSWORD> "Password for an encrypted DMG")
                .env("DMGFUSE_PASSWORD")
                .hide_env_values(true),
        )
        .arg(arg!(<INPUT> "DMG file to read"))
        .arg(arg!(<MOUNTPOINT> "Existing empty directory to mount"))
        .get_matches();
    let image = matches.get_one::<String>("INPUT").unwrap();
    let mountpoint = matches.get_one::<String>("MOUNTPOINT").unwrap();

    let file = File::open(image).unwrap_or_else(|e| die(format!("cannot open {}: {}", image, e)));
    let mtime = file
        .metadata()
        .and_then(|m| m.modified())
        .unwrap_or_else(|e| die(format!("cannot read image metadata: {}", e)));
    let input: Box<dyn ReadSeek> = match matches.get_one::<String>("password") {
        None => Box::new(file),
        Some(pw) => Box::new(
            EncryptedDmgReader::from_reader(file, pw, Verbosity::None).unwrap_or_else(|e| die(e)),
        ),
    };
    let wiz =
        DmgWiz::from_reader(BufReader::new(input), Verbosity::None).unwrap_or_else(|e| match e {
            Error::Encrypted => die("image is encrypted, pass -p or set DMGFUSE_PASSWORD"),
            e => die(e),
        });

    let mut entries = vec![];
    for (i, partition) in wiz.partitions.iter().enumerate() {
        let (offset, size) = wiz.partition_extent(i).unwrap_or_else(|e| die(e));
        if size == 0 {
            continue;
        }
        let name = partition
            .name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("_");
        entries.push(Entry {
            name: format!("{}-{}.img", i, name),
            offset,
            size,
        });
    }
    let disk = wiz.into_disk_reader().unwrap_or_else(|e| die(e));
    entries.insert(
        0,
        Entry {
            name: "disk.img".to_string(),
            offset: 0,
            size: disk.len(),
        },
    );

    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::RO,
        MountOption::DefaultPermissions,
        MountOption::FSName(image.clone()),
        MountOption::Subtype("dmgfuse".to_string()),
    ];
    let fs = DmgFs {
        disk: Mutex::new(disk),
        entries,
        mtime,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
    };
    if let Err(e) = fuser::mount(fs, mountpoint, &config) {
        die(format!("mount failed: {}", e));
    }
}
