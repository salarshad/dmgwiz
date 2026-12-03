use byteorder::{BigEndian as BE, ByteOrder, LittleEndian as LE};
use dmgwiz::{DmgWiz, Error, Verbosity};
use std::io::{Cursor, Read, Seek, SeekFrom};

const SECTOR: usize = 512;

fn volume() -> Vec<u8> {
    let mut bytes = vec![0x35; 8 * SECTOR];
    let header = &mut bytes[1024..];
    header[..4].copy_from_slice(b"H+\0\x04");
    BE::write_u32(&mut header[40..], 512);
    BE::write_u32(&mut header[44..], 8);
    bytes
}

fn mapped_apm(vol: &[u8]) -> Vec<u8> {
    let mut disk = vec![0x5a; 32 * SECTOR];
    disk[..2].copy_from_slice(b"ER");
    BE::write_u16(&mut disk[2..], 1024);
    let entry = &mut disk[1024..1536];
    entry.fill(0);
    entry[..2].copy_from_slice(b"PM");
    BE::write_u32(&mut entry[4..], 1);
    BE::write_u32(&mut entry[8..], 4);
    BE::write_u32(&mut entry[12..], 4);
    entry[48..57].copy_from_slice(b"Apple_HFS");
    disk[4096..8192].copy_from_slice(vol);
    disk
}

fn mapped_gpt(vol: &[u8]) -> Vec<u8> {
    let mut disk = vec![0x69; 40 * SECTOR];
    let entry = &mut disk[2 * SECTOR..2 * SECTOR + 128];
    entry.fill(0);
    entry[..16].copy_from_slice(b"\x00SFH\0\0\xaa\x11\xaa\x11\0\x30\x65\x43\xec\xac");
    LE::write_u64(&mut entry[32..], 8);
    LE::write_u64(&mut entry[40..], 15);
    let crc = crc32fast::hash(entry);
    let header = &mut disk[SECTOR..SECTOR + 92];
    header.fill(0);
    header[..8].copy_from_slice(b"EFI PART");
    LE::write_u32(&mut header[8..], 0x10000);
    LE::write_u32(&mut header[12..], 92);
    LE::write_u64(&mut header[24..], 1);
    LE::write_u64(&mut header[32..], 39);
    LE::write_u64(&mut header[40..], 3);
    LE::write_u64(&mut header[48..], 37);
    LE::write_u64(&mut header[72..], 2);
    LE::write_u32(&mut header[80..], 1);
    LE::write_u32(&mut header[84..], 128);
    LE::write_u32(&mut header[88..], crc);
    let crc = crc32fast::hash(header);
    LE::write_u32(&mut header[16..], crc);
    disk[4096..8192].copy_from_slice(vol);
    disk
}

#[test]
fn raw_volume_and_partition_maps_preserve_disk_bytes() {
    let vol = volume();
    for (bytes, offset) in [
        (vol.clone(), 0),
        (mapped_apm(&vol), 4096),
        (mapped_gpt(&vol), 4096),
    ] {
        let mut wiz = DmgWiz::from_reader(Cursor::new(&bytes), Verbosity::None).unwrap();
        let idx = wiz
            .partitions
            .iter()
            .position(|p| p.name.contains("Apple_HFS"))
            .unwrap();
        assert_eq!(
            wiz.partition_extent(idx).unwrap(),
            (offset, vol.len() as u64)
        );
        let mut partition = vec![];
        wiz.extract_partition(&mut partition, idx).unwrap();
        assert_eq!(partition, vol);
        let mut all = Cursor::new(vec![]);
        wiz.extract_all(&mut all).unwrap();
        assert_eq!(all.into_inner(), bytes);
        let mut disk = wiz.into_disk_reader().unwrap();
        for pos in [disk.len() - 3, offset + 1024, offset.saturating_sub(1)] {
            disk.seek(SeekFrom::Start(pos)).unwrap();
            let mut buf = [0; 9];
            let n = disk.read(&mut buf).unwrap();
            assert_eq!(n, (bytes.len() - pos as usize).min(buf.len()));
            assert_eq!(&buf[..n], &bytes[pos as usize..pos as usize + n]);
        }
    }
}

#[test]
fn raw_fallback_rejects_bad_maps_and_false_volume_signatures() {
    let vol = volume();
    let mut bad_apm = mapped_apm(&vol);
    BE::write_u32(&mut bad_apm[1024 + 8..], u32::MAX);
    let mut bad_gpt = mapped_gpt(&vol);
    bad_gpt[2 * SECTOR + 48] ^= 1;
    let mut bad_volume = vol.clone();
    BE::write_u32(&mut bad_volume[1024 + 44..], u32::MAX);
    for invalid in [
        bad_apm,
        bad_gpt,
        bad_volume,
        mapped_apm(&vec![0; vol.len()]),
    ] {
        assert!(matches!(
            DmgWiz::from_reader(Cursor::new(invalid), Verbosity::None),
            Err(Error::InvalidInput(_))
        ));
    }
}

#[cfg(feature = "crypto")]
#[test]
fn encrypted_hfs_matches_macos_disk_hash() {
    use dmgwiz::EncryptedDmgReader;
    let fixture = include_bytes!("input_hfsj_aes128.dmg");
    fn open<'a>(
        bytes: &'a [u8],
        password: &str,
    ) -> dmgwiz::Result<EncryptedDmgReader<Cursor<&'a [u8]>>> {
        EncryptedDmgReader::from_reader(Cursor::new(bytes), password, Verbosity::None)
    }
    assert!(matches!(
        open(fixture.as_slice(), "wrong"),
        Err(Error::InvalidPassword)
    ));

    // Put a non-password key pointer first. The password slot starts at the
    // offset in its pointer, not immediately after the fixed encryption header.
    let mut relocated = fixture.to_vec();
    relocated.copy_within(76..712, 96);
    BE::write_u32(&mut relocated[72..], 2);
    BE::write_u32(&mut relocated[76..], 2);
    BE::write_u64(&mut relocated[100..], 116);
    for bytes in [fixture.as_slice(), &relocated] {
        let reader = open(bytes, "test123").unwrap();
        let wiz = DmgWiz::from_reader(reader, Verbosity::None).unwrap();
        let mut disk = wiz.into_disk_reader().unwrap();
        let mut all = vec![];
        disk.read_to_end(&mut all).unwrap();
        let digest = openssl::sha::sha256(&all);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "7f0a5951d0461dd624e0a9b2cfbfd926ec89dfdfb904eb3e28fe23dbab7d2eab"
        );
    }

    BE::write_u64(&mut relocated[100..], u64::MAX);
    assert!(matches!(
        open(&relocated, "test123"),
        Err(Error::InvalidInput(_))
    ));
}
