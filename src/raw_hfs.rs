//! Some read/write DMGs decrypt to a raw disk, without a UDIF trailer or block table.
use super::{BLKXChunk, BLKXTable, ChunkType, DmgWiz, Error, Partition, Result, Verbosity};
use byteorder::{BigEndian as BE, ByteOrder, LittleEndian as LE};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;

const SECTOR: u64 = super::SECTOR_SIZE as u64;
const HFS_GUID: &[u8; 16] = b"\x00SFH\0\0\xaa\x11\xaa\x11\0\x30\x65\x43\xec\xac";

struct Extent {
    sectors: Range<u64>,
    name: String,
    hfs: bool,
}

fn invalid(message: &str) -> Error {
    Error::InvalidInput(message.into())
}

fn read_at<R: Read + Seek>(r: &mut R, offset: u64, buf: &mut [u8]) -> Result<()> {
    r.seek(SeekFrom::Start(offset))?;
    r.read_exact(buf)?;
    Ok(())
}

fn apm<R: Read + Seek>(r: &mut R, first: &[u8], size: u64) -> Result<Vec<Extent>> {
    let block = u64::from(BE::read_u16(&first[2..]));
    if block < SECTOR || !block.is_power_of_two() {
        return Err(invalid("invalid APM block size"));
    }
    let mut entry = [0; 512];
    read_at(r, block, &mut entry)?;
    let count = u64::from(BE::read_u32(&entry[4..]));
    if count == 0 || count > 4096 || (count + 1) * block > size {
        return Err(invalid("invalid APM entry count"));
    }
    let text =
        |s: &[u8]| String::from_utf8_lossy(s.split(|b| *b == 0).next().unwrap()).into_owned();
    let mut extents = Vec::new();
    for i in 1..=count {
        if i != 1 {
            read_at(r, i * block, &mut entry)?;
        }
        if &entry[..2] != b"PM" || u64::from(BE::read_u32(&entry[4..])) != count {
            return Err(invalid("inconsistent APM entry"));
        }
        let scale = block / SECTOR;
        let start = u64::from(BE::read_u32(&entry[8..])) * scale;
        let length = u64::from(BE::read_u32(&entry[12..])) * scale;
        let kind = text(&entry[48..80]);
        extents.push(Extent {
            sectors: start..start + length,
            name: format!("{} ({} : {})", text(&entry[16..48]), kind, i),
            hfs: kind == "Apple_HFS" || kind == "Apple_HFSX",
        });
    }
    Ok(extents)
}

fn gpt<R: Read + Seek>(r: &mut R, mut header: [u8; 512], size: u64) -> Result<Vec<Extent>> {
    let header_len = LE::read_u32(&header[12..]) as usize;
    let crc = LE::read_u32(&header[16..]);
    header[16..20].fill(0);
    if !(92..=512).contains(&header_len) || crc32fast::hash(&header[..header_len]) != crc {
        return Err(invalid("invalid primary GPT header"));
    }
    let count = u64::from(LE::read_u32(&header[80..]));
    let stride = u64::from(LE::read_u32(&header[84..]));
    let table_sector = LE::read_u64(&header[72..]);
    let length = count * stride;
    let usable = LE::read_u64(&header[40..])..=LE::read_u64(&header[48..]);
    if count == 0
        || stride < 128
        || !stride.is_power_of_two()
        || length > 16 * 1024 * 1024
        || table_sector < 2
        || table_sector > size / SECTOR
        || length > size - table_sector * SECTOR
        || *usable.start() < table_sector + length.div_ceil(SECTOR)
        || *usable.end() >= size / SECTOR
    {
        return Err(invalid("invalid GPT table extent"));
    }
    let mut table = vec![0; length as usize];
    read_at(r, table_sector * SECTOR, &mut table)?;
    if crc32fast::hash(&table) != LE::read_u32(&header[88..]) {
        return Err(invalid("invalid GPT entry array checksum"));
    }
    let mut extents = Vec::new();
    for (i, entry) in table.chunks_exact(stride as usize).enumerate() {
        if entry[..16] == [0; 16] {
            continue;
        }
        let start = LE::read_u64(&entry[32..]);
        let last = LE::read_u64(&entry[40..]);
        if !usable.contains(&start) || !usable.contains(&last) || last < start {
            return Err(invalid("invalid GPT partition extent"));
        }
        let hfs = &entry[..16] == HFS_GUID;
        let label: Vec<_> = (56..128)
            .step_by(2)
            .map(|offset| LE::read_u16(&entry[offset..]))
            .take_while(|c| *c != 0)
            .collect();
        let kind = if hfs { "Apple_HFS" } else { "GPT" };
        extents.push(Extent {
            sectors: start..last + 1,
            name: format!(
                "{} ({} : {})",
                String::from_utf16_lossy(&label),
                kind,
                i + 1
            ),
            hfs,
        });
    }
    Ok(extents)
}

fn is_hfs_volume<R: Read + Seek>(r: &mut R, sectors: &Range<u64>) -> Result<bool> {
    let length = sectors.end - sectors.start;
    if length < 3 {
        return Ok(false);
    }
    let mut header = [0; 48];
    read_at(r, sectors.start * SECTOR + 1024, &mut header)?;
    let block = u64::from(BE::read_u32(&header[40..]));
    let count = u64::from(BE::read_u32(&header[44..]));
    Ok(matches!(&header[..4], b"H+\x00\x04" | b"HX\x00\x05")
        && block >= SECTOR
        && block.is_power_of_two()
        && count > 0
        && block * count <= length * SECTOR)
}

fn raw_partition(name: String, sectors: Range<u64>, index: usize) -> Partition {
    let count = sectors.end - sectors.start;
    Partition {
        name,
        id: index as i64,
        attributes: String::new(),
        blkx_table: BLKXTable {
            sector_number: sectors.start,
            sector_count: count,
            num_chunks: 1,
            chunks: vec![BLKXChunk {
                r#type: ChunkType::Raw as u32,
                comment: 0,
                sector_number: 0,
                sector_count: count,
                compressed_offset: sectors.start * SECTOR,
                compressed_length: count * SECTOR,
            }],
            ..Default::default()
        },
    }
}

pub(super) fn open<R: Read + Seek>(
    mut input: R,
    size: u64,
    verbosity: Verbosity,
) -> Result<DmgWiz<R>> {
    let mut first = [0; 512];
    read_at(&mut input, 0, &mut first)?;
    if &first[..8] == b"encrcdsa" {
        return Err(Error::Encrypted);
    }
    let unknown = || invalid("no UDIF trailer or recognized raw HFS+ volume");
    if !size.is_multiple_of(SECTOR) || size < 3 * SECTOR {
        return Err(unknown());
    }
    let sector_count = size / SECTOR;
    let mut second = [0; 512];
    read_at(&mut input, SECTOR, &mut second)?;
    let mut extents = if &first[..2] == b"ER" {
        apm(&mut input, &first, size)?
    } else if &second[..8] == b"EFI PART" {
        gpt(&mut input, second, size)?
    } else {
        vec![Extent {
            sectors: 0..sector_count,
            name: "Apple_HFS".into(),
            hfs: true,
        }]
    };
    extents.sort_by_key(|e| e.sectors.start);
    let mut partitions = Vec::new();
    let mut cursor = 0;
    let mut found = false;
    for extent in extents {
        let range = extent.sectors;
        if range.start < cursor || range.start >= range.end || range.end > sector_count {
            return Err(invalid("overlapping or out-of-bounds raw partition"));
        }
        if extent.hfs && is_hfs_volume(&mut input, &range)? {
            found = true;
        }
        // Map metadata and gaps are stored bytes, not implicit zeros.
        if range.start > cursor {
            partitions.push(raw_partition(
                "Disk data".into(),
                cursor..range.start,
                partitions.len(),
            ));
        }
        cursor = range.end;
        partitions.push(raw_partition(extent.name, range, partitions.len()));
    }
    if !found {
        return Err(unknown());
    }
    if cursor < sector_count {
        partitions.push(raw_partition(
            "Disk data".into(),
            cursor..sector_count,
            partitions.len(),
        ));
    }
    Ok(DmgWiz {
        input,
        partitions,
        data_offset: 0,
        sector_count,
        verbosity,
    })
}
