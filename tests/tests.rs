use file_diff::diff_files;
use std::fs::metadata;
use std::fs::{read, File};
#[cfg(feature = "crypto")]
use std::io::BufReader;
use std::io::{BufWriter, Read, Seek, SeekFrom};

#[cfg(feature = "crypto")]
use dmgwiz::EncryptedDmgReader;
use dmgwiz::{DmgWiz, Verbosity};

#[test]
fn test_reader() {
    let input = File::open("tests/input_zlib.dmg").unwrap();
    DmgWiz::from_reader(input, Verbosity::None).unwrap();

    // TODO test for specific attributes and return value
}

fn extract_all_test(inpath: &str, outpath: &str) {
    extract_all_test_generic(inpath, outpath, "tests/output_all.bin")
}

fn extract_all_test_generic(inpath: &str, outpath: &str, cmp_path: &str) {
    let input = File::open(inpath).unwrap();
    let outfile = File::create(outpath).unwrap();
    let output = BufWriter::new(outfile);

    let mut wiz = DmgWiz::from_reader(input, Verbosity::None).unwrap();
    let bytes_written = wiz.extract_all(output).unwrap();
    let attr = metadata(cmp_path).unwrap();
    assert_eq!(bytes_written, attr.len() as usize);

    assert!(diff_files(
        &mut File::open(outpath).unwrap(),
        &mut File::open(cmp_path).unwrap()
    ));
}

#[test]
fn test_extract_all_zlib() {
    extract_all_test("tests/input_zlib.dmg", "tests/tmp_output_zlib.bin")
}

#[test]
fn test_extract_all_adc() {
    extract_all_test("tests/input_adc.dmg", "tests/tmp_output_adc.bin")
}
#[test]
fn test_extract_all_bzip2() {
    extract_all_test("tests/input_bzip2.dmg", "tests/tmp_output_bzip2.bin")
}

#[test]
fn test_extract_all_lzfse() {
    extract_all_test("tests/input_lzfse.dmg", "tests/tmp_output_lzfse.bin")
}

#[test]
#[should_panic(expected = "unknown chunk type 0x80000008")]
// lzma support is not implemented yet
fn test_extract_all_lzma() {
    extract_all_test("tests/input_lzma.dmg", "tests/tmp_output_lzma.bin")
}

#[test]
// very few DMGs have partitions with a blkx_table.data_offset != 0
fn test_extract_all_non_null_data_offset() {
    extract_all_test_generic(
        "tests/input_non_null_data_offset.dmg",
        "tests/tmp_output_non_null_data_offset.bin",
        "tests/output_non_null_data_offset.bin",
    )
}

#[test]
fn test_extract_partition() {
    let input = File::open("tests/input_zlib.dmg").unwrap();
    let outfile = File::create("tests/tmp_output_zlib_p4.bin").unwrap();
    let output = BufWriter::new(outfile);

    let mut wiz = DmgWiz::from_reader(input, Verbosity::None).unwrap();
    let bytes_written = wiz.extract_partition(output, 4).unwrap();

    assert_eq!(bytes_written, 10469376);
    assert!(diff_files(
        &mut File::open("tests/tmp_output_zlib_p4.bin").unwrap(),
        &mut File::open("tests/output_p4.bin").unwrap()
    ));
}

#[cfg(feature = "crypto")]
#[test]
fn test_encrypted_reader() {
    let input = File::open("tests/input_aes256.dmg").unwrap();
    EncryptedDmgReader::from_reader(input, "test123", Verbosity::None).unwrap();
}

#[cfg(feature = "crypto")]
#[test]
fn test_encrypted_reader_read_all() {
    let input = File::open("tests/input_aes256.dmg").unwrap();
    let outfile = File::create("tests/tmp_output_aes256.dmg").unwrap();
    let output = BufWriter::new(outfile);

    let mut reader = EncryptedDmgReader::from_reader(input, "test123", Verbosity::None).unwrap();
    let bytes_written = reader.read_all(output).unwrap();

    assert_eq!(bytes_written, 13654);

    // extract decrypted dmg
    extract_all_test("tests/tmp_output_aes256.dmg", "tests/tmp_output_aes256.bin")
}

fn disk_reader_test<R: Read + Seek>(wiz: DmgWiz<R>, cmp_path: &str) {
    let expected = read(cmp_path).unwrap();
    let (p4_offset, p4_len) = wiz.partition_extent(4).unwrap();
    let mut disk = wiz.into_disk_reader().unwrap();
    assert_eq!(disk.len(), expected.len() as u64);

    // unaligned reads spanning chunk boundaries, read in reverse order
    for &(offset, len) in &[
        (10_000_000u64, 500_000usize),
        (1_000_001, 3_333_333),
        (511, 2),
    ] {
        let mut buf = vec![0; len];
        disk.seek(SeekFrom::Start(offset)).unwrap();
        disk.read_exact(&mut buf).unwrap();
        assert!(buf[..] == expected[offset as usize..offset as usize + len]);
    }

    disk.seek(SeekFrom::Start(0)).unwrap();
    let mut all = Vec::new();
    disk.read_to_end(&mut all).unwrap();
    assert!(all == expected);

    let mut p4 = vec![0; p4_len as usize];
    disk.seek(SeekFrom::Start(p4_offset)).unwrap();
    disk.read_exact(&mut p4).unwrap();
    assert!(p4 == read("tests/output_p4.bin").unwrap());
}

#[test]
fn test_disk_reader() {
    for input in &[
        "tests/input_ro.dmg",
        "tests/input_zlib.dmg",
        "tests/input_adc.dmg",
        "tests/input_bzip2.dmg",
        "tests/input_lzfse.dmg",
    ] {
        let wiz = DmgWiz::from_reader(File::open(input).unwrap(), Verbosity::None).unwrap();
        disk_reader_test(wiz, "tests/output_all.bin");
    }
}

#[cfg(feature = "crypto")]
#[test]
fn test_disk_reader_encrypted() {
    let input = File::open("tests/input_aes256.dmg").unwrap();
    let reader = EncryptedDmgReader::from_reader(input, "test123", Verbosity::None).unwrap();
    let wiz = DmgWiz::from_reader(BufReader::new(reader), Verbosity::None).unwrap();
    disk_reader_test(wiz, "tests/output_all.bin");
}

#[test]
fn test_disk_reader_non_null_data_offset() {
    let input = File::open("tests/input_non_null_data_offset.dmg").unwrap();
    let wiz = DmgWiz::from_reader(input, Verbosity::None).unwrap();
    let mut all = Vec::new();
    wiz.into_disk_reader()
        .unwrap()
        .read_to_end(&mut all)
        .unwrap();
    assert!(all == read("tests/output_non_null_data_offset.bin").unwrap());
}

#[test]
fn test_disk_reader_seek_and_eof() {
    let input = File::open("tests/input_zlib.dmg").unwrap();
    let mut disk = DmgWiz::from_reader(input, Verbosity::None)
        .unwrap()
        .into_disk_reader()
        .unwrap();
    let expected = read("tests/output_all.bin").unwrap();
    let mut buf = [0; 8];
    disk.seek(SeekFrom::End(-3)).unwrap();
    assert_eq!(disk.read(&mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], &expected[expected.len() - 3..]);
    assert_eq!(disk.read(&mut buf).unwrap(), 0);
    assert_eq!(disk.seek(SeekFrom::Start(u64::MAX)).unwrap(), u64::MAX);
    assert_eq!(disk.read(&mut buf).unwrap(), 0);
    assert_eq!(
        disk.seek(SeekFrom::Current(1)).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(disk.stream_position().unwrap(), u64::MAX);
    disk.seek(SeekFrom::Start(0)).unwrap();
    assert!(disk.seek(SeekFrom::Current(-1)).is_err());
    assert_eq!(disk.stream_position().unwrap(), 0);
}
