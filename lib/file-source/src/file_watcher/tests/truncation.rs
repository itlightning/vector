use std::{
    fs::{self, OpenOptions},
    io::{Seek, SeekFrom, Write},
    path::Path,
};

use bytes::Bytes;
use file_source_common::{FileFingerprint, FingerprintStrategy, Fingerprinter, ReadFrom};

use crate::file_watcher::{FileWatcher, RawLineResult, after_last_delimiter};

fn fingerprinter() -> Fingerprinter {
    Fingerprinter::new(
        FingerprintStrategy::FirstLinesChecksum {
            ignored_header_bytes: 0,
            lines: 1,
        },
        1024,
        false,
    )
}

async fn watcher(path: &Path) -> FileWatcher {
    FileWatcher::new(
        path.to_path_buf(),
        ReadFrom::Beginning,
        None,
        1024,
        Bytes::from("\n"),
        &crate::FileEncodingMode::Fixed {
            encoding_name: None,
        },
    )
    .await
    .expect("watcher")
}

/// Reads until EOF, returning the lines read.
async fn drain(watcher: &mut FileWatcher) -> Vec<String> {
    let mut lines = Vec::new();
    while let Ok(RawLineResult {
        raw_line: Some(line),
        ..
    }) = watcher.read_line().await
    {
        lines.push(String::from_utf8(line.bytes.to_vec()).unwrap());
    }
    lines
}

/// Sets the file's length and leaves the write handle at the new end, the way a
/// writer that rolls back and keeps appending through one handle does.
fn cut_to(file: &mut fs::File, len: u64) {
    file.set_len(len).unwrap();
    file.seek(SeekFrom::Start(len)).unwrap();
}

#[test]
fn after_last_delimiter_finds_the_last_line_end() {
    // "ab\ncd\nef": the last line end is after offset 5, so the resume point is 6.
    assert_eq!(after_last_delimiter(b"ab\ncd\nef", 0, b"\n", 1), 6);
    // The window starts at file offset 100: 100 + 6.
    assert_eq!(after_last_delimiter(b"ab\ncd\nef", 100, b"\n", 1), 106);
    // A two-byte delimiter: "ab\r\ncd" ends its line at 4.
    assert_eq!(after_last_delimiter(b"ab\r\ncd", 0, b"\r\n", 1), 4);
    // No delimiter: the window start, 0 for a window that covers the file.
    assert_eq!(after_last_delimiter(b"abcdef", 0, b"\n", 1), 0);
    assert_eq!(after_last_delimiter(b"abcdef", 40, b"\n", 1), 40);
    assert_eq!(after_last_delimiter(b"", 0, b"\n", 1), 0);
}

#[test]
fn after_last_delimiter_respects_utf16_code_units() {
    // UTF-16LE "a\nb" then U+0A0A U+4100: bytes 61 00 0A 00 62 00 0A 0A 00 41.
    // "0A 00" also appears at the odd offset 7, straddling two characters; the real
    // line end is the pair at offset 2, so the resume point is 4.
    let window = [0x61, 0x00, 0x0A, 0x00, 0x62, 0x00, 0x0A, 0x0A, 0x00, 0x41];
    assert_eq!(after_last_delimiter(&window, 0, &[0x0A, 0x00], 2), 4);
    // Read as single bytes, the misaligned match at offset 7 would win: 9.
    assert_eq!(after_last_delimiter(&window, 0, &[0x0A, 0x00], 1), 9);
}

#[tokio::test]
async fn same_first_lines_resume_after_the_last_complete_line() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"head\nl1\nl2\nl3\n").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    let id = fp
        .fingerprint_handle(&mut tokio::fs::File::open(&path).await.unwrap())
        .await
        .unwrap();
    assert_eq!(drain(&mut fw).await, ["head", "l1", "l2", "l3"]);

    // Cut to "head\nl1\nl2" (10 bytes, below the read position 14), then the writer
    // finishes that line differently.
    cut_to(&mut file, 10);
    fw.check_truncation(&mut fp, id).await.unwrap();
    assert!(!fw.dead());
    // Resumes after "head\nl1\n": offset 8.
    assert_eq!(fw.get_file_position(), 8);
    file.write_all(b"-x\nl4\n").unwrap();
    assert_eq!(drain(&mut fw).await, ["l2-x", "l4"]);
}

#[tokio::test]
async fn a_partial_last_line_is_dropped_not_shipped_as_a_fragment() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"head\nl1\npart").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    let id = fp
        .fingerprint_handle(&mut tokio::fs::File::open(&path).await.unwrap())
        .await
        .unwrap();
    assert_eq!(drain(&mut fw).await, ["head", "l1"]);
    // "part" sits in the reader's buffer; the position is 12.
    assert_eq!(fw.get_file_position(), 12);

    cut_to(&mut file, 9);
    fw.check_truncation(&mut fp, id).await.unwrap();
    assert_eq!(fw.get_file_position(), 8);
    file.write_all(b"q\n").unwrap();
    assert_eq!(drain(&mut fw).await, ["pq"]);
}

#[tokio::test]
async fn different_first_lines_retire_the_watcher() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"old head\nl1\nl2\n").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    let id = fp
        .fingerprint_handle(&mut tokio::fs::File::open(&path).await.unwrap())
        .await
        .unwrap();
    drain(&mut fw).await;

    cut_to(&mut file, 0);
    file.write_all(b"new\n").unwrap();
    fw.check_truncation(&mut fp, id).await.unwrap();
    assert!(fw.dead());
}

#[tokio::test]
async fn too_short_to_fingerprint_waits_then_rereads_the_same_file_from_its_start() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"head\nl1\nl2\n").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    let id = fp
        .fingerprint_handle(&mut tokio::fs::File::open(&path).await.unwrap())
        .await
        .unwrap();
    drain(&mut fw).await;

    // Emptied: nothing to fingerprint yet, so the watcher stays and reads nothing.
    cut_to(&mut file, 0);
    fw.check_truncation(&mut fp, id).await.unwrap();
    assert!(!fw.dead());
    // Rewritten past the old position (11 bytes) before the next check: the bytes at
    // the old position are not read as a line.
    file.write_all(b"head\nm1\nm2\nm3\n").unwrap();
    assert!(drain(&mut fw).await.is_empty());

    // Same first line: resume after the last line end within the smallest size seen,
    // 0, so the rewritten content is read whole.
    fw.check_truncation(&mut fp, id).await.unwrap();
    assert!(!fw.dead());
    assert_eq!(drain(&mut fw).await, ["head", "m1", "m2", "m3"]);
}

#[tokio::test]
async fn a_file_that_did_not_shrink_is_left_alone() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    let mut file = fs::File::create(&path).unwrap();
    file.write_all(b"head\nl1\n").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    // A fingerprint that matches nothing: the check must not even get that far.
    let other = FileFingerprint::FirstLinesChecksum(0);
    drain(&mut fw).await;
    file.write_all(b"l2\n").unwrap();
    fw.check_truncation(&mut fp, other).await.unwrap();
    assert!(!fw.dead());
    assert_eq!(drain(&mut fw).await, ["l2"]);
}

#[tokio::test]
async fn a_shrink_seen_mid_read_waits_for_eof() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("a.log");
    fs::write(&path, b"head\nl1\nl2\n").unwrap();

    let mut fw = watcher(&path).await;
    let mut fp = fingerprinter();
    let other = FileFingerprint::FirstLinesChecksum(0);
    // One line read, not at EOF: no check, whatever the size.
    let _ = fw.read_line().await.unwrap();
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(0)
        .unwrap();
    fw.check_truncation(&mut fp, other).await.unwrap();
    assert!(!fw.dead());
    assert_eq!(fw.get_file_position(), 5);
}
