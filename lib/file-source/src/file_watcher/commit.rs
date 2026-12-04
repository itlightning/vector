//! Commit-boundary reading, for a writer that appends each transaction's lines and
//! then either keeps them, ending with a commit line, or cuts its file back to the
//! transaction's first byte and goes on from there.
//!
//! Lines past the released position (the horizon) wait on disk until a boundary
//! says they stay, so a transaction the writer cuts away is never read as lines.
//! Nothing about a hold is kept anywhere but the file: a restart begins at the
//! checkpoint, which never passes the horizon, and holds again.

use std::{collections::VecDeque, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::time::Instant;

/// Most bytes held past the horizon before the held lines are released anyway, and
/// so the most one scan reads.
pub const MAX_HELD_BYTES: usize = 256 * 1024;

/// How often a holding file whose size has not changed is scanned again, so the
/// hold limit is noticed.
pub(super) const RESCAN_INTERVAL: Duration = Duration::from_secs(1);

/// What a complete line means to the writer's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    /// The last line of a kept transaction, with the code stamped on each of its
    /// lines when the pattern captures one.
    Commit(Option<Bytes>),
    /// The rest of the transaction is kept: release what is held and stream.
    Release,
    /// Anything else.
    Other,
}

/// Classifies one line, without its delimiter. Implemented where the patterns are
/// compiled, which keeps this crate free of a regex engine.
pub trait CommitMatcher: Send + Sync {
    fn classify(&self, line: &[u8]) -> LineKind;
}

/// The commit-boundary reading one file source runs.
#[derive(Clone)]
pub struct CommitBoundary {
    /// Base names of the files read this way, matched when a watcher is created.
    pub file_names: Vec<String>,
    pub matcher: Arc<dyn CommitMatcher>,
    /// Longest the horizon may stay put while lines are held.
    pub max_hold: Duration,
}

impl CommitBoundary {
    /// Whether `file_name` is one of [`Self::file_names`], ignoring case: on Windows
    /// `Agent.log` and `agent.log` are one file.
    pub fn names(&self, file_name: &str) -> bool {
        let file_name = file_name.to_lowercase();
        self.file_names
            .iter()
            .any(|name| name.to_lowercase() == file_name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hold {
    /// Lines past the horizon wait for a commit or release line.
    Holding,
    /// Each complete line is released as it arrives, until a commit line.
    Streaming,
}

/// What a scan carries to the next one, besides the horizon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ScanState {
    pub(super) hold: Hold,
    /// The horizon sits inside a line longer than one scan window, whose rest is
    /// skipped up to its delimiter.
    pub(super) discarding: bool,
}

/// One released line. Offsets are absolute; `end` is past the delimiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Released {
    pub(super) start: u64,
    pub(super) end: u64,
    pub(super) text: Bytes,
    pub(super) code: Option<Bytes>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct ScanOutcome {
    pub(super) released: Vec<Released>,
    pub(super) horizon: u64,
    pub(super) state: ScanState,
    /// End of the last complete line the window held.
    pub(super) complete_end: u64,
}

/// Decide what to release from `window`, the file's bytes from `horizon` on (at most
/// [`MAX_HELD_BYTES`], as read now).
///
/// Holding: each commit line releases everything held before it, stamped with its
/// code; a release line releases what is held and switches to streaming. Streaming:
/// every line is released; a commit line is stamped and switches back to holding.
/// When a scan releases nothing while lines are held and `hold_expired` or the
/// window is full, the held lines are released unstamped and the file streams.
///
/// A line longer than `max_line_bytes` is never released but the horizon passes it,
/// as the plain reader discards it. A partial last line is left for a later scan.
pub(super) fn scan(
    window: &[u8],
    horizon: u64,
    mut state: ScanState,
    hold_expired: bool,
    delimiter: &[u8],
    max_line_bytes: usize,
    matcher: &dyn CommitMatcher,
) -> ScanOutcome {
    let mut released = Vec::new();
    let mut held: Vec<Released> = Vec::new();
    // End of the last line held, released or not (an over-long one is not).
    let mut held_end: Option<u64> = None;
    let mut new_horizon = horizon;
    let mut pos = 0;

    while let Some(at) = find(&window[pos..], delimiter) {
        let (start, text_end) = (pos, pos + at);
        let end = text_end + delimiter.len();
        pos = end;
        let end_abs = horizon + end as u64;
        if state.discarding {
            state.discarding = false;
            new_horizon = end_abs;
            continue;
        }
        let text = &window[start..text_end];
        let kind = (text.len() <= max_line_bytes).then(|| matcher.classify(text));
        let line = kind.as_ref().map(|_| Released {
            start: horizon + start as u64,
            end: end_abs,
            text: Bytes::copy_from_slice(text),
            code: None,
        });
        match state.hold {
            Hold::Streaming => {
                if let Some(mut line) = line {
                    if let Some(LineKind::Commit(code)) = kind {
                        line.code = code;
                        state.hold = Hold::Holding;
                    }
                    released.push(line);
                }
                new_horizon = end_abs;
            }
            Hold::Holding => {
                held.extend(line);
                held_end = Some(end_abs);
                match kind {
                    Some(LineKind::Commit(code)) => {
                        released.extend(held.drain(..).map(|line| Released {
                            code: code.clone(),
                            ..line
                        }));
                        new_horizon = end_abs;
                        held_end = None;
                    }
                    Some(LineKind::Release) => {
                        released.append(&mut held);
                        new_horizon = end_abs;
                        held_end = None;
                        state.hold = Hold::Streaming;
                    }
                    _ => {}
                }
            }
        }
    }

    let full = window.len() >= MAX_HELD_BYTES;
    if let Some(held_end) = held_end
        && released.is_empty()
        && (hold_expired || full)
    {
        released.append(&mut held);
        new_horizon = held_end;
        state.hold = Hold::Streaming;
    }
    if pos == 0 && full {
        // Not one delimiter in a full window: a line longer than the window.
        new_horizon = horizon + window.len() as u64;
        state.discarding = true;
    }

    ScanOutcome {
        released,
        horizon: new_horizon,
        state,
        complete_end: horizon + pos as u64,
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A watcher's commit-boundary reading between scans.
pub(super) struct CommitReader {
    pub(super) boundary: CommitBoundary,
    pub(super) state: ScanState,
    /// Released lines not yet handed out.
    pub(super) queue: VecDeque<Released>,
    /// The size the last scan saw.
    pub(super) last_size: Option<u64>,
    pub(super) last_scan: Instant,
    /// When the horizon last moved, or the reading began.
    pub(super) horizon_moved: Instant,
    /// The last scan filled its window, so more is already on disk.
    pub(super) window_full: bool,
    pub(super) complete_end: u64,
}

impl CommitReader {
    /// Begins at `horizon`, holding: a file is read from a transaction's start, or
    /// from a checkpoint, which never passes the horizon.
    pub(super) fn new(boundary: CommitBoundary, horizon: u64) -> Self {
        let now = Instant::now();
        Self {
            boundary,
            state: ScanState {
                hold: Hold::Holding,
                discarding: false,
            },
            queue: VecDeque::new(),
            last_size: None,
            last_scan: now,
            horizon_moved: now,
            window_full: false,
            complete_end: horizon,
        }
    }

    /// Whether a scan is due at `size`: the size changed, the last window was full,
    /// or lines are held and a rescan interval has passed.
    pub(super) fn scan_due(&self, size: u64, horizon: u64) -> bool {
        self.last_size != Some(size)
            || self.window_full
            || (self.state.hold == Hold::Holding
                && size > horizon
                && self.last_scan.elapsed() >= RESCAN_INTERVAL)
    }
}

#[cfg(test)]
mod tests {
    use quickcheck::{Arbitrary, Gen, QuickCheck, TestResult};

    use super::*;

    /// `C <code>` commits with a code, `C` commits without one, `R` releases.
    struct Prefix;

    impl CommitMatcher for Prefix {
        fn classify(&self, line: &[u8]) -> LineKind {
            match line {
                b"C" => LineKind::Commit(None),
                b"R" => LineKind::Release,
                [b'C', b' ', code @ ..] => LineKind::Commit(Some(Bytes::copy_from_slice(code))),
                _ => LineKind::Other,
            }
        }
    }

    const HOLDING: ScanState = ScanState {
        hold: Hold::Holding,
        discarding: false,
    };
    const STREAMING: ScanState = ScanState {
        hold: Hold::Streaming,
        discarding: false,
    };

    fn run(window: &[u8], horizon: u64, state: ScanState, expired: bool) -> ScanOutcome {
        scan(window, horizon, state, expired, b"\n", 64, &Prefix)
    }

    type Shipped = Vec<(String, Option<String>)>;

    /// The released lines as (text, code).
    fn texts(outcome: &ScanOutcome) -> Shipped {
        outcome
            .released
            .iter()
            .map(|line| {
                (
                    String::from_utf8(line.text.to_vec()).unwrap(),
                    line.code
                        .as_ref()
                        .map(|code| String::from_utf8(code.to_vec()).unwrap()),
                )
            })
            .collect()
    }

    fn line(text: &str, code: Option<&str>) -> (String, Option<String>) {
        (text.to_string(), code.map(str::to_string))
    }

    #[test]
    fn file_names_match_ignoring_case() {
        let boundary = CommitBoundary {
            file_names: vec!["Agent.LOG".to_string()],
            matcher: Arc::new(Prefix),
            max_hold: Duration::from_secs(900),
        };
        assert!(boundary.names("agent.log"));
        assert!(boundary.names("AGENT.LOG"));
        assert!(!boundary.names("agent.0.log"));
    }

    #[test]
    fn holding_waits_for_a_boundary() {
        let out = run(b"a\nb\npart", 10, HOLDING, false);
        assert!(out.released.is_empty());
        assert_eq!(out.horizon, 10);
        assert_eq!(out.state, HOLDING);
        // "a\nb\n" is 4 bytes of complete lines past 10.
        assert_eq!(out.complete_end, 14);
    }

    #[test]
    fn a_commit_releases_its_transaction_stamped() {
        let out = run(b"a\nb\nC 7\nnext\n", 0, HOLDING, false);
        assert_eq!(
            texts(&out),
            [
                line("a", Some("7")),
                line("b", Some("7")),
                line("C 7", Some("7"))
            ]
        );
        // "a\nb\nC 7\n" is 8 bytes; "next" stays held.
        assert_eq!(out.horizon, 8);
        assert_eq!(out.state, HOLDING);
        assert_eq!((out.released[2].start, out.released[2].end), (4, 8));
    }

    #[test]
    fn each_transaction_keeps_its_own_code() {
        let out = run(b"a\nC 1\nb\nC 2\n", 0, HOLDING, false);
        assert_eq!(
            texts(&out),
            [
                line("a", Some("1")),
                line("C 1", Some("1")),
                line("b", Some("2")),
                line("C 2", Some("2")),
            ]
        );
    }

    #[test]
    fn a_commit_without_a_code_stamps_nothing() {
        let out = run(b"a\nC\n", 0, HOLDING, false);
        assert_eq!(texts(&out), [line("a", None), line("C", None)]);
    }

    #[test]
    fn a_release_streams_the_rest_until_the_next_commit() {
        let out = run(b"a\nR\nb\nC 0\nc\n", 0, HOLDING, false);
        assert_eq!(
            texts(&out),
            [
                line("a", None),
                line("R", None),
                line("b", None),
                line("C 0", Some("0")),
            ]
        );
        assert_eq!(out.state, HOLDING);
        // Through "C 0\n": 2 + 2 + 2 + 4 = 10.
        assert_eq!(out.horizon, 10);
    }

    #[test]
    fn streaming_releases_each_complete_line() {
        let out = run(b"a\nb\npar", 5, STREAMING, false);
        assert_eq!(texts(&out), [line("a", None), line("b", None)]);
        assert_eq!(out.horizon, 9);
        assert_eq!(out.state, STREAMING);
    }

    #[test]
    fn an_expired_hold_releases_unstamped_and_streams() {
        let out = run(b"a\nb\npart", 0, HOLDING, true);
        assert_eq!(texts(&out), [line("a", None), line("b", None)]);
        assert_eq!(out.horizon, 4);
        assert_eq!(out.state, STREAMING);
    }

    #[test]
    fn a_boundary_in_the_scan_wins_over_an_expired_hold() {
        // The commit moved the horizon, so what follows it is a new transaction.
        let out = run(b"a\nC 1\nb\n", 0, HOLDING, true);
        assert_eq!(texts(&out), [line("a", Some("1")), line("C 1", Some("1"))]);
        assert_eq!(out.state, HOLDING);
    }

    #[test]
    fn an_expired_hold_with_nothing_held_stays_holding() {
        let out = run(b"part", 0, HOLDING, true);
        assert!(out.released.is_empty());
        assert_eq!(out.state, HOLDING);
    }

    #[test]
    fn a_full_window_without_a_boundary_is_released() {
        let mut window = Vec::new();
        while window.len() < MAX_HELD_BYTES {
            window.extend_from_slice(b"0123456789\n");
        }
        window.truncate(MAX_HELD_BYTES);
        let out = run(&window, 0, HOLDING, false);
        // Every complete 11-byte line: 262,144 / 11 = 23,831 lines, 262,141 bytes.
        assert_eq!(out.released.len(), 23_831);
        assert_eq!(out.horizon, 262_141);
        assert_eq!(out.state, STREAMING);
    }

    #[test]
    fn an_over_long_line_is_passed_not_released() {
        let long = "x".repeat(65);
        let window = format!("a\n{long}\nC 3\n");
        let out = run(window.as_bytes(), 0, HOLDING, false);
        assert_eq!(texts(&out), [line("a", Some("3")), line("C 3", Some("3"))]);
        assert_eq!(out.horizon, window.len() as u64);
    }

    #[test]
    fn a_line_longer_than_the_window_is_skipped_to_its_end() {
        let window = vec![b'x'; MAX_HELD_BYTES];
        let out = run(&window, 100, HOLDING, false);
        assert!(out.released.is_empty());
        assert_eq!(out.horizon, 100 + MAX_HELD_BYTES as u64);
        assert!(out.state.discarding);

        // The next window starts mid-line: its first line is the rest, skipped.
        let next = run(b"tail\na\nC 1\n", out.horizon, out.state, false);
        assert_eq!(texts(&next), [line("a", Some("1")), line("C 1", Some("1"))]);
        assert!(!next.state.discarding);
    }

    #[test]
    fn a_two_byte_delimiter_frames_lines() {
        let out = scan(b"a\r\nC 1\r\n", 0, HOLDING, false, b"\r\n", 64, &Prefix);
        assert_eq!(texts(&out), [line("a", Some("1")), line("C 1", Some("1"))]);
        assert_eq!(out.horizon, 8);
    }

    /// A restart resumes holding at a checkpoint at or before the horizon: what
    /// follows it is released the same way.
    #[test]
    fn a_restart_at_a_commit_continues_the_same_stream() {
        let file = b"a\nC 1\nb\nR\nc\nC 2\nd\n";
        let whole = run(file, 0, HOLDING, false);
        // Checkpoint at the end of "C 1\n" (6 bytes).
        let after = run(&file[6..], 6, HOLDING, false);
        assert_eq!(texts(&whole)[2..], texts(&after)[..]);
    }

    /// One step of a writer that keeps or rolls back each transaction, or of the
    /// reader scanning its file.
    #[derive(Clone, Debug)]
    enum Step {
        Line(u8),
        Keep(u8),
        Rollback,
        Release,
        Scan,
    }

    impl Arbitrary for Step {
        fn arbitrary(g: &mut Gen) -> Self {
            match u8::arbitrary(g) % 10 {
                0..=3 => Step::Line(u8::arbitrary(g)),
                4 => Step::Keep(u8::arbitrary(g)),
                5 => Step::Rollback,
                6 => Step::Release,
                _ => Step::Scan,
            }
        }
    }

    /// The writer model: its file, where the current transaction began, and every
    /// line the reader must release, in order, with its stamp.
    #[derive(Default)]
    struct Writer {
        file: Vec<u8>,
        launch_start: usize,
        released_in_launch: bool,
        launch_lines: Vec<String>,
        kept: Shipped,
    }

    impl Writer {
        fn append(&mut self, text: &str) {
            self.file.extend_from_slice(text.as_bytes());
            self.file.push(b'\n');
        }

        fn line(&mut self, text: String) {
            self.append(&text);
            if self.released_in_launch {
                self.kept.push((text, None));
            } else {
                self.launch_lines.push(text);
            }
        }

        fn release(&mut self) {
            self.append("R");
            self.kept
                .extend(self.launch_lines.drain(..).map(|text| (text, None)));
            self.kept.push(("R".to_string(), None));
            self.released_in_launch = true;
        }

        /// Ends the transaction with a commit line; a rollback first cuts the file
        /// back to the transaction's first byte, as the writer does.
        fn end(&mut self, code: &str, rollback: bool) {
            if rollback {
                self.file.truncate(self.launch_start);
                self.launch_lines.clear();
            }
            let commit = format!("C {code}");
            self.append(&commit);
            let stamp = Some(code.to_string());
            self.kept.extend(
                self.launch_lines
                    .drain(..)
                    .map(|text| (text, stamp.clone())),
            );
            self.kept.push((commit, stamp));
            self.launch_start = self.file.len();
            self.released_in_launch = false;
        }
    }

    struct Reader {
        horizon: u64,
        state: ScanState,
        shipped: Shipped,
    }

    impl Reader {
        fn scan(&mut self, file: &[u8]) {
            let start = self.horizon as usize;
            assert!(
                start <= file.len(),
                "a rollback never cuts below the horizon"
            );
            let end = file.len().min(start + MAX_HELD_BYTES);
            let out = run(&file[start..end], self.horizon, self.state, false);
            self.shipped.extend(texts(&out));
            self.horizon = out.horizon;
            self.state = out.state;
        }
    }

    fn writer_and_reader_agree(steps: Vec<Step>) -> TestResult {
        let mut writer = Writer::default();
        let mut reader = Reader {
            horizon: 0,
            state: HOLDING,
            shipped: Vec::new(),
        };
        for step in steps {
            match step {
                Step::Line(n) => writer.line(format!("L{n}")),
                Step::Keep(code) => writer.end(&code.to_string(), false),
                // The writer never rolls back a released transaction.
                Step::Rollback if !writer.released_in_launch => writer.end("-1", true),
                Step::Release if !writer.released_in_launch => writer.release(),
                Step::Rollback | Step::Release => {}
                Step::Scan => reader.scan(&writer.file),
            }
        }
        reader.scan(&writer.file);
        // Lines of a transaction still open stay held unless it was released.
        assert_eq!(reader.shipped, writer.kept);
        TestResult::passed()
    }

    #[test]
    fn releases_exactly_what_the_writer_keeps() {
        QuickCheck::new()
            .tests(2_000)
            .quickcheck(writer_and_reader_agree as fn(Vec<Step>) -> TestResult);
    }
}
