//! The on-disk trace sink never records signature-verification spans below
//! `warn`, whatever the filter says, and its total size stays small.

use tracing_subscriber::filter::{FilterExt as _, filter_fn};
use tracing_subscriber::{Layer, prelude::*};

use ryeos_tracing::subscriber::{SharedFileWriter, TRUST_TARGET, keeps_in_file_sink};

#[test]
fn trust_spans_stay_out_of_the_file_even_when_the_filter_asks_for_them() {
    ryeos_tracing::test::prime_callsites();
    let tmp = tempfile::tempdir().unwrap();
    let trace_path = tmp.path().join("trace-events.ndjson");
    let writer = SharedFileWriter::open(&trace_path, 32 * 1024 * 1024).unwrap();

    // A filter that asks for everything, as `RUST_LOG=trace` would.
    let everything = tracing_subscriber::EnvFilter::new("trace");
    let file_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(writer)
        .with_ansi(false)
        .with_span_events(
            tracing_subscriber::fmt::format::FmtSpan::NEW
                | tracing_subscriber::fmt::format::FmtSpan::CLOSE,
        )
        .with_filter(everything.and(filter_fn(keeps_in_file_sink)));
    let guard = tracing_subscriber::registry()
        .with(file_layer)
        .set_default();

    tracing::debug_span!(target: TRUST_TARGET, "engine:trust_verify").in_scope(|| {
        tracing::debug!(target: TRUST_TARGET, "checked a signature");
    });
    tracing::warn!(target: TRUST_TARGET, "signature refused");
    tracing::info_span!("other_span").in_scope(|| {
        tracing::info!("kept");
    });
    drop(guard);

    let contents = std::fs::read_to_string(&trace_path).unwrap();
    assert!(!contents.contains("engine:trust_verify"), "{contents}");
    assert!(!contents.contains("checked a signature"), "{contents}");
    assert!(contents.contains("signature refused"), "{contents}");
    assert!(contents.contains("other_span"), "{contents}");
}

#[test]
fn the_sink_with_its_one_rotated_copy_stays_under_twice_the_supplied_size() {
    use std::io::Write as _;

    const SIZE: u64 = 4096;
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("trace-events.ndjson");
    let writer = SharedFileWriter::open(&path, SIZE).unwrap();
    let line = [b'x'; 63]
        .iter()
        .copied()
        .chain([b'\n'])
        .collect::<Vec<u8>>();
    for _ in 0..1000 {
        (&writer).write_all(&line).unwrap();
    }
    let held = std::fs::metadata(&path).unwrap().len()
        + std::fs::metadata(tmp.path().join("trace-events.ndjson.1"))
            .unwrap()
            .len();
    assert!(
        held <= 2 * SIZE + line.len() as u64,
        "{held} bytes held for a supplied size of {SIZE}"
    );
}

#[test]
fn a_waiting_sink_creates_no_file_and_opens_with_its_early_lines_in_order() {
    use ryeos_tracing::subscriber::TraceSinkOpener;
    use std::io::Write as _;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("state").join("trace-events.ndjson");
    let writer = SharedFileWriter::waiting(&path);
    (&writer).write_all(b"first\n").unwrap();
    (&writer).write_all(b"second\n").unwrap();
    assert!(
        !path.exists() && !path.parent().unwrap().exists(),
        "nothing is created before the size is known"
    );
    TraceSinkOpener::for_writer(&writer).open(1 << 20).unwrap();
    (&writer).write_all(b"third\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "first\nsecond\nthird\n"
    );
}

#[test]
fn a_waiting_sink_holds_a_bounded_tail_and_says_how_many_lines_it_dropped() {
    use ryeos_tracing::subscriber::{TraceSinkOpener, WAITING_MAX_LINES};
    use std::io::Write as _;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("trace-events.ndjson");
    let writer = SharedFileWriter::waiting(&path);
    let total = WAITING_MAX_LINES + 10;
    for index in 0..total {
        (&writer)
            .write_all(format!("line {index}\n").as_bytes())
            .unwrap();
    }
    TraceSinkOpener::for_writer(&writer).open(1 << 20).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines = text.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .contains("10 trace lines were dropped"),
        "{text}"
    );
    assert_eq!(lines.next(), Some("line 10"));
    assert_eq!(text.lines().count(), WAITING_MAX_LINES + 1);
    assert_eq!(
        text.lines().last(),
        Some(format!("line {}", total - 1).as_str())
    );
}
