use std::time::{Duration, Instant};

use sayswhat_core::media::Media;
use sayswhat_core::redact::Redactor;

fn took(media: &Media, text: &str) -> Duration {
    let clock = Instant::now();
    let hidden = Redactor::new().body(media, text.as_bytes()).unwrap();
    let took = clock.elapsed();
    assert!(!hidden.contains("hunter29"));
    took
}

/// Four times the size has to take about four times as long, on any machine. It used to take
/// sixteen times as long: 2 MB on one line took half a minute, and 4 MB over a minute.
#[test]
fn a_large_body_on_one_line_takes_time_in_proportion() {
    let cases: [(Media, Box<dyn Fn(usize) -> String>); 2] = [
        (
            Media::Text("text"),
            Box::new(|times| format!("{}password=hunter29", "a:1;".repeat(times * 100_000))),
        ),
        (
            Media::Text("script"),
            Box::new(|times| format!("{}password:\"hunter29\"", "a:1,".repeat(times * 100_000))),
        ),
    ];
    for (media, make) in cases {
        let (small, large) = (make(1), make(4));
        let one = took(&media, &small).max(Duration::from_millis(50));
        let four = took(&media, &large);
        assert!(
            four < one * 9 && four < Duration::from_secs(120),
            "{media:?}: {} bytes took {one:?}, {} bytes took {four:?}",
            small.len(),
            large.len()
        );
    }
}
