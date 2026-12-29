use std::time::{Duration, Instant};

use sayswhat_core::media::Media;
use sayswhat_core::redact::Redactor;

type Make = fn(usize) -> String;

fn took(media: &Media, text: &str) -> Duration {
    let clock = Instant::now();
    let hidden = Redactor::new()
        .body(media, text.as_bytes())
        .expect("a text");
    let took = clock.elapsed();
    assert!(!hidden.contains("hunter29"));
    took
}

/// Four times the size has to take about four times as long, on any machine. It used to take
/// sixteen times as long: 2 MB on one line took half a minute, and 4 MB over a minute.
#[test]
fn a_large_body_on_one_line_takes_time_in_proportion() {
    let cases: [(Media, Make); 2] = [
        (Media::Text("text"), |times| {
            format!("{}password=hunter29", "a:1;".repeat(times * 100_000))
        }),
        (Media::Text("script"), |times| {
            format!("{}password:\"hunter29\"", "a:1,".repeat(times * 100_000))
        }),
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

/// A value that is hidden everywhere used to cost a search through everything before it, at each
/// place where it stands.
#[test]
fn a_value_in_every_row_takes_time_in_proportion() {
    let rows = |times: usize| {
        format!(
            "[{}]",
            r#"{"n":1,"s":"SECses1234"},"#.repeat(times * 6_000) + "{}"
        )
    };
    let run = |times: usize| {
        let mut redactor = Redactor::new();
        redactor.header("Cookie", "sid=SECses1234");
        redactor.settle();
        let text = rows(times);
        let clock = Instant::now();
        let hidden = redactor
            .body(&Media::Json, text.as_bytes())
            .expect("a text");
        assert!(!hidden.contains("SECses1234"));
        clock.elapsed()
    };
    let one = run(1).max(Duration::from_millis(50));
    let four = run(4);
    assert!(four < one * 9, "{one:?} against {four:?}");
}
