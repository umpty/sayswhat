use sayswhat_core::media::Media;
use sayswhat_core::redact::Redactor;

/// The limits are generous for a build without optimisation. Twice the size used to take four
/// times as long: 3 MB on one line took over a minute and a half.
#[test]
fn a_large_body_on_one_line_takes_a_moment() {
    let script = "var a={b:1,c:'d',e:f(g)};".repeat(120_000);
    let sentence = "text: with names=and values, ".repeat(100_000);
    for (size, limit) in [(3_000_000, 40)] {
        let json = format!(r#"{{"a":"{}"}}"#, sentence.repeat(size / sentence.len()));
        let long = ["x=1;".repeat(size / 4), "password=hunter29".to_owned()].concat();
        for (media, text) in [
            (Media::Text("script"), script.repeat(size / script.len())),
            (Media::Json, json),
            (Media::Text("text"), long),
        ] {
            let clock = std::time::Instant::now();
            let hidden = Redactor::new().body(&media, text.as_bytes()).unwrap();
            let took = clock.elapsed();
            assert!(
                took.as_secs() < limit,
                "{media:?} {} bytes took {took:?}",
                text.len()
            );
            assert!(!hidden.contains("hunter29"));
        }
    }
}
