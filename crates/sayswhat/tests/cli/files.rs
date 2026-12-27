use crate::support::{Home, read, server};

#[test]
fn writes_an_archive_again_without_its_secrets() {
    let (home, server) = (Home::new(), server());
    let (open, hidden) = (home.path("open-secrets.har"), home.path("hidden.har"));
    let url = format!("http://{server}/x?token=abc123");
    home.run(
        &["--with-secrets", "--har", open.to_str().unwrap()],
        &url,
        0,
    );
    let done = home.go(&[
        "read",
        open.to_str().unwrap(),
        "--har",
        hidden.to_str().unwrap(),
    ]);
    assert_eq!(done.code, Some(0), "{done:?}");
    assert!(
        done.out.starts_with("200 POST ") && done.err.contains("1 request"),
        "{done:?}"
    );
    assert!(read(&open).contains("hunter29"));
    assert!(!read(&hidden).contains("hunter29") && !read(&hidden).contains("abc123"));
    let none = home.go(&["read", open.to_str().unwrap(), "--filter", "status:404"]);
    assert_eq!((none.code, none.out.as_str()), (Some(0), ""));
}

#[test]
fn says_what_it_could_not_read() {
    let home = Home::new();
    let path = home.path("x.har");
    let name = path.to_str().unwrap();
    assert_eq!(home.go(&["read", name]).code, Some(1));
    std::fs::write(&path, "{").unwrap();
    assert!(
        home.go(&["read", name])
            .err
            .contains("is not an HTTP archive")
    );
    std::fs::write(&path, r#"{"log":{"entries":[{"request":{"method":"GET","url":"nonsense"}},{"request":{"method":"GET","url":"http://a.test/"}}]}}"#).unwrap();
    let done = home.go(&["read", name]);
    assert_eq!(done.code, Some(1));
    assert!(
        done.out.contains("http://a.test/") && done.err.contains("1 of 2 requests"),
        "{done:?}"
    );
}

#[test]
fn answers_help_and_refuses_what_it_does_not_know() {
    let home = Home::new();
    let help = home.go(&["--help"]);
    assert!(
        help.code == Some(0)
            && help
                .out
                .contains("exit codes: 0 done, 1 failed, 2 wrong usage")
    );
    assert_eq!(
        home.go(&["--version"]).out,
        format!("sayswhat {}\n", env!("CARGO_PKG_VERSION"))
    );
    for command in ["run", "browser", "proxy", "read", "ca"] {
        assert_eq!(home.go(&[command, "--help"]).code, Some(0));
    }
    for wrong in [
        &[][..],
        &["nope"],
        &["proxy", "--prot"],
        &["run"],
        &["proxy", "--device", "10.0.0.1"],
        &["proxy", "--keep", "lots"],
    ] {
        let done = home.go(wrong);
        assert_eq!((done.code, done.out.as_str()), (Some(2), ""), "{wrong:?}");
        assert!(
            done.err.contains("Usage: ") || done.err.contains("--help"),
            "{done:?}"
        );
    }
    assert!(home.go(&["completions", "bash"]).out.contains("sayswhat"));
    let page = home.go(&["browser", "--program", "x", "file:///etc/passwd"]);
    assert_eq!(page.code, Some(2));
}
