use crate::support::{Home, read};

#[test]
fn makes_shows_and_removes_the_certificate() {
    let home = Home::new();
    let none = home.go(&["ca", "show"]);
    assert_eq!(none.code, Some(1));
    assert!(none.err.contains("sayswhat ca make"), "{none:?}");

    let made = home.go(&[
        "ca",
        "make",
        "--only",
        "example.test",
        "--only",
        "127.0.0.1",
    ]);
    assert_eq!(made.code, Some(0), "{made:?}");
    assert!(
        made.out.contains("valid for    example.test, 127.0.0.1\n"),
        "{made:?}"
    );
    assert_eq!(home.go(&["ca", "show"]).out, made.out);
    let again = home.go(&["ca", "make"]);
    assert_eq!(again.code, Some(1));
    assert!(again.err.contains("sayswhat ca remove"), "{again:?}");

    let file = home.path("ca.pem");
    assert_eq!(
        home.go(&["ca", "export", file.to_str().unwrap()]).code,
        Some(0)
    );
    let text = home.go(&["ca", "export", "-"]).out;
    assert_eq!(read(&file), text);
    assert!(text.starts_with("-----BEGIN CERTIFICATE-----") && !text.contains("PRIVATE"));

    // Somebody who said no to the system, or was interrupted, leaves this one.
    let copy = home
        .path(if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "XDG_DATA_HOME"
        })
        .join(if cfg!(windows) {
            "sayswhat/data"
        } else {
            "sayswhat"
        })
        .join("sayswhat.crt");
    std::fs::write(&copy, "a certificate").unwrap();
    let removed = home.go(&["ca", "remove"]);
    assert!(!copy.exists());
    assert_eq!(removed.code, Some(0));
    assert!(removed.err.contains("are gone"), "{removed:?}");
    let said = home.go(&["ca", "remove"]).err;
    let nothing = if cfg!(any(target_os = "macos", windows)) {
        "there was no key"
    } else {
        "there was no certificate"
    };
    assert!(said.contains(nothing), "{said}");
    assert_eq!(home.go(&["ca", "export", "-"]).code, Some(1));
    assert_eq!(home.go(&["ca", "make", "--only", "*.test"]).code, Some(1));
}

#[cfg(unix)]
#[test]
fn a_key_that_others_can_read_stops_everything() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::new();
    let made = home.go(&["ca", "make"]);
    let path = made
        .out
        .lines()
        .last()
        .unwrap()
        .trim_start_matches("key")
        .trim()
        .to_owned();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    for command in [
        &["ca", "show"][..],
        &["ca", "export", "-"],
        &["proxy", "--port", "0"],
    ] {
        let done = home.go(command);
        assert_eq!((done.code, done.out.as_str()), (Some(1), ""));
        assert!(done.err.contains("others can read the key"), "{done:?}");
    }
    assert_eq!(home.go(&["ca", "remove"]).code, Some(0));
}
