use std::io::{BufRead, BufReader};
use std::process::Stdio;

use crate::support::{Home, ask, read, server};

#[test]
fn shows_what_a_program_sends_and_keeps_its_code() {
    let (home, server) = (Home::new(), server());
    let url = format!("http://{server}/x?token=abc123&page=2");
    let done = home.run(&[], &url, 7);
    assert_eq!(done.code, Some(7), "{done:?}");
    assert!(
        done.out.contains("got HTTP/1.1 200 OK") && done.out.contains("hello"),
        "{done:?}"
    );
    assert!(
        done.err.contains(&format!(
            "200 POST http://{server}/x?token=[hidden 1]&page=2  5 B"
        )),
        "{done:?}"
    );
    assert_eq!(home.run(&["--quiet"], &url, 0).err, "");
}

#[test]
fn writes_files_without_secrets() {
    let (home, server) = (Home::new(), server());
    let (har, json) = (home.path("a.har"), home.path("a.json"));
    let url = format!("http://{server}/x?token=abc123");
    let done = home.run(
        &[
            "--har",
            har.to_str().unwrap(),
            "--json",
            json.to_str().unwrap(),
        ],
        &url,
        0,
    );
    assert_eq!(done.code, Some(0), "{done:?}");
    assert!(
        done.err.contains("a.har: 1 request, ") && done.err.contains("secrets hidden"),
        "{done:?}"
    );
    for path in [&har, &json] {
        let text = read(path);
        for secret in ["abc123", "abcdefgh1", "hunter29", "cookie-value"] {
            assert!(!text.contains(secret), "a secret is in {}", path.display());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    let line: serde_json::Value = serde_json::from_str(&read(&json)).unwrap();
    assert_eq!(
        (&line["status"], &line["method"], &line["answer_bytes"]),
        (&200.into(), &"POST".into(), &5.into())
    );
}

#[test]
fn a_file_with_secrets_has_to_be_called_so() {
    let (home, server) = (Home::new(), server());
    let url = format!("http://{server}/x?token=abc123");
    let wrong = home.path("a.har");
    let done = home.run(
        &["--with-secrets", "--har", wrong.to_str().unwrap()],
        &url,
        0,
    );
    assert_eq!((done.code, done.out.as_str()), (Some(2), ""));
    assert!(done.err.contains("Call it a-with-secrets.har"), "{done:?}");
    let done = home.run(
        &["--with-secrets", "--json", wrong.to_str().unwrap()],
        &url,
        0,
    );
    assert!(done.code == Some(2) && !wrong.exists(), "{done:?}");
    let right = home.path("a-with-secrets.har");
    let done = home.run(
        &["--with-secrets", "--har", right.to_str().unwrap()],
        &url,
        0,
    );
    assert_eq!(done.code, Some(0));
    assert!(
        done.err.contains("with every password, token and cookie"),
        "{done:?}"
    );
    assert!(read(&right).contains("hunter29"));
}

#[test]
fn fails_when_an_expectation_is_not_met() {
    let (home, server) = (Home::new(), server());
    let url = format!("http://{server}/orders");
    for (options, code, part) in [
        (
            &["--expect", "method:post path:/orders status:200 body:hello"][..],
            0,
            "",
        ),
        (
            &["--expect", "status:201"],
            1,
            "no request fits \"status:201\"",
        ),
        (
            &["--refuse", "path:/orders"],
            1,
            "a request fits \"path:/orders\": 200 POST",
        ),
        (&["--expect", "is:nice"], 2, "nice is not one of"),
        (
            &["--refuse", "statuz:5xx"],
            2,
            "statuz: is not a kind of word",
        ),
    ] {
        let done = home.run(options, &url, 0);
        assert_eq!(done.code, Some(code), "{done:?}");
        assert!(done.err.contains(part), "{done:?}");
    }
    assert_eq!(home.run(&["--expect", "nothing"], &url, 9).code, Some(9));
}

#[cfg(unix)]
#[test]
fn a_device_or_a_link_stays_what_it_is() {
    use std::os::unix::fs::PermissionsExt;
    let (home, server) = (Home::new(), server());
    let url = format!("http://{server}/x");
    let (pipe, file, link) = (home.path("pipe"), home.path("file"), home.path("link"));
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let reader = std::thread::spawn({
        let pipe = pipe.clone();
        move || read(&pipe)
    });
    let done = home.run(&["--har", pipe.to_str().unwrap()], &url, 0);
    assert_eq!(done.code, Some(0), "{done:?}");
    assert!(!pipe.is_file() && reader.join().unwrap().contains("\"entries\""));

    std::fs::write(&file, "old").unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for option in ["--json", "--har"] {
        let done = home.run(&[option, link.to_str().unwrap()], &url, 0);
        assert_eq!(done.code, Some(0), "{done:?}");
        assert!(link.is_symlink() && read(&file).contains("/x"), "{option}");
        let rights = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(rights & 0o077, 0, "{option}");
    }
}

#[test]
fn says_when_nothing_was_seen() {
    let home = Home::new();
    let done = home.run(&[], "", 0);
    assert_eq!(done.code, Some(0));
    assert!(
        done.err.contains("no request came through the proxy"),
        "{done:?}"
    );
    let done = home.go(&["run", "--", "/does/not/exist"]);
    assert_eq!(done.code, Some(1));
    assert!(done.err.contains("/does/not/exist"), "{done:?}");
}

#[test]
fn follows_rules_and_refuses_those_that_need_a_person() {
    let (home, server) = (Home::new(), server());
    let rules = home.path("rules.json");
    let url = format!("http://{server}/x");
    std::fs::write(
        &rules,
        r#"{"version":1,"rules":[{"name":"mock","url":"*/x","do":{"answer":{"text":"made"}}}]}"#,
    )
    .unwrap();
    let done = home.run(&["--rules", rules.to_str().unwrap()], &url, 0);
    assert!(
        done.out.contains("made") && done.err.contains("changed: mock"),
        "{done:?}"
    );
    std::fs::write(
        &rules,
        r#"{"version":1,"rules":[{"name":"stop","url":"*","do":{"hold":{"side":"request"}}}]}"#,
    )
    .unwrap();
    let done = home.run(&["--rules", rules.to_str().unwrap()], &url, 0);
    assert_eq!(done.code, Some(1));
    assert!(
        done.err.contains("only the window can let them go"),
        "{done:?}"
    );
}

#[cfg(unix)]
#[test]
fn a_signal_reaches_the_program() {
    use std::io::Read;
    let home = Home::new();
    let mut command = home.command();
    command.args([
        "run",
        "--quiet",
        "--",
        "sh",
        "-c",
        "trap 'echo heard; exit 5' TERM; echo ready; while :; do sleep 0.05; done",
    ]);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");
    let id = rustix::process::Pid::from_child(&child);
    rustix::process::kill_process(id, rustix::process::Signal::TERM).unwrap();
    line.clear();
    out.read_to_string(&mut line).unwrap();
    assert_eq!(
        (line.as_str(), child.wait().unwrap().code()),
        ("heard\n", Some(5))
    );
    let done = home.go(&["run", "--quiet", "--", "sh", "-c", "kill -KILL $$"]);
    assert_eq!(done.code, Some(137));
}

#[test]
fn listens_as_a_proxy() {
    let (home, server) = (Home::new(), server());
    let har = home.path("p.har");
    let mut command = home.command();
    command.args(["proxy", "--port", "0", "--har", har.to_str().unwrap()]);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A line that never comes ends the test by its failure, and not by the limit of the worker.
    #[cfg(unix)]
    {
        let id = rustix::process::Pid::from_child(&child);
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(40));
            _ = rustix::process::kill_process(id, rustix::process::Signal::KILL);
        });
    }
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    err.read_line(&mut line).unwrap();
    let address = line
        .trim()
        .strip_prefix("sayswhat: listening on ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(ask(address, &format!("http://{server}/x")).ends_with("hello"));
    let mut out = BufReader::new(child.stdout.take().unwrap());
    line.clear();
    out.read_line(&mut line).unwrap();
    assert!(
        line.starts_with(&format!("200 POST http://{server}/x  5 B")),
        "{line}"
    );
    #[cfg(unix)]
    {
        let id = rustix::process::Pid::from_child(&child);
        rustix::process::kill_process(id, rustix::process::Signal::TERM).unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(143));
        assert!(read(&har).contains("\"entries\""));
    }
    #[cfg(not(unix))]
    {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

#[test]
fn a_port_that_is_taken_is_named() {
    let home = Home::new();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let done = home.go(&["proxy", "--port", &port]);
    assert_eq!(done.code, Some(1));
    assert!(
        done.err
            .contains(&format!("could not listen on 127.0.0.1:{port}")),
        "{done:?}"
    );
}

#[cfg(unix)]
#[test]
fn starts_a_browser_with_a_profile_of_its_own() {
    use std::os::unix::fs::PermissionsExt;
    let (home, server) = (Home::new(), server());
    let browser = home.path("browser");
    // Asks as a browser would, and names what it was given.
    let script = "#!/bin/sh\nfor word; do echo \"$word\"; case $word in --user-data-dir=*) test -d \"${word#*=}\" && touch \"${word#*=}/used\";; --proxy-server=*) proxy=${word#*=};; esac; done\ncurl --silent --noproxy '' --proxy \"$proxy\" \"$word\"\nexit 3\n";
    std::fs::write(&browser, script).unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
    let url = format!("http://{server}/page");
    let done = home.go(&[
        "browser",
        "--program",
        browser.to_str().unwrap(),
        &url,
        "--",
        "--headless",
    ]);
    assert_eq!(done.code, Some(3), "{done:?}");
    for part in [
        "--proxy-bypass-list=<-loopback>",
        "--ignore-certificate-errors-spki-list=",
        "--headless",
        "hello",
    ] {
        assert!(done.out.contains(part), "{part} in {done:?}");
    }
    assert!(done.err.contains(&format!("200 GET {url}")), "{done:?}");
    let profile = done
        .out
        .lines()
        .find_map(|line| line.strip_prefix("--user-data-dir="))
        .unwrap();
    assert!(!std::path::Path::new(profile).exists());
    assert_eq!(
        home.go(&["browser", "--program", "/does/not/exist"]).code,
        Some(1)
    );
}

#[test]
fn a_filter_on_bodies_applies_to_lines_and_files() {
    let (home, server) = (Home::new(), server());
    let har = home.path("a.har");
    let url = format!("http://{server}/x");
    let options = |words: &'static str| ["--filter", words, "--har", har.to_str().unwrap()];
    let done = home.run(&options("body:hello"), &url, 0);
    assert!(
        done.err.contains("200 POST") && done.err.contains("a.har: 1 request"),
        "{done:?}"
    );
    let done = home.run(&options("body:nothing"), &url, 0);
    assert!(
        !done.err.contains("200 POST") && done.err.contains("a.har: 0 requests"),
        "{done:?}"
    );
}

#[test]
fn a_word_may_start_with_a_minus() {
    let (home, server) = (Home::new(), server());
    let url = format!("http://{server}/x");
    let done = home.run(&["--refuse", "-status:404"], &url, 0);
    assert_eq!(done.code, Some(1), "{done:?}");
    let done = home.run(&["--expect", "-status:404"], &url, 0);
    assert_eq!(done.code, Some(0), "{done:?}");
    let done = home.run(&["--filter", "-status:404"], &url, 0);
    assert!(done.err.contains("200 POST"), "{done:?}");
}
