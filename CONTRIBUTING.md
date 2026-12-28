# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- Node 26 for the page in `ui`
- On Linux: `libwebkit2gtk-4.1-dev`
- `make setup` installs the remaining tools

## With real programs

`scripts/programs <path to sayswhat>` runs curl, wget, Python, requests, Node, Go, Ruby, PHP and git through the program, and checks that the request of each was seen. It needs Linux and a name in `/etc/hosts`, see its first lines. The job `programs` of the CI runs it with the static build.

## The window

The page is in `ui` and has its own `make check`. Its browser tests talk to the real core through `crates/sayswhat-core/examples/page.rs`. `sayswhat-window --check` starts without showing itself, waits until the page works, and ends. `make bundle` makes the packages of the system it runs on, in `dist`.

## More checks

| Command | What it does |
|---|---|
| `scripts/systems <directory>` | Trusts a certificate, sets the system proxy, kills the program, and checks that everything comes back. It changes the machine, so it only runs on a worker of GitHub. macOS and Windows ask the user before they trust a certificate, and the worker goes around that question |
| `scripts/question <path to sayswhat>` | Trusts and removes the certificate on macOS, and answers the question of the system with the password of the machine. It only runs in a virtual one |
| `scripts/installer` | Installs the package for Windows, starts it and removes it, on a worker of GitHub |
| `scripts/started` | Starts the window of `make bundle` five times, hidden, and prints the times |
| `scripts/budgets <path to sayswhat>` | Measures the budgets of the [brief](docs/brief.md#budgets), on Linux |
| `cargo run --release --package sayswhat-core --example fill` | Measures the list with 100,000 requests |
| `cargo +nightly fuzz run strangers` | Gives random bytes to everything that reads what strangers send |

## Deviations

- `.github/workflows/ci.yml` is not managed, because it has the jobs `page`, `systems` and `programs`. `.github/dependabot.yml` is not managed either, because it then also moves the actions in that file. `.github/workflows/release.yml` is not managed, because it also makes the packages of the window.
- The coverage leaves out the window, `system.rs` and `trust.rs`, which only do something on a real system. `scripts/systems` and `sayswhat-window --check` test them on a worker for each of the three. The examples are tools for tests.
- The coverage of `ui` leaves out `src/page`, which the browser tests cover.
- The rule `noUnusedClasses` is off, because it does not see classes that are set in TypeScript. `ui/test/unit/styles.test.ts` checks the same.
