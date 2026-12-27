# Contributing

This project follows the [umpty handbook](https://github.com/umpty/handbook). Read `process.md` there before the first change.

```sh
make check
```

runs the lint, tests and audit of CI. `make fmt` formats. A change is ready when `make check` passes.

## Requirements

- Rust through [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`
- make
- `make setup` installs the remaining tools

## With real programs

`scripts/programs <path to sayswhat>` runs curl, wget, Python, requests, Node, Go, Ruby, PHP and git through the program, and checks that the request of each was seen. It needs Linux and a name in `/etc/hosts`, see its first lines. The job `programs` of the CI runs it with the static build.

## Deviations

- `.github/workflows/ci.yml` is not managed, because it has the job `programs`. `.github/dependabot.yml` is not managed either, because it then also moves the actions in that file.
