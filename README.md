<img src=".github/logo.svg" width="72" height="72" alt="">

# sayswhat

Shows what programs, browsers and phones send to servers, and lets you change it while you develop.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- sayswhat
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name sayswhat
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/sayswhat` and `brew upgrade`.

## Usage

```sh
sayswhat
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
