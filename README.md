<img src=".github/logo.svg" width="72" height="72" alt="">

# sayswhat

Shows what programs, browsers and phones send to servers, and lets you change it while you develop.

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

This is the command. The window is a separate download at the [releases](https://github.com/umpty/sayswhat/releases): a `.dmg` for macOS 13 or newer, an `.exe` for Windows 10 or newer, and a `.deb` or `.tar.gz` for Linux with glibc 2.39 and WebKitGTK 4.1. Install the next version over it. Each has the command too. In the application for macOS it is `/Applications/sayswhat.app/Contents/MacOS/sayswhat`.

The window is not signed by Apple or Microsoft, so the system stops it the first time. On macOS: System Settings, Privacy & Security, Open Anyway. On Windows: More info, Run anyway.

### Remove

Take the certificate and its key off the machine first, and then remove the program:

```sh
sayswhat ca remove
```

The uninstaller for Windows does this by itself. The rules stay in the directory `sayswhat` with your settings: `~/Library/Application Support` on macOS, `~/.config` on Linux and `%APPDATA%` on Windows.

## Usage

Put it in front of any command. Nothing on the machine is changed: the program gets a proxy and a certificate in its environment, made for this one run.

```sh
sayswhat run -- curl https://example.com/
```

```text
200 GET https://example.com/  559 B  96 ms
```

A browser with an empty profile, the same way:

```sh
sayswhat browser https://example.com/
```

In a test, keep the traffic and check it. The command ends with the code of the program, or with 1 when a check is not met:

```sh
sayswhat run --har orders.har --expect 'method:post path:/orders status:201' --refuse 'status:5xx' -- npm test
```

### The window

The window shows the same traffic while it runs: headers, query, cookies, times, WebSocket messages, and bodies as JSON, form, image, protobuf without its schema, text or bytes. From there you can send a request again with changes, make a rule out of it, hold requests to change them by hand (the path and the query, never the scheme, host or port: a held request goes to the server it was meant for), copy it as curl, and open and save HAR files.

Setup has everything that connects a program to it:

| For | Setup |
|---|---|
| A browser | Open browser: Chrome, Chromium, Edge or Brave with an empty profile. Nothing on the machine is changed |
| Programs in a terminal | Copy the command with the address of the proxy |
| All programs that use the setting of the system | System proxy, and Trust under Certificate |
| Firefox | Set the proxy in its network settings, and import the saved certificate in its certificate settings |
| A phone | Listen on the network, set the address as the proxy of the Wi-Fi network, let the phone in when it shows up, and open the address in the browser of the phone for the certificate |

The keys are the arrows in the list, Ctrl+F or Cmd+F for the search, Ctrl+K or Cmd+K to empty the list and Escape to close the details.

### What it does not change

Over HTTP/1 both sides get the bytes that the other one sent: the case and order of header names, white space, chunks and trailers. Only the first line of a request without encryption is written as a server expects it. Over HTTP/2 the fields, bodies and trailers are the same, and the division into frames is not.

### Secrets

A HAR file and the lines on the screen have no passwords, tokens and cookies in them. Each is replaced by `[hidden 1]`. A value that came from a field or cookie with the name of a secret (a cookie value as it is or in one pair of quotes, not with a missing quote, single quotes or `%22`), or looks drawn, or is long, gets the same number wherever it stands. An ordinary value, such as `lang=en` in a cookie, is hidden where it stands and nowhere else. The scheme, host and port of an address and the names of fields are never changed, so every file that sayswhat writes can be read by sayswhat again. A value shorter than 6 characters, such as a PIN, and a value from a cookie with an ordinary name are hidden only where they stand. A secret that is used as the name of a field or as part of a host name stays visible. They are found by the name of a header, parameter or field, by the shape of a known kind of token, and then, in a HAR file, by their value elsewhere, as said above. A body that cannot be searched, such as an image or a binary message, is left out, and the command says how many. A name is looked for everywhere in a text, also in a string inside JSON, in an attribute, in CDATA and in a column of a CSV file with that name, in English, German, Dutch, French, Spanish and Portuguese. A quoted value is read to its closing quote. When a quote is not closed, the rest of the line is hidden.

Not promised: a secret under a name that says nothing about it, such as `seed`, a value that is cut up or written in pieces, a secret in a language other than those, and one inside a body that is compressed or encoded in a way sayswhat does not read. Look at a file before you share it.

With `--with-secrets` everything stays, and the name of the file has to contain `secrets`.

`sayswhat read` takes the secrets out of a HAR file from another program:

```sh
sayswhat read from-chrome.har --har clean.har
```

### Search

`--filter`, `--expect` and `--refuse` take words that all have to apply. A minus in front turns a word around, and quotes keep spaces together.

| Word | Finds |
|---|---|
| `orders` | The text in the method or the address |
| `method:post` `host:api` `path:/v1` | The text there |
| `status:404` `status:4xx` `status:200-299` | The status |
| `type:json` | The type of the answer |
| `header:x-id` `body:"not found"` | The text in the headers or bodies of both sides, in the first 4 MB of each |
| `over:500ms` `larger:1m` | Slow or large ones |
| `is:error` | Failed, or a status from 400 |
| `is:changed` `is:held` `is:open` `is:ws` `is:repeated` | Changed by a rule, waiting for you, still running, a WebSocket, sent again by you |

### Rules

`--rules rules.json` answers from a file, changes headers and the status, slows down, blocks, and sends requests to another server:

```json
{
  "version": 1,
  "rules": [
    { "name": "empty cart", "url": "https://api.example.com/cart", "do": { "answer": { "file": "cart.json" } } },
    { "name": "local api", "url": "api.example.com/v2/*", "do": { "send": { "to": "http://localhost:3000" } } },
    { "name": "slow", "url": "*/*.png", "do": { "slow": { "wait_ms": 300, "bytes_per_second": 50000 } } },
    { "name": "no tracking", "url": "*.tracker.example", "do": { "block": {} } },
    { "name": "broken", "method": "POST", "url": "api.example.com/*",
      "do": { "change": { "side": "answer", "status": 500, "set": [["Retry-After", "1"]], "remove": ["ETag"] } } }
  ]
}
```

`*` stands for anything. An address without `https://` is for both kinds, and one without a `/` is a host with all its paths. A file is looked up next to the rules.

### Programs that are set to a proxy

`sayswhat proxy` listens on `127.0.0.1:8899`, for programs that read neither their environment nor a certificate from it. They have to trust its certificate:

```sh
sayswhat ca make --only example.test
sayswhat ca trust
```

With `--only` it is worthless for every other host. `sayswhat ca export` writes it for programs with a list of their own. The key is in the file that `sayswhat ca show` names, which only you can read. `sayswhat ca remove` takes the certificate off the list of the system and deletes the key. On Linux both need root, and the command prints what to run. On macOS and Windows the system asks you to confirm.

With `sayswhat proxy --system`, every program that follows the setting of the system on macOS, Windows or GNOME uses the proxy until it ends. The setting from before comes back at the end, also when the program is killed. Should both the program and its guard be killed, programs connect directly, and `sayswhat restore` or the next start puts the setting back. The same holds when the network location is changed or a network service is switched off during the run: what could not be put back stays in the note, the command says so, and `sayswhat restore` or the next start puts it back when it is there again.

A phone or another computer can only connect when you name both addresses:

```sh
sayswhat proxy --network 192.0.2.10 --device 192.0.2.20
```

### Limits

- Go and Ruby use no proxy for servers on the same machine. Node reads the proxy from its environment since version 24. Java reads neither.
- On macOS, Go trusts only the certificates of the system.
- A program that accepts only the certificate of its own server refuses this one. It is shown as such, and `--skip` lets its traffic go by unseen.
- HTTP/3 is not used by programs that are set to a proxy.
- WebSocket messages are shown and cannot be changed.
- The steps for iPhone, iPad and Android follow their documentation and were not tried on a real device yet.
- With the system proxy, browsers leave out servers on the same machine.
- Applications on Android trust an added certificate only when they are built to. Setup has the configuration to copy.
- No proxy behind another proxy, no client certificates and no names of protobuf fields.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
