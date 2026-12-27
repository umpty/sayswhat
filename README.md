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

### What it does not change

Over HTTP/1 both sides get the bytes that the other one sent: the case and order of header names, white space, chunks and trailers. Only the first line of a request without encryption is written as a server expects it. Over HTTP/2 the fields, bodies and trailers are the same, and the division into frames is not.

### Secrets

A HAR file and the lines on the screen have no passwords, tokens and cookies in them. Each is replaced by `[hidden 1]`, with the same number wherever the same value stood. They are found by the name of a header, parameter or field, by the shape of a known kind of token, and then by their value everywhere else. A body that cannot be searched, such as an image or a binary message, is left out, and the command says how many.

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
| `header:x-id` `body:"not found"` | The text in the headers or bodies of both sides |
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

`sayswhat proxy` listens on `127.0.0.1:8899`, for programs that read neither their environment nor a certificate from it. They have to trust the certificate that `sayswhat ca export` writes. The key is in the file that `sayswhat ca show` names, which only you can read. `sayswhat ca make --only example.test` makes one that is worthless for every other host.

A phone or another computer can only connect when you name both addresses:

```sh
sayswhat proxy --network 192.0.2.10 --device 192.0.2.20
```

### Limits

- Go and Ruby use no proxy for servers on the same machine. Node reads the proxy from its environment since version 24. Java reads neither.
- On macOS, Go trusts only the certificates of the system.
- A program that accepts only the certificate of its own server refuses this one. It is shown as such, and `--skip` lets its traffic go by unseen.
- HTTP/3 is not used by programs that are set to a proxy.

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
