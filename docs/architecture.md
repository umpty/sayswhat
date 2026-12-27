# Architecture

## Context

A client (a program, a browser, a phone) is set to use this program as its proxy. The program connects to the server the client asks for, passes the traffic on in both directions and keeps a copy to show. It talks to the system for three things: the web view, the list of trusted certificates and the proxy setting. The last two only when the user asks for it.

## Components

| Component | Responsible for | May depend on |
|---|---|---|
| `crates/sayswhat-core` | The proxy, the certificate authority, storage of the traffic, reading bodies, search, rules, HAR, hiding secrets, the commands of the window. Knows no screen and no arguments | Nothing else here |
| `crates/sayswhat` | The command: arguments, output, exit codes | core |
| `crates/sayswhat-window` | The window: a web view, the menu and the file dialogs. Hands every call of the page to the core | core, the built `ui` |
| `ui` | The page in the window | The commands of the core |

Inside the core the modules that decide (`head`, `body`, `frames`, `filter`, `rules`, `view`, `redact`, `har`, `curl`, `protobuf`) take values and return values. The modules that talk to the outside are `proxy`, `upstream`, `authority`, `traffic`, `browser`, `trust` and `system`. `session` puts them together for the window and for the command.

## Concurrency

One tokio runtime. A task per connection of a client, and in HTTP/2 a task per request. A connection owns its two sockets. What it sees goes into `Traffic`, which has one lock that is held for the time of a change in memory or one write to the page cache, never across a wait. The window asks for what it shows, and is told at most ten times a second that something changed. A held request waits on a channel that the window answers.

## Data

| What | Where | Format |
|---|---|---|
| Certificate and key of the authority | Data directory, `authority.pem`, readable by the owner only | PEM |
| Rules | Configuration directory, `rules.json` | JSON with `version` |
| The proxy setting from before | State directory, `system-proxy.json`, only while the system proxy is on | JSON with `version` |
| The traffic | One file without a name per 64 MB in the cache directory, removed by the system when the program ends | The bytes as they came |

A file with a higher `version` is refused and stays as it is.

## Flows

**A request over HTTPS.** The client asks for a tunnel. The proxy answers, reads the first bytes, and sees a TLS greeting with the name of the server and the versions of HTTP the client speaks. It connects to the real server with exactly those versions and checks its certificate against the list of the system. Then it makes a certificate for that name and answers the client with the version the server chose. From there both sides speak the same version and nothing has to be translated.

**A request over HTTP/1.** The head is read whole, at most 256 KB. When no rule applies, the bytes go on as they came, except for the address in the first line of a plain request, which a server expects without the host, and the headers that are meant for the proxy. The body goes on piece by piece as it arrives, and a copy goes to storage up to the limit per body.

**A changed answer.** The rules are read once per request, in order. Each one that applies is noted at the request, and the head from before the change is kept next to the one that was sent.

**The system proxy.** A second process of the same program starts first and waits for its input to end. Then the setting from before is written to `system-proxy.json`, and only then the setting changes. At the end the program puts the setting back and removes the file. When it is killed, the input of the second process ends, and that one does the same. When both are killed, the file is still there and the next start or `sayswhat restore` reads it. A setting that somebody else changed in the meantime is left alone.

## Threats

| Asset | Entry point | Trust boundary | Threat | Defence |
|---|---|---|---|---|
| Every TLS connection of the user | The key of the authority | File system | Another user, or a stranger gets the key of an authority that this machine trusts | Made here, never shipped. Readable by the owner only, checked at every start, refused when others can read it. Not needed at all for `run` and `browser`, where the key stays in memory. Can be limited to named hosts, so that it is worth nothing for others. Valid for one year. Removal reads the lists again and names what is left |
| Internet access | The system proxy | System settings | The program ends without putting the setting back | The setting is an address of a file that says `PROXY` and then `DIRECT`, and systems go direct when that address does not answer. A second process waits for the end of the first and puts the setting back. The next start does it when both were killed |
| The network of the user | The listening port | Network | Others on the network use the proxy, or reach services on this machine through it | Listens on 127.0.0.1. With the network on, every device has to be let in, only for this run, and cannot reach this machine or its link local addresses through the proxy |
| Passwords and tokens in the traffic | Exports, copies, the terminal | What the user sends to others | A secret leaves in a file that looks harmless | One place takes secrets out, by name and by value. With secrets only on request, and then the file is marked in its name and content and readable by the owner only |
| The traffic itself | Memory and disk | File system | Traffic stays on the disk or is read by others | Files without a name, removed by the system also after a crash. Limits per body and in total |
| The window | Everything shown | Web page | A page or an answer runs a script in the window and reads or changes the traffic | The window shows text nodes only. No HTML is ever made from data. A policy without inline scripts, trusted types without any policy, no navigation, no other origin. Images are given to the page only with one of six fixed types. Bidirectional and control characters are shown as their code |
| Memory and disk | Bodies, headers, compressed bodies | Network | A body of gigabytes, a small body that unpacks to gigabytes, a million connections | Bodies are never held whole. Limits on heads, on what is kept, on what is unpacked and on connections |
| Trust in the server | The connection to the server | Network | The proxy accepts a server that the browser would have refused | Checked against the list of the system. There is no way to turn it off, only to trust one more authority by file |
| The terminal | Everything printed | Terminal | Names with escape codes change what the reader sees | One function writes every line and shows control characters as their code |

Out of scope: a program that runs as the same user. It can read the files and the memory of this program, as it can those of the browser.

## Constraints

macOS 13, Windows 10 and Linux with glibc 2.39 and WebKitGTK 4.1 for the window. The command runs on every Linux. Budgets are in the [brief](brief.md#budgets) and are measured on an Apple M1 or newer or on a worker of GitHub, as stated with the number.

| Limit | Value |
|---|---|
| Head of a message | 256 KB |
| Kept per body | 32 MB, can be set |
| Kept in total | 2 GB and 100,000 requests, can be set, the oldest go first |
| Unpacked to show | 64 MB |
| Connections at the same time | 4,000 |
| Changed by hand | 8 MB |

## Design tokens

`ui/src/tokens.css`.
