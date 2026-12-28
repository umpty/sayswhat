# Brief

| Field | Value |
|---|---|
| Size | product |
| Blueprint | desktop-app, with cli for the command |
| Stack | rust, with web for the interface |
| Owner | ssl |

## Problem

A developer wants to know what a program, a browser or a phone really sends to a server, and what happens when the answer is different: slower, broken, or from a file. The traffic is encrypted, so this takes a proxy with a certificate authority of its own on the machine. That is where the existing tools hurt. They change the traffic they show, they leave a key and a trusted certificate behind, they leave the computer without internet after a crash, and they write passwords into the files that people attach to a bug report.

## Users

People who build a web site, an application or an interface between programs, on macOS, Linux or Windows. They know what a header and a status code are. They do not know, and should not need to know, how a certificate authority works. They use it for minutes at a time in the middle of other work, and in the tests of a project, where there is no screen.

It is a tool for your own programs and devices.

## Prior art

Tried on 2026-12-27 in a container on Linux ARM64, each with the same two requests against the same small server: a `POST` with mixed header names, a repeated header, a chunk extension and a trailer, and a `GET` that is answered with 600 MB. Proxyman, Charles and Fiddler Everywhere cost money and were judged from their manuals.

| Tool | Used or read | Gets right | Gets wrong | We take |
|---|---|---|---|---|
| mitmproxy 12.3.2 | Used | The most complete free engine, HTTP/1, HTTP/2, HTTP/3 and WebSocket, scripts, honest documentation | Listens on every address of the machine unless told otherwise. Stops with an internal error on a request with a trailer. Keeps bodies in memory: 1.3 GB for the 600 MB answer, which reached the client only when it was complete. The HAR file holds the `Authorization` value without any mark. The interface is a terminal or a page in the browser | The upstream connection is made first, so that both sides speak the same version of HTTP |
| mockttp, the engine of HTTP Toolkit | Used | Opens a browser or a terminal that is set up for it, so nothing on the machine has to trust it. Keeps the case and the order of header names | 1.3 GB of memory for the 600 MB answer. Cuts the chunks differently and strips white space in header values. Rules that are kept, and import and export, are in the paid version | A browser with its own profile, a command with its own environment |
| hetty 0.7.0 | Used | One binary, bodies pass without waiting, 22 MB of memory | Rewrites the request: header names in another case and in alphabetical order, a `User-Agent` that nobody sent, the trailer is gone. The `Date` it adds was never in the answer. No HTTP/2, no longer developed | Storage on disk |
| Proxyman | Manual | The best list and the best detail pane, fast with many requests, clear steps per device | Paid beyond a few rules. Needs a helper with administrator rights for the system proxy | The set of rules, the guide per device |
| Charles | Manual | Knows every kind of throttling | Paid. Its own manual explains how to get the internet back after it stopped unexpectedly: the proxy setting stays behind. Fiddler Everywhere has a page with the same advice | Nothing |

## What makes this one worth using

1. **Looking changes nothing.** Over HTTP/1 the server and the client get the bytes that the other side sent, down to the white space and the chunks. Over HTTP/2 they get the same fields, bodies and trailers. What is changed is what a rule changes, and that is marked.
2. **It cannot leave the computer broken or open.** The first way to use it touches nothing on the machine: a command or a browser that trusts a certificate made for this one run. The system proxy is set through a file that ends in `DIRECT`, so without this program there is still internet. Only this machine can connect until a device is let in by name, and that is forgotten at the end.
3. **An export says what is in it.** Passwords, tokens and cookies are taken out of a HAR file and of a copied command unless asked for, and then the file says so in its name and in its first lines.

## Stack

Rust for the core: it parses the bytes of strangers at speed, holds thousands of connections and has to stay small in memory. TypeScript in the web view of the system for the window: the screens are lists, text and forms. Go was ruled out because its HTTP library rewrites headers, a browser engine that is shipped along because of its size, and an interface drawn in Rust because reading and copying text and the screen reader are the main use of this program.

## Scope

The first release:

- A proxy for HTTP/1.1, HTTP/2, HTTPS and WebSocket, and tunnels for everything else.
- `sayswhat run -- <command>` and `sayswhat browser`, which need no setting of the system.
- A window with the list, search and filters, and per request the headers, query, cookies, body and times. JSON, forms, images, protobuf and gRPC without a schema, WebSocket messages, and everything else as text or bytes.
- Rules: answer from a file or a text, change a header or the status, slow down, block, send to another host, and hold a request or an answer to change it by hand.
- Send a request again, changed or not.
- Export and import of HAR, and copy as curl.
- The certificate: make, show, trust, stop trusting, remove, on macOS, Linux, Windows, iPhone and Android.
- The system proxy on macOS, Windows and GNOME.
- The same core as a command, for tests, with HAR and JSON output.

## Non goals

- Getting around certificate pinning, or hiding from a program that it is looked at. A program that refuses the certificate is shown as such.
- Capturing traffic that is not sent to the proxy: no driver, no virtual network, no root.
- HTTP/3. Programs that are set to a proxy do not use it.
- Scripts and plugins. A rule or the command covers the cases we know.
- Finding weaknesses, scanning, attacking.
- Sharing, accounts, a server of our own.

## Updates

The command: the install script or Homebrew, and the same command again. The window: the disk image, the installer or the package of the release, and the next one over it. The program does not look for updates.

Stored are the certificate authority, the rules and the settings, each in a file with a version number. A file of a newer version is refused and left as it is. The traffic itself is never kept: it is in a file without a name that the system removes when the program ends, also after a crash.

## Budgets

| Budget | Target | Measured by |
|---|---|---|
| Start of the command | under 50 ms | `scripts/budgets` |
| Start to a usable window | under 1 s | `sayswhat-window --check` |
| Added time per request on a warm connection | under 1 ms at the median | `scripts/budgets` |
| Memory of the core during a body of 2 GB | under 60 MB | `scripts/budgets` |
| Memory of the core with 100,000 requests | under 250 MB | `scripts/budgets` |
| Requests per second through the proxy, HTTP/1 on one machine | over 5,000 | `scripts/budgets` |
| A filter over 100,000 requests | under 100 ms | `scripts/budgets` |
| Idle | no processor time | `scripts/budgets` |
| Download of the command | under 8 MB | the release |

Measured on 2026-12-27 with the release build in a container with three processors on an Apple M4 Max, with other work on the machine: start of the command 0.5 ms, 0.06 ms more per request, 10.5 MB of memory during a body of 2 GB, 103 MB with 100,000 requests, 16,700 requests per second, 24 ms for a filter over 100,000 requests and 103 ms for a search in all their bodies. The window opens in 0.25 s on a Linux worker and in 0.53 s on a Windows worker. On macOS it took 2.2 to 2.9 s on a Mac with a load of 45, of which 0.25 s are ours and the rest is the system making the window and its web process. That is over the budget, and was not measured on a quiet Mac yet.

With the window open on Linux, on a virtual screen without a graphics card, 355,634 requests came in during 25 minutes and none failed. Both parts together used 0.28 of a core, and nothing in the minutes after. The window process stayed at 268 MB from the tenth minute on, and the web view at about 420 MB.

On macOS 27.3 in a virtual Mac with three processors, with the window open: 110,601 requests in 25 minutes (about 74 a second), none failed. All parts together used 0.04 to 0.10 of a core while the requests came and 0 in the five minutes after. The web view stayed at 230 MB from the tenth minute on. The core grew with the requests it keeps, from 103 to 179 MB, which is within the budget for 100,000 requests, and stayed at 179 MB after the traffic stopped.

## Entry points

See the threats in [architecture.md](architecture.md#threats).

## Deviations

- The window and the command are in English only. Every word in the window is a label, and the terms are those of HTTP.
- The window does not remember its size and place.
- The window and the command are two programs. The command is one static file that runs in any container. The window needs the web view of the system, which a test machine does not have.
- Undo: a rule that is removed can be put back until the window closes. Requests are not a document, so there is nothing else to undo.

## Done

- A request with odd headers, chunks and trailers arrives byte for byte the same through the proxy, and a test compares the bytes.
- curl, Python, Node, Go, Ruby, PHP, wget and git show their HTTPS traffic with `sayswhat run`, without any other setting.
- After the program is ended with signal 9 while the system proxy is on, a program that uses the system proxy still reaches the internet, tested on macOS and Windows.
- The key is readable by its owner only, and after removal the program has looked again and nothing of it is left, tested on the three systems.
- A search in an export with a hundred kinds of secrets finds none of them.
- A page and an answer made to attack the window do nothing there but be shown.
- The window is usable with the keyboard alone and passes axe in light and dark.
- The README was followed on a clean machine.
