# NemesIIS (CVE-2026-142748) channel demo

A single-file proof of concept that shows every place the attacker's command can travel
in, while the exploit itself always stays in the URL path. For a lab server you are
authorised to test.

## Background

The exploit is a chain of three bugs in IIS and ASP.NET (.NET Framework). A single
request reaches an `.aspx` file outside the web root through path traversal; the server
compiles it as VB.NET and the attacker's VB code, smuggled into the file name, runs.

The VB code in the path is only a **loader** - it decides *where* to read the command
from. The command itself can sit in a request header, a cookie or the POST body, so it
never appears in the IIS log. This script demonstrates and compares the channels.

## Usage

```
python3 nemesiis_channel_demo.py <target> [options]
```

By default it runs the harmless command `whoami` through all nine channels, through a
proxy on `127.0.0.1:8080` (e.g. Burp), and prints the server response next to where the
command lands in a default IIS W3C log.

```
python3 nemesiis_channel_demo.py 20.91.211.241
python3 nemesiis_channel_demo.py 20.91.211.241 --command hostname
python3 nemesiis_channel_demo.py 20.91.211.241 --no-proxy
python3 nemesiis_channel_demo.py 20.91.211.241 --only "cookie,POST raw body"
python3 nemesiis_channel_demo.py 20.91.211.241 --winsxs <folder>
```

Options: `--port` (default 80), `--command` (default `whoami`), `--proxy` (default
`127.0.0.1:8080`), `--no-proxy`, `--winsxs` (carrier folder), `--only` (channel names).

## Channels

| channel | command carried in | in a default IIS log |
|---|---|---|
| path (literal) | the loader itself | yes, loader and command, readable |
| path (reversed) | the loader, StrReverse | yes, but obfuscated |
| query string | `?q=` | yes, `cs-uri-query` |
| header X-Cmd | request header | no |
| User-Agent | `User-Agent` header | yes, `cs(User-Agent)` |
| Referer | `Referer` header | yes, `cs(Referer)` |
| cookie | `Cookie` header | no (not logged by default) |
| POST form field | body `c=` | no |
| POST raw body | raw body | no |

Only the loader is always in the path (`cs-uri-stem`). It carries the constant markers:
the broken-out quote and `,1)` near the start, VB keywords (`Shared Sub New`, `#If`,
`#Const`, `Sub R(__ctrl)`), and the traversal (`/.../`, `.aspx/?\..\..`). Detection
should anchor on those, not on the command.

## Carrier page

`--winsxs` defaults to the Server 2022 (amd64) `aspnet_webadmin` default.aspx. For other
builds, list the candidates on the target:

```
dir C:\Windows\WinSxS\*aspnet_webadmin_b03f*
```

Any `.aspx` that ASP.NET compiles as VB.NET works as a carrier, not only this one.

## Notes

- Requires nothing beyond the Python 3 standard library.
- The command runs as the IIS application pool identity (`iis apppool\...`).
- Code can run even when the response is 500, and it works over GET, POST and HEAD, so
  neither the status code nor the method tells you whether a request succeeded.
