# Telemetry

kxn can send anonymous usage statistics so we know which commands and
providers people use, which frameworks matter and how often runs fail. It is
**off unless you turn it on**. Nothing is sent before you opt in, and the
open-source binary never sends findings, targets or anything that identifies
your infrastructure.

## Turning it on or off

```bash
kxn telemetry status   # on or off, what decided it, and the exact JSON a run would send
kxn telemetry on       # opt in (creates a random install id)
kxn telemetry off      # opt out, and forget the install id
```

`kxn init` asks once, at the end of the setup, when it runs in a terminal:

```text
kxn can send anonymous usage statistics: version, OS, command, provider types (aws, ssh...) and coarse counts. Never targets, hosts, credentials, findings or paths. Change it any time with `kxn telemetry on|off`; details in docs/telemetry.md.
Help improve kxn by sending anonymous usage statistics? [y/N]
```

Anything but `y` or `yes` keeps it off, and the answer is stored so it is not
asked again. `kxn init` never asks, and changes nothing, when stdin or stdout
is not a terminal, when `--no-input` (or `--yes`) is given, in CI (`CI` or
the variables of GitHub Actions, GitLab CI, Jenkins, Azure Pipelines,
CircleCI, Travis, Buildkite, Bitbucket, CodeBuild, TeamCity, Drone, AppVeyor,
Semaphore, Buddy, Woodpecker, Harness), or once anything below has decided.

## What decides

The first of these that is set wins:

| Order | Setting | Effect |
|---|---|---|
| 1 | `DO_NOT_TRACK` set to anything but empty, `0` or `false` | off, always |
| 2 | `KXN_TELEMETRY=1` / `KXN_TELEMETRY=0` (also `true/false`, `on/off`, `yes/no`) | on / off |
| 3 | `[telemetry] enabled = true\|false` in the kxn.toml the run uses (`-c`, `./kxn.toml`, `~/.config/kxn/kxn.toml`, `~/.kxn.toml`) | on / off |
| 4 | Your answer, stored in `<user config dir>/kxn/telemetry.toml` by `kxn init` or `kxn telemetry on\|off` | on / off |
| 5 | Nothing set | off |

The user config dir is `~/.config` on Linux (`$XDG_CONFIG_HOME` when set),
`~/Library/Application Support` on macOS and `%APPDATA%` on Windows.

```toml
# kxn.toml: no telemetry from runs that use this file, whatever each user chose
[telemetry]
enabled = false
```

`KXN_TELEMETRY_URL` sends the events somewhere else (your own collector, a
test server). The default is `https://telemetry.kexa.io/v1/events`.

## What is sent

One HTTPS `POST` with a JSON body when a command finishes, with a 2 second
timeout. The body is a JSON array holding one event per command run, in the
format of the Kexa telemetry collector (kind `kxn`, schema 1). This is the
exact body of a `kxn postgresql://… --framework nis2` run, as
`kxn telemetry status` prints it (one line on the wire):

```json
[{"kind":"kxn","schema":1,"install_id":"cfaf97e7-2db6-4dce-bed0-a7358cded1ad","version":"0.67.0","os":"linux","arch":"x86_64","ci":false,"command":"quick-scan","outcome":"ok","duration_bucket":"1s_10s","rules_bucket":"10-99","failures_bucket":"1-9","providers":["postgresql"],"frameworks":["nis2"]}]
```

The fields of an event (the same table is in the collector's documentation;
the collector refuses any other field):

| Field | Values | Required | Content |
|---|---|---|---|
| `kind` | `"kxn"` | yes | The sender |
| `schema` | `1` | yes | Version of this format |
| `install_id` | random UUID, lowercase, hyphenated | yes | Created (UUID v4) when you opt in and stored in kxn's `telemetry.toml`. Never derived from the hardware, the user name or the host. `kxn telemetry off` deletes it; opting in again creates a new one |
| `version` | `1.2.3`, `1.2.3-rc.1`, `1.2.3+abc` (40 characters at most) | yes | The kxn version |
| `os` | `linux`, `macos`, `windows`, `freebsd`, `other` | yes | The operating system |
| `arch` | token (`x86_64`, `aarch64`) | no | The CPU architecture |
| `install_method` | token (`cargo`, `brew`, `docker`, `binary`) | no | How kxn was installed (not sent by kxn yet) |
| `ci` | boolean | no | `true` when a CI system is detected |
| `container` | boolean | no | Runs in a container (not sent by kxn yet) |
| `command` | token | no | One command per event: `quick-scan` (`kxn <uri>`), `scan`, `check`, `monitor`, `watch`, `watch-service`, `logs`, `remediate`, `gather`, `get`, `top`, `graph`, `list-rules`, `list-providers`, `list-targets`, `rules`, `update`, `cve-update`, `tools`, `recommend`, `paths`, `init`, `mcp` (`serve --mcp`), `serve` |
| `commands` | map token -> count (64 entries at most) | no | Runs per command, for a daily summary (not sent by kxn yet) |
| `outcome` | `ok`, `violations`, `auth`, `network`, `config`, `other` | no | `ok`, `violations` (the scan found failures), or the category of the error. Never the message |
| `duration_bucket` | `lt_1s`, `1s_10s`, `10s_1m`, `1m_10m`, `gt_10m` | no | How long the command ran |
| `rules_bucket` | `0`, `1-9`, `10-99`, `100-999`, `1000-9999`, `10000+` | no | Rules evaluated. Absent when the command evaluates no rules |
| `failures_bucket` | same ranges | no, only with `rules_bucket` | Rules that failed |
| `providers` | array of tokens (64 at most) | no | The schemes of the target URIs on the command line, only when they are schemes kxn knows (`aws`, `gcp`, `ssh`, `postgresql`, `k8s`...). Never the rest of the URI. Alert, save and webhook destinations are not counted |
| `frameworks` | array of tokens (64 at most) | no | The `--framework` filters, lowercased, when they are frameworks kxn ships (`nis2`, `soc2`, `gdpr`, `cis`, `dora`, `pci-dss`, `iso-27001`, `hipaa`, `nist-800-53`, `owasp-api`, `cisa-scuba`...). Any other name is sent as `other` |
| `save_backends` | array of tokens (64 at most) | no | Save backends used (`postgres`, `kafka`, `splunk`...) (not sent by kxn yet) |

A token is `[a-z0-9][a-z0-9._+-]{0,31}`: no space, `@`, `/` or `:`, so no
email, URL, path or sentence fits. Any other field is refused: the
collector answers 400 and stores nothing. A request is a JSON array of 1 to
20 events (a single event object is also accepted), `application/json`,
16 KB at most; kxn sends an array of one event per run.

**Never sent:** target URIs, hostnames, IP addresses, ports, account or
project ids, user names, passwords, tokens or any credential, findings or
resource names, the names of your rules or rule files, file paths, error
messages, environment variable values. The scheme and framework fields are
built from allow-lists, so a value kxn does not know cannot appear in them.

No other request is made by telemetry. Long-running commands (`watch`,
`monitor`, `serve`) send their single event when they exit.

## Guarantees

- Telemetry never changes the output or the exit code of a command.
- A command waits at most 2 seconds for the request, only when telemetry is on.
- Failures (no network, collector down, proxy) are silent; `RUST_LOG=kxn=debug`
  shows them.

## Testing it

Point kxn at any HTTP server to see exactly what leaves your machine:

```bash
nc -l 8099 &    # prints the request, headers and JSON body
KXN_TELEMETRY=1 KXN_TELEMETRY_URL=http://127.0.0.1:8099/v1/events kxn list-providers
```
