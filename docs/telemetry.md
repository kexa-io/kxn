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
timeout. The body is a batch (`events`), one event per command run. This is
the exact body of a `kxn postgresql://… --framework nis2` run, as
`kxn telemetry status` prints it (one line on the wire):

```json
{"events":[{"schema_version":1,"install_id":"cfaf97e7-2db6-4dce-bed0-a7358cded1ad","kxn_version":"0.67.0","os":"linux","arch":"x86_64","command":"quick-scan","providers":["postgresql"],"rules_evaluated":"11-50","failures":"1-10","frameworks":["nis2"],"duration":"1-10s","outcome":"ok","ci":false}]}
```

| Field | Content |
|---|---|
| `schema_version` | Version of this format, `1` |
| `install_id` | A random UUID v4 created when you opt in and stored in `telemetry.toml`. Never derived from the hardware, the user name or the host. `kxn telemetry off` deletes it; opting in again creates a new one |
| `kxn_version` | The kxn version, e.g. `0.67.0` |
| `os`, `arch` | `linux`, `macos`, `windows`…; `x86_64`, `aarch64`… |
| `command` | `quick-scan` (`kxn <uri>`), `scan`, `check`, `monitor`, `watch`, `watch-service`, `logs`, `remediate`, `gather`, `get`, `top`, `graph`, `list-rules`, `list-providers`, `list-targets`, `rules`, `update`, `cve-update`, `tools`, `recommend`, `init`, `mcp` (`serve --mcp`), `serve` |
| `providers` | The schemes of the target URIs on the command line, only when they are schemes kxn knows (`aws`, `gcp`, `ssh`, `postgresql`, `k8s`…). Never the rest of the URI. Alert, save and webhook destinations are not counted |
| `rules_evaluated` | Rules evaluated, as a bucket: `0`, `1-10`, `11-50`, `51-200`, `201-1000`, `1000+`. `null` when the command evaluates no rules |
| `failures` | Rules that failed, same buckets, `null` when no rules were evaluated |
| `frameworks` | The `--framework` filters, lowercased, when they are frameworks kxn ships (`nis2`, `soc2`, `gdpr`, `cis`, `dora`, `pci-dss`, `iso-27001`, `hipaa`, `nist-800-53`, `owasp-api`, `cisa-scuba`…). Any other name is sent as `other` |
| `duration` | `<1s`, `1-10s`, `10-60s`, `1-10m`, `10m+` |
| `outcome` | `ok`, `violations` (the scan found failures), or the category of the error: `auth`, `network`, `config`, `other`. Never the message |
| `ci` | `true` when a CI system is detected |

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
