# Telemetry

kxn sends anonymous usage statistics so we know which commands and providers
people use, which frameworks matter and how often runs fail. It is **on by
default** in the release builds (binaries, Docker image, Homebrew) and easy to
turn off. It never sends findings, targets, credentials or anything that
identifies you or your infrastructure: only what was run, never on what.

The first run that sends something prints, once, on stderr:

```text
kxn sends anonymous usage statistics (command, provider types, coarse counts, version, OS; never targets, hosts, credentials, findings or paths) to help improve it. Turn it off with `kxn telemetry off`, `[telemetry] enabled = false` in kxn.toml, or DO_NOT_TRACK=1. Details: https://github.com/kexa-io/kxn/blob/main/docs/telemetry.md
```

`kxn init` prints the same notice, or says that telemetry is off.

## Turning it off

In the kxn.toml of your setup (this wins over each user's own choice):

```toml
[telemetry]
enabled = false
```

Or for your user, or for one run:

```bash
kxn telemetry off      # stop, and forget the install id
kxn telemetry on       # turn it back on
kxn telemetry status   # on or off, what decided it, where it goes, and the exact body a run sends
DO_NOT_TRACK=1 kxn ... # off for this run (or export it)
```

## What decides

The first of these that is set wins:

| Order | Setting | Effect |
|---|---|---|
| 1 | `DO_NOT_TRACK` set to anything but empty, `0` or `false` | off, always |
| 2 | `KXN_TELEMETRY=1` / `KXN_TELEMETRY=0` (also `true/false`, `on/off`, `yes/no`) | on / off |
| 3 | `[telemetry] enabled = true\|false` in the kxn.toml the run uses (`-c`, `./kxn.toml`, `~/.config/kxn/kxn.toml`, `~/.kxn.toml`) | on / off |
| 4 | Your choice, stored in `<user config dir>/kxn/telemetry.toml` by `kxn telemetry on\|off` | on / off |
| 5 | Nothing set | on |

The user config dir is `~/.config` on Linux (`$XDG_CONFIG_HOME` when set),
`~/Library/Application Support` on macOS and `%APPDATA%` on Windows.

## Where it goes

Release builds send to the kxn project on PostHog (US cloud,
`https://us.i.posthog.com/batch/`), with the project's public client key that
the release workflow compiles in. A kxn you build yourself has no key and
sends nothing.

`KXN_TELEMETRY_URL` sends the events to your own collector instead, in the
Kexa collector format below (a JSON array of events).

## What is sent

One HTTPS `POST` with a JSON body when a command finishes, with a 2 second
timeout. The event is the same wherever it goes. To PostHog it is one
`kxn_command` event: the install id is the `distinct_id`, the fields below are
its properties (without `install_id`), plus `$process_person_profile: false`
(no person profile is created) and `$geoip_disable: true` (PostHog does not
derive a location from the request address). To a collector set by
`KXN_TELEMETRY_URL` it is a JSON array of events (kind `kxn`, schema 1). This
is the collector body of a `kxn postgresql://… --framework nis2` run
(`kxn telemetry status` prints the body for the destination in use):

```json
[{"kind":"kxn","schema":1,"install_id":"cfaf97e7-2db6-4dce-bed0-a7358cded1ad","version":"0.67.0","os":"linux","arch":"x86_64","ci":false,"command":"quick-scan","outcome":"ok","duration_bucket":"1s_10s","rules_bucket":"10-99","failures_bucket":"1-9","providers":["postgresql"],"frameworks":["nis2"]}]
```

The fields of an event (the same table is in the collector's documentation;
the collector refuses any other field):

| Field | Values | Required | Content |
|---|---|---|---|
| `kind` | `"kxn"` | yes | The sender |
| `schema` | `1` | yes | Version of this format |
| `install_id` | random UUID, lowercase, hyphenated | yes | Created (UUID v4) on the first run that sends and stored in kxn's `telemetry.toml`. Never derived from the hardware, the user name or the host. `kxn telemetry off` deletes it; turning it on again creates a new one |
| `version` | `1.2.3`, `1.2.3-rc.1`, `1.2.3+abc` (40 characters at most) | yes | The kxn version |
| `os` | `linux`, `macos`, `windows`, `freebsd`, `other` | yes | The operating system |
| `arch` | token (`x86_64`, `aarch64`) | no | The CPU architecture |
| `install_method` | token (`cargo`, `brew`, `docker`, `binary`) | no | How kxn was installed (not sent by kxn yet) |
| `ci` | boolean | no | `true` when a CI system is detected |
| `container` | boolean | no | Runs in a container (not sent by kxn yet) |
| `command` | token | no | One command per event: `quick-scan` (`kxn <uri>`), `scan`, `check`, `monitor`, `watch`, `watch-service`, `logs`, `remediate`, `gather`, `get`, `top`, `graph`, `list-rules`, `list-providers`, `list-targets`, `rules`, `update`, `auto-update` (a background update), `cve-update`, `tools`, `recommend`, `paths`, `init`, `mcp` (`serve --mcp`), `serve` |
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
- A command waits at most 2 seconds for the request, only when telemetry is on
  and the build has somewhere to send it.
- Failures (no network, collector down, proxy) are silent; `RUST_LOG=kxn=debug`
  shows them.

## Testing it

Point kxn at any HTTP server to see exactly what leaves your machine:

```bash
nc -l 8099 &    # prints the request, headers and JSON body
KXN_TELEMETRY=1 KXN_TELEMETRY_URL=http://127.0.0.1:8099/v1/events kxn list-providers
```
