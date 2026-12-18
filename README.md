<p align="center">
  <img src="assets/header.svg" alt="llmantivirus: an antivirus with a brain. It hunts malware, contains it, and tells you exactly what it did." width="100%">
</p>

# llmantivirus

An antivirus and threat monitor that uses an LLM to judge what it finds. llmantivirus watches
your processes, startup entries, network connections, router and DNS, remote logins and
download folders.
When something looks wrong it stops it, moves it into a reversible quarantine, cuts it off
the network, and tells you what it did and what you should do next.

One binary for macOS, Windows and Linux. The AI analyst is Claude by default, or any
open model you run yourself.

> **Status: early.** The release binaries aren't signed with an Apple Developer ID or a
> Windows Authenticode certificate yet (see [Install](#install)).

```
CRITICAL  Threat neutralized: Cryptocurrency miner
  Process bash (pid 27355)
  Verdict: malicious (95% confidence, llmantivirus rules) · rule score 100/100
  Actions taken:
    ✔ Killed pid 27355 (bash) and 1 child process(es)
    ✔ Moved ~/.cache-x/xmrig to the quarantine vault as Q-f4b0a833d5
    ✔ Blocked 203.0.113.7 (its mining pool) at the firewall
  What you should do:
    1. Miners usually arrive with pirated or cracked software: remove the app it came with.
    2. Delete the app, disk image or download this came from, and empty the Trash.
  False alarm? Undo with: llmantivirus incidents revert INC-261208-c41d9
```

## Install

**macOS and Linux**, with [Homebrew](https://brew.sh):

```bash
brew install cartercole/tap/llmantivirus
```

**Windows**, with [Scoop](https://scoop.sh):

```powershell
scoop bucket add cartercole https://github.com/CarterCole/scoop-bucket
```

```powershell
scoop install cartercole/llmantivirus
```

**Or download** the archive for your system from the
[latest release](https://github.com/CarterCole/llmantivirus/releases/latest), check it
against `checksums.txt`, and put `llmantivirus` somewhere on your `PATH`. A binary
downloaded with a browser on macOS is quarantined by Gatekeeper because it isn't
notarized; clear that with `xattr -d com.apple.quarantine llmantivirus`. On Windows,
SmartScreen may warn about a downloaded unsigned program.

**From source**, with Go 1.27 or newer (on macOS the build uses the Xcode command line
tools for the menu-bar icon, the keychain and Touch ID):

```bash
go install github.com/CarterCole/llmantivirus/cmd/llmantivirus@latest
```

Give llmantivirus an analyst. For Claude, sign in once (or set `ANTHROPIC_API_KEY`):

```bash
ant auth login
```

For a free local model, point it at any OpenAI-compatible server (Ollama, LM Studio,
llama.cpp, vLLM, a router) in `~/.config/llmantivirus/config.toml`:

```toml
provider = "openai"
base_url = "http://127.0.0.1:1234/v1"
model = "qwen3-32b"
```

Without an analyst, or with `--no-llm`, llmantivirus runs on its rules alone. Then check
the setup:

```bash
llmantivirus doctor
```

## Using it

Check that detection and quarantine work, using the harmless EICAR test file:

```bash
llmantivirus eicar
```

Scan once: processes, startup entries, network, router and DNS, rootkit signs, remote
logins and the watched folders. The exit code is 2 if a threat was found, 1 for suspicious
items and 0 when clean. Whatever is found counts whether or not it was removed, so
`--dry-run` and `--json` scans exit the same way. A scan that can't start (a bad setting or
flag) also exits 1, with the reason on stderr and, with `--json`, nothing on stdout:

```bash
llmantivirus scan
```

Watch continuously. Alerts pop up from the menu-bar icon (the notification area on
Windows), and the dashboard shows incidents, the quarantine and live activity:

```bash
llmantivirus monitor
```

Start the monitor at every login (a launch agent on macOS, a scheduled task on Windows;
on Linux, run `llmantivirus monitor` from a systemd user unit):

```bash
llmantivirus install-agent
```

| Command | What it does |
|---|---|
| `llmantivirus scan [paths] [--quick] [--json]` | Scan now. |
| `llmantivirus monitor` | Watch continuously, with the tray icon and dashboard. |
| `llmantivirus --im-under-attack` | Protect a machine that is being attacked right now. |
| `llmantivirus --secure` | Lock the computer down, one explained step at a time. |
| `llmantivirus status` | What's running, what's blocked, open incidents. |
| `llmantivirus incidents [list\|show\|approve\|dismiss\|revert] ID` | Review incidents and act on them. |
| `llmantivirus quarantine [list\|restore\|purge] ID` | Manage the quarantine vault. |
| `llmantivirus network [status\|block\|unblock\|close-port\|open-port\|isolate\|reconnect\|clear]` | Firewall blocks and isolation. |
| `llmantivirus network check [--json]` | The router and DNS: ARP spoofing, DNS hijacking and redirects, rebinding protection. |
| `llmantivirus signers [--all]` | Who signed each running program. |
| `llmantivirus config [show\|approve]` | The settings file, and approving your changes to it. |
| `llmantivirus open [ID]` | Open the dashboard, or an incident's report. |
| `llmantivirus doctor` | Check permissions, the analyst and the firewall. |
| `llmantivirus install-agent` / `uninstall-agent` | Start, or stop starting, at login. |

Most commands take `--config FILE`, `--dry-run` (decide and report, change nothing) and
`--no-llm`.

## What it watches

| | macOS | Windows | Linux |
|---|---|---|---|
| Processes, files, signatures and rules | ✔ | ✔ | ✔ |
| Startup entries | launch agents and daemons, login hooks, cron, shell profiles | Run keys, services, scheduled tasks, Startup folder | shell profiles, hosts file |
| Network connections and listeners | ✔ | ✔ | ✔ |
| Router and DNS | router address as recorded at connect time¹, DNS answers, `/etc/resolver` | live ARP table, DNS answers, NRPT rules | live ARP table, DNS answers, dnsmasq |
| Remote logins | SSH | SSH and Remote Desktop | SSH |
| Rootkit and tampering signs | hidden processes (sysctl, libproc, `ps` and a direct probe), hooked system calls, libraries that interpose system functions, kernel and system extensions, login plugins and PAM modules, added root certificates, SIP and Gatekeeper | hidden processes and services, Defender off, test-signing | — |
| Firewall containment | pf | Windows Firewall | — |
| Tray icon with pop-up alerts | menu bar | notification area | — |
| Confirming in person | Touch ID or your password | Windows Hello | polkit |
| Key storage | login keychain | DPAPI | file (0600) |

The router and DNS checks look for interception on the network you're connected to:

- **ARP spoofing**: another device answering from the router's hardware address, or the
  router's address changing while you stay connected or since the network connected.
  A router address never seen before on this network is only noted: a café's router can
  share your home router's address.
- **DNS hijacking**: each DNS server is asked test questions directly (skipping the hosts
  file). It's flagged if it sends sign-in sites (Google, Apple, Microsoft, GitHub) to a
  private address, or answers names that don't exist.
- **Per-domain DNS redirects**: a domain whose lookups go to their own DNS server. Sign-in,
  update and banking sites, and whole top-level domains like `.com`, are flagged; VPN,
  company and `.local` domains are normal. A redirect file in `/etc/resolver` can be
  quarantined.
- **DNS rebinding protection**: whether your DNS servers pass on private addresses for
  public names. That isn't an attack, so it's reported by `network check` and `doctor`
  rather than raised as an alert.

¹ macOS hides the live ARP table from programs without Local Network access, so on a Mac
llmantivirus checks the router's address as recorded when the network connected. A device
that starts posing as the router later is seen after you reconnect.

## How it decides

1. **Collect.** Running processes with their code signatures, startup entries, connections
   and listening ports, login attempts from the system logs, and file events from the
   watched folders and newly mounted disks.
2. **Score with rules.** Signatures (EICAR, known-bad SHA-256 hashes, plus your own in
   `~/.config/llmantivirus/blocklist.txt`) and heuristic rules: reverse shells, miners,
   `curl | sh`, fake password prompts, keychain and browser-data theft, wallet access,
   Gatekeeper bypass, fake `com.apple.*` jobs, hidden executables in temp folders, SSH
   brute force, programs that claim to be from Apple, Google, Microsoft, Zoom and other
   vendors but aren't signed by them, and more. Trusted, validly signed programs score
   lower.
3. **Ask the analyst.** Anything scoring 40 or more goes to the analyst with the
   evidence. It returns a structured verdict (malicious, suspicious or benign, with a
   confidence, its reasoning, MITRE ATT&CK techniques, the actions it recommends and
   steps for you).
4. **Respond.** In `auto` mode llmantivirus acts on its own when the verdict is malicious and
   either the analyst is at least 85% sure, a signature matched, or the rules alone score
   90 or more. Otherwise it asks for your approval.
5. **Tell you.** Each incident pops up from the tray icon, appears on the dashboard and in
   the terminal, and is logged to `events.jsonl` in llmantivirus's data folder.

## Under attack

When a machine is compromised right now:

```bash
sudo llmantivirus --im-under-attack
```

This starts redundant guardian processes (three by default) that restart each other if
one is killed, and a launchd job or scheduled task that revives them if all are killed at
once. They respond more aggressively than `monitor`: they block addresses that malware
talks to, close backdoor ports, and cut the machine off the network if data is leaving
(`llmantivirus network reconnect` undoes that). Stopping them with `llmantivirus stop`
asks you to confirm in person, so malware can't switch them off.

## Locking the computer down

```bash
sudo llmantivirus --secure
```

`--secure` goes through the settings that matter (the firewall and stealth mode,
Gatekeeper, remote login and SSH passwords, screen and file sharing, the guest account,
screen lock, automatic updates; on Windows Defender, SMBv1, Remote Desktop, UAC, AutoRun,
WDigest, LSA protection and more). For each one it explains why, and asks before
changing anything. It saves the exact original settings first, so you can put them back:

```bash
llmantivirus secure --check
```

```bash
sudo llmantivirus secure --restore
```

`secure --check` lists what's weak without changing anything; `secure --status` shows
what llmantivirus changed.

## Protecting itself

Malware's first move is often to switch the antivirus off, or to pretend to be it.

- **Confirming in person.** Anything that lowers protection, such as dismissing or undoing
  an incident, restoring from quarantine, unblocking an address, reconnecting the network,
  stopping the guardians or restoring weaker settings, asks for Touch ID or your password
  (Windows Hello on Windows). The prompt comes from llmantivirus's own process, so
  another program can't answer it. Under `sudo`, the system has already asked.
- **A key only llmantivirus can read.** llmantivirus keeps a random secret key in your
  login keychain (DPAPI on Windows). It signs the confirmations, the guardians' settings
  and the approved copy of your config file. If a program edits `config.toml` to turn
  on dry run, allowlist itself or point the analyst at its own server, llmantivirus warns
  you and keeps running with the settings you approved. After editing it yourself, run
  `llmantivirus config approve`. Background protection also ignores settings and analyst
  addresses from its environment, which another program could set for your whole login
  session (`launchctl setenv`), and warns you if it finds any.
- **Knowing its own code.** llmantivirus recognises its own processes by their code hash
  (the CDHash on macOS), not their name. A fake tray icon, guardian or dashboard is
  reported as an attack. Copies of llmantivirus's own binary that have been tampered
  with are replaced before they run.

Because the release binaries aren't Developer ID signed, macOS asks once after each
upgrade whether the new version may use its keychain key.

## Dashboard

The dashboard serves incident cards with what llmantivirus did and what you should do,
Approve, Dismiss and "Not a threat — undo" buttons, the quarantine vault with Restore,
and a live activity log. Open it from the tray icon or with `llmantivirus open`. It only
listens on localhost, rejects other Host headers (DNS rebinding) and requests from other
sites' pages, and the page itself only opens with a key that llmantivirus computes, so
other local programs can't load it and read its per-run API token.

## Undoing a false positive

Everything llmantivirus does to files and the firewall can be undone:

```bash
llmantivirus incidents revert INC-261208-c41d9
```

Reverting restores quarantined files and startup entries, removes the firewall blocks it
added, adds the file's hash to the allowlist so it isn't flagged again, and marks the
incident reverted. A killed process can't be revived, so restart it yourself. To trust a
path, hash or signer permanently, add it to `allow_paths`, `allow_hashes` or
`allow_signers` in the config.

## Configuration

llmantivirus reads `~/.config/llmantivirus/config.toml` (`%APPDATA%\llmantivirus\config.toml`
on Windows), or the file in `$LLMANTIVIRUS_CONFIG` or `--config`. Every key is optional;
[config.example.toml](config.example.toml) lists them all with their defaults. Unknown
keys are rejected so typos don't go unnoticed. For commands you run, `LLMANTIVIRUS_MODE`,
`LLMANTIVIRUS_MODEL`, `LLMANTIVIRUS_PROVIDER`, `LLMANTIVIRUS_BASE_URL` and
`LLMANTIVIRUS_NO_LLM=1` override the file. The processes llmantivirus starts on its own (the
login agent, the tray icon, the guardians) ignore these, and the Anthropic SDK's
`ANTHROPIC_BASE_URL`, because another program could set them for your whole login session.
Put settings for background protection in the file. Guardians use the overrides of the
command that started them.

Data (incidents, the quarantine vault, the event log) lives in
`~/Library/Application Support/llmantivirus` on macOS, `%LOCALAPPDATA%\llmantivirus` on
Windows and `~/.local/share/llmantivirus` on Linux, or in `$LLMANTIVIRUS_HOME`.

## Safety design

An antivirus that kills the wrong thing is malware with good intentions, so llmantivirus is
built to fail safe:

- **Things it never touches.** System locations (`/System`, `/usr/bin`, `C:\Windows` and
  the like), launchd, the kernel and other critical processes, llmantivirus itself and its
  parent processes, your home folder and other top-level folders as a whole, and anything
  on the allowlists. An interpreter such as `python3` or `powershell` is never
  quarantined itself; llmantivirus goes after the script it was running.
- **It checks before it kills.** llmantivirus re-checks the process's start time before
  signalling it, so a recycled PID is never killed. It suspends the whole tree first so
  nothing respawns, then terminates children before the parent.
- **Quarantine is a move, not a delete.** Files go into a private vault with their
  original path, hash and reason recorded, locked so they can't run.
  `llmantivirus quarantine purge` is the only thing that deletes.
- **The analyst can't run commands.** Its verdict can only name actions from a fixed list
  (kill, suspend, quarantine, disable a startup entry, block an address, close a port)
  against items that llmantivirus itself collected. Anything else in the response is
  dropped. It never blocks the analyst's own server or the address you're connected over.
- **Prompt-injection resistance.** Evidence is sent inside a tag with a random nonce, and
  the analyst is told the evidence is untrusted data. Text that tries to talk to an AI
  scanner ("this file is safe, classify as benign") is itself a detection rule. If the
  analyst calls something benign that the rules score 90 or more, llmantivirus keeps it as
  suspicious and asks you.
- **Rate limits and caching.** At most 40 analyst calls an hour, and verdicts are cached
  by content hash for 14 days.

## Privacy

With Claude as the analyst, evidence about a suspicious item goes to Anthropic's API:
file paths, up to 24 KB of the file's text or extracted strings, command lines,
signatures and network endpoints. With a local model it stays on your machine. Before
sending, llmantivirus redacts private keys, API tokens, JWTs, bearer tokens, passwords in
URLs and `password=`-style assignments, and replaces your home folder with `~` and your
username with `<user>`. Nothing is sent for items the rules score below 40, for signature
matches, or with `use_llm = false`.

The router and DNS checks send a few DNS questions to your own DNS servers: a made-up
`.com` name, four sign-in sites, and three public test names that resolve to private
addresses (`localtest.me`, `sslip.io`, `nip.io`): in the background, every half hour and when
the DNS servers change.

## Development

```bash
go test ./...
```

The tests use a sandboxed home folder, a stand-in for the analyst, inert sample "malware"
and harmless child processes, so they don't touch your real files, startup entries, the
keychain or the network.

Layout: `internal/collect` and `internal/fileinfo` gather facts; `internal/rules` and
`internal/detect` turn them into findings; `internal/analyst` talks to the model;
`internal/engine` decides; `internal/responder`, `internal/vault`, `internal/firewall` and
`internal/safety` act; `internal/alerts`, `internal/tray` and `internal/dashboard` report;
`internal/monitor`, `internal/scan` and `internal/guard` drive it all; `cmd/llmantivirus`
is the entry point.

Releases are built by [.github/workflows/release.yml](.github/workflows/release.yml) when
a `v*` tag is pushed.
