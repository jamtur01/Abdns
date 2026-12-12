# abdns — encrypted DNS for your computer, with captive portal support

<p align="center"><img src="docs/assets/social-preview.png" alt="abdns — encrypted DNS for your computer" width="640"></p>

[![CI](https://github.com/abnd-corp/Abdns/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abnd-corp/Abdns/actions/workflows/ci.yml)

**English** · [Français](README.fr.md)

**abdns is a local DNS-over-HTTPS (DoH) client for macOS and Linux. It sends ordinary DNS queries to your encrypted resolvers in preference order and can fall back to network DNS on captive Wi-Fi. Local names use the network resolver. Ordinary queries sent in plaintext are logged, with grouped notifications.**

It is written in Rust: a small service (`abdnsd`) and a command-line tool (`abdns`), with its own DoH client (rustls, HTTP/2, the system's certificate store). Windows support is planned.

## Why

- **Your resolver, not someone else's.** Point your computer at a self-hosted DoH resolver (Unbound, Knot Resolver, AdGuard Home, Pi-hole behind a DoH front…), even by IP address only.
- **No censorship from public resolvers.** In several countries, large public resolvers now apply court-ordered blocking or leave: in France, Google, Cloudflare, Cisco OpenDNS and DNS4EU have been ordered to block sites, and Quad9 stops serving French users on 24 November 2026.
- **Encrypted fallbacks, in your order.** If your resolver is down, the next server in your list answers, then the next. Servers are reached by IP address without a DNS bootstrap lookup. DoH endpoints must respond directly over HTTPS.
- **Captive portal support.** When the encrypted resolvers are unreachable and Abdns detects an HTTP captive portal, it opens the sign-in page and temporarily uses the network resolver.
- **Plaintext logging.** During fallback, abdns logs ordinary queries sent to the network resolver. Notifications summarize new names. Local names and Abdns's own network probes are excluded.

## How it works

```
applications ──► abdns (127.0.0.1:53) ──DoH──► server 1 (your resolver)
                    │                    └─DoH──► server 2, server 3… in order, only if the previous one fails
                    ├── local names (.local, .lan, 192.168.x.x reverse…) ──► network DNS, silently
                    └── last resort: network DNS (DHCP), in clear, reported
```

| Situation | What abdns does |
|---|---|
| Server 1 is healthy | It handles ordinary cache misses over DoH; cached answers are reused until their TTL expires |
| Server 1 is unreachable | Healthy servers are tried in configuration order, followed by servers in backoff if needed. Health checks retry all servers |
| A fallback has been in use for 1 min | One notification ("Fallback server in use"), one more when server 1 is back |
| No DoH server returns a usable DNS message but an answer is cached | The last known answer can be served for up to one day after expiry |
| Every DoH server is unreachable on two consecutive checks **and** Abdns detects a portal (captive portal, DoH blocked) | Opens the sign-in page and allows ordinary queries to use network DNS for up to five minutes |
| Encrypted DNS answers again | Switches back and tells you the duration and the number of distinct names tracked for notifications |
| Name of the local network (`nas.lan`, `printer.local`, `router.home.arpa`, DHCP domain, reverse lookup of a private address such as 192.168.x.x) | Sent to the network resolver when available. Otherwise the query fails locally. These names are excluded from reports |
| DNSSEC failure (SERVFAIL from your resolver) | Stays an error: never a reason to switch to clear |
| The configuration file changes | Checked roughly every 5 s. Invalid changes are reported and the previous configuration stays active |
| abdns stops normally | The daemon restores the settings it changed and reports restoration errors. Saved settings survive a daemon restart. On macOS, a later manual change (including a return to DHCP) takes precedence |

### Encrypted query timeout

DoH attempts share a 1.75-second budget. Each attempt gets a share of the time left,
so later servers have time to respond. When the budget expires, Abdns returns an
eligible cached answer or SERVFAIL. Transport diagnostics report the failure phase and
elapsed time without recording a query name or endpoint URL.

### DoH transport

Abdns connects to configured upstreams directly over HTTPS. Hostname endpoints require a
bootstrap IP. The client validates the response against the DNS question and tries the
next server after transport or protocol failure.

### Captive portals, step by step

1. You join the Wi-Fi of a train or hotel. Before you sign in, the network blocks every server in your list.
2. After two failed DoH checks, Abdns tries to verify a captive portal using the network resolver. A detected portal starts a plaintext DNS session for up to five minutes.
3. It fetches Apple's HTTP test page and accepts CRLF and LF line endings in the response headers.
   For recognized portal responses, it opens the HTTP(S) redirect target or the probe page.
4. Once you are signed in, your encrypted servers become reachable again. Abdns checks roughly every 10 s in plaintext mode and reports when it switches back.

If the page fails to load or the window expires, run `sudo abdns mode local` to
retry without reconnecting. This starts a new five-minute window and opens the
detected sign-in page, or Apple's probe page when no sign-in URL is known. You
can also use this command when automatic detection misses the portal or DoH
works before sign-in. It requires a network resolver. A network change ends the
session. A verified roam between
access points on the same Wi-Fi and network keeps the original deadline. DoH connections
are reopened after a network change or wake, and cached DNS answers stay available.
Use `abdns mode auto` or
`abdns mode encrypted` to end it yourself. If DoH becomes reachable after an outage,
Abdns ends the session early. After a timeout, automatic login waits for a new
network or DoH recovery before opening another session. The daemon log records
the browser target's scheme and host, the launch result, and how the system's
IPv4 lookup compares with the network DNS reply when the portal relay handles
that hostname. Each probe logs its trigger, DNS result, HTTP peer, elapsed time,
and the decision or failure stage. The log omits URL paths and query strings.

For a macOS field test, run `sudo -v` in your login terminal, then
`python3 tools/portal_trace.py --interface en0 --seconds 600` from the checkout
(Python 3.10+). Join the network after the first sample. The recorder prints its
private output directory and continues offline. It compares the relay, DHCP and
system lookups, HTTP and HTTPS, and the daemon's raw HTTP request. It records
HTTP redirects and common HTML/JavaScript sign-in targets as origins. It also
collects daemon and macOS launch events, matching Grinch routing decisions,
and matching Chrome history visits. Use `--portal-host HOST` for a known login
host. Chrome history can lag or omit failed loads. Touch `stop` in the output
directory to finish early. The trace omits page contents and URL paths.

Set `local_fallback = false` to disable automatic portal sessions. A manual login
remains available. Local names can still use network DNS in every mode.

### Notifications, kept to a minimum

| Event | Notifications |
|---|---|
| Switch to the network DNS | 1 |
| Names sent in clear | new names, grouped roughly every 5 min after the initial report, with a final summary on exit from plaintext mode |
| Still in clear | 1 every 30 min |
| Back to encrypted DNS | 1 |
| Captive portal | 1 per network |
| Fallback server in use / main server back | 1 each |
| Configuration reloaded or ignored | 1 |

Routine notifications are limited to six per ten minutes. Portal detection, the switch
to plaintext, and the end of plaintext mode are delivered separately. The service log
records why each portal session started or ended, whether the browser launcher succeeded,
and when the relay reached its concurrency limit.

## Installation (macOS and Linux)

abdns is two programs, like OpenSSH's `sshd` and `ssh`: **`abdnsd`**, the service, the only part that runs as root; and **`abdns`**, the command-line tool, which drives it over a protected local socket (administrators can change the mode or reload without `sudo`).

### Homebrew (macOS)

The checked-in formula is for development builds from the main branch. Use the source installation below until a stable tap formula is published.

### Release archive (macOS)

The release workflow builds an archive for Apple Silicon and Intel with a SHA-256 checksum. When the archive appears on the [releases page](https://github.com/abnd-corp/Abdns/releases), download it and verify the checksum before installing:

```sh
tar -xzf abdns-*-macos-universal.tar.gz && cd abdns-*-macos-universal
sudo install -m 755 abdns abdnsd /usr/local/bin/
sudo mkdir -p /etc/abdns && sudo cp config.example.toml /etc/abdns/config.toml
sudo abdns install        # launchd service, starts now and at boot
```

### From source

```sh
make release
sudo mkdir -p /etc/abdns
sudo cp -n config.example.toml /etc/abdns/config.toml
sudo nano /etc/abdns/config.toml
sudo make install         # binaries, manual pages, launchd service
```

### Linux

Linux needs systemd and systemd-resolved (`resolvectl`). NetworkManager (`nmcli`) is optional but recommended: abdns reads the network's DNS from its DHCP lease and gives it back when it stops.

```sh
make release
sudo mkdir -p /etc/abdns
sudo cp -n config.example.toml /etc/abdns/config.toml
sudo nano /etc/abdns/config.toml
sudo make install         # binaries, manual pages, abdnsd.service (systemd)
```

Notifications and the captive portal page need `notify-send` (libnotify) and `xdg-open` (xdg-utils) in a graphical session. The log is `abdns logs -f` (`journalctl -u abdnsd`).

### With nix-darwin (macOS)

The flake packages support Apple Silicon macOS and ARM64 and x86-64 Linux. On Intel macOS, use the source or release archive instructions above. The module prepares the editable config and service log before loading the daemon. If you omit `initialSettings`, create `configFile` before activation. Use `sudo abdns logs -f` to follow the service log.

```nix
# flake.nix
inputs.abdns = { url = "github:abnd-corp/Abdns"; inputs.nixpkgs.follows = "nixpkgs"; };
# modules
abdns.darwinModules.default
{
  services.abdns = {
    enable = true;
    # Written to /etc/abdns/config.toml only if it does not exist; edit that file afterwards.
    initialSettings = {
      network_services = [ "Wi-Fi" "USB 10/100/1000 LAN" ];
      server = [
        { name = "My resolver"; url = "https://203.0.113.5/dns-query"; }
        { name = "Mullvad"; url = "https://dns.mullvad.net/dns-query"; ip = "194.242.2.2"; }
      ];
    };
  };
}
```

At boot, the service waits for `/nix/store` to mount before starting.
To remove the nix-darwin service, set `services.abdns.enable = false;` and apply your configuration with `darwin-rebuild switch`.

### A secret DoH path (optional)

If your resolver protects its DoH endpoint with a secret path (`https://203.0.113.5/dns-query/<token>`), keep the token out of the configuration: give the server a `url` ending with `/` and a `token_file`, then:

```sh
sudo abdns token
```

Paste the token or full URL and press Enter. On macOS and Linux, terminal input is
hidden. The command also accepts one line from a pipe and requests a reload if Abdns
is running. New token files use mode 0600. Keep existing token files root-only. DoH
errors omit the URL.

## Configuration

`/etc/abdns/config.toml`, read again whenever it changes. Only `[[server]]` is required.

```toml
language = "en"           # notifications in "en" or "fr"
local_fallback = true     # network DNS as a last resort (captive portals)

[[server]]                # tried first
name = "Google"
url = "https://8.8.8.8/dns-query"

[[server]]                # tried if the first one fails
name = "Cloudflare"
url = "https://1.1.1.1/dns-query"
```

| Key | Default | Meaning |
|---|---|---|
| `language` | `"en"` | Notifications in `en` or `fr` |
| `local_fallback` | `true` | Allow a timed network DNS session after detecting a captive portal |
| `blocklist_file` | — | Optional on-device suffix blocklist |
| `listen` | `127.0.0.1:53`, `[::1]:53` | Listener addresses. Changes require a restart. System mode requires port 53 |
| `server` | — | DoH servers, in order: `name`, `url`, `ip` (required if the URL uses a host name), `token_file` |
| `network_services` | `["Wi-Fi"]` | macOS network services pointed to abdns (ignored on Linux: every physical interface the computer goes out by) |
| `state_dir` | `/var/run/abdns` | Status and forced mode. Changes require a restart |
| `clear_log` | `/var/log/abdns/clear.log` | Names sent in clear |

Google and Cloudflare are only well-known examples. Privacy-respecting fallbacks with no logs and no filtering include [Mullvad DNS](https://mullvad.net/en/help/dns-over-https-and-dns-over-tls) (`https://dns.mullvad.net/dns-query`, `194.242.2.2`), [DNS.SB](https://dns.sb) (`https://doh.dns.sb/dns-query`, `185.222.222.222`) and [Digitale Gesellschaft](https://www.digitale-gesellschaft.ch/dns/) (`https://dns.digitale-gesellschaft.ch/dns-query`, `185.95.218.42`).

### On-device blocking

Set `blocklist_file = "/etc/abdns/blocklist.txt"` and list one ASCII domain
suffix per line. The suffix `ads.example` blocks itself and its subdomains.
Blank lines and `#` comments are allowed. Run `abdns reload` after editing the
list. Blocked queries get a local NXDOMAIN before cache lookup or forwarding,
including during portal login. Use the same filtering policy on each DoH
upstream if you also rely on resolver-side filtering.

## Usage

```sh
abdns status                  # daemon status, active interface coverage, mode and resolvers
abdns test                    # test each upstream and send a fresh UDP query through the local listener
abdns check                   # validate the configuration file, like sshd -t
abdns mode local              # request a five-minute captive-portal session
abdns mode encrypted          # forbid plaintext fallback for ordinary names
abdns mode auto               # back to automatic
abdns reload                  # read the configuration again now
abdns logs -f                 # follow the service log
abdns --json status           # machine-readable output
```

Manual pages: `man abdns`, `man abdnsd`. Shell completion: `abdns completions zsh|bash|fish` (installed automatically by Homebrew and Nix). The plaintext query log defaults to `/var/log/abdns/clear.log`. The active and rotated plaintext logs are owner-readable. The service log reports write errors and notification titles without listing queried names. Notification summaries can omit names during bursts.

Notifications are shown through `osascript`: allow **Script Editor** in System Settings › Notifications. On Linux they go through `notify-send`, in the graphical session of the logged-in user.

### Private DNS zones

Add a `[[private_zone]]` rule to forward a suffix and its subdomains to a single DNS resolver.
The active default gateway and DHCP domain must both match. These are network hints and can be
spoofed, so use this with trusted networks. The longest matching suffix wins. Off-network or
if the private resolver fails, Abdns returns `SERVFAIL` without trying public DoH or portal DNS.
The local blocklist still applies. OS routes such as Tailscale split DNS can bypass the relay.

```toml
[[private_zone]]
suffix = "internal.example"
resolver = "192.168.1.1:53"
gateway = "192.168.1.1"
network_domain = "home.arpa"
```

### Explain DNS routing

`abdns explain host.internal.example` shows the daemon's current policy for that name
without making a DNS query. Add `--json` for structured output. The command requires access
to the running daemon's control socket. On macOS it also reports the best matching supplemental
resolver from the system DNS configuration, such as Tailscale. The system and relay results
describe different paths. App-specific DNS and interface-scoped lookups may use other routes.

### macOS menu bar

With nix-darwin, set `services.abdns.menu.enable = true;` to install the icon-bearing app
and launch it at graphical login. You can also build the app with `nix build .#menu`
on Apple Silicon.

For an Xcode build, run `make menu` with Xcode and XcodeGen, then open
`target/menu/Build/Products/Release/AbdnsMenu.app`. The menu displays the active
interface, current resolver, and DNS coverage. It uses the active system CLI for
the default nix-darwin configuration and the bundled CLI for other paths.
Pass `--config FILE` when starting the app manually for a custom configuration.

Mac administrators can open or retry captive-portal sign-in, switch between
**Automatic** and **Encrypted Only** under **DNS Mode**, and request a configuration
reload. **Retry Portal Sign-In** opens the sign-in page and renews the five-minute
window. These controls use the same protected daemon socket as the CLI and
require the daemon to be running. Read-only status remains available to other users.

## FAQ

**How do I use my own DNS-over-HTTPS server on macOS with a fallback?**
macOS encrypted DNS profiles accept a single server with no fallback. abdns sets the system DNS to a local client that tries your server first and your fallbacks next, in the order you write them.

**Does encrypted DNS work behind a captive portal (SNCF Wi-Fi, hotel, airport)?**
Abdns opens recognized HTTP portals when DoH is unreachable. Use the manual session for a portal it cannot detect.

**Which DNS resolvers are not censored in France?**
Your own resolver, or no-log resolvers outside French jurisdiction such as Mullvad, DNS.SB or Digitale Gesellschaft. Google, Cloudflare, Cisco and DNS4EU apply French blocking orders, and Quad9 leaves France on 24 November 2026.

**Are local names like `nas.lan` or reverse lookups of 192.168.x.x sent to the internet?**
Local names use network DNS in every mode. When no network resolver is known, the query fails locally. These names are excluded from the plaintext reports.

**Can I change servers without restarting?**
Yes. Abdns checks for edits roughly every 5 seconds. Use `abdns reload` to request a reload, including after a token-only change. Invalid changes leave the previous configuration active. Restart after changing the listener addresses or state directory.

**Does abdns work with a VPN?**
A VPN may provide its own DNS or take over the default route. DNS behavior while connected depends on the VPN's routing and DNS settings.

**What happens if abdns crashes?**
A sudden exit such as SIGKILL bypasses DNS restoration. The machine may keep pointing to the relay until the service restarts or DNS is reset manually.

**Do I need Nix?**
No. Homebrew, the release archive and `make install` work without it.

## Limitations

- macOS and Linux for now; Windows is planned (`src/platform/`).
- Linux: systemd-resolved is required. abdns takes over the physical interfaces (Ethernet, Wi-Fi) the computer goes out by, not VPNs, bridges or containers, which keep their own DNS. Abdns checks its settings roughly every 5 seconds.
- During a portal session, ordinary queries allowed by the local blocklist use network DNS. Those answers are outside the upstream resolver’s DNSSEC and filtering policy.
- On macOS, network DNS discovery uses the IPv4 DHCP lease. On Linux, it uses the DHCP lease when available and the systemd-resolved link settings otherwise.
- Browsers or apps with their own secure DNS setting, and iCloud Private Relay, bypass the system DNS. Set Firefox and Chrome secure DNS to "system".

## Compared with

| | abdns | macOS DNS profile | dnscrypt-proxy | AdGuard dnsproxy |
|---|---|---|---|---|
| Upstream selection | ordered preference with backoff | one DoH endpoint per profile payload | configurable load balancing | configurable upstream modes and a fallback tier |
| Encrypted fallbacks | yes | no | yes | yes |
| Captive portals | yes, automatic | no | no | no |
| Names sent in clear reported | yes | — | no | no |
| Local names kept local | yes | no | with rules | with rules |
| Configuration reloaded live | yes | — | no | no |

### DNS recovery after roaming

Only one Abdns daemon can manage system DNS at a time.

On macOS and Linux, the running daemon pauses periodic DoH health checks while there is no
default route. It checks again as soon as it detects a route.

Abdns saves the previous DNS settings before taking over. It reconciles them on restart,
clears fallback after a detected Wi-Fi association change on macOS, and preserves Linux
search domains during takeover.

## Development

```sh
make check                      # formatting, Clippy (warnings as errors), tests: what CI runs
make build
```

To try abdns without touching the system DNS, use a `listen` port above 1024 and run `cargo run --bin abdnsd -- --config my.toml --no-system`, then query it with `dig @127.0.0.1 -p <port> example.com`. Windows service integration is planned. Dependencies and their changelogs: [`docs/stack.md`](docs/stack.md); design decisions: [`docs/adr/`](docs/adr/).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: [SECURITY.md](SECURITY.md).

## License

abdns is free software under the [GNU Affero General Public License v3.0 only](LICENSE) (AGPL-3.0-only): you may use, study, modify and share it. If you distribute a modified version, or let other machines use a modified version over a network (for example as a DNS relay for an office), you must publish its source code under the same license.

The name "abdns" designates the official versions from this repository; a modified version must use another name.
