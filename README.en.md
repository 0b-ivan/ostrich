<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/wordmark-light.svg">
  <img src="docs/img/wordmark-dark.svg" alt="Ostrich" width="240">
</picture>

**Head in the sand, ads gone.**
Your own DNS filter: DoH and DoT, one binary, no third party in between.

[![CI](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/0b-ivan/ostrich/actions/workflows/ci.yml)
[![Image](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml/badge.svg?branch=main)](https://github.com/0b-ivan/ostrich/actions/workflows/image.yml)
[![Version](https://img.shields.io/github/v/release/0b-ivan/ostrich?label=Version)](https://github.com/0b-ivan/ostrich/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0%20%2B%20commercial-blue)](#license)
[![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)](https://www.rust-lang.org)
[![Container](https://img.shields.io/badge/ghcr.io-0b--ivan%2Fostrich-2496ed?logo=docker&logoColor=white)](https://github.com/0b-ivan/ostrich/pkgs/container/ostrich)
[![Platforms](https://img.shields.io/badge/amd64%20%C2%B7%20arm64-lightgrey)](docs/en/development.md)

[Deutsch](README.md) · **English**

</div>

![Ostrich: log, map, statistics](docs/img/en/log.png)

## Why Ostrich

A network DNS filter is convenient, but it has a catch: the provider sees every domain you visit, and the free tier runs out sooner or later. Ostrich turns that around. You run the filter yourself, you own the log and the statistics, and you decide who still sees your queries in the end (only the upstream you choose, Quad9 by default).

- **Fast.** Answer cache with serve-stale, prefetch and preheating. Cache hits take about 1.4 ms, faster than NextDNS and Cloudflare in our measurement ([measurements](docs/messwerte.md), German).
- **Small.** One static Rust binary, server-side HTML, no external database. Image for amd64 and arm64.
- **Per device and per profile.** Every device has its own key in the address and belongs to a profile with its own rules, lists, services and safe search. “Kids” blocks TikTok, “Default” does not. You revoke access with one click.
- **For you and your people.** More users get their own login and their own profiles. You only see counters from them unless they share their log. Only you change child profiles.
- **Honest.** Meant for one operator with family and friends, not as a service for strangers. There is no fallback to another DNS server on the device: if Ostrich goes down, you notice. That is what `/healthz`, a second upstream, a second node and metrics are for.
- **Two languages.** The web interface speaks German and English. It follows the browser language, and each user can switch it with the DE/EN switch (the choice is saved per user).

## Features

| | |
|---|---|
| **Protocols** | DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250, optional), plain DNS only for allowed networks |
| **Profiles** | Rules, lists, categories, services, security, safe search and schedules per profile. Each device belongs to exactly one profile, switching applies immediately |
| **Templates** | When creating a profile: “Ads only”, “Default”, “Strict (security)”, “Child”, “Focus (work)” |
| **Monitoring** | Messages through ntfy (free, no account) and a webhook for an upstream outage, an expiring certificate, a new version, a failed list update and a conspicuous rate limit; test button. Plus an end-to-end check `/dns-query/_check` for Uptime Kuma with ready-made monitor values |
| **Backup** | Export and import of the configuration (everything or parts: profiles, rules, lists, devices, users, settings) to move to another server, with a preview and an automatic backup before the import. Also via API and `ostrich ctl` |
| **Users** | own login (password), own profiles and devices, log sharing per user, child profiles only changeable by the admin. Optional sign-in via SSO (OIDC, e.g. Authentik) with roles from groups (client secret in the interface or via `.env`); password login can be switched off afterwards |
| **Filter** | Blocklists (hosts, AdBlock, domain lists) with auto-update, allow and deny list, configurable block response |
| **Categories** | Switches for ads and trackers, adult content, gambling (HaGeZi lists), a schedule per category is possible |
| **Services** | Block 18 services (TikTok, Instagram, YouTube, Netflix, Discord …), with schedules (“except 6–8 pm”) |
| **Security** | Threat feeds, newly registered domains, DynDNS, malware hosters, abused TLDs, crypto mining, tunnel services, IPFS gateways, rebinding protection |
| **Safe search** | Google, Bing, DuckDuckGo and YouTube (moderate or strict) enforced via DNS |
| **Protection** | CNAME cloaking, HTTPS/SVCB targets and DNS rebinding are checked, upstream answers are validated |
| **Upstream** | Quad9, Cloudflare, NextDNS, your own DoH server or local Unbound (recursive, DNSSEC, included with the Compose file), with a fallback and a test before saving |
| **Second node** | A follower node fetches profiles, devices and rules from the main node and takes over if it fails |
| **Log** | Live RAM buffer plus SQLite (`data/log.db`): searchable by domain, device and action over the whole retention period with “Older queries”, retention adjustable or off. A block names its source (list, category, service), and each row has “Allow” or “Block”, also on a phone |
| **Services in the log** | The log names service, company and purpose for many domains ("Sentry · error reports"): about 140 own labels plus company data from AdGuard's companiesdb (CC BY-SA 4.0, loaded at run time). Optionally an AI (OpenRouter or your own Ollama) classifies unknown domains, domain names only, with a daily limit, token and cost counter (in US dollars), monthly budget in total and per user, and kill switch. Switch, endpoint, model and key are set under Settings → AI. It never blocks |
| **Statistics** | Live tiles (requests per minute, active devices and users, block rate) with a 24-hour history; users see only their own devices, the admin sees everyone; queries, block rate, cache ratio, response times (median, p95) per hour, estimated data saved in total, per profile and per device (an estimate, not a measurement) |
| **Map** | Live world map of queries by the location of the destination servers, can be switched off |
| **Devices** | own key per device, table with activity, profile, delete and re-register, instructions for iOS, Android, Windows, Linux, browser. Apple profiles are signed with the TLS certificate (“Verified” instead of “Not signed”) |
| **Interface** | Web interface (also on a phone) with a start page and the tabs Log, Statistics, Filter, Devices, a user menu for settings and sign-out, in German and English; REST API, `ostrich ctl`, Prometheus metrics |
| **Notices** | Bell in the header: new version (with an update button), recommendation for the local resolver (Unbound), block suggestions for trackers your devices were allowed to reach (for every user, own profiles only) |
| **TLS** | own certificate or Let's Encrypt (wildcard via DNS-01 with Cloudflare) |

Not included, on purpose: DHCP, authoritative DNS, running it as a service for strangers.

## Interface

| Log | Profiles |
|---|---|
| ![Log](docs/img/en/log.png) | ![Profiles](docs/img/en/profile.png) |

| Rules per profile | Users |
|---|---|
| ![Rules](docs/img/en/regeln.png) | ![Users](docs/img/en/nutzer.png) |

| Lists (categories, services, schedules collapsible) | Statistics |
|---|---|
| ![Lists](docs/img/en/listen.png) | ![Statistics](docs/img/en/statistik.png) |

| New profile from a template |
|---|
| ![New profile](docs/img/en/profil-neu.png) |

| Map | Devices |
|---|---|
| ![Map](docs/img/en/karte.png) | ![Devices](docs/img/en/geraete.png) |

| Settings | Backup (export and import) |
|---|---|
| ![Settings](docs/img/en/einstellungen.png) | ![Backup](docs/img/en/sicherung.png) |

On a phone:

<img src="docs/img/en/log-handy.png" width="180" alt="Log on a phone"> <img src="docs/img/en/listen-handy.png" width="180" alt="Lists on a phone"> <img src="docs/img/en/karte-handy.png" width="180" alt="Map on a phone"> <img src="docs/img/en/geraete-handy.png" width="180" alt="Devices on a phone"> <img src="docs/img/en/profile-handy.png" width="180" alt="Profiles on a phone">

The pictures show demo data, no real keys or addresses.

## Quick start

You need a server with Docker, a domain at Cloudflare (for the wildcard certificate) and a Cloudflare API token with Zone:Read and DNS:Edit.

**1. Create the configuration**

```sh
git clone https://github.com/0b-ivan/ostrich && cd ostrich/deploy
mkdir -p data
cp hetzner.example.toml data/ostrich.toml        # replace DOMAIN and YOU@MAIL
echo 'CLOUDFLARE_API_TOKEN=...' > .env
```

**2. Start**

```sh
docker compose up -d
docker compose exec ostrich cat /data/erststart-passwort.txt   # first password, deleted after you change it
```

`dns.example.com` and `*.dns.example.com` point to the server with an A record, without the Cloudflare proxy. Test first with `acme_directory = "staging"`.

**3. Register a device**

Open the admin interface at `http://127.0.0.1:8080` (SSH tunnel), add a device under “Devices” and follow the instructions for the operating system. On an iPhone a QR code is enough.

**4. Profiles and users (optional)**

Under “Filter” › “Profiles” you create more profiles (for example “Kids” as a copy of “Default”) and assign devices under “Devices”. Under Settings (user menu) › “Users” you create family or friends with their own login. More in [Configuration](docs/en/configuration.md#several-users).

**Update**

```sh
./update.sh X.Y.Z     # in the deploy/ folder: pull the image, back up the database online, swap (gap is only the restart), roll back on failure
```

Or with the button: bell › Notices › “Update to X.Y.Z”. A small updater container (the only one with the Docker socket) backs up `data/`, swaps the image and rolls back if the new version does not become healthy. More in [Operations](docs/en/operations.md#update-button).

Ready-made binaries for amd64 and arm64 and the changelog are on [Releases](https://github.com/0b-ivan/ostrich/releases).

Behind an existing reverse proxy or without Docker: [Operations](docs/en/operations.md) and [Development](docs/en/development.md).

## Language of the interface

The interface comes in German and English; the texts are compiled into the binary (no extra files). Order of choice: the saved choice of the signed-in user, then the cookie of the DE/EN switch, then the browser's `Accept-Language` header (English for any language other than German, German if the header is missing). The switch sits in the header, on the sign-in page in the footer. Not translated: REST API messages, `ostrich ctl` help, log lines on the console, and names you type yourself (profiles, devices, schedules). The documentation is available in both languages (this file, `docs/en/`); the API reference and measurements are German only.

## Measurements in short

Cache hits over DoH, median, measured from the server:

| Ostrich | NextDNS | Cloudflare | Quad9 |
|---|---|---|---|
| 1.4 ms | 3.2 ms | 7.0 ms | 21.8 ms |

On cache misses the upstream decides the time (Quad9 filters malicious sites but is the slowest). Method, limits and resource use: [measurements](docs/messwerte.md) (German).

## Documentation

- [Configuration](docs/en/configuration.md): all options
- [Operations](docs/en/operations.md): ports, reverse proxy, security, updates, troubleshooting
- [REST API, CLI, monitoring](docs/api.md): all calls and commands (German descriptions)
- [Changelog](CHANGELOG.md) (German) and [roadmap](docs/roadmap.md) (German)
- [Architecture](docs/en/architecture.md): flow of a query, filter, cache, log, map
- [Measurements](docs/messwerte.md) (German)
- [Development](docs/en/development.md): building, tests, CI and release, translating the interface

## License

Ostrich is dual-licensed:

- **Open source:** [AGPL-3.0-only](LICENSE). You may use, change and share Ostrich freely. If you offer a modified version to third parties over a network, you must make its source code available under the same license.
- **Commercial:** If you need Ostrich without the AGPL obligations, for example in a closed product or as a service without disclosing the source code, a commercial license is available on request: [info@obivan.org](mailto:info@obivan.org).

The interface embeds the font JetBrains Mono (SIL Open Font License 1.1, [license text](assets/jetbrains-mono-OFL.txt)). It is not loaded from a CDN.

Contributions from third parties need the [Contributor License Agreement (CLA)](CLA.md). It grants the maintainer the rights needed for dual licensing. More under [Contributing](CONTRIBUTING.md).
