# Operations

German original: [docs/betrieb.md](../betrieb.md). Both files are kept in step; if they differ, the German one is the reference.

## Ports

| Port | Service | Note |
|---|---|---|
| 443 (or `listen`) | DoH | public, TLS |
| 853/tcp | DoT | public, needs a wildcard certificate |
| 853/udp | DoQ | optional (`doq_listen`), public, same certificate as DoT. The firewall must open UDP 853 separately |
| 53 | plain DNS | **do not** open to the internet (amplification attacks), LAN or loopback only; Ostrich only allows `dns_allow` anyway |
| 8080 (`admin_listen`) | admin and API | local only or behind a proxy with TLS |

## Reverse proxy (Caddy)

If a proxy already runs on port 443 on the server, it serves DoH and the interface under one domain, and Ostrich only listens internally. Example (replace the placeholders):

```
dns.example.com {
    # DoH
    handle /dns-query/* {
        reverse_proxy https://172.17.0.1:9453 {
            transport http {
                tls_insecure_skip_verify   # Ostrich's internal certificate, only on the host network
            }
        }
    }
    handle /healthz {
        reverse_proxy https://172.17.0.1:9453 {
            transport http {
                tls_insecure_skip_verify
            }
        }
    }
    # admin interface and API
    handle {
        reverse_proxy 127.0.0.1:8080
    }
}
```

Add to `ostrich.toml`:

```toml
listen = "172.17.0.1:9453"       # only the proxy's Docker network, not 0.0.0.0
trusted_proxies = ["172.17.0.0/16"]   # so that X-Forwarded-For counts for the client address
admin_listen = "127.0.0.1:8080"
```

With ACME configured Ostrich terminates TLS itself. With `tls_cert` and `tls_key` you replace that with your own files; with neither, DoH runs as plain HTTP (then `tls_insecure_skip_verify` and `https://` are not needed). DoT (port 853) and DoQ (UDP 853) listen directly, they cannot go through an HTTP proxy.

Important:
- If the proxy puts the admin interface on the internet, the login lock is the only protection. Use a long password (at least 10 characters are required). Or use SSO (Authentik, Keycloak) with password login switched off.
- `/metrics` and `/api/v1/` are not reachable without a token (404). Keep the tokens in `ostrich.toml` or a `.env`, never in the repository.
- Trust only your proxy's addresses (`trusted_proxies`), otherwise client addresses can be forged.

## Security

- The DoH key in the address is effectively an access token. Whoever knows it can use Ostrich and fill your log. It can be rotated in the settings (the old one stays valid for 7 days).
- Several users: by default the admin only sees counters from users, except for child profiles ([several users](configuration.md#several-users)). Users may only add public https lists, no file paths and no internal addresses.
- Query logs are sensitive. The default is 7 days. Set the scope to “Blocked only” or “Off” if you do not need the log.
- The container image normally runs without root; in Compose with host networking it runs as root only with `NET_BIND_SERVICE` and `cap_drop: ALL`, read-only, `no-new-privileges`.
- The upstream sees every domain. Quad9 and Cloudflare Security also filter malicious sites.

## Resilience

- Set `upstream_fallback` (or a fallback in the interface). Without a fallback DNS fails as soon as the upstream hiccups. Serve-stale only bridges names that are already known.
- iOS and Android do not fall back to a second DNS server while the DoH profile is active. If Ostrich goes down, the device has no internet. Monitor `https://dns.example.com/dns-query/_check` externally (a real DNS query, 503 on failure, see [Monitoring](#monitoring)) and plan a second node if that is not enough ([second node](configuration.md#second-node)). A second node on the same server does not protect against the server failing.
- Ostrich is nearly stateless: a restart takes seconds, the cache comes from disk, preheating refills it.

## Updates and backup

- Update with the button: under “Notices” (bell) a new version shows “Update to X.Y.Z”. See [update button](#update-button).
- Update by hand with the ready-made image: in the `deploy/` folder run `./update.sh X.Y.Z`. The script pulls the image first (if the version does not exist yet, nothing changes and Ostrich keeps running), backs up the database online with SQLite `.backup` to `data/backup/update-<old>-<time>/` (the last three are kept), sets `OSTRICH_VERSION` in `.env` and swaps the container. The gap is only the restart, a few seconds. If the new version does not start, the old one comes back with the backed-up data. The Compose file never builds by itself: if an image is missing, Compose aborts instead of stopping Ostrich and building. Without `OSTRICH_VERSION` the fixed tag in `docker-compose.yml` applies. `:latest` points to the last tested release, `:main` to the untested state of development (not for operation). A switch with no gap at all (two instances in parallel) is not possible: both would write the same database and state.
- Backup before every update: `data/ostrich.db` (profiles, devices, users, password hashes, settings) and `ostrich.toml`, best copied while Ostrich is stopped (SQLite in WAL mode: the files `ostrich.db-wal` and `-shm` belong to it). Or as a text file: `ostrich state-export data/ backup.toml`. Statistics and cache are expendable.
- On the first start of a version with SQLite an existing `data/state.toml` is taken over into `data/ostrich.db` (older states into the “Default” profile, no change in behaviour) and renamed to `state.toml.migrated`. It stays as a backup. The query log is taken over too: old `data/log/*.ndjson.gz` are read into `data/log.db` and renamed to `*.ndjson.gz.imported`. `log.db` is expendable (history only). To go back, rename the `.imported` files back; newer entries are lost.
- The container must be able to write to `data/` (`ostrich.db`, `ostrich.db-wal`, `-shm`, `log.db`). After a startup error, check the permissions of `data/` first.
- Moving to another server and partial transfers: Settings › Backup, see [configuration](configuration.md#backup-export-and-import). Before every import Ostrich makes a backup under `data/backup/` by itself.
- Rolling back to a version without SQLite: stop Ostrich, run `ostrich state-export data/ data/state.toml` (shows the current state) and set the image tag to the previous one. If you only want the file from the takeover, copy `state.toml.migrated` back, but you lose changes since the update.
- Restoring a backup (file from `data/backup/` or `state-export`): stop Ostrich, `ostrich state-import data/ <file.toml>`, start.
- Versions and changes: [Releases](https://github.com/0b-ivan/ostrich/releases) and `CHANGELOG.md` (German). The footer of the interface shows version and commit.

## Update button

Ostrich cannot replace itself and deliberately gets no Docker access: the Docker socket is root on the host, and behind a web interface on the internet a login bug would mean a takeover of the server. Instead there are two parts:

- **Ostrich** only drops the file `data/update/request.json` after the click (admin only, same-origin check). The version must be the newest one Ostrich knows from GitHub and newer than the running one.
- **Updater** (container `updater`, source in `deploy/updater/`, a shell script) has no port. It is the only one with the Docker socket and picks up the file. Flow: check the version (form `X.Y.Z`, published release on GitHub, no draft, no pre-release, newer than the running one, request not older than 10 minutes) → pull the image (if that fails, nothing was changed) → stop Ostrich → back up `data/` to `data/backup/update-<old>-<time>.tar.gz` (the last three are kept) → set `OSTRICH_VERSION` in `.env` → start → check `/healthz` from inside (three green answers, no container restart, up to 150 s). Otherwise: stop Ostrich, restore `data/` from the backup, set the old tag, start. The interface shows the result (`data/update/status.json`) under “Notices”.

Set-up (once, on the server): `git pull`, set `OSTRICH_DEPLOY_DIR=<absolute path of deploy/>` in `deploy/.env`, then `docker compose up -d` (builds the updater). The button appears as soon as the updater runs.

Limits:
- Only the image is swapped. If a release changes files in `deploy/` (Compose, Unbound), the release notes say so: run `git pull` first then.
- The updater runs as root with the Docker socket and has network access (the GitHub query; the Docker daemon pulls the image). If you do not want that, delete the `updater` block from `docker-compose.yml`. The button then disappears and updates are done by hand.
- It rolls back to the previous version, not further. The result after a failure is under “Notices” and in `docker compose logs updater`.
- If the old version does not come up after the rollback either, the state stays as it is (status “Failed”, the backup is in `data/backup/`).
- To try it without Docker: `tests/updater.sh` (a Docker stand-in).

## Smoke test after an update

`scripts/smoke.sh <DoH URL> [admin origin]` needs Python 3 and the full HTTPS address of a test device. Treat that address as confidential. The script needs no API or metrics access. It changes no settings. Queries show up in the statistics and possibly the log as usual.

It requires an existing block for `blocked.test` with NXDOMAIN. The test expects 200 on `/healthz`, an A record for `example.com`, NXDOMAIN for `blocked.test` and 404 on `/metrics` without a login. NXDOMAIN alone proves no filtering for a reserved domain. The [container test](development.md#testing) therefore uses its own upstream that only answers the allowed query.

With separate ports, give the admin origin with scheme and port as the second argument. Otherwise the script checks `/metrics` on the DoH origin. A pure DoH listener returns 404 there regardless of admin access.

## Troubleshooting

| Observation | Possible cause |
|---|---|
| `/healthz` 503 | both upstreams failed last, check the network |
| Wildcard certificate fails | Cloudflare token without DNS:Edit, or wrong zone; try `acme_directory = "staging"` first |
| DoQ does not connect | UDP 853 not open in the firewall (TCP 853 is not enough), `doq_listen` missing, or the client cannot do DoQ (not built into iOS, Android, Windows) |
| DoT does not connect | wildcard certificate missing or `dot_domain` does not match the hostname |
| `/api/v1/…` returns 404 | `api_token` missing, shorter than 32 characters or wrong |
| Client address in the log is the proxy's | `trusted_proxies` does not contain the proxy |
| Statistics show no response times for old days | response times have only been collected since the update |
| The interface is in the wrong language | use the DE/EN switch; it is saved per user. Without a saved choice the browser's `Accept-Language` decides |

## DoQ (DNS over QUIC)

With `doq_listen = "0.0.0.0:853"` and `dot_domain` Ostrich listens on UDP 853 (RFC 9250). Host names, certificate, device keys, filter chain, request limit and log are the same as for DoT; the log and the device table show “DoQ”. Revoking a key also takes effect on open connections. Against spoofed sources Ostrich demands an address check (QUIC Retry) before it answers, so the first connection takes one extra round trip.

- **Firewall:** UDP 853 must be opened separately, TCP 853 (DoT) is not enough. With Compose and `network_mode: host` nothing else needs to change.
- **Clients:** iOS, Android, Windows and systemd-resolved **cannot** do DoQ. You need the AdGuard apps (“Custom DNS server” with `quic://<device>--<key>.<dot_domain>`), `dnsproxy` or, for testing, `kdig @<host> +quic example.com`. For a phone without an extra app, DoH and DoT remain. The device page shows the DoQ address and says so too.
- **Turning it off:** empty `doq_listen` and restart. There is deliberately no switch in the UI, same as for DoT.
- **Monitoring:** Uptime Kuma has no UDP monitor; the DoH check (`/dns-query/_check`) covers Ostrich, not the firewall rule for UDP 853.

## Block suggestions

Ostrich suggests to every user which allowed domains they should block. A suggestion appears when a device has requested a domain at least 3 times in the log, it was not blocked, and the services database (AdGuard companiesdb, see [Configuration](configuration.md)) lists it as advertising, web analytics, telemetry or app analytics. The suggestions are shown per profile under “Notices” (bell) with company, purpose, number of requests and device.

- “Block” adds the domain (with its subdomains) as a block rule to exactly this profile. “Keep” remembers the rejection, the domain will not come back for this profile. Ostrich never changes anything by itself.
- Everyone only sees suggestions for their own profiles, built from the requests of their own devices. The admin sees those for their own profiles, never those of users. Only the admin changes child profiles, so Ostrich suggests nothing there.
- Only what the profile does **not** handle today: Ostrich checks every suggestion against the profile's current filter (lists, categories, services, security, allow and deny rules including subdomains, exception lists, also schedule-based blocks). What is blocked or explicitly allowed by now does not appear, even if it passed earlier in the log.
- Main sites and services people use directly are never suggested. The companiesdb lists e.g. google.com, facebook.com or bing.com as advertising. So every domain whose company also runs services for direct use (video, customer contact, social, e-mail, miscellaneous) is dropped, plus a fixed list of well-known main sites (also country versions such as google.de). This is deliberately cautious: some real trackers of these companies (doubleclick.net) are not suggested either, an ad list catches those.
- “Block” blocks the domain **with all its subdomains**.
- **What blocking does.** Under each suggestion a fixed note per category (advertising, web analytics, telemetry, app analytics) says what blocking usually does. It comes from Ostrich, not from the AI.
- **Explain.** If the AI is on and the budget is not empty, there is an “Explain” button. It asks the AI who is behind the domain and what may stop working if blocked, and sends only the domain name with company and category from the database, never device, user or time. The cost goes to the user's budget. Only domains currently suggested to the user can be explained.
- **The explanation is stored afterwards** in the database (`data/services/ai.db`, table `ai_explain`), identical for all users and with no link to user or device. It is shown even when the AI is off, with its date. The AI is not asked again for the same domain.
- **Expiry like a DNS TTL.** An explanation is valid for 90 days (14 days if the AI was unsure) and immediately invalid when company or category of the domain change in the services database. Expired explanations stay visible (“outdated”) and are renewed in the background, but only when someone views the notices and the AI may be used (on, budget and daily limit not reached). Otherwise the old text stays. Renewals cost like any request. The admin can request a new explanation at any time with “Explain again”.
- **List instead of single blocks.** If a category the profile does not use yet covers at least 3 and at least half of the suggested domains (“The list Ads would already have blocked 34 of these 40”), it appears on top as a one-click switch-on. Only categories the server has already loaded (because some profile uses them) are measured. Ostrich downloads nothing for a suggestion.
- **Test for 24 hours.** “Test 24 h” blocks the domain for a day and lifts the block by itself afterwards. The notices ask whether everything worked: block permanently or undo (after expiry, for 7 days: “Block permanently after all” or “Hide”). Ostrich cannot tell by itself whether an app breaks; DNS only sees queries.
- Domains with a rule in the profile (allow or block, also as parent or subdomain) do not appear. Without a log (mode “off” or “blocked only”) there are no suggestions, and none without a loaded services database (`services_db = false`).
- The selection only follows the database, not the AI classification. False hits are possible (some services need their telemetry domain), which is why the user decides.

![Block suggestions on the desktop](../img/en/block-empfehlungen.png)

## Country blocking

Per profile under Security, off by default. Two ways that complement each other:

- **By ending** (`ru`, `cn`): blocks names like `shop.ru` right away, no database needed. It is a name match like a list.
- **By server location** (`RU`, `CN`): blocks names whose answer address lies in one of the countries according to the location database, even if the name ends in `.com`. This can only happen after resolution. Ostrich checks it for the profile on every delivery, including cache hits. The shared cache stays unchanged, other profiles get the same answer as before. The location database (about 130 MB) only exists when the map is on. Without it only the block by ending works, and the interface says so.

Allow rules always win. The log says “Land: .ru” or “Land: RU”. The location of an address is an estimate, and many normal services run in the USA or Ireland. Blocking them shows a warning and will break apps.

## Anomaly detection

Fixed rules, no AI, and it **never blocks**: it only reports (bell and ntfy, kind “Unusual DNS behaviour” in the notification settings). Counting happens per device in windows of 10 minutes, in memory only. Three rules:

- **Many NXDOMAIN:** at least 80 queries, half or more answered “does not exist”. Typical for malware with a domain generator, but also for broken apps.
- **DNS tunnel:** at least 30 different names with a label of 20 characters or more under one domain. Some services (security checks, cloud storage) look exactly like this and are harmless.
- **Outlier:** more than 8 times the device's own usual volume (at least 1000 queries). Only after one day of observation, so a new device does not stand out right away.

“Device asks for a new domain” is deliberately not reported, it happens all the time. The same device and kind are reported at most every 6 hours. The baseline lives in memory only and starts over after a restart.

**The first 14 days run silently.** Findings are only counted. After that Ostrich reports, and once it tells you how many findings the silent phase had. If there are many, the rules are too sensitive for your network.

Who sees what: users only see findings for their own devices, with the domain. The admin sees findings for all devices, but for users who do not share their log only device name and counters, never the domain. This also applies to the ntfy message.

## Own resolver (Unbound)

By default Ostrich asks a DoH provider (Quad9) that sees every domain. The Compose file therefore also starts Unbound, a local recursive resolver with DNSSEC. It only listens on `127.0.0.1:5335`, its configuration is in `deploy/unbound/unbound.conf`.

It is only used when you want it:

1. Ostrich feeds it the most requested domains from your statistics (every 30 minutes) and keeps comparing it with the upstream that is currently active.
2. “Warm” means: at least 50 samples and 30 minutes of observation, at least 98 % answered, median at most 1.25 × the active upstream + 10 ms.
3. Then the recommendation appears via the bell under “Notices” with the button “Switch to Unbound”. The previous upstream stays as fallback. Ostrich never switches by itself.

Users get the recommendation too, but per profile and based on their own traffic: Ostrich feeds Unbound the profile's most requested domains from its log (last 7 days, at least 30, at most 150 domains) and compares with the profile's upstream by sampling. After at least 30 minutes and 30 samples (98 % answered, at most 1.25 × as slow + 10 ms) the user's bell shows “Unbound is warm for <profile>” with the button “Switch profile to Unbound”. If the log is off, there is no recommendation. The domains do not leave the server and appear nowhere in the interface.

The status (reachable, preheated, samples, medians) is shown on the notices page (bell), even without a recommendation. It is also in `GET /api/v1/notifications`.

- Unbound asks the root and domain servers directly, unencrypted. Your hoster sees these queries, Quad9 no longer does. Quad9's filter for malicious sites is gone; lists such as HaGeZi TIF catch most of it.
- Memory: roughly 60 to 100 MB more (an estimate from the cache sizes in the configuration, not measured).
- Not wanted: delete the `unbound` block from `docker-compose.yml` and set `shadow_upstream = ""`. Without a running Unbound Ostrich only checks every 10 minutes and is otherwise silent.
- Second node (`sync_from`): the upstream choice is sent along. If Unbound does not run there, the node falls back to the fallback.

## Monitoring

Settings → **Monitoring** (admin only) has two parts.

**Notifications.** Ostrich sends messages through [ntfy](https://ntfy.sh) (free, no account, can also be self-hosted) and/or a webhook. Everything is set up in the interface, there are no config keys. A run every 30 seconds reports **changes** only, never the same state twice:

| Kind | When |
|---|---|
| Upstream | the main upstream, or all upstreams, fail two checks one minute apart (Ostrich queries them itself, independent of traffic); then the all-clear |
| New version | once per version, only while the version check is on |
| Certificate | 14 and 3 days before expiry (renewal starts at 30 days, so the message means it is not working) |
| List update | a blocklist could not be loaded (the error text stays German) |
| Rate limit | more than 1000 dropped queries in 5 minutes, then one hour of quiet |

Each kind can be switched off on its own; “Send test message” always goes to all channels, and the page shows the latest deliveries with their errors. A failed delivery is retried once after 5 seconds. The language of the messages (German/English) is a separate setting. Messages never name domains from the log.

- **ntfy**: server (empty = `https://ntfy.sh`), topic, optional access token. Ostrich sends JSON to the server (priority 3 normal, 4 warning, 5 outage). On ntfy.sh the topic is the only password: use a long random one (the page suggests one).
- **Webhook**: JSON via POST with `source`, `version`, `event` (`upstream_down`, `upstream_partial`, `upstream_ok`, `update_available`, `cert_expiring`, `list_failed`, `rate_limit`, `test`), `kind`, `level` (`ok`, `info`, `warning`, `critical`), `title`, `message`, `time` (Unix seconds). Also `text` and `content` with “title: text”, so Slack, Mattermost and Discord show the message directly.
- Topic, token and webhook address live in the database, are not in the backup file and are never shown again in the interface (leave empty = keep).

**Uptime Kuma.** `GET /dns-query/_check` resolves `example.com` through the upstream chain of the default profile, bypassing the cache, without log or statistics, and checks the answer like any other. Response `200 dns ok 23 ms` or `503 dns fail: <reason>`. It needs no key (it reveals nothing but ok/failure); the result is kept for 10 seconds, so frequent polling does not load the upstream. The path sits under `/dns-query` so that a reverse proxy that only forwards this path to Ostrich takes it along. It covers reverse proxy, certificate, Ostrich and upstream. The page shows the values for the configured domain, ready to copy: monitor type “HTTP(s) - Keyword”, URL, keyword `dns ok`, interval 60 s. For DoT add a “TCP Port” monitor on port 853. If Kuma runs on the same server as Ostrich it does not notice a server outage: monitor from outside as well. `/healthz` stays (process is alive; on the DoH port 503 when no upstream is reachable).

## Notices

The bell in the header next to “Sign out” shows a counter as soon as something is open: a new version is available, Unbound is warm. Every notice can be dismissed. The version check asks GitHub for the latest release every 6 hours and can be switched off on the page.
