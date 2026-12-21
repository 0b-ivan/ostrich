# Architecture

German original: [docs/architektur.md](../architektur.md). If they differ, the German one is the reference.

Ostrich is a single process (Rust, tokio). It contains resolver, filter, cache, log, statistics and the admin interface. State lives in SQLite (`ostrich.db`, `log.db`) and a few JSON files under `data/`.

```
Device ── DoH (HTTPS) ──┐
Device ── DoQ (853/udp)
Device ── DoT (853) ────┼─► identify device/key ─► Resolver ─► Filter ─► Cache ─► Upstream (DoH)
LAN ───── DNS (53) ─────┘                              │           │        │
                                                       ▼           ▼        ▼
                                                Log + statistics  Block answer  Answer check
```

## Life of a query

The resolver (`src/resolver.rs`) knows no HTTP. It gets bytes and returns bytes.

1. **Identify the device** (`src/ident.rs`, `src/net.rs`). With DoH the key sits at `/dns-query/<key>`, with DoT and DoQ (`src/doq.rs`) in the server name `<key>.<dot_domain>`. For the shared access there is additionally `/<device>` at the end of the path or `<device>--` before the key in the server name. A wrong or missing key gives 404 on DoH. Port 53 knows no devices and only admits allowed networks (`dns_allow`).
2. **Profile** (`src/profiles.rs`). Every device belongs to exactly one profile. The profile supplies the filter, safe search and the answer-check settings. An unknown device or the legacy access gets “Default” (for the legacy access the name from the address is only a label marked with `~`). Profiles are recompiled on every change and swapped atomically.
3. **Filter** (`src/filter.rs`) checks the name and all parent names in the order: allow and category exceptions, deny, blocklists, active time windows. A block yields NXDOMAIN, a null address or REFUSED, depending on the setting. The query never reaches the cache. Every block set carries a display name (`Timed.label`) that appears in the log as the block source.
4. **Safe search** (`src/safesearch.rs`). For selected search engines Ostrich answers A and AAAA with a CNAME plus answers for the target. HTTPS queries get an empty answer. This branch uses cache and upstream separately and skips the regular answer check.
5. **Cache** (`src/cache.rs`). The key consists of name, type, class and DO bit. On a hit the query does not wait for the upstream.
6. **Upstream** (`src/upstream.rs`). Ostrich builds the request anew: question, ID, RD and DO bit of the client, nothing else (no EDNS options such as client subnet, cookie or padding). Then it asks the DoH targets by POST in the configured order. After an error the target moves to the end for 30 seconds. As soon as one target answers, the search ends.
7. **Answer check** (`src/inspect.rs`). For regular answers from the cache or the upstream Ostrich checks CNAME and HTTPS/SVCB targets and private addresses, including `ipv4hint` and `ipv6hint`. With an allow rule or a category exception for the requested name this check is skipped. Local zones may return private addresses.
8. **Log and statistics.** The log follows the configured scope. The statistics count independently of it. With location lookup active, the map gets target and device.

A new filter rule takes effect immediately, even for names that are already cached.

## Filter and lists

- Own lists and categories without a schedule share one set (`DomainSet`, sorted 64-bit hashes). Categories with a schedule each have their own set. Services come from the built-in catalogue. Time windows follow local time and may cross midnight.
- Formats per line are hosts, plain domain or AdBlock. A plain domain list may also contain single TLDs. For `||domain^` the name ends at the caret. Options after it are not evaluated. Paths and options directly after the name without a caret are skipped by the parser.
- An update rebuilds the sets and swaps the filter atomically (`arc-swap`). Reading the filter needs no lock. Rule changes keep using the existing list sets.
- If a list download fails, the error stays visible in the list view (`error` in the API).

## Profiles, users, second node

- **Templates and backup** (`src/templates.rs`, `src/backup.rs`, `src/backupui.rs`): templates build a profile from existing building blocks. The export writes parts of the state as JSON. The import checks the file and first computes a new state (`backup::plan`), saves the old one to `data/backup/` and then applies it (`backup::apply`, then `sync::refresh_live`).
- **Profiles** (`src/state.rs`, `src/profiles.rs`): rules, lists, categories, services, safe search, rebinding and time windows apply per profile. Schedules are global and only used through their ID. The blocklists exist only once in memory (`App.sets`, one `DomainSet` per source URL), even if several profiles use them. Old `state.toml` files are taken into the database at start and become the profile “Default” (`State::migrate`).
- **Users** (`src/users.rs`): a profile can belong to a user. Members see and change only their profiles and devices. The check sits centrally before routing (`users::check`), the views filter through `State::scoped`. The admin interface knows who is asking through a task variable (`admin::who`). Child profiles are changed only by the admin, who always sees their log. Of everyone else he only sees entries the user shares (`State::admin_sees_device`).
- **Second node** (`src/sync.rs`): a follower node fetches `GET /api/v1/sync` from the main node and replaces its shared state (everything except admin password, statistics, log, cache).

## Interface language

The interface exists in German and English (`src/i18n.rs`). The German text in the source is the catalogue key, as in gettext. `src/i18n/en.tsv` (`german<TAB>english`) is compiled into the binary with `include_str!`, so there are no files at run time. Which language applies is decided in `admin::route`: saved choice (`State.lang` for the password admin, `User.lang` for accounts and SSO admins), then the cookie `ostrich_lang`, then `Accept-Language`. The result is stored in a task-local variable (`i18n::with_lang`), so `tx()` and friends need no parameter. See [development](development.md#translating-the-interface) for how to translate.

## Estimated saved data

DNS sees no data volumes, so the number is an **estimate** and marked as such in the interface (`src/savings.rs`). Every query that an ad or tracker set blocked is counted (own lists and the category “Ads and trackers”, `filter::Kind::Werbung`), per device and per profile (`stats::note_ads`). Multiplied by a fixed assumption per query: 3 KiB (lower bound), 20 KiB (middle), 60 KiB (upper bound). The values are **not measured** but an order of magnitude: a tracking pixel is tiny, a banner with an image a few tens of KiB, video ads much more. For the overall size of web pages see the [Web Almanac, Page Weight](https://almanac.httparchive.org/en/2024/page-weight). Services, adult content, gambling and security do not count, because they do not target data savings. The per-profile numbers apply to the profile at the time of the query. For more precise values change `savings::PER_BLOCK`.

Loading blocked domains once beforehand to measure their size does not work: a domain is not a URL, trackers often only answer concrete requests, and the server would fetch third-party sites.

## Cache

- TTL at least 20 s, at most 6 h. NXDOMAIN and empty answers at most 60 s. TTLs in answers count down.
- **Serve-stale** (RFC 8767): expired entries are served immediately with TTL 30 s until `serve_stale_hours` after expiry and refreshed in the background, at most one refresh per entry at a time.
- **Prefetch**: if an entry is requested in the last tenth of its lifetime and was already requested at least twice, it is refreshed in the background. At most `prefetch_max` at once.
- **Preheating** (`preheat_top`): after the start Ostrich resolves the most requested domains of the last 7 days (from its own statistics) ahead of time (A, AAAA, HTTPS), throttled to 4 simultaneous queries and one new one every 25 ms. Nothing is logged or counted as a query.
- **Backup**: the cache is saved as `data/cache.json` every 10 minutes and on shutdown and loaded at start. Afterwards the hit rate is high immediately.
- Eviction takes what has expired first, then the least recently used entry.
- Errors in prefetch and preheating are counted separately from upstream errors (“Background errors”), because no query failed because of them.

## Log and statistics

- **Query log** (`src/querylog.rs`): a RAM ring buffer (`log_ring`) for the interface, plus the SQLite database `log.db` (`src/logdb.rs`, table `log` with indexes on time, device and action), written every 10 seconds in one transaction, never in the DNS path. The log page searches the database with a filter, limited to the devices the requester may see (admin: all except devices of users who do not share their log; user: own devices). Retention `log_retention_days`, cleaned daily. The storage sits behind the trait `LogStore`. Scope: off, blocked only, all. The client address is never stored.
- **Statistics** (`src/stats.rs`): counters and top lists per day in the configured time zone, 30 days, saved every 5 minutes as `data/stats.json`. Per hour additionally queries, blocks, errors and **response time buckets** (14 ranges from under 0.1 ms to over 1 s, split by cache and upstream). Single queries are not stored, so the file stays small. Median and p95 are estimates from the buckets (middle of the range).
- Times are stored in UTC, date and hour of the display follow `timezone`.

## Admin interface, API

- Server-side generated HTML (`src/views.rs`, `src/admin.rs`), CSS and font are embedded. Charts (`src/charts.rs`) are server-side SVG without script. The content security policy forbids inline CSS, hence SVG attributes only.
- Sign-in: password (PBKDF2-SHA256, 600,000 rounds, hashed in `ostrich.db`; older hashes are renewed at login) for the admin and for users, session cookie, lock per address after 5 failed attempts for 15 minutes, with many failed attempts overall only a stronger brake, never a lock for everyone (the peer comes from the connection, `X-Forwarded-For` only counts from `trusted_proxies`), origin check on POST.
- REST API (`src/api.rs`): bearer token, no cookie, hence no CSRF topic. The CLI (`src/ctl.rs`) is a thin client on top of it.

## Map

The map is always built in and off by default. If it is active through `map_enabled` or the settings, Ostrich looks up country and city of the target IP in the location database for allowed answers (DB-IP Lite City, loaded monthly into `data/geo/`, roughly 130 MB download, estimated 100 to 200 MB RAM, not measured). Blocked queries have no location. The map itself is server-side generated SVG (Natural Earth, public domain). The live view fetches new queries through `/map/events` and shows no domains, only device and target place. With `prefers-reduced-motion` the pulses and animations stay off, and they stop live when the setting changes.

## Files under `data/`

| File | Content |
|---|---|
| `ostrich.toml` | config (yours) |
| `ostrich.db` (SQLite) | profiles with rules and lists, devices (keys as hash), users (password hash, language), admin password hash, settings changed in the UI |
| `stats.json` | statistics, 30 days |
| `cache.json` | cache backup |
| `log.db` | query log (SQLite). Old `log/*.ndjson.gz` are imported at start and become `*.imported` |
| `list-*.txt` | downloaded blocklists |
| `geo/` | location database (only with the map) |
| certificates | with ACME |
