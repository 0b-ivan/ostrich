# Configuration

German original: [docs/konfiguration.md](../konfiguration.md). Both files are kept in step; if they differ, the German one is the reference.

All options are commented in `deploy/ostrich.example.toml`. Values you change in the interface (block response, log, map, upstream, rules, lists, password) end up in the database `data/ostrich.db` and override the config. The config values `lists`, `allow`, `deny` only apply on the very first start.

**Profiles:** rules, lists, categories, services, security, safe search and the assignment to schedules are stored per profile in `ostrich.db`, each device points to one with `profile`. The profile `standard` always exists. Log, map, password and the schedules themselves (the time windows) are global. The server's upstream (settings) is the default, each profile can choose its own (`upstream`, see [several users](#several-users)). Older `state.toml` files with `rules`, `lists`, `categories` etc. at the top level are taken over into the “Default” profile on load.

| Option | Default | Meaning |
|---|---|---|
| `listen` | `0.0.0.0:8443` | DoH listener (HTTPS with `tls_cert`/`acme_domain`, otherwise plain text) |
| `tls_cert`, `tls_key` | – | own certificate (PEM) |
| `acme_domain`, `acme_email`, `acme_directory` | – | Let's Encrypt via DNS-01 (wildcard), `staging` for testing; token in `CLOUDFLARE_API_TOKEN` |
| `dot_listen`, `dot_domain` | off | DoT (port 853), hostname `<device>--<key>.<dot_domain>`, needs a wildcard certificate |
| `doq_listen` | off | DoQ (RFC 9250, UDP, usually `0.0.0.0:853`), same host names as DoT (`dot_domain`, wildcard certificate), needs TLS. Without an entry DoQ is off |
| `dns_listen`, `dns_allow` | off | plain DNS, only for the allowed networks (default loopback and private networks) |
| `trusted_proxies` | loopback, private networks | reverse proxies whose `X-Forwarded-For` counts for the client address |
| `upstream` | Quad9 (DoH) | first upstream: `https://…` (DoH) or `dns://host:port` (plain DNS to a local resolver such as Unbound) |
| `upstream_fallback` | empty | fallback upstreams in order if the first one fails |
| `data_dir` | `/data` | state, lists, log, statistics, cache |
| `lists`, `list_update_hours` | empty, 24 | blocklists (URL or path), update interval |
| `allow`, `deny` | empty | start rules (first start only) |
| `cache_size` | 4096 | entries in the answer cache (0 = off) |
| `serve_stale_hours` | 24 | keep serving expired answers for this long (0 = off) |
| `shadow_upstream` | `dns://127.0.0.1:5335` | local resolver (Unbound) that is preheated and compared with the active upstream; empty = off. Ostrich only recommends, it never switches by itself |
| `update_check` | on | ask GitHub for a new version every 6 hours (can also be switched off on the notices page, reachable via the bell) |
| `preheat_top` | 500 | after the start, resolve this many of the most requested domains ahead of time (0 = off) |
| `prefetch_max` | 4 | simultaneous background refreshes (0 = off) |
| `rebinding_protection`, `local_zones` | on, local zones | drop private addresses for public names, exceptions |
| `rate_limit_ip`, `rate_limit_device` | 100, 100 | queries per second per client address or per device (briefly up to double); above that Ostrich answers REFUSED. 0 = off |
| `admin_listen`, `admin_user` | `127.0.0.1:8080`, `admin` | admin interface with password login (several addresses possible) |
| `api_token` | empty = off | bearer token of the REST API, at least 32 characters |
| `metrics_token` | empty = off | bearer token for `/metrics` and `/live.json` |
| `timezone` | `TZ` or UTC | time zone for log and statistics, e.g. `Europe/Berlin` |
| `log_mode`, `log_retention_days`, `log_ring` | `alles` (all), 7, 2000 | scope (`aus` off / `geblockt` blocked / `alles` all), retention, RAM buffer |
| `public_host`, `public_port` | – / automatic | host name and port of the displayed DoH address. Automatic: the port of `listen` only for `0.0.0.0`/`::`, otherwise 443 (behind a reverse proxy). Set it with `public_port`. |
| `services_db`, `services_url` | on, GitHub | services database in the log (loads company data) and an own source for it, see [Services in the log](#services-in-the-log-and-ai-classification) |
| `ai_enabled`, `ai_url`, `ai_model`, `ai_key` | off, OpenRouter, –, – | AI classification of unknown domains: endpoint, model, key (otherwise `OSTRICH_AI_KEY`) |
| `ai_daily_tokens`, `ai_daily_requests`, `ai_batch`, `ai_min_hits` | 20000, 40, 30, 3 | daily budget in tokens and requests, domains per request, how often a domain must appear in the log |
| `map_enabled`, `map_db_url`, `public_host`, `server_lat`, `server_lon`, `server_name` | off | map |

Environment variables: `CLOUDFLARE_API_TOKEN`, `OSTRICH_ADMIN_PASSWORD` (otherwise a password is generated on the first start and written to `data/erststart-passwort.txt` (readable only by the owner), not to the log; the file disappears when the password is changed), `TZ`.

There is no option for the language of the interface: it is chosen per user with the DE/EN switch (see the [README](../../README.en.md#language-of-the-interface)).

## Admin interface

- Local: `http://127.0.0.1:8080` with password login, lock per address after 5 failed attempts (15 minutes), secure cookie behind an HTTPS proxy.
- Tabs with a second bar: Start (state, today's numbers, devices, notices, quick actions; you land here after login), Log (with a detail view and a live switch; identical queries for the same domain and device within 2 minutes appear as one row with a counter), Statistics (the world map is on the start page when it is active), Filter (rules, lists, security, profiles), Devices. Settings (General, Users, SSO, Backup) are in the user menu at the top right (name and photo; the menu holds the account name, role and “Sign out”). The bell in the header shows notices. In the log each row has “Allow” or “Block”, and a block names its source.
- The DE/EN switch sits in the header next to the user menu, on the sign-in page in the footer.

## Services in the log and AI classification

The log names the **service, company and purpose** of many domains ("Apple · iCloud Private Relay", "Sentry · error reports") instead of only the host name. This display changes no filter. Sources, the first match wins, looked up by suffix (`bag.itunes.apple.com`, then `itunes.apple.com`, then `apple.com`):

1. **Own labels** (about 140, built into the binary, source `src/services/labels.tsv`). They also name the purpose.
2. **Company data** from [AdGuard companiesdb](https://github.com/AdguardTeam/companiesdb) (CC BY-SA 4.0). Ostrich downloads `trackers.json` and `companies.json` to `data/services/` at run time (at most every 7 days). They are not part of the repository and are not mixed with own data. They provide the company and a rough category (advertising, web analytics, telemetry …). Switch off with `services_db = false`, use an own source with `services_url` (a folder with both files).
3. **AI classification** (optional, see below), marked "(AI)" in the log.

The settings show how many entries are loaded. The detail page of a request names the source of the classification.

### AI classification

For domains no source knows, Ostrich can ask an AI. It is **off** until `ai_enabled = true` and `ai_model` are set.

```toml
ai_enabled = true
ai_url = "https://openrouter.ai/api/v1"   # or a local Ollama: "http://192.168.1.20:11434/v1"
ai_model = "<model name at the provider>"
# ai_key = "..."                          # or the environment variable OSTRICH_AI_KEY
ai_daily_tokens = 20000
ai_daily_requests = 40
```

- **Endpoint:** any OpenAI-compatible `…/chat/completions`. OpenRouter and Ollama (`/v1`) work the same, Ollama needs no key. Run Ollama on a machine with enough memory, not on the DNS server.
- **What is sent:** only registrable domains (`signal.org`), never device, time, user, IP or subdomain. Not sent: local names, your own domain (`public_host`) and domains from devices whose log you may not see. **The provider sees every domain sent.** With a third-party provider that is a piece of browsing history, with your own Ollama everything stays with you.
- **When:** in the background, never in the DNS path. A domain is asked once it appears at least `ai_min_hits` times in the log and no source knows it. The result is stored (`data/services/ai.db`), "unknown" too (asked again after 30 days).
- **The AI never blocks.** Its answer is a label marked "(AI)", not a filter. Unsure answers ("I am guessing") are discarded.
- **Token control:** `ai_batch` domains per request share one short instruction (about 40 to 50 tokens per domain). The daily budget (`ai_daily_tokens`, `ai_daily_requests`, day in UTC) is booked from the `usage` field of the reply. When it is used up, the AI rests until the next day. Errors (for example 429) pause for 1 minute, then 10, then 1 hour. The settings show tokens today and this month, requests, errors, queue and the last error.
- **Setting up in the UI:** Settings → "AI" is split into sections: switch, connection (endpoint, model, key), limits and budgets, usage and budget per user. These values win over `ostrich.toml`; the `ai_*` keys there are only defaults. After saving, the key is never shown again (only "set ••••1234"), can be replaced or deleted, and is stored in `data/services/ai-settings.json` with permissions 0600. It is **not encrypted** (like the SSO secret): anyone who can read the data directory can read it. `OSTRICH_AI_KEY` from `.env` takes precedence over the key from the UI.
- **Model and endpoint:** With an OpenRouter key (`sk-or-…`) the endpoint is OpenRouter automatically; a custom endpoint (for example Ollama) is entered under "Custom endpoint" and wins. You pick the model from a list Ostrich loads from the provider (`GET …/models`, possible without a key at OpenRouter), with the price per 1M tokens. "Recommended" are cheap models of well-known families with enough context, without preview and reasoning models. That is a rule of thumb by price and name, not a quality measurement. Free models at OpenRouter only work with a strict daily limit. Without a list (for example a provider without `/models`) a text field remains.
- **Test key:** On the "AI" page, "Test key" checks the key with the provider (OpenRouter: `GET /key`, shows name, usage and remaining credit; otherwise the model list). HTTP 401 means the key is invalid, revoked or belongs to no account, so it is not an Ostrich problem. When pasting, Ostrich removes whitespace, quotes, `Bearer ` and `OSTRICH_AI_KEY=`.
- **Costs and budgets:** OpenRouter reports the cost of each reply (`usage.cost`, in **US dollars**; free models and Ollama: $0). Ostrich keeps count and shows cost today and this month in the settings and the statistics (admin: total and per user, user: only their own usage). A **total monthly budget** and a **budget per user** (default, overridable per user) stop new requests once used up (calendar month in UTC). Costs are charged to the user whose devices make the most requests for the domain; when one request holds several domains, tokens and costs are split evenly. When a user's budget is empty, their new unknown domains are no longer classified, while existing classifications stay visible to them. A budget is checked before each request and can be exceeded by one request. The admin only has the total budget unless you enter one for them.
- **Kill switch:** "Pause (kill switch)" on the "AI" page stops all calls at once (file `data/services/ai.off`, survives a restart). "Delete AI classifications" empties the stored labels.

## Second node

A second Ostrich (e.g. on another server) takes over the settings of the first and steps in when the first fails:

```toml
sync_from = "https://dns.example.org"   # main node
sync_token = "<api_token of the main node>"
sync_interval_secs = 60
```

The follower node takes over profiles, devices (keys), rules, lists, schedules, upstream and the path key. It keeps its own admin password, statistics, log and cache. Changes on the follower node are overwritten at the next sync, so only change things on the main node. Log mode, retention and block response apply after a restart of the follower node. For the clients you enter both addresses as DNS servers (DoT: two hosts, DoH: only one URL per device, a DNS name with two addresses helps here).

## Profile templates

When creating a profile (Filter › Profiles, API, `ostrich ctl profile-add <name> vorlage:<id>`) you choose a template, a copy or an empty profile. The templates only use existing building blocks:

| Template | Content |
|---|---|
| `werbung` Ads only | category ads and trackers |
| `standard` Default | ads, malware, rebinding protection |
| `streng` Strict (security) | ads, malware, newly registered domains (7 days), DynDNS, malware hosters, abused TLDs, mining; tunnel and IPFS services blocked; rebinding protection |
| `kind` Child | ads, malware, adult content, gambling, tunnel services; safe search on, YouTube strict; as a child profile (only the admin changes it) |
| `fokus` Focus (work) | ads, malware; TikTok, Instagram, Facebook, Snapchat, X, Reddit, Twitch, Discord, Roblox and Netflix blocked Mon to Fri 8 am to 5 pm. Creates the schedule “Arbeitszeit” if it does not exist |

A template is only a starting point: afterwards the profile changes independently of it. Users see all templates except “Focus”, because schedules belong to the admin, and only the admin creates a child profile.

## Backup: export and import

Settings › Backup (admin only), `GET /api/v1/export`, `POST /api/v1/import` and `ostrich ctl export` / `ostrich ctl import <file>`. Meant for moving to a new server and for transferring single parts.

An export file is JSON with these selectable parts:

| Part | Content |
|---|---|
| `profiles` | profiles with rules, lists, categories, services, safe search, schedules (the schedules come along) |
| `rules`, `lists` | only the rules or only the own lists of the profiles |
| `devices` | devices with the hash of the device key and the path key. Phones keep working after the move without being registered again |
| `users` | users with their password hash |
| `settings` | upstream and fallbacks, block response, log, map, update check, SSO settings (without secret) |
| `admin` | admin password hash, only on request |

Without a selection Ostrich exports everything except `admin`. You export a single profile with “Profile” (`--profile`, `profile=`).

**Confidential:** the file contains hashes of device keys and passwords. Treat it like a password. Never included are `.env`, `OSTRICH_OIDC_SECRET`, `data/secrets.toml`, API tokens, the Cloudflare token, log, statistics and cache. You have to set those yourself on the new server.

Import: Ostrich checks the file (IDs, addresses, known categories and services, hashes, limits), shows a preview with everything that is new, changes or is dropped, and only applies on a button press (`--apply`, `apply=1`). Before applying, the old state is at `data/backup/state-<time>.toml` (the last 10 are kept). Profiles, devices, users and schedules with the same ID are replaced, everything else stays. `rules` and `lists` only add. To go back, stop Ostrich, run `ostrich state-import data/ data/backup/state-<time>.toml` and start again.

Moving to a new server: set up a new Ostrich (`ostrich.toml`, `.env`, certificate), import everything except `admin` there (the admin password from the first sign-in stays), set `OSTRICH_OIDC_SECRET`, switch the DNS record.

## Several users

Under “Users” (admin only) you create users with a name and password (at least 10 characters). Every user gets their own profile with the lists and categories of the default profile, but without your personal rules.

- **Admin is a role.** Whoever comes in as admin via SSO has, like any user, an own account (bound to the `sub`) with an own profile, and their devices get the same separated names. They additionally see everything. The built-in password account `admin` stays as the emergency access and belongs to nobody.
- A user sees and changes only their profiles and their devices. Users also see statistics and the map, but only with the numbers and queries of their own devices (statistics: queries, blocks, savings, device ranking; map: only own queries and device locations, for the server only the location, no technical details). With the module active the map is also on the start page. Server settings, the server's upstream, schedules (read-only) and reloading the lists stay with the admin.
- **Own upstream per profile.** On the profile page each user chooses an upstream for their profiles from the server's fixed list (Quad9, Cloudflare Security, Cloudflare, NextDNS, Unbound). There are no free addresses here, otherwise anyone could make the server query arbitrary targets. “Server default” is the default. Each profile also has its own fallback from the same list. If the chosen upstream fails, Ostrich first asks the profile's fallback and then the server's list (upstream and fallbacks from the settings). Without an own upstream the server comes first and the own fallback after it. Failed entries are skipped for 30 seconds. The profile page shows the whole chain in plain text. Unbound exists only if the sidecar runs. Ostrich recommends it per profile as soon as it has learned enough from that profile's own traffic (see [own resolver](operations.md#own-resolver-unbound)). The cache is still shared but separated by upstream: whoever chooses Unbound shares no entries with Quad9 profiles. That costs no extra memory (the limit `cache_size` applies to all together), only hits when many different upstreams are in use. Only the cache of the server upstream is saved and preheated.
- The bell (notices) exists for users too: it shows server problems without technical details (for example “No upstream reachable”) and hints about their own devices (not set up yet, silent for over 7 days). Updates, switch recommendations and dismissing stay with the admin. These notices disappear by themselves once the cause is gone.
- **Setup link:** for every newly created or re-registered device the devices page shows a link `/e/<token>`. It works without a login, is valid for 7 days and shows only the instructions for this device, matching the system (iPhone/Mac: profile, Android: hostname, Windows: PowerShell, Linux: systemd-resolved). The link contains the device key (encrypted, with the server's `data/setuplink.key`), treat it like a password. Re-registering or deleting the device invalidates it. Deleting the server key invalidates all links.
- **Device names are per user.** Two users can both call a device “handy” without knowing about each other. Internally each device of a user gets a random ID (12 characters) that appears in the address, log and statistics. The chosen name is only the display label (`label` in `state.toml` and in the API under `/api/v1/devices`). The admin's devices and older devices keep their name as the ID. Existing addresses, profiles and QR codes stay valid because the device is recognised by its key.
- A user's log is not readable by the admin by default (counters only). The user can share it under “Account”.
- **Child profile** (checkbox on creation): only the admin changes it, and the admin always sees its log.
- If the admin deletes a user, the user's profiles and devices pass to the admin.
- The REST API (`api_token`) belongs to the admin and sees all profiles.
- The statistics (top domains) combine all users. If you want to hide individual users' domains from the admin, set `log_mode` to “blocked only” or “off”.
- **Language:** every user has their own interface language (German or English, DE/EN switch). It is saved with the account, so it follows the user to every device. Without a saved choice the browser decides.

## Sign-in via SSO (OIDC)

In addition to the password, for example with Authentik, Keycloak, Authelia, Zitadel, Microsoft Entra ID, Google or Pocket ID. The sign-in page then shows “Sign in with SSO”. The password stays valid even if the login server is down.

**Easiest in the interface:** Settings → SSO. There you find the return address to copy, the input fields, a connection test and step-by-step instructions per provider. Values from there apply instead of the configuration file. Alternatively in `ostrich.toml`:

```toml
oidc_issuer       = "https://auth.example.com/application/o/ostrich/"   # issuer (discovery)
oidc_client_id    = "…"
oidc_admin_group  = "ostrich-admin"   # members become admin
oidc_user_group   = "ostrich-user"    # members become normal users (own profile as when the admin creates them)
oidc_groups_claim = "groups"          # field with the groups in the ID token
# Photo: claim "picture" from the ID token (https only). Ostrich downloads it itself at login and shows it at the top right in grey.
oidc_scopes       = "openid profile email"
oidc_redirect_url = ""                # only needed if the return address differs from https://<host>/login/oidc/callback
```

The client secret is **never** in `ostrich.toml` or `ostrich.db`. There are two ways. Without a secret SSO stays off.

- **Environment (takes precedence):** with Compose in `deploy/.env`: `OSTRICH_OIDC_SECRET=…`. The page then shows “from .env, cannot be changed here”.
- **Interface:** Settings → SSO → Client secret. The field is write-only, the secret is never shown again, only “Set ✓”. You can replace or delete it. It is stored separately in `data/secrets.toml` (permissions 0600, only the Ostrich user), not in the export, not in the log and not in API answers. Only admins can set it.

- Whoever is in neither of the two groups does not get in. If someone is in both, they become admin. For providers without groups (Google) the interface has the “Admin email”: whoever signs in with this verified address becomes admin.
- Normal users are created at the first login. The ID comes from `preferred_username` (only a-z, 0-9 and “-”). An ID that a password user already has is not taken over, so nobody can take over an existing account. The sign-in is then bound to the login server's ID (`sub`).
- Ostrich checks signature (RS256 or HS256), issuer, audience, expiry and nonce and uses PKCE. A sign-in is only valid in the browser that started it. Failed attempts count towards the login lock. The login server's address must be `https://`.
- The devices' DNS queries keep using the device key in the address. Phones cannot do SSO for DNS.

### Optional values in the ID token

If a value is missing, what is set in Ostrich applies. The values are taken over at every login, except the starting profile.

| Field | Effect |
|---|---|
| `name`, `email` | shown under “Users” |
| `ostrich_profile` | name or ID of one of the admin's profiles as the template for the user's first profile. Personal rules, services and schedules do not come along. |
| `ostrich_max_profiles`, `ostrich_max_devices` | limits for this user (1 to 100) instead of 5 profiles and 10 devices |
| `ostrich_locked` | `true`: their profiles are child profiles, only the admin changes them and sees their log |
| `ostrich_log` | `true`: the admin may read their log, `false`: counters only |
| `amr` | second factor, needed for “Admin only with a second factor” |

Numbers and yes/no may also come as text (`"25"`, `"true"`), as providers often deliver attributes.

### Switching off password login

If SSO works for you, you can switch off the web interface's password login under Settings → SSO. The sign-in page then only shows “Sign in with SSO”.

- **Protection against locking yourself out:** switching off only works if SSO is set up and you are **currently signed in via SSO**. Whoever is in with a password has to sign in via SSO once. The switch also only takes effect while SSO works: if the secret or the address is missing, the password applies again.
- **Emergency access:** from the server itself (`http://127.0.0.1:8090`, without a proxy, so without `X-Forwarded-*` and with host `localhost` or `127.0.0.1`) the password always works, for example through an SSH tunnel.
- **Switching it back on:** in the interface (locally or via SSO) or on the server with `ostrich ctl password-login on`. Switching off is only possible in the interface.
- **Direct redirect:** if password login is off, `/login` via the domain does not open the Ostrich page at all but redirects straight (303) to `/login/oidc` and so to the login server. This does not apply from the server itself (`127.0.0.1`, where the normal page with the password field appears). After signing out (`/login?stay=1`) and after an error the page appears with the buttons “Sign in with SSO” and “Back”, so there is no endless loop. If the redirect was already made in the last 60 seconds (cookie `ostrich_sso_try`), the page appears as well. To see the sign-in page, switch off the direct redirect under Settings → SSO (default: on).
- Switching off ends all password sessions. Users who only have a password can then only get in locally. The page lists them beforehand. The API with `api_token` is not affected.

### Sign-out and second factor

- **Back-channel logout:** enter `https://<host>/login/oidc/backchannel` at the login server. If someone is signed out or blocked there, their sessions in Ostrich end immediately (otherwise after 12 hours). The logout token is checked like the ID token. Not every provider can do this; the instructions say so.
- **Required 2FA for admins:** with “Admin only with a second factor” only whoever reports a second factor in the token (`amr` with `mfa`, `otp`, `hwk`, `swk` or similar) becomes admin. If the provider does not report `amr`, nobody gets in as admin any more. Password login stays as the emergency access.
