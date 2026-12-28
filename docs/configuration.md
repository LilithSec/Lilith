# Configuration

The config file is TOML, default `/usr/local/etc/lilith.toml`. The CLI
takes another via `lilith --config <file> <command>`; `mojo_lilith` reads
the `LILITH_CONFIG` env var.

The ingest daemon, the CLI, and the web frontend all read the same file —
most of the web-only settings simply do nothing for the others.

## Top level settings

### The database

| key    | description                                                                 |
|--------|-----------------------------------------------------------------------------|
| `dsn`  | The [DBI](https://metacpan.org/pod/DBI) DSN, e.g. `dbi:Pg:dbname=lilith;host=192.168.1.2`. PostgreSQL only ([DBD::Pg](https://metacpan.org/pod/DBD::Pg)). |
| `user` | User for the connection. Default `lilith`.                                  |
| `pass` | Password for the connection.                                                |

### The ingest daemon

| key              | description                                                       |
|------------------|-------------------------------------------------------------------|
| `positions_file` | File `lilith run` keeps how far it has read each EVE file in, so a restart carries on from there. Use a full path. The user it runs as must be able to write to the directory it is in; if it can not, that is logged and ingest carries on without saving. Default `/var/db/lilith/positions.json`. |

### Extend ignores

These trim noise from the LibreNMS extend (`lilith extend`); they do not
keep anything out of the database. A classification may be given by its full
name, in any case, or exactly as the short name `lilith class_map` shows for it.

| key                      | description                                        |
|--------------------------|-----------------------------------------------------|
| `class_ignore`           | Array of classifications to ignore, both types.    |
| `sid_ignore`             | Array of SIDs to ignore, both types.               |
| `suricata_class_ignore`  | Array of classifications to ignore, Suricata only. |
| `suricata_sid_ignore`    | Array of SIDs to ignore, Suricata only.            |
| `sagan_class_ignore`     | Array of classifications to ignore, Sagan only.    |
| `sagan_sid_ignore`       | Array of SIDs to ignore, Sagan only.               |
| `baphomet_event_ignore`  | Array of Baphomet event types to drop on ingest (`found`, `banish`, `noted`, `alert`, `sighting`, `sighted`). Empty by default (ingest all six). |

`Generic Protocol Command Decode` is a handy classification to drop —
it is spammy.

### Shodan

Read by both the web frontend and the `shodan_cache` command, which is
why these sit outside the web-only settings below. All optional.

| key                | description                                     |
|--------------------|--------------------------------------------------|
| `enable_shodan`    | Boolean. Adds a Shodan section to the web UI's IP info modal — open ports, tags, CPEs, and known CVEs, plus per-service banners when a key is set — and the port/tag/CVE badges on the results tables' IP cells. Off by default, as it takes a Shodan account to be worth turning on. Private, reserved, and documentation addresses are never sent. Does not gate the `shodan_cache` command; running that is already a decision of its own. |
| `shodan_api_key`   | A Shodan API key. With one, `/shodan/host/{ip}` is used, which adds the per-service detail: product and version per port, TLS certificates with their JARM/JA3S fingerprints, HTTP titles and detected components, and CVEs attributed to the service they were found on. The lookup costs no query credits. Without one the free keyless InternetDB summary is used instead. Needs `WWW::Shodan::API` installed. |
| `shodan_cache_ttl` | Seconds an answer stays fresh in the `shodan_cache` table. Default `2592000` (30 days), since what Shodan knows about a host changes on the order of its own crawl interval; `0` disables caching, and with it off the `shodan_cache` command refuses to run. Unlike the domain info cache this lives in the database, so one lookup serves every worker and survives a restart; entries past the TTL are cleared as new ones are written. |
| `shodan_history`   | Boolean. Host lookups ask for every banner Shodan has ever crawled for the address rather than only the current ones, which puts a **First seen** date on the modal's service blocks — when a port first appeared, which is what dates a compromise. Off by default: it needs a Shodan membership plan on top of the API key, and history responses are much larger (they are cached whole, like everything else). The keyless tier ignores it. |
| `shodan_context`   | Boolean. Adds a **Neighborhood** panel to the IP info modal's Shodan section, asking Shodan's `count` endpoint how the address sits among the wider internet: the whole footprint of the org it belongs to (total hosts, and the ports, products, and CVEs most common across them), and how many other hosts share each of its service fingerprints (HTML hash, certificate, banner hash). Off by default: it is the one part of the panel that makes a live, rate-paced API call, so it is a deliberate choice like `enable_shodan`. Needs the API key (`count` is API-tier); the call costs no query credits. The panel's other half — the address's profile against the hosts already in the `shodan_cache` table — reads only the cache and shows whenever `enable_shodan` is on, with or without this: for each of the address's ports, products, tags, CVEs, and service fingerprints, how many other cached hosts share it (how common each is among the hosts Lilith has seen), plus the count of other cached hosts in its org. It is laid out to mirror the Shodan half, and every row links into the `/shodan` browser, which lists the hosts behind the count. |

The badges on the results tables read this cache and never trigger a
lookup, so on their own they only appear for addresses someone has already
opened the modal for. The dashboard's Shodan panels — alerts cut by what
Shodan knows about the hosts at either end of them — read it the same way,
and describe only the addresses it holds; see
[dashboard](dashboard.md#shodan-enrichment). `enable_shodan` also adds a
**Shodan** page (`/shodan`) for browsing the cache itself — which cached
hosts carry a given tag, port, CVE, org, product (nginx, Apache httpd, …),
callout (self-signed, weak-tls, exposed-rdp, …), or service fingerprint (HTML
hash, certificate, banner hash). The neighborhood panel's "in our data" half links straight into it, so
a click on a shared fingerprint lists the other cached hosts that carry it.
Run `lilith shodan_cache` on a timer to fill it ahead of time; see
[usage](usage.md).

### CVEDB

Shodan's free CVE database ([cvedb.shodan.io](https://cvedb.shodan.io)),
which needs no key or account. `lilith cvedb_cache` looks up the CVE ids the
Shodan cache names and stores what CVEDB says about each — CVSS, the EPSS
exploitation probability, the CISA KEV flag, known ransomware use — in the
`cvedb_cache` table. The web reads only the table: the IP
info modal's CVE chips gain their KEV marker and tooltip detail from it, and
it is what gives the keyless InternetDB tier's bare CVE ids scores at all,
on the chips and on the results tables' CVE badges alike.

| key               | description                                      |
|-------------------|--------------------------------------------------|
| `cvedb_cache_ttl` | Seconds before a cached CVEDB answer is due a refresh. Default `604800` (7 days). Unlike `shodan_cache_ttl` this never gates a read — CVE detail only firms up, so a stale row is served until its replacement lands, and the TTL only decides what a `cvedb_cache` run refetches. `0` is refused by the command, since it would mean refetching everything every run. |

### Pruning

How `lilith prune` behaves. See [usage](usage.md#prune).

| key          | description                                                 |
|--------------|--------------------------------------------------------------|
| `prune_days` | Days of alerts to keep. Default `30`. `lilith prune -d` overrides it. `0` and anything that is not a whole number are refused, so a typo never deletes everything. |
| `prune_vacuum` | Boolean. Whether to vacuum the pruned tables afterwards. Default `true`. `--vacuum` and `--no-vacuum` override it. |

### The web frontend

All optional; all default off / unset. Read [security](security.md)
before turning on any of the enables — the frontend is unauthenticated.

| key                          | description                                     |
|------------------------------|--------------------------------------------------|
| `allowed_referers`           | Array of URL prefixes permitted as the `Referer` header on web requests. When set, a request whose `Referer` does not start with one of them is rejected with a 403. Omit to disable the check. |
| `escalation_enable`          | Boolean. Enables the escalation system in the web UI: the read-only `/escalation` target view, the per-event Escalate button and history, and the read-only `/auto_escalation` rule page with its dry-run preview. Off by default, as these endpoints can push data at outside services. |
| `escalation_manage_enable`   | Boolean. Additionally allows creating/editing/deleting/testing escalation targets from the web UI (`/escalation/edit`). Independent of `escalation_enable` and off by default — editing targets changes where alerts are sent. |
| `auto_escalation_manage_enable` | Boolean. Additionally allows creating/editing/deleting auto escalation rules from the web UI. Off by default — a saved and enabled rule escalates automatically on the timer. With it off the page is read only (view + preview). |
| `escalation_type_namespaces` | Array of extra namespaces to search for site supplied escalation type modules, searched after `Lilith::Escalate::Type`. |
| `virani_search_enable`       | Boolean. Allows the standalone PCAP search to download through the web server, and enables the Cached Searches browser. Off by default since it exposes arbitrary captures; when off the search tool only builds a local `virani` command to copy. |
| `local_networks`             | Array of CIDRs (a bare address counts as itself) naming your own networks, for the `src_locality`/`dest_locality` dashboard dimensions and search filters: an address inside any of them reads *Internal*, anything else *External*. Unset, the private/unroutable ranges (RFC 1918, loopback, link-local, CGNAT, and their v6 counterparts) stand in, so both work before it is tuned. An entry that does not look like an address or CIDR is ignored with a logged warning. |
| `geoip_ip_city`              | Path to a GeoLite2/GeoIP2 City `.mmdb` for the IP info modal. Defaults to `GeoLite2-City.mmdb` under the platform GeoIP dir (`/usr/local/share/GeoIP` on FreeBSD, `/usr/share/GeoIP` elsewhere) if that file exists. |
| `geoip_ip_country`           | Path to a Country `.mmdb`. Same default scheme.  |
| `geoip_ip_asn`               | Path to an ASN `.mmdb`. Same default scheme. Records from every database that opens are merged. |
| `domaininfo_cache`           | Boolean. Cache domain info lookups in memory per worker. Default false. |
| `domaininfo_cache_ttl`       | Seconds a cached domain info result stays fresh. Default `300`. |
| `dnstracer_enable`           | Boolean. Run `dnstracer` as part of a domain info lookup and show its output in the panel. Off by default, and needs the `dnstracer` binary installed. Its own deadline is a fixed 30 seconds. |
| `dnstracer_flags`            | Array of extra flags to pass `dnstracer`, e.g. `["-4"]`. Empty by default. |
| `dns_bg_timeout`             | Seconds the domain info lookup waits on its DNS queries before giving up on the ones still outstanding. Default `3`. |
| `cape_enable`                | Boolean. Enables the `/cape_submit` page and its CAPE navbar button. Off by default — a submission pushes a file to an outside service. Needs at least one `[cape_servers.*]` with a `url`; without one the page stays hidden and 404s. |
| `cape_slug`                  | The default slug submissions are made under. Default `lilith`. |
| `cape_max_upload_size`       | Caps an upload to the `/cape_submit` page, in bytes. Default `1073741824` (1 GiB), which also raises Mojolicious's own 16 MiB request cap so a large sample is not dropped mid-upload. Only applied when submission is on. |

The CLI escalation actions are never gated by the enables above — those
gates exist for the unauthenticated web frontend, while the CLI already
holds the database credentials from this very file.

## EVE instances: `[eves.*]`

Each EVE file to follow is a sub table under `eves`. The sub table name is
the instance name unless `instance` overrides it.

| key        | required | description                                             |
|------------|----------|----------------------------------------------------------|
| `eve`      | yes      | The EVE file to follow.                                  |
| `type`     | yes      | `suricata`, `sagan`, `cape`, or `baphomet`.             |
| `instance` | no       | Instance name; defaults to the sub table name.           |

```toml
[eves.suricata-eve]
instance="foo-pie"
type="suricata"
eve="/var/log/suricata/alert.json"

# instance name defaults to the sub table name, 'foo-lae'
[eves.foo-lae]
type="sagan"
eve="/var/log/sagan/alert.json"

# Baphomet's own judgment log
[eves.baphomet-sshd]
type="baphomet"
eve="/var/log/baphomet/eve.json"
```

`cape` is for the EVE-ish logs generated by
[CAPE::Utils](https://metacpan.org/pod/CAPE::Utils) from CAPEv2 detonations.

`baphomet` ingests the EVE
[Baphomet](https://github.com/LilithSec/Baphomet) emits about its own verdicts
(`eve_type` `baphomet`; event types `found`/`banish`/`noted`/`alert`/`sighting`/`sighted`)
into the `baphomet_alerts` table. The record's promoted flow vars land in
`src_ip`/`src_port`/`dest_ip`/`dest_port` and `username` (the EVE `user`), with
`src_ip` falling back to the first banished address -- a subnet ban's CIDR
included -- so the top-talker, escalation, and GeoIP machinery reuse it. Who
crossed a threshold stays in `raw` (`subjects_crossed`/`subject_vars`),
reachable with `raw->'...'`. Use the top-level `baphomet_event_ignore` to drop
event types you do not want stored. Baphomet is viewable in search and the
dashboard but is not escalated automatically (escalation stays opt-in).

A malformed instance is warned about and skipped rather than killing the
daemon. Note: prior to 4.0.0 instances were plain top-level tables
(`[suricata-eve]`); those are now ignored, with a warning from `lilith run`.

## Remote Virani instances: `[virani.*]`

Remote [Virani](https://github.com/LilithSec/Virani) (`mojo-virani`)
servers for PCAP retrieval, one sub table each. When any are configured the
web event view grows a "Download PCAP" control for Suricata events (the
instance matching the alert's `instance` is pre-selected) and a **Virani**
dropdown appears in the navbar. See [usage](usage.md) for what those do
and [security](security.md) for why you may not want them reachable.

| key               | required | description                                            |
|-------------------|----------|--------------------------------------------------------|
| `url`             | yes      | URL of the remote `mojo-virani` server.                |
| `apikey`          | no       | API key, if the remote requires one.                   |
| `set`             | no       | PCAP set to request; the remote's default if omitted.  |
| `type`            | no       | Filter type: `tcpdump`, `tshark`, or `bpf2tshark`.     |
| `timeout`         | no       | Fetch timeout in seconds. Default `60`.                |
| `verify_hostname` | no       | Verify the TLS certificate for HTTPS URLs. Default `true`. |

## Allani log store: `[allani]`

A single [Allani](https://github.com/LilithSec/Allani) log store to browse
from the web UI. Allani keeps every log line (syslog-ng JSON in PostgreSQL);
where Lilith keeps only the alerts, Allani keeps the lot. When an `[allani]`
block with a `dsn` is present, a read-only **Logs** page (`/logs`) and a
**Logs** navbar entry appear, letting you search the `syslog`, `http_access`,
and `http_error` tables (plus an interleaved http view). Omit the block and
the page and nav entry stay hidden.

The connection is Allani's own, independent of Lilith's top-level `dsn`, so
the two need not share a database (point it at the same one if they do).
Lilith only ever reads. This needs [Allani](https://github.com/LilithSec/Allani)
installed (it reuses `Allani::Sources` for the accepted columns and filters); it is
an optional dependency, so a config without `[allani]` does not require it.

| key    | required | description                                             |
|--------|----------|----------------------------------------------------------|
| `dsn`  | yes      | The DBI DSN of the Allani PostgreSQL database, e.g. `dbi:Pg:dbname=allani;host=192.168.1.2`. The whole feature is off unless this is set. |
| `user` | no       | Database user. |
| `pass` | no       | Database password. |

```toml
[allani]
dsn="dbi:Pg:dbname=allani;host=192.168.1.2"
user="allani"
pass="WhateverYouSetAsApassword"
```

Like the other web features it is unauthenticated; log lines can carry
sensitive data, so read [security](security.md) before exposing it.

## CAPEv2 boxes: `[cape_servers.*]`

The CAPEv2 boxes (`mojo_cape_submit`) Lilith may hand a sample to, one sub
table each. They do double duty:

- **Submission** :: `lilith cape_submit` and the web `/cape_submit` page upload
  a local file for detonation. This is what the top-level `cape_enable`,
  `cape_slug`, and `cape_max_upload_size` above gate and configure.
- **Results** :: the event view of a `cape` alert pulls that detonation's
  screenshots, signatures, and malscore from the box it ran on, matching the
  event's `instance` against the sub table name. Reading results is
  independent of `cape_enable` — it never pushes anything out — so it stays
  available with submission turned off.

| key              | required | description                                             |
|------------------|----------|----------------------------------------------------------|
| `url`            | yes      | The `mojo_cape_submit` endpoint samples are POSTed to.   |
| `apikey_needed`  | no       | Boolean. Whether the server wants an API key.            |
| `apikey`         | no       | The key to send when one is needed. It goes in the `Authorization: Bearer` header and the `apikey` form field, never in the JSON. |
| `results_url`    | no       | Where detonation results are read from, if not the same host as submission. Defaults to `url`. |
| `results_apikey` | no       | The key for the results endpoint. Defaults to `apikey`.  |
| `verify_hostname` | no      | Boolean. Check the TLS certificate of `url` and `results_url` when they are HTTPS. Default `false`, as these boxes often have a self-signed one. |
| `web_url`        | no       | The box's CAPEv2 web UI. When set, the event view also links to the report there. |

```toml
cape_enable = true
cape_slug   = "lilith"

# name it after the instance whose cape alerts it detonates, so the event
# view can find the results for a run
[cape_servers.cape-foo]
url           = "http://192.168.14.15:8080/"
apikey_needed = true
apikey        = "deadbeefdeadbeefdeadbeef"
web_url       = "https://cape.example.net/"
```

The event view can show the detonation report in the page or open it in a new
tab. That needs `reporthtml` enabled in CAPE's `reporting.conf`. A report may hold
script from the sample, so it is sandboxed, which keeps it out of Lilith and from
loading anything from elsewhere.

With `verify_hostname` off, samples and the API key go to whatever answers for
that address, so turn it on where the certificate allows. For one signed by your
own CA, set the `PERL_LWP_SSL_CA_FILE` environment variable to its certificate
for whatever runs `lilith` or `mojo_lilith`.

See [usage](usage.md) for the `cape_submit` command and the page it mirrors.
Submission is off by default for the same reason the other outward-reaching
features are; read [security](security.md).

## EVE receiver keys

`mojo_lilith_receiver` (the daemon that accepts pushed alert rows, by HTTP
POST or over a WebSocket) has no config-file settings — its bearer keys live
in the database, not the TOML. Manage them with the `lilith receiver_key_*`
commands:

```shell
# a key that may push from a subnet, only as instances named foo-*
lilith receiver_key_create --name sensor1 \
    --ip 10.0.0.0/8 --ip 192.168.1.5/32 \
    --instance 'foo-*'
```

The command prints the generated key once; only its SHA-256 is stored, so it
cannot be shown again. `--ip` (host or CIDR subnet) and `--instance` (a name
or `*`/`?` glob) are each repeatable and each optional — omit an axis to leave
it unrestricted. With no keys created the receiver rejects every request. See
[usage](usage.md) for the commands and push format and [security](security.md)
for the reverse-proxy caveat that per-IP scoping depends on.

## A complete example

```toml
dsn="dbi:Pg:dbname=lilith;host=192.168.1.2"
user="lilith"
pass="WhateverYouSetAsApassword"

# keep the spammy stuff out of the extend
class_ignore=["Generic Protocol Command Decode"]

# keep 90 days of alerts rather than 30
prune_days = 90

# lock the web UI down to requests coming from our own pages
allowed_referers=["https://lilith.example.net/"]

# escalation in the web UI: buttons and read-only views on, editing
# targets on, but rule editing stays CLI-only
escalation_enable = true
escalation_manage_enable = true
#auto_escalation_manage_enable = true

# hand samples to the CAPEv2 box configured further down
cape_enable = true

# a suricata instance
[eves.suricata-eve]
instance="foo-pie"
type="suricata"
eve="/var/log/suricata/alert.json"

# a second suricata instance
[eves.another-eve]
instance="foo2-pie"
type="suricata"
eve="/var/log/suricata/alert2.json"

# a sagan instance; instance name is the sub table name, 'foo-lae'
[eves.foo-lae]
type="sagan"
eve="/var/log/sagan/alert.json"

# CAPEv2 detonations, via CAPE::Utils
[eves.cape]
type="cape"
eve="/var/log/cape/eve.json"

# Baphomet's own judgment log
[eves.baphomet-sshd]
type="baphomet"
eve="/var/log/baphomet/eve.json"

# where the packets behind an alert can be fetched from
[virani.foo-pie]
url="https://virani.example.net:7000/"
apikey="whatever"
set="default"

# the Allani log store to browse from the /logs page
[allani]
dsn="dbi:Pg:dbname=allani;host=192.168.1.2"
user="allani"
pass="WhateverYouSetAsApassword"

# the CAPEv2 box the [eves.cape] detonations run on; named after that
# instance so the event view can pull a run's results back
[cape_servers.cape]
url="http://192.168.14.15:8080/"
apikey_needed=true
apikey="deadbeefdeadbeefdeadbeef"
```
