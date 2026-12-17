# cti-feed-check

Threat-intel feeds fail quietly: a URL starts returning 404, a feed stops updating, a "STIX" endpoint turns out to serve HTML. This checks the list before your pipeline trusts it.

```console
$ cti-feed-check feeds.txt

STATUS  AGE   FORMAT  SIZE   URL
------  ----  ------  -----  ------------------------------------------
ok      2d    stix    1.2M   https://example.org/cti/feed.json
stale   41d   csv     88.0K  https://example.org/list.csv
error   ?     ?       ?      https://example.org/gone.json

3 feeds: 1 ok, 1 stale, 1 error
  stale: https://example.org/list.csv — Last modified 41 days ago (stale after 7).
  error: https://example.org/gone.json — HTTP 404
```

## Usage

```bash
# Audit a list
node bin/cti-feed-check.js feeds.txt

# From stdin
cat feeds.txt | node bin/cti-feed-check.js

# Weekly cron check: fail loudly when a feed goes quiet
node bin/cti-feed-check.js feeds.txt --stale-days 3

# JSON for a dashboard
node bin/cti-feed-check.js feeds.txt --json
```

One URL per line; blank lines and `#` comments are ignored. No installation, no dependencies — Node 20 or newer.

## What it checks

| Check | Why it matters |
|---|---|
| HTTP status | A 404 or 500 is a feed you are no longer receiving |
| `Last-Modified` age | A reachable but frozen feed is worse than a broken one, because it looks healthy |
| Content type + 2 KB sample | Catches HTML error pages and mislabelled endpoints; recognises STIX, JSON, CSV, XML, RSS and plain text |
| Empty body | A 200 with zero bytes is a failure, not a success |

## Why private targets are refused

Feed lists are often copied from somewhere else, which makes the URL list untrusted input. Without a guard, `http://127.0.0.1:8500/v1/agent/self` in a feed file would make this tool read a local service and report it. Loopback, private, link-local and `.local`/`.internal` hosts are therefore **refused by default**, including after a redirect — pass `--allow-private` only when you control the list.

## Honest limits

- **`Last-Modified` is optional** in HTTP. Plenty of good feeds omit it; the tool says so instead of guessing freshness.
- **A 2 KB sample** is enough to tell STIX from HTML, not enough to validate the whole document. It does not parse or validate feed contents.
- **No authentication.** Feeds behind a token cannot be checked yet.
- **One request per feed.** No retries, no redirect chains beyond `fetch`'s default.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every feed is ok |
| 1 | At least one stale or failing feed |
| 2 | Usage or input error |

## Tests

```bash
node --test test/
```

## License

MIT
