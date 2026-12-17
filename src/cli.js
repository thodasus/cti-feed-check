import { readFile } from 'node:fs/promises';
import { parseFeedList, checkFeed } from './check.js';
import { toTable, toJson, toMarkdown, summarize } from './report.js';

const USAGE = `cti-feed-check — audit threat-intelligence feeds

Usage
  cti-feed-check [file] [options]
  cat feeds.txt | cti-feed-check [options]

  One URL per line. Blank lines and # comments are ignored.

Options
  --stale-days <n>    Treat a feed older than n days as stale (default 7)
  --timeout <ms>      Per-request timeout (default 10000)
  --allow-private     Permit loopback/private targets (off by default)
  --json              JSON output
  --md                Markdown table
  --help, -h          This help

Checks status, content type, size, Last-Modified age and feed format
(STIX/JSON/CSV/XML/RSS/text). Read-only: it fetches at most 2 KB per feed.

Exit codes
  0  everything ok        1  stale or failing feeds
  2  usage or input error
`;

export function parseArgs(argv) {
  const flags = {};
  const positional = [];
  const valued = new Set(['stale-days', 'timeout']);

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      flags.help = true;
      continue;
    }
    if (['--json', '--md', '--allow-private'].includes(arg)) {
      flags[arg.slice(2)] = true;
      continue;
    }
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const key = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      if (!valued.has(key)) throw Object.assign(new Error(`Unknown option --${key}`), { code: 'USAGE' });
      const value = eq === -1 ? argv[(i += 1)] : arg.slice(eq + 1);
      if (value === undefined) throw Object.assign(new Error(`--${key} needs a value`), { code: 'USAGE' });
      flags[key] = value;
      continue;
    }
    positional.push(arg);
  }
  return { flags, positional };
}

function positive(value, fallback, name) {
  if (value === undefined) return fallback;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0) throw Object.assign(new Error(`${name} must be a positive number`), { code: 'USAGE' });
  return parsed;
}

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

export async function main(argv = process.argv.slice(2)) {
  const { flags, positional } = parseArgs(argv);
  if (flags.help) {
    process.stdout.write(USAGE);
    return 0;
  }

  const staleDays = positive(flags['stale-days'], 7, '--stale-days');
  const timeoutMs = positive(flags.timeout, 10_000, '--timeout');

  let text;
  if (positional.length) {
    try {
      text = await readFile(positional[0], 'utf8');
    } catch (err) {
      process.stderr.write(`Cannot read ${positional[0]}: ${err.code === 'ENOENT' ? 'no such file' : err.message}\n`);
      return 2;
    }
  } else {
    text = await readStdin();
  }

  const feeds = parseFeedList(text);
  if (!feeds.length) {
    process.stderr.write('No feed URLs found. One URL per line, # for comments.\n');
    return 2;
  }

  const results = [];
  for (const feed of feeds) {
    if (feed.invalid) {
      results.push({ url: feed.url, verdict: 'error', reasons: [feed.invalid], ageDays: null, format: null, bytes: null });
      continue;
    }
    if (process.stderr.isTTY && !flags.json && !flags.md) {
      process.stderr.write(`\rChecking ${feed.url}`.padEnd(76).slice(0, 76));
    }
    const result = await checkFeed(feed.url, {
      allowPrivate: Boolean(flags['allow-private']),
      timeoutMs,
      staleDays,
    });
    results.push(result);
    if (process.stderr.isTTY && !flags.json && !flags.md) process.stderr.write('\r' + ' '.repeat(76) + '\r');
  }

  if (flags.json) process.stdout.write(`${toJson(results)}\n`);
  else if (flags.md) process.stdout.write(`${toMarkdown(results)}\n`);
  else process.stdout.write(`${toTable(results)}\n`);

  const summary = summarize(results);
  const counts = summary.counts;
  process.stderr.write(
    `${summary.total} feed${summary.total === 1 ? '' : 's'}: ${counts.ok} ok, ${counts.stale} stale, ${counts.error} error\n`,
  );

  if (summary.failing > 0) {
    for (const result of results.filter((r) => r.verdict !== 'ok')) {
      process.stderr.write(`  ${result.verdict}: ${result.url} — ${result.reasons.join(' ')}\n`);
    }
  }

  return summary.failing > 0 ? 1 : 0;
}
