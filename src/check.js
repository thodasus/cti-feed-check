const DAY = 86_400_000;
const SAMPLE_BYTES = 2048;

/**
 * Feed URLs are user-supplied, so a list can point at localhost or a private
 * network. That is an SSRF primitive if the list comes from somewhere else,
 * so private targets are refused unless the operator opts in.
 */
export function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === '::1' || host === '::' || host === '0.0.0.0') return true;

  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    );
  }
  if (host.includes(':')) return true; // reject other IPv6 forms rather than reason about them
  return false;
}

/** One URL per line; `#` comments and blank lines are ignored. */
export function parseFeedList(text) {
  const feeds = [];
  const seen = new Set();
  for (const rawLine of String(text).split('\n')) {
    const line = rawLine.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    let parsed;
    try {
      parsed = new URL(line);
    } catch {
      feeds.push({ url: line, invalid: 'not a URL' });
      continue;
    }
    if (!/^https?:$/.test(parsed.protocol)) {
      feeds.push({ url: line, invalid: `unsupported scheme ${parsed.protocol}` });
      continue;
    }
    if (seen.has(parsed.href)) continue;
    seen.add(parsed.href);
    feeds.push({ url: parsed.href });
  }
  return feeds;
}

/** Guess the feed format from headers and a body sample. */
export function sniffFormat(contentType = '', sample = '') {
  const type = String(contentType).toLowerCase();
  const body = String(sample || '').trimStart();

  if (type.includes('stix')) return 'stix';
  if (type.includes('csv') || /\.csv(\?|$)/i.test(type)) return 'csv';
  if (type.includes('rss') || type.includes('atom')) return 'rss';
  if (type.includes('xml') || body.startsWith('<?xml') || body.startsWith('<rss') || body.startsWith('<feed')) return 'xml';
  if (type.includes('json') || body.startsWith('{') || body.startsWith('[')) {
    return /"type"\s*:\s*"bundle"|"objects"\s*:/.test(body) ? 'stix' : 'json';
  }
  if (type.startsWith('text/plain') || type.startsWith('text/')) {
    const firstLine = body.split('\n')[0] || '';
    // A comma in the first line is the only cheap CSV signal for text/plain;
    // prose can trip it, so it is a guess rather than a parse.
    if ((firstLine.match(/,/g) || []).length >= 1) return 'csv';
    return 'text';
  }
  return 'unknown';
}

/**
 * Pure verdict function: give it the response metadata, get a verdict back.
 *
 *   ok       reachable and fresh enough
 *   stale    reachable but older than staleDays
 *   error    unreachable, wrong status, or refused
 */
export function assessFeed({
  url,
  status = null,
  contentType = '',
  lastModified = null,
  bytes = null,
  sample = '',
  refusal = null,
  now = Date.now(),
  staleDays = 7,
} = {}) {
  if (refusal) return { url, verdict: 'error', reasons: [refusal], ageDays: null, format: null, bytes };
  if (status === null) return { url, verdict: 'error', reasons: ['No response.'], ageDays: null, format: null, bytes };
  if (status >= 400) return { url, verdict: 'error', reasons: [`HTTP ${status}`], ageDays: null, format: null, bytes };
  if (status >= 300) return { url, verdict: 'error', reasons: [`Redirect not followed (${status})`], ageDays: null, format: null, bytes };

  const format = sniffFormat(contentType, sample);
  const reasons = [];
  let ageDays = null;

  if (lastModified) {
    const timestamp = Date.parse(lastModified);
    if (Number.isFinite(timestamp)) ageDays = Math.floor((now - timestamp) / DAY);
  }

  if (ageDays === null) reasons.push('No usable Last-Modified header.');
  else if (ageDays > staleDays) reasons.push(`Last modified ${ageDays} days ago (stale after ${staleDays}).`);

  if (bytes !== null && bytes === 0) reasons.push('Empty response body.');
  if (format === 'unknown') reasons.push('Unrecognised content type.');

  const stale = ageDays !== null && ageDays > staleDays;
  return { url, verdict: stale ? 'stale' : 'ok', reasons, ageDays, format, bytes };
}

/**
 * Fetch enough of a feed to judge it: status, headers and a 2 KB sample.
 * The body is cancelled as soon as the sample is big enough.
 */
export async function checkFeed(url, { fetchImpl = globalThis.fetch, timeoutMs = 10_000, allowPrivate = false, now = Date.now(), staleDays = 7 } = {}) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return assessFeed({ url, refusal: 'Not a valid URL.', now, staleDays });
  }

  if (isPrivateHost(parsed.hostname) && !allowPrivate) {
    return assessFeed({ url, refusal: 'Refused: private or loopback address (use --allow-private to override).', now, staleDays });
  }

  let res;
  try {
    res = await fetchImpl(parsed.href, {
      method: 'GET',
      redirect: 'follow',
      headers: { 'User-Agent': 'cti-feed-check/1.0', Accept: '*/*', Range: `bytes=0-${SAMPLE_BYTES - 1}` },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return assessFeed({ url, refusal: timedOut ? `Timed out after ${timeoutMs}ms.` : 'Network error.', now, staleDays });
  }

  if (res.url && !allowPrivate) {
    let final;
    try {
      final = new URL(res.url);
    } catch {
      final = null;
    }
    if (final && isPrivateHost(final.hostname)) {
      return assessFeed({ url, refusal: 'Refused: redirects to a private or loopback address.', now, staleDays });
    }
  }

  let sample = '';
  try {
    if (res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let received = 0;
      while (received < SAMPLE_BYTES) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.length;
        sample += decoder.decode(value, { stream: true });
      }
      await reader.cancel().catch(() => {});
    }
  } catch {
    // A body-read failure still leaves status and headers worth reporting.
  }

  const lengthHeader = res.headers.get('content-length');

  return assessFeed({
    url,
    status: res.status,
    contentType: res.headers.get('content-type') || '',
    lastModified: res.headers.get('last-modified'),
    bytes: lengthHeader !== null ? Number(lengthHeader) : null,
    sample,
    now,
    staleDays,
  });
}
