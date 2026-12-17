const VERDICT_WIDTH = 7;

function age(days) {
  if (days === null || days === undefined) return '?';
  if (days <= 0) return 'today';
  if (days < 1000) return `${days}d`;
  return `${(days / 365).toFixed(1)}y`;
}

function size(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return '?';
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}K`;
  return `${(bytes / 1024 / 1024).toFixed(1)}M`;
}

function fmt(result) {
  return result.format || '?';
}

export function toTable(results) {
  const rows = results.map((r) => ({
    verdict: r.verdict,
    age: age(r.ageDays),
    format: fmt(r),
    size: size(r.bytes),
    url: r.url,
  }));
  const statusWidth = Math.max(VERDICT_WIDTH, ...rows.map((r) => r.verdict.length));
  const ageWidth = Math.max(3, ...rows.map((r) => r.age.length));
  const formatWidth = Math.max(6, ...rows.map((r) => r.format.length));

  const lines = [];
  lines.push(`${'STATUS'.padEnd(statusWidth)}  ${'AGE'.padEnd(ageWidth)}  ${'FORMAT'.padEnd(formatWidth)}  ${'SIZE'.padEnd(6)}  URL`);
  lines.push(`${'-'.repeat(statusWidth)}  ${'-'.repeat(ageWidth)}  ${'-'.repeat(formatWidth)}  ${'-'.repeat(6)}  ${'-'.repeat(40)}`);
  for (const row of rows) {
    lines.push(
      `${row.verdict.padEnd(statusWidth)}  ${row.age.padEnd(ageWidth)}  ${row.format.padEnd(formatWidth)}  ${row.size.padEnd(6)}  ${row.url}`,
    );
  }
  return lines.join('\n');
}

export function toJson(results) {
  return JSON.stringify(
    results.map((r) => ({
      url: r.url,
      verdict: r.verdict,
      ageDays: r.ageDays,
      format: r.format,
      bytes: r.bytes,
      reasons: r.reasons,
    })),
    null,
    2,
  );
}

export function toMarkdown(results) {
  const lines = ['| Status | Age | Format | Size | Feed | Notes |', '| --- | --- | --- | --- | --- | --- |'];
  for (const r of results) {
    const notes = (r.reasons || []).join(' ').replace(/\|/g, '\\|');
    lines.push(`| ${r.verdict} | ${age(r.ageDays)} | ${fmt(r)} | ${size(r.bytes)} | ${r.url} | ${notes} |`);
  }
  return lines.join('\n');
}

export function summarize(results) {
  const counts = { ok: 0, stale: 0, error: 0 };
  for (const result of results) counts[result.verdict] = (counts[result.verdict] || 0) + 1;
  return { total: results.length, counts, failing: counts.stale + counts.error };
}
