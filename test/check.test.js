import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateHost, parseFeedList, sniffFormat, assessFeed } from '../src/check.js';

const NOW = Date.parse('2026-12-17T00:00:00Z');
const daysAgo = (n) => new Date(NOW - n * 86_400_000).toUTCString();

test('refuses loopback, private and link-local targets', () => {
  for (const host of ['localhost', '127.0.0.1', '10.1.2.3', '192.168.0.5', '172.20.1.1', '169.254.169.254', '::1', 'printer.local']) {
    assert.equal(isPrivateHost(host), true, host);
  }
  for (const host of ['example.com', '8.8.8.8', 'feeds.threatintel.org']) {
    assert.equal(isPrivateHost(host), false, host);
  }
});

test('parses a feed list with comments, blanks and duplicates', () => {
  const feeds = parseFeedList(`
    # public feeds
    https://example.org/feed.stix.json
    https://example.org/feed.stix.json
    https://example.org/list.csv   # inline comment

    ftp://example.org/nope
    not a url
  `);
  assert.equal(feeds.length, 4);
  assert.equal(feeds[0].url, 'https://example.org/feed.stix.json');
  assert.equal(feeds[1].url, 'https://example.org/list.csv');
  assert.match(feeds[2].invalid, /scheme/);
  assert.match(feeds[3].invalid, /not a URL/);
});

test('sniffs STIX, JSON, CSV, XML and unknown formats', () => {
  assert.equal(sniffFormat('application/stix+json', ''), 'stix');
  assert.equal(sniffFormat('application/json', '{"type":"bundle","objects":[]}'), 'stix');
  assert.equal(sniffFormat('application/json', '[{"a":1}]'), 'json');
  assert.equal(sniffFormat('text/csv', 'value,type\n1.2.3.4,ip'), 'csv');
  assert.equal(sniffFormat('text/plain', 'ip,type\n1.2.3.4,ip'), 'csv');
  assert.equal(sniffFormat('application/rss+xml', '<?xml version="1.0"?>'), 'rss');
  assert.equal(sniffFormat('application/octet-stream', '\u0000\u0001binary'), 'unknown');
});

test('a fresh feed is ok', () => {
  const v = assessFeed({
    url: 'https://example.org/feed.json',
    status: 200,
    contentType: 'application/json',
    lastModified: daysAgo(2),
    bytes: 2048,
    sample: '{"type":"bundle","objects":[]}',
    now: NOW,
    staleDays: 7,
  });
  assert.equal(v.verdict, 'ok');
  assert.equal(v.ageDays, 2);
  assert.equal(v.format, 'stix');
});

test('an old feed is stale', () => {
  const v = assessFeed({
    url: 'https://example.org/feed.csv',
    status: 200,
    contentType: 'text/csv',
    lastModified: daysAgo(40),
    bytes: 1000,
    sample: 'ip,type\n1.2.3.4,ip',
    now: NOW,
    staleDays: 7,
  });
  assert.equal(v.verdict, 'stale');
  assert.match(v.reasons.join(' '), /stale after 7/);
});

test('a missing Last-Modified is reported, not guessed', () => {
  const v = assessFeed({ url: 'https://example.org/x', status: 200, contentType: 'text/plain', sample: 'hello', now: NOW });
  assert.equal(v.verdict, 'ok');
  assert.equal(v.ageDays, null);
  assert.match(v.reasons.join(' '), /Last-Modified/);
});

test('errors are explicit, including refusals', () => {
  assert.equal(assessFeed({ url: 'https://x', status: 404, now: NOW }).verdict, 'error');
  assert.equal(assessFeed({ url: 'https://x', status: 301, now: NOW }).verdict, 'error');
  const refused = assessFeed({ url: 'http://127.0.0.1/feed', refusal: 'Refused: private', now: NOW });
  assert.equal(refused.verdict, 'error');
  assert.match(refused.reasons[0], /Refused/);
});

test('an empty body is called out', () => {
  const v = assessFeed({ url: 'https://x', status: 200, contentType: 'text/plain', bytes: 0, sample: '', now: NOW });
  assert.match(v.reasons.join(' '), /Empty/);
});
