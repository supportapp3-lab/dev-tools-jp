'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const { calculate, checkMembership, prefixInfo } = require('./calc.js');

test('host CIDR normalization and all result fields', () => {
  assert.deepEqual(calculate(' 192.168.1.42 / 24 '), {
    prefix: 24, mask: '255.255.255.0', total: 256, usableCount: 254,
    start: 3232235776, end: 3232236031, address: '192.168.1.42',
    cidr: '192.168.1.0/24', network: '192.168.1.0', broadcast: '192.168.1.255',
    first: '192.168.1.1', last: '192.168.1.254', wildcard: '0.0.0.255',
    binary: {
      address: '11000000.10101000.00000001.00101010',
      network: '11000000.10101000.00000001.00000000',
      mask: '11111111.11111111.11111111.00000000'
    },
    category: 'プライベート'
  });
  assert.deepEqual(calculate('192.168.001.042\t255.255.255.0'), calculate('192.168.1.42/24'));
});

test('every prefix round-trips through a dotted mask and keeps unsigned bounds', () => {
  for (let prefix = 0; prefix <= 32; prefix++) {
    const info = prefixInfo(prefix);
    const result = calculate(`255.255.255.255/${prefix}`);
    assert.deepEqual(calculate(`255.255.255.255 ${info.mask}`), result);
    assert.deepEqual(calculate(`255.255.255.255/${info.mask}`), result);
    assert.equal(result.end, 4294967295);
    assert.equal(result.start, 4294967296 - 2 ** (32 - prefix));
    assert.equal(info.usableCount, info.total - (prefix <= 30 ? 2 : 0));
  }
  assert.equal(calculate('8.8.8.8/0').wildcard, '255.255.255.255');
  assert.equal(calculate('8.8.8.8/0').first, '0.0.0.1');
  assert.equal(calculate('8.8.8.8/0').last, '255.255.255.254');
  assert.equal(calculate('10.75.255.250/19').network, '10.75.224.0');
  assert.equal(calculate('10.75.255.250/19').broadcast, '10.75.255.255');
});

test('/31 uses both endpoints and /32 represents a single host', () => {
  const pair = calculate('203.0.113.5/31');
  assert.deepEqual([pair.network, pair.broadcast, pair.first, pair.last, pair.usableCount],
    ['203.0.113.4', null, '203.0.113.4', '203.0.113.5', 2]);
  const host = calculate('255.255.255.255/32');
  assert.deepEqual([host.network, host.broadcast, host.first, host.last, host.usableCount],
    ['255.255.255.255', null, '255.255.255.255', '255.255.255.255', 1]);
});

test('invalid addresses, prefixes, masks and IPv6 yield Japanese errors', () => {
  for (const input of ['256.1.1.1/24', '1.2.3/24', '1.2.3.-1/24', '1.2.3.1e2/24', '0x1.2.3.4/24']) {
    assert.throws(() => calculate(input), /IPv4アドレスは/);
  }
  for (const prefix of ['33', '-1', '1.5', '1e1', '+1']) {
    assert.throws(() => calculate(`1.2.3.4/${prefix}`), /プレフィックス長は0〜32/);
  }
  for (const mask of ['255.0.255.0', '255.255.255.1', '127.0.0.0']) {
    assert.throws(() => calculate(`1.2.3.4 ${mask}`), /連続/);
  }
  for (const input of ['', '1.2.3.4', '1.2.3.4/24 extra']) {
    assert.throws(() => calculate(input), /入力してください/);
  }
  for (const input of ['2001:db8::1/64', '::ffff:192.0.2.1/128']) {
    assert.throws(() => calculate(input), /IPv6には対応していません/);
  }
});

test('category is based on the input IPv4 even when the subnet begins elsewhere', () => {
  for (const [address, category] of [
    ['10.1.2.3', 'プライベート'], ['172.31.255.255', 'プライベート'],
    ['172.32.0.0', 'グローバル'], ['192.168.255.255', 'プライベート'],
    ['127.1.2.3', 'ループバック'], ['169.254.0.1', 'リンクローカル'],
    ['100.64.0.0', '共有アドレス（CGNAT）'], ['100.127.255.255', '共有アドレス（CGNAT）'],
    ['100.128.0.0', 'グローバル'], ['192.0.2.1', '文書・例示用'],
    ['198.51.100.1', '文書・例示用'], ['203.0.113.1', '文書・例示用'],
    ['240.0.0.1', '予約済み'], ['224.0.0.1', 'マルチキャスト'], ['8.8.8.8', 'グローバル']
  ]) {
    assert.equal(calculate(`${address}/0`).category, category);
  }
});

test('membership includes subnet boundaries and reports malformed rows independently', () => {
  const result = calculate('192.0.2.65/26');
  const rows = checkMembership(result, '192.0.2.63\r\n 192.0.2.64\r\n\r\n192.0.2.127\r192.0.2.128\n::1\n<script>\n');
  assert.deepEqual(rows.map(row => [row.line, row.inside]),
    [[1, false], [2, true], [4, true], [5, false], [6, undefined], [7, undefined]]);
  assert.match(rows[4].error, /IPv6には対応していません/);
  assert.match(rows[5].error, /IPv4アドレスは/);
  assert.equal(checkMembership(calculate('0.0.0.0/0'), '255.255.255.255')[0].inside, true);
  assert.deepEqual(checkMembership(calculate('8.8.8.8/32'), '8.8.8.8\n8.8.8.9').map(row => row.inside),
    [true, false]);
});

test('offline assets, CSP, safe rendering and project-relative discovery', () => {
  const read = file => fs.readFileSync(path.join(__dirname, file), 'utf8');
  const html = read('index.html');
  assert.deepEqual([...html.matchAll(/(?:src|rel="stylesheet" href)="([^"]+)"/g)].map(match => match[1]),
    ['style.css', 'calc.js', 'app.js']);
  for (const file of ['style.css', 'calc.js', 'app.js']) {
    assert.doesNotMatch(read(file), /\b(fetch|XMLHttpRequest|WebSocket|sendBeacon|innerHTML|outerHTML|insertAdjacentHTML)\b|@import/);
  }
  assert.match(html, /connect-src 'none'; form-action 'none'/);
  assert.match(html, /img-src data:/);
  assert.match(html, /<link rel="icon" href="data:image\/svg\+xml,/);
  assert.match(html, /href="\.\.\/\.\.\/"/);
  assert.match(read('../../index.html'), /href="tools\/cidr-calc\/"/);
  assert.match(read('../../sitemap.xml'), /<loc>https:\/\/supportapp3-lab\.github\.io\/dev-tools-jp\/tools\/cidr-calc\/<\/loc>/);
});
