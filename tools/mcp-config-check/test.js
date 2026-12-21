'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { analyze, MAX_INPUT } = require('./checker.js');
const run = server => analyze(JSON.stringify({ mcpServers: { sample: server } }));
const codes = result => result.findings.map(x => x.code);
const secret = 'sk-ant-example-not-a-real-key-2026';

test('masks hardcoded env tokens and avoids changing already indirect references', () => {
  const original = { env: { ANTHROPIC_API_KEY: secret, SECOND_API_KEY: '${SECOND_API_KEY}' } };
  const r = run(original);
  assert.equal(r.findings[0].level, 'high');
  assert.equal(r.findings[0].masked, '••••••••');
  assert.ok(!JSON.stringify(r).includes(secret));
  const example = JSON.parse(r.example).mcpServers.sample;
  assert.equal(example.env.ANTHROPIC_API_KEY, '${ANTHROPIC_API_KEY}');
  assert.equal(example.env.SECOND_API_KEY, '${SECOND_API_KEY}');
});

test('detects args, Authorization headers, query secrets and URL userinfo', () => {
  const r = run({
    args: ['--token', 'fake-long-token', '--api-key=another-fake-key'],
    headers: { Authorization: 'Bearer sample-authvalue', 'X-ID': 'nonnumeric-value' },
    url: 'https://fakeuser:fakepass@example.test/mcp?token=a%2Bb%2Bc&keep=2'
  });
  assert.equal(codes(r).filter(c => c === 'secret').length, 4);
  assert.ok(codes(r).includes('url-userinfo'));
  for (const raw of ['fake-long-token', 'another-fake-key', 'sample-authvalue', 'fakeuser', 'fakepass', 'a%2Bb%2Bc']) assert.ok(!r.example.includes(raw));
  assert.match(r.example, /Bearer \$\{/);
  assert.match(r.example, /&keep=2/);
});

test('known token shapes and a high-diversity token are masked', () => {
  for (const token of ['ghp_dummyValue12', 'github_pat_dummyValue12', 'xoxb-fake-00000', 'AKIA0000000000000000',
    'AIza00000000000000000000', 'Example0a1B2c3D4e5F6g7H8i9J0']) assert.deepEqual(codes(run({ env: { VALUE: token } })), ['secret']);
});

test('warns about filesystem root/home but not a project path', () => {
  for (const p of ['/', '~', '/home/person', '/Users/person/', 'C:\\', 'C:\\Users\\name', '$HOME', '%USERPROFILE%']) {
    const r = run({ command: 'npx', args: ['@modelcontextprotocol/server-filesystem@1.2.3', p] });
    assert.deepEqual(codes(r), ['wide-path'], p);
    assert.equal(r.findings[0].level, 'high');
  }
  assert.deepEqual(codes(run({ command: 'npx', args: ['@modelcontextprotocol/server-filesystem@1.2.3', '/home/person/project'] })), []);
});

test('npx and uvx detect floating packages and npx auto-install', () => {
  assert.deepEqual(codes(run({ command: 'npx', args: ['-y', 'some-mcp'] })), ['unpinned', 'auto-install', 'package']);
  assert.deepEqual(codes(run({ command: 'npx', args: ['some-mcp@1.2.3'] })), []);
  assert.deepEqual(codes(run({ command: 'npx.cmd', args: ['-p', 'some-mcp@latest', 'run-mcp'] })), ['unpinned', 'package']);
  assert.deepEqual(codes(run({ command: 'uvx', args: ['--from=some-mcp==1.2.3', 'run-mcp'] })), []);
});

test('only loopback HTTP is exempt, and both remote fields are supported', () => {
  for (const url of ['http://example.com/mcp', 'http://localhost.example.com', 'http://192.168.1.2/mcp', 'http://[::]/mcp']) assert.deepEqual(codes(run({ serverUrl: url })), ['http']);
  for (const url of ['http://localhost:3000/mcp', 'http://127.0.0.1/mcp', 'http://[::1]/mcp', 'https://example.com/mcp']) assert.deepEqual(codes(run({ url })), []);
});

test('diagnoses shell and Docker flags without running commands', () => {
  assert.deepEqual(codes(run({ command: '/bin/bash', args: ['-lc', 'printf demo'] })), ['shell']);
  assert.deepEqual(codes(run({ command: 'powershell.exe', args: ['-Command', 'Write-Output demo'] })), ['shell']);
  const r = run({ command: 'docker', args: ['run', '--privileged', '-v', '/:/host', '--mount=type=bind,src=/var/run/docker.sock,dst=/tmp/sock', '--network', 'host', 'example'] });
  assert.deepEqual(codes(r), ['docker-privileged', 'docker-socket', 'docker-network', 'docker-root']);
  assert.ok(r.findings.every(x => x.level === 'medium'));
});

test('handles JSONC and Claude Code nested projects while excluding unrelated data from the copy example', () => {
  const r = analyze('{ // example\n "unrelated": "not-for-copy", "projects": {"/p":{"mcpServers":{"sample":{"disabled":true,"env":{"X_TOKEN":"fake-token",}, "url":"https://example.test/a//b",},},},},}');
  assert.equal(r.serverCount, 1);
  assert.equal(r.warnings.length, 1);
  assert.deepEqual(codes(r), ['secret', 'disabled-secret']);
  assert.match(r.example, /https:\/\/example\.test\/a\/\/b/);
  assert.doesNotMatch(r.example, /not-for-copy|fake-token/);
  const duplicates = analyze('{"mcpServers":{"one":{"env":{"VALUE":"one"}},"two":{"env":{"VALUE":"two"}}}}');
  assert.deepEqual(codes(duplicates), ['duplicate-env']);
});

test('syntax location is Japanese and does not echo offending content', () => {
  assert.match(analyze('{\n  "mcpServers": {\n    "bad": }\n  }\n}').error, /^3行 12列/);
  for (const input of ['', '{,}', '[,]', '{"mcpServers":{,"a":1}}', '{"mcpServers":{}} /* bad', 'null', '{}', '{"mcpServers":[]}']) assert.ok(analyze(input).error, input);
  assert.doesNotMatch(analyze('{"' + secret + '" UNEXPECTED}').error, /sk-ant/);
});

test('large input, display limit and depth boundary remain responsive', () => {
  const large = JSON.stringify({ mcpServers: Object.fromEntries(Array.from({ length: 2200 }, (_, i) =>
    ['server' + i, { env: { X_TOKEN: 'dummy-2000' } }])) }, null, 2);
  assert.ok(large.split('\n').length > 5000);
  const r = analyze(large);
  assert.equal(r.serverCount, 2200);
  assert.equal(r.findings.length, 400);
  assert.ok(r.total > r.findings.length);
  assert.ok(r.warnings.length);
  assert.match(analyze('x'.repeat(MAX_INPUT + 1)).error, /50万/);
  assert.match(analyze('{"mcpServers":{},"other":' + '['.repeat(90) + '0' + ']'.repeat(90) + '}').error, /深すぎ/);
});
test('safe DOM and network policy, local assets, home link and sitemap registration', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const read = p => fs.readFileSync(path.join(__dirname,p), 'utf8');
  assert.match(read('index.html'), /connect-src 'none'; form-action 'none'/);
  assert.deepEqual(Array.from(read('index.html').matchAll(/\b(?:href|src)="([^"]+)"/g), m => m[1]),
    [
      'https://supportapp3-lab.github.io/dev-tools-jp/tools/mcp-config-check/',
      'icon.svg', 'style.css', 'checker.js', 'app.js', '../../',
      '../agent-config-check/', '../gitignore-check/', '../token-count/', '../../',
    ]);
  assert.doesNotMatch(read('app.js') + read('checker.js'), /\b(?:innerHTML|insertAdjacentHTML|fetch|XMLHttpRequest|WebSocket|sendBeacon|localStorage|sessionStorage)\s*[.(=]/);
  assert.match(read('../../index.html'), /href="tools\/mcp-config-check\/"/);
  assert.match(read('../../sitemap.xml'), /<loc>https:\/\/supportapp3-lab\.github\.io\/dev-tools-jp\/tools\/mcp-config-check\/<\/loc>/);
});
test('masks token flags with dash-prefixed values and extra credential fields', () => {
  const r = run({
    args: ['--token', '-dummy-1234'],
    extensions: { clientSecret: 'sample-client-value' },
    url: 'https://example.test/mcp#ghp_dummyValue12'
  });
  assert.deepEqual(codes(r), ['secret', 'secret', 'url-component']);
  assert.doesNotMatch(r.example, /dummy-1234|sample-client-value|ghp_dummyValue12/);
});

test('package options with values do not hide the selected package', () => {
  assert.deepEqual(codes(run({ command: 'npx', args: ['--registry', 'https://registry.example.test', 'some-mcp@1.2.3'] })), []);
  assert.deepEqual(codes(run({ command: 'uvx', args: ['--python', '3.13', 'some-mcp==1.2.3'] })), []);
  assert.deepEqual(codes(run({ command: 'npx', args: ['some-mcp@1.2'] })), ['unpinned', 'package']);
});