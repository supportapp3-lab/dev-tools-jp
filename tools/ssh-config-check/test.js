'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze } = require('./checker.js');

const findingsFor = (...lines) => analyze(lines.join('\n')).findings;
const locations = findings => findings.map(({ code, line }) => [code, line]);

test('Host * before a specific Host sets User first', () => {
  const findings = findingsFor('Host *', '  User root', 'Host vps', '  User ubuntu');
  const duplicate = findings.find(finding => finding.code === 'duplicate');
  assert.equal(duplicate.line, 4);
  assert.match(duplicate.title, /後ろの User は効きません/);
  assert.match(duplicate.reason, /2行目.*Host \*/);
});

test('normal aliases and specific settings above defaults have no warnings', () => {
  const lines = [
    'Host vps bastion', '  HostName vps.example.com', '  User ubuntu', '  Port 65535',
    '  StrictHostKeyChecking yes', '  UserKnownHostsFile ~/.ssh/known_hosts',
    '  IdentityFile ~/.ssh/id_ed25519', '  ForwardAgent no'
  ];
  const clean = analyze(lines.join('\n'));
  assert.deepEqual(clean.findings, []);
  assert.match(clean.message, /大きな問題は見つかりませんでした/);
  assert.deepEqual(locations(findingsFor(...lines, 'Host *', '  User fallback', '  Port 22')), [['pattern-host', 9]]);
});

test('duplicates within a Host and across equivalent scopes have line numbers', () => {
  const findings = findingsFor('Host vps bastion', 'User first', 'uSeR second', 'Host bastion vps vps', 'User third');
  assert.deepEqual(locations(findings), [['duplicate', 3], ['duplicate', 5]]);
  assert.ok(findings.every(finding => finding.reason.includes('2行目')));
});

test('overlap is proven for literal targets and respects Host exclusions', () => {
  const findings = findingsFor(
    'Host *.example !safe.example', 'User prod',
    'Host safe.example', 'User other',
    'Host vps.example different.test', 'User dev',
    'Host *.test', 'User default',
    'Host unrelated', 'User colleague'
  );
  assert.deepEqual(locations(findings), [['pattern-host', 1], ['duplicate', 6], ['pattern-host', 7]]);
  assert.match(findings[1].title, /vps\.example では/);
  assert.doesNotMatch(findings[1].title, /different\.test/);
  assert.equal(findingsFor('Host vps shared', 'Port 22', 'Host shared', 'Port 2222').at(-1).code, 'duplicate');
});

test('wildcard intersections and distinct Host casing do not cause speculative duplicates', () => {
  const findings = findingsFor('Host *prod', 'User first', 'Host prod*', 'User second', 'Host VPS', 'Port 22', 'Host vps', 'Port 23');
  assert.deepEqual(locations(findings), [['pattern-host', 1], ['pattern-host', 3]]);
  assert.deepEqual(findingsFor('Host * !*', 'User root', 'ForwardAgent yes', 'Host vps', 'User ubuntu'), []);
});

test('multiple identities, certificates, forwardings and SendEnv entries are additive', () => {
  const config = [
    'IdentityFile ~/.ssh/first', 'CertificateFile ~/.ssh/first-cert.pub', 'SendEnv LANG',
    'LocalForward 4000 localhost:4000', 'RemoteForward 4001 localhost:4000', 'DynamicForward 1080',
    'Host vps', 'IdentityFile ~/.ssh/second', 'IdentityFile ~/.ssh/third',
    'CertificateFile ~/.ssh/second-cert.pub', 'SendEnv LC_*', 'SendEnv -LC_TIME',
    'LocalForward 5000 localhost:5000', 'RemoteForward 5001 localhost:5000', 'DynamicForward 1081'
  ];
  assert.deepEqual(findingsFor(...config), []);
});

test('parses case-insensitive keywords, equals, quoted paths, and comments', () => {
  const config = '\uFEFF# comment\r\n' + [
    '  hOsT="my-vps"', 'HOSTNAME = "vps.example.com" # comment with "',
    '  pOrT = "22"#a comment', ' identityfile="~/.ssh/key #1"',
    `RemoteCommand printf '%s' 'space # inside a quote'`, '  USER = ubuntu'
  ].join('\r\n');
  assert.deepEqual(analyze(config).findings, []);
});

test('host key settings and a broad ForwardAgent are flagged', () => {
  const findings = findingsFor(
    'Host * !trusted', 'StrictHostKeyChecking="no"', 'UserKnownHostsFile /dev/null', 'ForwardAgent YES',
    'Host trusted', 'StrictHostKeyChecking off', 'ForwardAgent yes',
    'Host agent', 'ForwardAgent ~/.ssh/forwarding.sock'
  );
  assert.deepEqual(locations(findings), [
    ['pattern-host', 1], ['strict-host-key', 2], ['known-hosts-file', 3], ['forward-agent', 4], ['strict-host-key', 6]
  ]);
  assert.equal(findings[2].severity, '高');
});

test('reports invalid Ports and accepts range boundaries', () => {
  const findings = findingsFor('Host test', 'Port 70000', 'Port abc', 'Port 0', 'Port 22.5', 'Port 1', 'Host other', 'Port 65535');
  assert.deepEqual(locations(findings), [['port', 2], ['port', 3], ['port', 4], ['port', 5]]);
});

test('ProxyJump and ProxyCommand compete within one block in either order', () => {
  for (const proxies of [['ProxyJump bastion', 'ProxyCommand none'], ['ProxyCommand none', 'ProxyJump bastion']]) {
    const findings = findingsFor('Host vps', ...proxies, 'Host other', proxies[1]);
    assert.deepEqual(locations(findings), [['proxy-conflict', 3]]);
    assert.match(findings[0].reason, /2行目/);
  }
});

test('a public key and wildcard-only Host without HostName are informational', () => {
  const findings = findingsFor(
    'Host *.example', 'IdentityFile "~/.ssh/id_ed25519.pub"',
    'Host node? other', 'User ubuntu', 'Host node?.example', 'HostName actual.example.com'
  );
  assert.deepEqual(locations(findings), [['pattern-host', 1], ['public-key', 2]]);
  assert.ok(findings.every(finding => finding.severity === '案内'));
  assert.match(findings[1].reason, /秘密鍵が ssh-agent/);
});

test('Include and Match are informational and Match only checks risky settings', () => {
  const findings = findingsFor(
    'Include "~/.ssh/conf.d/*.conf"', 'Match exec "synthetic fixture command"',
    'User ignored', 'User also-ignored', 'Port abc', 'UnknownInMatch yes', 'IdentityFile ~/.ssh/key.pub',
    'StrictHostKeyChecking no', 'UserKnownHostsFile /dev/null', 'Include omitted.conf',
    'Host vps', 'User ubuntu', 'Match all', 'ForwardAgent yes'
  );
  assert.deepEqual(locations(findings), [
    ['include', 1], ['match', 2], ['strict-host-key', 8], ['known-hosts-file', 9],
    ['include', 10], ['match', 13], ['forward-agent', 14]
  ]);
  for (const finding of findings.filter(({ code }) => code === 'include' || code === 'match')) {
    assert.equal(finding.severity, '案内');
  }
});

test('unknown keywords and malformed entries produce Japanese messages and line numbers', () => {
  const findings = findingsFor('StirctHostKeyChecking yes', 'User', 'Host "unfinished', 'User ubuntu', 'Port ==22', 'Host vps', 'Port 22');
  assert.deepEqual(locations(findings), [['unknown', 1], ['syntax', 2], ['syntax', 3], ['syntax', 5]]);
  assert.match(findings[0].title, /不明なキーワード/);
  assert.ok(findings.every(finding => finding.reason && finding.fix));
  assert.equal(findingsFor('Host *', 'User root', 'Host "', 'User dev').some(f => f.code === 'duplicate'), false);
});

test('HTML-like keywords are returned as plain data for the renderer', () => {
  const findings = findingsFor('<script> plain-data', 'Host vps', 'IdentityFile "<img src=x>.pub"');
  assert.deepEqual(locations(findings), [['unknown', 1], ['public-key', 3]]);
  assert.match(findings[0].title, /<script>/);
});

test('handles blank input and rejects only input above the character or line limits', () => {
  for (const input of ['', '# comment\r\n\t', null]) assert.match(analyze(input).message, /貼り付け/);
  for (const input of ['#' + 'x'.repeat(262143), '#\n'.repeat(5000), '#\r\n'.repeat(5000)]) {
    assert.doesNotMatch(analyze(input).message, /以内/);
  }
  assert.match(analyze('#' + 'x'.repeat(262144)).message, /262,144文字以内/);
  assert.match(analyze('#\n'.repeat(5001)).message, /5,000行以内/);
});
