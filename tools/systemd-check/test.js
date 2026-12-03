'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const api = require('./checker.js');

function byId(input, id) { return api.analyze(input).findings.filter((item) => item.id === id); }
function ids(input) { return new Set(api.analyze(input).findings.map((item) => item.id)); }

test('flags root execution, missing user, privileged ExecStart, unsafe paths and inline secrets with source lines', () => {
  const input = `# ignored comment\n[Service]\nEnvironment=API_KEY="dummy-secret-value" OTHER=value\nEnvironmentFile=-/tmp/demo.env\nExecStart=+ /home/demo/bin/worker\nUser=root`;
  const result = api.analyze(input);
  for (const id of ['inlineSecret', 'environmentFileWritable', 'execPrivileged', 'execWritablePath', 'userRoot']) assert.ok(ids(input).has(id), id);
  assert.equal(byId(input, 'inlineSecret')[0].line, 3);
  assert.equal(byId(input, 'environmentFileWritable')[0].line, 4);
  assert.equal(byId(input, 'execPrivileged')[0].line, 5);
  assert.equal(byId(input, 'execWritablePath')[0].line, 5);
  assert.equal(byId(input, 'userRoot')[0].line, 6);
  assert.ok(result.findings.every((item) => item.severity === 'high' || item.severity === 'medium' || item.severity === 'low'));
  assert.ok(!JSON.stringify(result).includes('dummy-secret-value'));
});

test('flags absent and dangerous settings at the expected severities', () => {
  const result = api.analyze('[Service]\nRestart=always\nCapabilityBoundingSet=CAP_SYS_ADMIN\nAmbientCapabilities=CAP_NET_RAW');
  const map = new Map(result.findings.map((item) => [item.id, item.severity]));
  assert.equal(map.get('userMissing'), 'high');
  assert.equal(map.get('strongCapability'), 'medium');
  assert.equal(map.get('restartLoop'), 'medium');
  for (const id of ['noNewPrivileges', 'protectSystem', 'protectHome', 'privateTmp']) assert.equal(map.get(id), 'medium', id);
  for (const id of ['missingProtectKernelTunables', 'missingProtectKernelModules', 'missingProtectControlGroups', 'missingRestrictSUIDSGID', 'missingLockPersonality', 'missingMemoryDenyWriteExecute', 'missingRestrictAddressFamilies', 'missingSystemCallFilter', 'missingType', 'missingWantedBy']) assert.equal(map.get(id), 'low', id);
});

test('safe example has no high or medium findings and accepts boolean case variants', () => {
  const result = api.analyze(api.safeSample);
  assert.ok(!result.findings.some((item) => ['high', 'medium'].includes(item.severity)));
});

test('comments, continuations, repeated Environment keys and command prefixes are handled', () => {
  const input = `[Service]\n# User=root\nEnvironment=FIRST=ok \\\n+  PASSWORD="another-secret"\nExecStart=-/usr/bin/worker\nUser=service-user\nUser=service-user\nNoNewPrivileges=TRUE\nProtectSystem=FULL\nProtectHome=Read-Only\nPrivateTmp=On\nType=notify\nCapabilityBoundingSet=~CAP_SYS_ADMIN`;
  const result = api.analyze(input);
  assert.ok(result.findings.some((item) => item.id === 'inlineSecret' && item.line === 3));
  assert.ok(!result.findings.some((item) => ['userMissing', 'userRoot', 'execPrivileged', 'strongCapability', 'noNewPrivileges', 'protectSystem', 'protectHome', 'privateTmp', 'missingType'].includes(item.id)));
  assert.equal(result.incomplete, false);
});

test('token-shaped values are not returned in findings or the generic recommendation', () => {
  const token = 'ghp_1234567890abcdef1234';
  const result = api.analyze(`[Service]\nEnvironment=SERVICE_MODE=${token}`);
  assert.ok(result.findings.some((item) => item.id === 'inlineSecret'));
  assert.ok(!JSON.stringify(result).includes(token));
  assert.ok(!api.recommendation.includes(token));
});

test('empty, malformed sections and unterminated continuation do not throw', () => {
  assert.doesNotThrow(() => api.analyze(''));
  for (const input of ['not a unit', '[Service\nUser=root', '[Service]\nExecStart=/bin/x \\']) {
    assert.doesNotThrow(() => api.analyze(input));
    assert.equal(api.analyze(input).incomplete, true);
  }
});

class Element {
  constructor() { this.value = ''; this.textContent = ''; this.children = []; this.listeners = {}; this.hidden = false; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren() { this.children = []; this.textContent = ''; }
  focus() {}
  get innerHTML() { throw new Error('unsafe HTML rendering'); }
  set innerHTML(_) { throw new Error('unsafe HTML rendering'); }
}

test('browser app uses text nodes only, clears input, and does not use network or storage APIs', () => {
  const elements = new Map();
  for (const id of ['config', 'findings', 'status', 'count', 'empty', 'check', 'unsafe-sample', 'safe-sample', 'clear', 'recommendation']) elements.set(id, new Element());
  const windowEvents = {};
  const forbidden = () => assert.fail('network or persistence API used');
  const context = { window: { SystemdCheck: api, addEventListener: (name, fn) => { windowEvents[name] = fn; } },
    document: { getElementById: (id) => elements.get(id), createElement: () => new Element() }, fetch: forbidden, XMLHttpRequest: forbidden,
    WebSocket: forbidden, localStorage: { setItem: forbidden }, sessionStorage: { setItem: forbidden } };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8'), context);
  const click = (id) => elements.get(id).listeners.click();
  click('unsafe-sample');
  assert.ok(elements.get('findings').children.length > 0);
  assert.equal(elements.get('recommendation').value, api.recommendation);
  click('safe-sample');
  assert.ok(elements.get('findings').children.every((node) => !node.className.includes('finding-high') && !node.className.includes('finding-medium')));
  assert.match(elements.get('status').textContent, /安全の保証ではありません/);
  elements.get('config').value = '[Service]\nEnvironment=TOKEN=dummy-token-value';
  click('check');
  assert.ok(!JSON.stringify(elements.get('findings').children).includes('dummy-token-value'));
  click('clear'); assert.equal(elements.get('config').value, '');
  windowEvents.pagehide(); assert.equal(elements.get('config').value, '');
});

test('HTML uses strict CSP, local assets, Japanese search metadata and the home page links the tool', () => {
  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const home = fs.readFileSync(path.join(__dirname, '../../index.html'), 'utf8');
  assert.match(html, /connect-src 'none'/); assert.match(html, /script-src 'self'/); assert.match(html, /style-src 'self'/);
  assert.match(html, /form-action 'none'/); assert.match(html, /<title>systemd ユニット安全チェッカー/);
  assert.match(html, /name="description"/); assert.match(html, /aria-label="メインナビゲーション"/);
  assert.match(home, /tools\/systemd-check\//);
  assert.ok(!/<form|<iframe|<img|<(?:script|link)[^>]+(?:src|href)=["']https?:/i.test(html));
  assert.ok(!/fetch\(|XMLHttpRequest|localStorage|sessionStorage|WebSocket/i.test(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8')));
});

