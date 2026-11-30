'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const ChmodCalc = require('./chmod.js');
let passed = 0;
function test(name, run) { run(); passed++; console.log(`✓ ${name}`); }

test('numeric modes round-trip with and without a special digit', () => {
  for (const [input, symbolic] of [
    ['755', 'rwxr-xr-x'], ['0644', 'rw-r--r--'], ['4755', 'rwsr-xr-x'],
    ['1777', 'rwxrwxrwt'], ['2755', 'rwxr-sr-x']
  ]) {
    const mode = ChmodCalc.parseMode(input);
    assert.equal(ChmodCalc.toSymbolic(mode), symbolic);
    assert.equal(ChmodCalc.parseMode(symbolic), mode);
  }
  assert.equal(ChmodCalc.toOctal(ChmodCalc.parseMode('0644')), '644');
  assert.equal(ChmodCalc.toOctal(ChmodCalc.parseMode('4755')), '4755');
});

test('symbolic assignment and ls -l inputs convert correctly', () => {
  assert.equal(ChmodCalc.parseMode('u=rwx,g=rx,o=rx'), 0o755);
  assert.equal(ChmodCalc.parseMode('u=rw,g=r,o='), 0o640);
  assert.equal(ChmodCalc.parseMode('-rwsr-xr-x'), 0o4755);
  assert.equal(ChmodCalc.parseMode('drwxrwxrwt'), 0o1777);
});

test('special execute markers preserve uppercase S/T semantics', () => {
  assert.equal(ChmodCalc.parseMode('---S------'), 0o4000);
  assert.equal(ChmodCalc.toSymbolic(0o4000), '--S------');
  assert.equal(ChmodCalc.parseMode('---------T'), 0o1000);
  assert.equal(ChmodCalc.toSymbolic(0o1000), '--------T');
});

test('symbolic command includes valid special-bit operators', () => {
  assert.equal(ChmodCalc.toSymbolicCommand(0o4755), 'u=rwx,g=rx,o=rx,u+s');
  assert.equal(ChmodCalc.toSymbolicCommand(0o1777), 'u=rwx,g=rwx,o=rwx,o+t');
});

test('descriptions explain each class and special bits', () => {
  const result = ChmodCalc.describe(0o4755);
  assert.deepEqual(result.rows.map(row => row.bits), [7, 5, 5]);
  assert.match(result.rows[0].meaning, /読み取り・書き込み・実行/);
  assert.match(result.special.join(' '), /setuid/);
});

test('dangerous permission patterns have Japanese warnings and fixes', () => {
  const worldWritable = ChmodCalc.warnings(0o777, 'file');
  assert(worldWritable.some(item => item.level === 'danger' && /書き込み/.test(item.title) && /chmod/.test(item.fix)));
  assert(ChmodCalc.warnings(0o666, 'file').some(item => item.level === 'danger'));
  assert(ChmodCalc.warnings(0o4755, 'file').some(item => /setuid/.test(item.title)));
  assert(ChmodCalc.warnings(0o0777, 'directory').some(item => /sticky/.test(item.title)));
  assert(ChmodCalc.warnings(0o644, 'secret').some(item => /秘密情報/.test(item.title)));
  assert.equal(ChmodCalc.warnings(0o400, 'secret').some(item => item.level === 'danger'), false);
  assert.equal(ChmodCalc.warnings(0o700, 'secret').some(item => item.level === 'danger'), false);
});

test('common safe modes do not raise severe warnings', () => {
  for (const mode of [0o600, 0o644, 0o755]) {
    assert.equal(ChmodCalc.warnings(mode, 'file').some(item => item.level === 'danger'), false);
  }
});

test('invalid input fails with a readable error and never throws an unrelated type', () => {
  for (const input of ['8', '9', '12345', 'rwxr-x-q', 'u=rw,g=rx,z=r', '']) {
    assert.throws(() => ChmodCalc.parseMode(input), error => error.name === 'ChmodInputError' && error.message.length > 0);
  }
});

test('page assets and project-relative navigation are local and privacy constrained', () => {
  const base = 'https://supportapp3-lab.github.io/dev-tools-jp/tools/chmod-calc/';
  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  for (const asset of ['style.css', 'chmod.js', 'app.js']) {
    assert(html.includes(`"${asset}"`));
    assert.equal(new URL(asset, base).pathname, `/dev-tools-jp/tools/chmod-calc/${asset}`);
    assert(fs.existsSync(path.join(__dirname, asset)));
  }
  assert.match(html, /connect-src 'none'/);
  assert.equal(new URL('../../', base).pathname, '/dev-tools-jp/');
  const home = fs.readFileSync(path.join(__dirname, '../../index.html'), 'utf8');
  assert(home.includes('href="tools/chmod-calc/"'));
  for (const file of ['index.html', 'app.js', 'chmod.js', 'style.css']) {
    const source = fs.readFileSync(path.join(__dirname, file), 'utf8');
    assert.doesNotMatch(source, /\b(fetch|XMLHttpRequest|sendBeacon)\s*\(/);
  }
  assert.doesNotMatch(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8'), /\.innerHTML\s*=/);
});

console.log(`${passed} tests passed`);
