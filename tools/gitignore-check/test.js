'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const api = require('./checker');

function result(ignore, paths) {
  const analysis = api.analyze(ignore, paths);
  assert.equal(analysis.error, null, analysis.error || 'analysis should complete');
  return new Map(analysis.results.map((item) => [item.path.replace(/\/$/, ''), item]));
}

test('.env ignores same-named files at every depth but does not cover .env.local', () => {
  const rows = result('.env', '.env\n.env.local\nconfig/.env\nconfig/.env.production');
  assert.equal(rows.get('.env').ignored, true);
  assert.equal(rows.get('.env.local').ignored, false);
  assert.equal(rows.get('config/.env').ignored, true);
  assert.equal(rows.get('config/.env.production').ignored, false);
});

test('a leading slash anchors a pattern to the repository root', () => {
  const rows = result('/.env', '.env\nconfig/.env');
  assert.equal(rows.get('.env').ignored, true);
  assert.equal(rows.get('config/.env').ignored, false);
});

test('later negation restores a sample file and reversing the order changes the result', () => {
  assert.equal(result('.env*\n!.env.example', '.env.example').get('.env.example').ignored, false);
  assert.equal(result('!.env.example\n.env*', '.env.example').get('.env.example').ignored, true);
  assert.equal(result('.env*\n!.env.example', '.env.local').get('.env.local').ignored, true);
});

test('a negation cannot restore a child under an excluded directory', () => {
  const row = result('secrets/\n!secrets/keep.txt', 'secrets/keep.txt').get('secrets/keep.txt');
  assert.equal(row.ignored, true);
  assert.equal(row.ruleLine, 1);
  assert.equal(row.inheritedFrom, 'secrets');
  assert.deepEqual(row.blockedNegations, [2]);
});

test('double-star, extension wildcard, question mark and bracket classes match path segments', () => {
  const rows = result('**/*.pem\n*.key\n[Tt]emp/', 'root.pem\ncerts/server.pem\nconfig/server.key\nTemp/a.txt\ntemp/cache/a.txt\ntemplates/a.txt');
  for (const file of ['root.pem', 'certs/server.pem', 'config/server.key', 'Temp/a.txt', 'temp/cache/a.txt']) assert.equal(rows.get(file).ignored, true, file);
  assert.equal(rows.get('templates/a.txt').ignored, false);
});

test('slash-containing patterns and directory patterns apply to descendants', () => {
  const rows = result('config/credentials.json\ncache/', 'config/credentials.json\nconfig/nested/credentials.json\ncache/db/app.db');
  assert.equal(rows.get('config/credentials.json').ignored, true);
  assert.equal(rows.get('config/nested/credentials.json').ignored, false);
  assert.equal(rows.get('cache/db/app.db').ignored, true);
});

test('the final matching rule is reported, including a later exclusion', () => {
  const row = result('*.pem\n!important.pem\nimportant.pem', 'important.pem').get('important.pem');
  assert.equal(row.ignored, true);
  assert.equal(row.ruleLine, 3);
  assert.equal(row.ruleText, 'important.pem');
});

test('escaped comments, negation characters, trailing spaces and comments are handled safely', () => {
  const rows = result('# comment\n\\#literal\n\\!literal\nname\\ ', '#literal\n!literal\nname ');
  assert.equal(rows.get('#literal').ignored, true);
  assert.equal(rows.get('!literal').ignored, true);
  assert.equal(rows.get('name ').ignored, true);
});

test('an unmatched opening bracket is treated literally without throwing', () => {
  const rows = result('[abc', '[abc\na');
  assert.equal(rows.get('[abc').ignored, true);
  assert.equal(rows.get('a').ignored, false);
});

test('an empty optional file list checks the representative sensitive paths', () => {
  const analysis = api.analyze('.env\n*.pem\ncredentials.json', '');
  assert.equal(analysis.error, null);
  assert.equal(analysis.usedDefaults, true);
  const paths = new Set(analysis.results.map((item) => item.path));
  for (const file of ['.env.local', 'config/.env', 'id_ed25519', 'server.pem', 'server.key', 'bundle.p12', 'credentials.json', 'service-account-prod.json', '.aws/credentials', '.npmrc', '.pypirc', '.netrc', '.claude/settings.local.json', '.codex/auth.json', '.codex/credentials.json', 'database.sqlite', 'application.db', 'terraform.tfstate', '.DS_Store', '.env.example', '.env.sample']) assert.ok(paths.has(file), file);
});

test('a shareable sample is distinguished from a secret even when it is not ignored', () => {
  const analysis = api.analyze('.env*\n!.env.example\n!.env.sample', '');
  const byPath = new Map(analysis.results.map((item) => [item.path, item]));
  assert.equal(byPath.get('.env.example').severity, 'sample');
  assert.equal(byPath.get('.env.example').ignored, false);
  assert.equal(byPath.get('.env.sample').ignored, false);
});

test('invalid absolute and parent-traversal paths are skipped instead of being normalized into scope', () => {
  const analysis = api.analyze('.env', '/etc/passwd\n../outside.txt\n./.env\nconfig\\.env');
  assert.equal(analysis.error, null);
  assert.deepEqual(analysis.results.map((item) => item.path), ['.env', 'config/.env']);
  assert.equal(analysis.invalidPaths.length, 2);
});

test('large inputs and thousands of lines produce a bounded result', () => {
  const manyRules = Array.from({ length: 3000 }, (_, index) => '# generated rule ' + index).join('\n');
  const manyPaths = Array.from({ length: 1200 }, (_, index) => 'config/file-' + index + '.env').join('\n');
  const analysis = api.analyze(manyRules, manyPaths);
  assert.equal(analysis.error, null);
  assert.equal(analysis.results.length, 1200);
  assert.equal(api.analyze('x\n'.repeat(5001), '.env').error.includes('5,000'), true);
});

test('root sample patterns receive targeted explanations and suggestions', () => {
  const analysis = api.analyze('/.env', '');
  assert.ok(analysis.diagnostics.some((item) => item.text.includes('リポジトリ直下だけ')));
  assert.ok(analysis.suggestions.includes('config/.env') || analysis.suggestions.includes('.env'));
});

test('the page uses only local resources and renders input with text APIs', () => {
  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const app = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /script-src 'self'/);
  assert.doesNotMatch(html, /<script[^>]+src=["']https?:/i);
  assert.doesNotMatch(html, /https?:\/\/(?!supportapp3-lab\.github\.io\/dev-tools-jp\/tools\/gitignore-check)/i);
  assert.doesNotMatch(app, /innerHTML|\bfetch\s*\(|XMLHttpRequest|sendBeacon/);
  assert.match(app, /textContent/);
});
