'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {check} = require('./checker');
const result = (...lines) => check(['Status: active', ...lines].join('\n'));
const find = (r,c) => r.findings.filter(f => f.code === c);
test('inactive and verbose default/logging', () => {
  assert.equal(find(check('Status: inactive'),'inactive')[0].level,'high');
  assert.equal(find(result('Default: allow (incoming), allow (outgoing)','Logging: off'),'default-open')[0].level,'high');
  assert.equal(find(result('Logging: off'),'logging-off')[0].level,'low');
});
test('public DB including v6 and safe scoped DB', () => {
  const r = result('3306/tcp ALLOW Anywhere','6379 (v6) ALLOW IN Anywhere (v6)','3306/tcp ALLOW 10.0.0.0/8');
  assert.deepEqual(find(r,'sensitive-open').map(f=>[f.level,f.rule.v6]),[['high',false],['high',true]]);
  assert.equal(find(r,'sensitive-open')[0].command,'sudo ufw delete allow 3306/tcp');
});
test('public SSH and scoped/limited SSH', () => {
  const r = result('22/tcp ALLOW Anywhere','22/tcp LIMIT Anywhere','22/tcp ALLOW 203.0.113.5','OpenSSH ALLOW IN Anywhere');
  assert.deepEqual(find(r,'ssh-open').map(f=>f.rule.to),['22/tcp','OpenSSH']);
  assert.match(result('22/tcp LIMIT Anywhere').message,/大きな問題は見つかりませんでした/);
});
test('IPv6-only public rule while IPv4 is closed', () => {
  assert.equal(find(result('5432/tcp DENY Anywhere','5432/tcp (v6) ALLOW Anywhere (v6)'),'v6-only').length,1);
  assert.equal(find(result('443/tcp ALLOW Anywhere','443/tcp (v6) ALLOW Anywhere (v6)'),'v6-only').length,0);
});
test('numbered developer range, Docker, app profile, outbound/reject/deny, duplicates', () => {
  const r = result('[ 1] 6000:6007/tcp ALLOW IN Anywhere','[ 2] 2375/tcp ALLOW IN Anywhere','[ 3] 8888/tcp ALLOW Anywhere','[ 4] Nginx Full ALLOW Anywhere','[ 5] 3306/tcp ALLOW OUT Anywhere','[ 6] 6379/tcp REJECT Anywhere','[ 7] 8888/tcp ALLOW Anywhere');
  for (const code of ['range-open','docker','dev-open','duplicate']) assert.ok(find(r,code).length);
  assert.equal(find(r,'sensitive-open').length,1);
  assert.equal(find(r,'sensitive-open')[0].command,'sudo ufw delete 2');
  assert.deepEqual(r.rules[3].ports, [[80,80,'tcp'],[443,443,'tcp']]);
  assert.deepEqual(r.rules.map(r=>r.direction),['IN','IN','IN','IN','OUT','IN','IN']);
});
test('blank, non-ufw, bounds and unsupported profile', () => {
  assert.equal(check(' \n').status,'empty');
  assert.equal(check('foo ALLOW anything').status,'invalid');
  assert.equal(check('x'.repeat(300000)).status,'too-large');
  assert.equal(check('Status: active\n'+'x\n'.repeat(5200)).status,'too-large');
  assert.match(result('Custom Profile ALLOW Anywhere').message,/未判定/);
  assert.equal(result(...Array.from({length:3000},()=> '22/tcp LIMIT Anywhere')).rules.length,3000);
});
test('no command interpolation of untrusted selectors', () => {
  const r = result('3306/tcp on eth0 ALLOW Anywhere', '3306/tcp ALLOW Anywhere; touch /tmp/file');
  assert.equal(find(r,'sensitive-open').length,1);
  assert.equal(find(r,'sensitive-open')[0].command,'');
});
