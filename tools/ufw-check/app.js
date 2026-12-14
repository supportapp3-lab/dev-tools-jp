'use strict';

const $ = (id) => document.getElementById(id);
const config = $('config');
const sample = 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n3306/tcp                   ALLOW IN    Anywhere\n22/tcp                     LIMIT IN    Anywhere\n443/tcp                    ALLOW IN    Anywhere';
const levels = { high:'高', medium:'中', low:'低', info:'情報' };
const order = ['high','medium','low','info'];

function node(tag, value, classname = '') {
  const element = document.createElement(tag);
  element.textContent = value;
  if (classname) element.className = classname;
  return element;
}

function run() {
  const result = window.UfwCheck.check(config.value);
  $('status').textContent = result.message;
  const sorted = result.findings.slice().sort((a,b) => order.indexOf(a.level) - order.indexOf(b.level));
  const rows = document.createDocumentFragment();
  for (const finding of sorted) {
    const item = node('li','','finding');
    item.append(node('strong',levels[finding.level],'severity severity-' + finding.level),node('p',finding.message));
    if (finding.rule) {
      const r = finding.rule;
      item.append(node('code',`行 ${r.line}: ${r.to} | ${r.action} ${r.direction} | ${r.from}${r.v6 ? ' (v6)' : ''}`));
    }
    if (finding.command) item.append(node('pre',finding.command));
    rows.append(item);
  }
  $('findings').replaceChildren(rows);
  const commands = [...new Set(sorted.flatMap(f => f.command ? f.command.split('\n') : []))];
  $('command-text').textContent = commands.join('\n');
  $('commands').hidden = commands.length === 0;
  $('copy-status').textContent = '';
  $('rule-count').textContent = '読み取ったルール（' + result.rules.length + '件）';
  $('rule-list').hidden = result.rules.length === 0;
  const rules = document.createDocumentFragment();
  for (const rule of result.rules) {
    rules.append(node('li',`行 ${rule.line}: ${rule.to} | ${rule.action} ${rule.direction} | ${rule.from}${rule.v6 ? ' (v6)' : ''}`));
  }
  $('parsed-rules').replaceChildren(rules);
}

$('check').addEventListener('click',run);
$('sample').addEventListener('click',() => { config.value = sample; run(); });
$('clear').addEventListener('click',() => { config.value = ''; run(); config.focus(); });
$('copy').addEventListener('click',async () => {
  const value = $('command-text').textContent;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    $('copy-status').textContent = 'コマンド例をコピーしました。';
  } catch {
    const range = document.createRange();
    range.selectNodeContents($('command-text'));
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    $('copy-status').textContent = '自動コピーできませんでした。選択したコマンド例を手動でコピーしてください。';
  }
});
