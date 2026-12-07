'use strict';
const $ = id => document.getElementById(id);
const input = $('config');
const status = $('status');
const example = $('example');
const repair = $('repair');
const findings = $('findings');
const warnings = $('warnings');
const copyStatus = $('copy-status');
const sample = {
  mcpServers: {
    example: {
      command: 'npx',
      args: ['-y', '@modelcontextprotocol/server-filesystem', '/'],
      env: { ANTHROPIC_API_KEY: 'sk-ant-example-not-a-real-key-2026' }
    }
  }
};
function node(tag, text, className) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  el.textContent = text;
  return el;
}
function clearResults(message = '入力後に「設定をチェック」を押してください。') {
  findings.replaceChildren();
  warnings.replaceChildren();
  warnings.hidden = true;
  repair.hidden = true;
  example.value = '';
  copyStatus.textContent = '';
  status.textContent = message;
}
function check() {
  clearResults();
  const result = McpConfigCheck.analyze(input.value);
  if (result.error) {
    status.textContent = result.error;
    return;
  }
  for (const warning of result.warnings) warnings.append(node('li', warning));
  warnings.hidden = !result.warnings.length;
  status.textContent = result.total ?
    result.serverCount + '件のサーバーを確認し、' + result.total + '件の指摘がありました。' :
    '大きな問題は見つかりませんでした。';
  const groups = new Map(), levels = { high: '高', medium: '中', low: '低' };
  for (const item of result.findings) {
    if (!groups.has(item.server)) groups.set(item.server, []);
    groups.get(item.server).push(item);
  }
  for (const [server, items] of groups) {
    const section = node('section', '', 'server');
    section.append(node('h3', server));
    const list = node('ol', '', 'findings');
    for (const item of items.sort((a, b) => Object.keys(levels).indexOf(a.level) - Object.keys(levels).indexOf(b.level))) {
      const row = node('li', '', 'finding ' + item.level);
      row.append(node('span', '重要度：' + levels[item.level], 'badge'),
        node('p', item.reason), node('p', '直し方：' + item.fix));
      if (item.masked) row.append(node('code', item.masked, 'masked'));
      list.append(row);
    }
    section.append(list);
    findings.append(section);
  }
  if (result.total) {
    example.value = result.example;
    repair.hidden = false;
  }
}
$('check').addEventListener('click', check);
$('sample').addEventListener('click', () => {
  input.value = JSON.stringify(sample, null, 2);
  check();
});
$('clear').addEventListener('click', () => {
  input.value = '';
  clearResults();
  input.focus();
});
input.addEventListener('input', () => clearResults('入力が変更されました。もう一度チェックしてください。'));
$('copy').addEventListener('click', async () => {
  if (repair.hidden || !example.value) return;
  const value = example.value;
  try {
    await navigator.clipboard.writeText(value);
    if (example.value === value) copyStatus.textContent = '修正例をコピーしました。';
  } catch {
    if (example.value !== value) return;
    example.focus();
    example.select();
    copyStatus.textContent = '自動コピーが使えません。選択済みのJSONを手動でコピーしてください。';
  }
});