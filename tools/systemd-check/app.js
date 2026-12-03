'use strict';
(function () {
  const api = window.SystemdCheck;
  const input = document.getElementById('config');
  const list = document.getElementById('findings');
  const status = document.getElementById('status');
  const count = document.getElementById('count');
  const empty = document.getElementById('empty');
  const recommendation = document.getElementById('recommendation');
  function reset(message) {
    list.replaceChildren(); count.hidden = true; empty.hidden = false;
    status.textContent = message; recommendation.value = '';
  }
  function element(tag, className, text) {
    const node = document.createElement(tag); node.className = className; node.textContent = text; return node;
  }
  function check() {
    reset('');
    if (!input.value.trim()) { status.textContent = 'unit ファイルを貼り付けるか、サンプルを選んでください。'; return; }
    try {
      const result = api.analyze(input.value);
      if (result.noService) {
        status.textContent = `[Service] セクションが見つかりません。入力を確認してください。${result.incompleteLines.length ? ` 解釈できない行: ${result.incompleteLines.join(', ')}行目。` : ''}`;
        return;
      }
      count.hidden = false; count.textContent = `${result.findings.length}件`;
      empty.hidden = true;
      const issues = [];
      if (result.incomplete) issues.push(`セクション外の行・解釈できない行・閉じていない引用符や継続行があります（${result.incompleteLines.join(', ')}行目）。`);
      if (result.truncated) issues.push('指摘は表示上限で打ち切られています。入力を分けてください。');
      status.textContent = `${result.findings.length ? `${result.findings.length}件の見直し候補があります。` : '該当するパターンは見つかりませんでした。'} 結果は安全の保証ではありません。 ${issues.join(' ')}`.trim();
      for (const finding of result.findings) {
        const item = element('li', `finding finding-${finding.severity}`, '');
        const top = element('div', 'finding-header', '');
        top.append(element('span', `badge badge-${finding.severity}`, finding.severityLabel), element('span', 'line-number', `${finding.line}行目`));
        item.append(top, element('h3', '', finding.title), element('p', '', finding.why), element('p', 'recommendation', `修正案: ${finding.fix}`));
        list.append(item);
      }
      recommendation.value = api.recommendation(input.value, result);
    } catch (_) { reset('チェックできませんでした。入力サイズと unit の書式を確認してください。'); }
  }
  document.getElementById('check').addEventListener('click', check);
  document.getElementById('unsafe-sample').addEventListener('click', () => { input.value = api.unsafeSample; check(); });
  document.getElementById('safe-sample').addEventListener('click', () => { input.value = api.safeSample; check(); });
  document.getElementById('clear').addEventListener('click', () => {
    input.value = ''; reset('入力と確認結果を消去しました。'); input.focus();
  });
  window.addEventListener('pagehide', () => { input.value = ''; list.replaceChildren(); recommendation.value = ''; });
}());
