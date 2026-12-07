'use strict';

(function () {
  const ignore = document.getElementById('ignore');
  const paths = document.getElementById('paths');
  const status = document.getElementById('status');
  const count = document.getElementById('count');
  const empty = document.getElementById('empty');
  const findings = document.getElementById('findings');
  const diagnostics = document.getElementById('diagnostics');
  const suggestionPanel = document.getElementById('suggestion-panel');
  const suggestionOutput = document.getElementById('suggestions');
  const copyButton = document.getElementById('copy');
  const copyStatus = document.getElementById('copy-status');
  const sample = [
    '# .env.local などの環境変数ファイル',
    '.env',
    '',
    '# この例では.env.localやconfig/.envに効くルールがありません',
    'node_modules/',
    '*.pem'
  ].join('\n');

  function element(tag, className, text) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    if (text !== undefined) item.textContent = text;
    return item;
  }

  function clearResults(message) {
    findings.replaceChildren();
    diagnostics.replaceChildren();
    count.hidden = true;
    empty.hidden = false;
    suggestionPanel.hidden = true;
    suggestionOutput.textContent = '';
    copyButton.disabled = true;
    copyStatus.textContent = '';
    status.textContent = message;
  }

  function severityLabel(severity) {
    return severity === 'high' ? '高' : severity === 'medium' ? '中' : severity === 'low' ? '低' : '共有用';
  }

  function render(result) {
    clearResults('');
    if (result.error) {
      status.textContent = result.error;
      return;
    }
    empty.hidden = true;
    count.hidden = false;
    count.textContent = result.results.length + '件';
    status.textContent = result.usedDefaults
      ? '代表的なファイルを確認しました。実際の一覧と.gitignoreも合わせて確認してください。'
      : '貼り付けたパスを確認しました。実際の追跡状態を確認するにはGitのコマンドも実行してください。';
    for (const diagnostic of result.diagnostics) {
      const item = element('li', 'diagnostic ' + diagnostic.severity);
      item.append(element('span', 'badge', '注意'), element('p', '', diagnostic.text));
      diagnostics.append(item);
    }
    for (const invalid of result.invalidPaths) {
      const item = element('li', 'diagnostic medium');
      item.append(element('span', 'badge', '確認対象外'), element('p', '', invalid.path + ' — ' + invalid.reason));
      diagnostics.append(item);
    }
    for (const resultRow of result.results) {
      const item = element('li', 'finding ' + resultRow.severity);
      const header = element('div', 'finding-top');
      header.append(element('span', 'badge', severityLabel(resultRow.severity)));
      header.append(element('span', resultRow.ignored ? 'verdict ignored' : 'verdict included', resultRow.ignored ? '除外される' : resultRow.severity === 'sample' ? '追跡できる状態' : '除外されない'));
      item.append(header, element('code', 'filepath', resultRow.path));
      const effective = resultRow.ruleLine
        ? '効いている行 ' + resultRow.ruleLine + ': ' + resultRow.ruleText
        : '効いている行: なし';
      item.append(element('p', 'effective', effective));
      if (resultRow.inheritedFrom) item.append(element('p', 'inherit', '親ディレクトリ ' + resultRow.inheritedFrom + ' の除外を引き継いでいます。'));
      item.append(element('p', 'reason', resultRow.reason));
      if (!resultRow.ignored && resultRow.severity !== 'sample') item.append(element('p', 'advice', '追記の候補: ' + resultRow.suggestion));
      if (resultRow.ignored && resultRow.severity === 'sample') item.append(element('p', 'advice', '共有する場合の候補: !' + resultRow.path));
      findings.append(item);
    }
    if (result.suggestions.length) {
      suggestionPanel.hidden = false;
      suggestionOutput.textContent = result.suggestions.join('\n');
      copyButton.disabled = false;
    }
    if (!result.results.length && !result.invalidPaths.length) {
      status.textContent = '確認対象のパスがありません。ファイル一覧を入力してください。';
    }
  }

  function check() {
    render(window.GitignoreCheck.analyze(ignore.value, paths.value));
  }

  document.getElementById('check').addEventListener('click', check);
  document.getElementById('sample').addEventListener('click', function () {
    ignore.value = sample;
    paths.value = '';
    check();
  });
  document.getElementById('clear').addEventListener('click', function () {
    ignore.value = '';
    paths.value = '';
    clearResults('入力と確認結果を消去しました。');
    ignore.focus();
  });
  ignore.addEventListener('input', function () { clearResults('入力が変更されました。「漏れをチェック」を押してください。'); });
  paths.addEventListener('input', function () { clearResults('入力が変更されました。「漏れをチェック」を押してください。'); });
  copyButton.addEventListener('click', async function () {
    const text = suggestionOutput.textContent;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      copyStatus.textContent = '候補をクリップボードへコピーしました。適用前に内容を確認してください。';
    } catch (_) {
      const temporary = element('textarea', 'copy-fallback');
      temporary.value = text;
      document.body.append(temporary);
      temporary.select();
      const copied = document.execCommand('copy');
      temporary.remove();
      copyStatus.textContent = copied ? '候補をクリップボードへコピーしました。適用前に内容を確認してください。' : 'コピーできませんでした。候補を選択して手動でコピーしてください。';
    }
  });
}());
