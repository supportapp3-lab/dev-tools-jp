(function () {
  'use strict';
  const byId = id => document.getElementById(id);
  const form = byId('permissions');
  const input = byId('mode-input');
  const status = byId('status');
  const octalOutput = byId('octal-output');
  const symbolicOutput = byId('symbolic-output');
  const numericCommand = byId('numeric-command');
  const symbolicCommand = byId('symbolic-command');
  const description = byId('description');
  const warnings = byId('warnings');
  const target = byId('target');
  const presets = {
    '644': { mode: 0o644, target: 'file', label: '一般ファイル 644' },
    '755': { mode: 0o755, target: 'file', label: '実行ファイル/ディレクトリ 755' },
    '600': { mode: 0o600, target: 'secret', label: 'SSH秘密鍵 600' },
    '700': { mode: 0o700, target: 'directory', label: '~/.ssh 700' },
    'authorized-keys': { mode: 0o600, target: 'secret', label: 'authorized_keys 600' },
    'env': { mode: 0o600, target: 'secret', label: '.env 600' },
    '1777': { mode: 0o1777, target: 'directory', label: '/tmp 相当 1777' }
  };

  function setChecks(mode) {
    for (const checkbox of form.querySelectorAll('[data-shift][data-bit]')) {
      const shift = Number(checkbox.dataset.shift);
      const bit = Number(checkbox.dataset.bit);
      checkbox.checked = Boolean((mode >> shift) & bit);
    }
    for (const checkbox of form.querySelectorAll('[data-special]')) {
      checkbox.checked = Boolean(mode & Number(checkbox.dataset.special));
    }
  }

  function setMode(mode) {
    const value = mode & 0o7777;
    input.value = ChmodCalc.toOctal(value);
    setChecks(value);
    render(value);
  }

  function appendText(tag, text, className) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = text;
    return element;
  }

  function render(mode) {
    const octal = ChmodCalc.toOctal(mode);
    const symbolic = ChmodCalc.toSymbolic(mode);
    octalOutput.textContent = octal;
    symbolicOutput.textContent = symbolic;
    numericCommand.textContent = `chmod ${octal} 対象パス`;
    symbolicCommand.textContent = `chmod ${ChmodCalc.toSymbolicCommand(mode)} 対象パス`;
    description.replaceChildren();
    const details = ChmodCalc.describe(mode);
    for (const row of details.rows) {
      const item = document.createElement('li');
      item.append(appendText('strong', `${row.label}: `), document.createTextNode(`${row.meaning}（${row.bits}）`));
      description.append(item);
    }
    for (const special of details.special) description.append(appendText('li', special));
    if (!details.special.length) description.append(appendText('li', '特殊ビット: なし'));

    warnings.replaceChildren();
    for (const item of ChmodCalc.warnings(mode, target.value)) {
      const row = document.createElement('li');
      row.className = `warning warning-${item.level}`;
      row.append(appendText('strong', item.title), appendText('p', item.reason), appendText('p', `対処: ${item.fix}`));
      warnings.append(row);
    }
    status.textContent = '表示を更新しました。実際の有効権限はACLや親ディレクトリなどでも変わります。';
    status.className = 'result-status';
  }

  function showError(error) {
    status.textContent = error.message || '入力を確認してください。';
    status.className = 'result-status error';
  }

  function updateFromInput() {
    try {
      const mode = ChmodCalc.parseMode(input.value);
      setChecks(mode);
      render(mode);
    } catch (error) {
      showError(error);
    }
  }

  function updateFromChecks() {
    let mode = 0;
    for (const checkbox of form.querySelectorAll('[data-shift][data-bit]')) {
      if (checkbox.checked) mode |= Number(checkbox.dataset.bit) << Number(checkbox.dataset.shift);
    }
    for (const checkbox of form.querySelectorAll('[data-special]')) {
      if (checkbox.checked) mode |= Number(checkbox.dataset.special);
    }
    setMode(mode);
  }

  form.addEventListener('change', updateFromChecks);
  input.addEventListener('input', updateFromInput);
  target.addEventListener('change', () => {
    try { render(ChmodCalc.parseMode(input.value)); } catch (error) { showError(error); }
  });
  byId('clear').addEventListener('click', () => {
    setMode(0);
    input.value = '';
    status.textContent = '数値・記号・チェックボックスのいずれかを入力してください。';
    status.className = 'result-status';
  });
  for (const button of document.querySelectorAll('[data-preset]')) {
    button.addEventListener('click', () => {
      const preset = presets[button.dataset.preset];
      target.value = preset.target;
      setMode(preset.mode);
      status.textContent = `プリセット「${preset.label}」を適用しました。`;
    });
  }
})();
