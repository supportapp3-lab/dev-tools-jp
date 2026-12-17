(function () {
  'use strict';

  const input = document.getElementById('config');
  const status = document.getElementById('status');
  const findings = document.getElementById('findings');
  const copy = document.getElementById('copy');
  const copyStatus = document.getElementById('copy-status');
  const sample = [
    '# 動作確認用のサンプル',
    'Host *',
    '  User root',
    '  StrictHostKeyChecking no',
    '  UserKnownHostsFile /dev/null',
    '  ForwardAgent yes',
    '',
    'Host vps',
    '  HostName vps.example.com',
    '  User ubuntu',
    '  Port 70000',
    '  ProxyJump bastion',
    '  ProxyCommand none',
    '  IdentityFile ~/.ssh/id_ed25519.pub'
  ].join('\n');

  function appendText(parent, tag, className, value) {
    const element = document.createElement(tag);
    element.className = className;
    element.textContent = value;
    parent.append(element);
    return element;
  }

  let result;
  function reset() {
    result = null;
    findings.replaceChildren();
    copy.disabled = true;
    copyStatus.hidden = true;
  }

  function render() {
    reset();
    const current = SshConfigChecker.analyze(input.value);
    const fragment = document.createDocumentFragment();
    for (const finding of current.findings) {
      const item = document.createElement('li');
      item.className = `finding finding-${finding.severity}`;
      const heading = appendText(item, 'div', 'finding-header', '');
      appendText(heading, 'span', 'badge', finding.severity);
      appendText(heading, 'h3', '', finding.title);
      appendText(heading, 'span', 'line-number', `${finding.line}行目`);
      appendText(item, 'p', '', finding.reason);
      appendText(item, 'p', 'recommendation', `修正例　${finding.fix}`);
      fragment.append(item);
    }
    findings.append(fragment);
    status.textContent = current.message;
    result = current;
    copy.disabled = current.findings.length === 0;
  }

  document.getElementById('check').addEventListener('click', render);
  document.getElementById('sample').addEventListener('click', () => {
    input.value = sample;
    render();
  });
  document.getElementById('clear').addEventListener('click', () => {
    input.value = '';
    render();
    input.focus();
  });
  input.addEventListener('input', () => {
    reset();
    status.textContent = '入力後に「設定をチェック」を押してください。';
  });
  copy.addEventListener('click', async () => {
    const current = result;
    const summary = current.findings.map(({ severity, line, title, reason, fix }) =>
      `【${severity}】${line}行目 ${title}\n${reason}\n修正例　${fix}`
    ).join('\n\n');
    let message;
    try {
      await navigator.clipboard.writeText(summary);
      message = '確認結果をコピーしました。';
    } catch {
      message = 'コピーできませんでした。確認結果を選択してコピーしてください。';
    }
    if (result === current) {
      copyStatus.hidden = false;
      copyStatus.textContent = message;
    }
  });
})();
