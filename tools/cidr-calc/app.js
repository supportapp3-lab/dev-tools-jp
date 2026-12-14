(function () {
  'use strict';

  const byId = id => document.getElementById(id);
  const form = byId('calculator');
  const input = byId('subnet');
  const candidates = byId('candidates');
  const status = byId('status');
  const summary = byId('summary');
  const membership = byId('membership');
  const membershipRows = byId('membership-rows');
  const prefixRows = byId('prefix-rows');
  const number = new Intl.NumberFormat('ja-JP');

  function element(tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    return node;
  }

  function renderSummary(result) {
    const fields = [
      ['正規化したCIDR', result.cidr],
      ['ネットワークアドレス', result.network],
      ['ブロードキャストアドレス', result.broadcast ?? 'なし'],
      ['利用可能な先頭', result.first],
      ['利用可能な末尾', result.last],
      ['利用可能数', number.format(result.usableCount)],
      ['総アドレス数', number.format(result.total)],
      ['サブネットマスク', result.mask],
      ['ワイルドカードマスク', result.wildcard],
      ['プレフィックス長', `/${result.prefix}`],
      ['入力IPv4の区分', result.category],
      ['入力IPv4（2進数）', result.binary.address],
      ['ネットワーク（2進数）', result.binary.network],
      ['マスク（2進数）', result.binary.mask]
    ];
    for (const [label, value] of fields) {
      const pair = element('div', '');
      pair.append(element('dt', label), element('dd', value));
      summary.append(pair);
    }
  }

  function renderMembership(result) {
    const checks = CidrCalc.checkMembership(result, candidates.value);
    membership.hidden = checks.length === 0;
    for (const check of checks) {
      const row = membershipRows.insertRow();
      row.insertCell().textContent = check.line;
      row.insertCell().textContent = check.address;
      const cell = row.insertCell();
      cell.textContent = check.error || (check.inside ? '範囲内' : '範囲外');
      cell.className = check.error ? 'error' : check.inside ? 'inside' : 'outside';
    }
  }

  function update() {
    summary.replaceChildren();
    membershipRows.replaceChildren();
    membership.hidden = true;
    let result;
    try {
      result = CidrCalc.calculate(input.value);
    } catch (error) {
      input.setAttribute('aria-invalid', 'true');
      status.classList.add('error');
      status.textContent = error.message;
      return;
    }
    input.removeAttribute('aria-invalid');
    status.classList.remove('error');
    status.textContent = result.address === result.network
      ? `${result.address} の計算結果を表示しました。`
      : `ネットワークアドレスは ${result.network} です。`;
    renderSummary(result);
    renderMembership(result);
  }

  for (let prefix = 8; prefix <= 32; prefix++) {
    const info = CidrCalc.prefixInfo(prefix);
    const row = prefixRows.insertRow();
    const heading = element('th', `/${prefix}`);
    heading.scope = 'row';
    row.append(heading);
    row.insertCell().textContent = info.mask;
    for (const count of [info.total, info.usableCount]) {
      const cell = row.insertCell();
      cell.textContent = number.format(count);
      cell.className = 'number';
    }
  }

  input.addEventListener('input', update);
  candidates.addEventListener('input', update);
  form.addEventListener('submit', event => {
    event.preventDefault();
    update();
  });
  update();
})();
