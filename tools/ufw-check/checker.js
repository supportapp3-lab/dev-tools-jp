'use strict';

(function (root) {
  const MAX_CHARS = 262144;
  const MAX_LINES = 5000;
  const sensitive = new Map([[3306,'MySQL'],[5432,'PostgreSQL'],[6379,'Redis'],[27017,'MongoDB'],[9200,'Elasticsearch'],[11211,'Memcached'],[2375,'Docker API'],[2376,'Docker API'],[5984,'CouchDB'],[8086,'InfluxDB']]);
  const dev = [3000,5000,8000,8080,8888];
  const profiles = {
    openssh: [[22,22,'tcp']],
    'nginx full': [[80,80,'tcp'],[443,443,'tcp']],
    'nginx http': [[80,80,'tcp']],
    'nginx https': [[443,443,'tcp']]
  };

  function parsePorts(to) {
    const profile = to.toLowerCase();
    if (Object.hasOwn(profiles, profile)) return profiles[profile];
    const match = to.match(/^(\d{1,5})(?::(\d{1,5}))?(?:\/(tcp|udp))?(?:\s+(?:on\s+\S+|[\da-f:.]+))*$/i);
    if (match) {
      const lo = Number(match[1]), hi = Number(match[2] || match[1]);
      if (lo >= 1 && hi <= 65535 && hi >= lo) return [[lo,hi,(match[3] || '').toLowerCase()]];
    }
    return /^(Anywhere|0\.0\.0\.0\/0|::\/0)(?:\s+on\s+\S+)?$/i.test(to) ? [[1,65535,'']] : [];
  }

  function publicSource(from) {
    return /^(?:Anywhere|0\.0\.0\.0\/0|::\/0)(?:\s+on\s+\S+)?$/i.test(from);
  }

  function contains(ports, p, protocol) {
    return ports.some(([lo,hi,proto]) => lo <= p && hi >= p && (!protocol || !proto || proto === protocol));
  }

  function deletion(r) {
    // Only use an explicitly numbered rule or an unambiguous basic Anywhere rule.
    // The suggestions are examples, not ready-to-run batches.
    if (r.number && /^[1-9]\d{0,6}$/.test(r.number)) return 'sudo ufw delete ' + r.number;
    if (!r.v6 && /^Anywhere$/i.test(r.from) && /^\d{1,5}(?::\d{1,5})?(?:\/(?:tcp|udp))?$/i.test(r.to))
      return 'sudo ufw delete allow ' + r.to.toLowerCase();
    return '';
  }

  function check(input) {
    const blank = (status, message) => ({status,message,rules:[],findings:[]});
    if (typeof input !== 'string' || !input.trim()) return blank('empty','ufw の出力を貼り付けてください。');
    if (input.length > MAX_CHARS) return blank('too-large','入力が大きすぎます。26万文字以内に分けてください。');
    const lines = input.split(/\r?\n/);
    if (lines.length > MAX_LINES) return blank('too-large','入力が多すぎます。5,000行以内に分けてください。');

    const findings = [], rules = [], seen = new Set();
    let hasStatus = false, inactive = false, hasTable = false, skipped = 0, unknownAllow = 0;
    const add = (level, code, message, command = '', rule = null) => findings.push({level,code,message,command,rule});
    lines.forEach((line, i) => {
      if (line.length > 2048) { skipped++; return; }
      const s = line.trim().replace(/^\uFEFF/, '');
      if (!s || /^[-\s]+$/.test(s)) return;
      const state = s.match(/^(?:Status|状態|ステータス)\s*[:：]\s*(active|inactive|有効|無効)$/i);
      if (state) {
        hasStatus = true;
        if (/^(?:inactive|無効)$/i.test(state[1])) inactive = true;
        return;
      }
      if (/^(?:To\s+Action\s+From|宛先\s+アクション\s+送信元)$/i.test(s)) { hasTable = true; return; }
      if (/^Default:\s*allow\s*\(incoming\)/i.test(s)) {
        add('high','default-open','受信の既定ポリシーが許可です。必要な受信を先に許可してから、既定拒否を検討してください。','sudo ufw default deny incoming'); return;
      }
      if (/^Logging:\s*off\b/i.test(s)) {
        add('low','logging-off','ログ記録が無効です。接続の調査に必要なら低レベルの記録を有効にしてください。','sudo ufw logging low'); return;
      }
      if (/^(?:Logging:|Default:|New profiles:)/i.test(s)) return;
      // UFW uses at least two spaces between columns and between an action and its source.
      // Accept compact examples with a known source, but do not treat comment text as a rule.
      const m = s.split(/\s+#/)[0].match(/^(?:\[\s*(\d+)\]\s*)?(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+)$/i);
      if (!m) { skipped++; return; }
      const clean = (value) => value.replace(/\s*\(v6\)(?=\s|$)/ig, '').trim().replace(/\s+/g,' ');
      const to = clean(m[2]), from = clean(m[5]);
      if (!to || !from) { skipped++; return; }
      const v6 = /\(v6\)/i.test(m[2] + ' ' + m[5]) || /^(?:[a-f\d]*:){2,}/i.test(from) || /^::/.test(to);
      rules.push({line:i+1,number:m[1] || '',to,from,v6,action:m[3].toUpperCase(),direction:(m[4] || 'IN').toUpperCase(),ports:parsePorts(to)});
    });
    if (!hasStatus && !hasTable && !rules.some(r => r.ports.length && /^(?:Anywhere|[\da-f:.]+(?:\/\d+)?)(?:\s+on\s+\S+)?$/i.test(r.from))) {
      return blank('invalid','ufw の出力を認識できません。sudo ufw status verbose などの出力全体を貼り付けてください。');
    }
    if (inactive) add('high','inactive','UFW が無効です。必要な SSH 等を許可し、別の接続経路を確認してから有効化を検討してください。','sudo ufw enable');
    const allows = rules.filter(r => r.action === 'ALLOW' && r.direction === 'IN' && publicSource(r.from));
    const ipv4Signatures = new Set(allows.filter(r => !r.v6).map(r => JSON.stringify(r.ports)));
    const ipv4Exists = rules.some(r => !r.v6 && r.direction === 'IN');
    let docker = false;
    rules.forEach(r => {
      const key = JSON.stringify([r.to.toLowerCase(),r.from.toLowerCase(),r.v6,r.action,r.direction]);
      if (seen.has(key)) add('low','duplicate','同じ設定のルールが重複しています。番号・順序・接続への影響を確認してください。','',r);
      seen.add(key);
      if (r.direction !== 'IN' || r.action !== 'ALLOW' || !publicSource(r.from)) return;
      if (!r.ports.length) { unknownAllow++; return; }
      const exposed = [...sensitive].filter(([p]) => contains(r.ports,p));
      if (exposed.length) add('high','sensitive-open','DB・キャッシュ・管理系ポートが任意の接続元に許可されています: ' + exposed.map(([p,name]) => name + ' (' + p + ')').join('、') + '。必要な接続元だけに絞ってください。',deletion(r),r);
      if (contains(r.ports,22,'tcp'))
        add('medium','ssh-open','SSH が任意の接続元に許可されています。許可元の制限を優先し、制限が難しい場合は LIMIT を検討してください。','sudo ufw allow from <自分のIP> to any port 22 proto tcp\nsudo ufw limit OpenSSH',r);
      const devOpen = dev.filter(p => contains(r.ports,p));
      if (devOpen.length) add('medium','dev-open','開発用でよく使われるポートを任意の接続元に許可しています: ' + devOpen.join('、') + '。用途と接続元を確認してください。',deletion(r),r);
      if (r.ports.some(([lo,hi]) => hi - lo >= 7)) add('medium','range-open','広いポート範囲が任意の接続元に許可されています。必要なポートと接続元だけに絞ってください。',deletion(r),r);
      if (r.v6 && ipv4Exists && !ipv4Signatures.has(JSON.stringify(r.ports))) add('medium','v6-only','同じポート指定の全接続元許可が IPv6 にだけあります。IPv4 の確認だけでは見落とすため、IPv6 の接続元とルール順序も確認してください。','',r);
      if (exposed.some(([p]) => p === 2375 || p === 2376)) docker = true;
    });
    if (docker) add('info','docker','Docker の -p で公開したポートは UFW の通常ルールを通らないことがあります。Docker の公開設定と、該当する環境では DOCKER-USER チェーン側の制限も確認してください。');
    const issues = findings.some(f => f.level !== 'info');
    const partial = skipped || unknownAllow;
    return {
      status:'ok',
      message: (issues ? '設定に確認が必要な項目があります。' : '大きな問題は見つかりませんでした。') +
        (partial ? ' 未判定の行・プロファイルがあります。出力と実際の設定を確認してください。' : ''),
      rules, findings
    };
  }

  const api = { check, MAX_CHARS, MAX_LINES };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.UfwCheck = api;
})(globalThis);
