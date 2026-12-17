(function () {
  'use strict';

  const MAX_LENGTH = 262144;
  const MAX_LINES = 5000;
  const WILDCARD = /[*?]/;
  const repeatable = new Set([
    'identityfile', 'certificatefile', 'localforward', 'remoteforward', 'dynamicforward', 'sendenv'
  ]);
  const aliases = new Map([
    ['challengeresponseauthentication', 'kbdinteractiveauthentication'],
    ['hostbasedkeytypes', 'hostbasedacceptedalgorithms'],
    ['pubkeyacceptedkeytypes', 'pubkeyacceptedalgorithms'],
    ['keepalive', 'tcpkeepalive']
  ]);
  const legacy = new Set(`cipher compressionlevel fallbacktorsh globalknownhostsfile2 protocol
    rhostsauthentication rhostsrsaauthentication rsaauthentication smartcarddevice s/keyauthentication
    userknownhostsfile2 useroaming usersh useprivilegedport`.split(/\s+/));
  // Client keywords from OpenSSH ssh_config(5), including common portable build options.
  const known = new Set(`addkeystoagent addressfamily batchmode bindaddress bindinterface canonicaldomains
    canonicalizefallbacklocal canonicalizehostname canonicalizemaxdots canonicalizepermittedcnames
    casignaturealgorithms certificatefile channeltimeout checkhostip ciphers clearallforwardings
    compression connectionattempts connecttimeout controlmaster controlpath controlpersist dynamicforward
    enableescapecommandline enablesshkeysign escapechar exitonforwardfailure fingerprinthash
    forkafterauthentication forwardagent forwardx11 forwardx11timeout forwardx11trusted gatewayports
    globalknownhostsfile gssapiauthentication gssapiclientidentity gssapidelegatecredentials gssapikeyexchange
    gssapikexalgorithms gssapirenewalforcesrekey gssapiserveridentity gssapitrustdns hashknownhosts host
    hostbasedacceptedalgorithms hostbasedauthentication hostkeyalgorithms hostkeyalias hostname identitiesonly
    identityagent identityfile ignoreunknown include ipqos kbdinteractiveauthentication kbdinteractivedevices
    kexalgorithms knownhostscommand localcommand localforward loglevel logverbose macs match
    nohostauthenticationforlocalhost numberofpasswordprompts obscurekeystroketiming passwordauthentication
    permitlocalcommand permitremoteopen pkcs11provider port preferredauthentications proxycommand proxyjump
    proxyusefdpass pubkeyacceptedalgorithms pubkeyauthentication refuseconnection rekeylimit remotecommand
    remoteforward requesttty requiredrsasize revokedhostkeys securitykeyprovider sendenv serveralivecountmax
    serveraliveinterval sessiontype setenv stdinnull streamlocalbindmask streamlocalbindunlink
    stricthostkeychecking syslogfacility tag tcpkeepalive tunnel tunneldevice updatehostkeys user
    userknownhostsfile verifyhostkeydns versionaddendum visualhostkey warnweakcrypto xauthlocation`.split(/\s+/));
  const oneValue = new Set(['user', 'hostname', 'port', 'proxyjump', 'identityfile', 'forwardagent', 'stricthostkeychecking']);

  function readValues(text) {
    const values = [];
    let value = '';
    let quote = '';
    let started = false;
    for (let index = 0; index < text.length; index++) {
      const character = text[index];
      const next = text[index + 1];
      if (character === '\\' && (next === '\\' || next === '"' || next === "'" || (!quote && next === ' '))) {
        value += text[++index];
      } else if (character === quote) {
        quote = '';
      } else if (!quote && (character === '"' || character === "'")) {
        quote = character;
      } else if (!quote && character === '#') {
        break;
      } else if (!quote && /[ \t]/.test(character)) {
        if (started) values.push(value);
        value = '';
        started = false;
        continue;
      } else {
        value += character;
      }
      started = true;
    }
    if (quote) return null;
    if (started) values.push(value);
    return values;
  }

  function hostScope(line, patterns) {
    const unique = [...new Set(patterns)];
    const positive = unique.filter(pattern => !pattern.startsWith('!'));
    const negative = new Set(unique.filter(pattern => pattern.startsWith('!')).map(pattern => pattern.slice(1)));
    return {
      type: 'host', line, positive, negative,
      all: negative.size === 0 && positive.includes('*'),
      wide: positive.some(pattern => WILDCARD.test(pattern)),
      key: JSON.stringify(unique.sort()),
      inactive: negative.has('*') || positive.every(pattern => negative.has(pattern)),
      first: new Map()
    };
  }

  function globMatches(host, pattern) {
    let position = 0;
    let part = 0;
    let star = -1;
    let retry = 0;
    while (position < host.length) {
      if (pattern[part] === '*') {
        star = part++;
        retry = position;
      } else if (pattern[part] === '?' || pattern[part] === host[position]) {
        part++;
        position++;
      } else if (star >= 0) {
        part = star + 1;
        position = ++retry;
      } else {
        return false;
      }
    }
    while (pattern[part] === '*') part++;
    return part === pattern.length;
  }

  function analyze(input) {
    const emptyMessage = '確認する SSH クライアント設定を貼り付けてください。';
    const findings = [];
    const add = (code, severity, line, title, reason, fix) => findings.push({ code, severity, line, title, reason, fix });
    if (typeof input !== 'string') return { findings, message: emptyMessage };
    if (input.length > MAX_LENGTH) return { findings, message: '入力が長すぎます。262,144文字以内にしてください。' };
    const lines = input.split(/\r\n|\r|\n/);
    const lineCount = lines.length - Number(lines.at(-1) === '');
    if (lineCount > MAX_LINES) return { findings, message: '行数が多すぎます。5,000行以内にしてください。' };

    let block = { type: 'global', all: true, wide: true, first: new Map() };
    let hasDirectives = false;
    const universal = new Map();
    const identical = new Map();
    const explicit = new Map();
    const wildcard = new Map();
    // Keep optional concrete-to-glob comparisons bounded for large pasted files.
    let globBudget = 1000000;

    function finishHost() {
      if (block.type === 'host' && !block.inactive && block.wide && block.positive.every(pattern => WILDCARD.test(pattern)) &&
          !block.first.has('hostname')) {
        add('pattern-host', '案内', block.line, 'パターンだけの Host に HostName がありません',
          'このブロックは接続先名の照合に使われ、ここでは接続先名を置き換えません。共通設定にはそのまま使えます。',
          '接続先を別名で指定するなら、例として Host vps に HostName vps.example.com を設定してください。');
      }
    }

    function firstForHost(keyword, host) {
      const literal = explicit.get(keyword)?.get(host);
      for (const candidate of wildcard.get(keyword) || []) {
        if (literal && literal.line < candidate.line) break;
        if (globBudget <= 0) break;
        const matches = patterns => {
          for (const pattern of patterns) {
            // Host patterns operate on bytes. Compare ordinary ASCII names here.
            globBudget -= 1 + host.length * pattern.length;
            if (globBudget < 0) break;
            if (/^[\x21-\x7e]+$/.test(pattern) && globMatches(host, pattern)) return true;
          }
          return false;
        };
        if (matches(candidate.scope.positive) && !matches(candidate.scope.negative) && globBudget >= 0) return candidate;
      }
      return literal;
    }

    function checkRepeated(keyword, label, line) {
      const local = block.first.get(keyword);
      const same = identical.get(block.key)?.get(keyword);
      const common = universal.get(keyword);
      let earlier = [local, same, common].filter(Boolean).sort((a, b) => a.line - b.line)[0];
      let host;
      const literalOnly = block.type === 'host' && !block.wide && block.negative.size === 0;
      if (!earlier && literalOnly) {
        for (const target of block.positive) {
          if (!/^[a-z0-9_.:-]+$/.test(target)) continue;
          earlier = firstForHost(keyword, target);
          if (earlier) {
            if (block.positive.length > 1) host = target;
            break;
          }
        }
      }
      if (earlier) {
        const source = earlier.scope.all && earlier.scope.type === 'host' ? 'Host * の' : '';
        add('duplicate', '中', line, `後ろの ${label} は${host ? ` ${host} では` : ''}効きません`,
          `${earlier.line}行目に先行する ${source}${label} の指定があります。OpenSSH はこの項目の最初の値を使います。`,
          '重複する行を整理し、接続先ごとの設定を共通設定より前に置いてください。');
      }
      if (local) return;
      const entry = { line, scope: block };
      block.first.set(keyword, entry);
      if (block.all) {
        if (!common) universal.set(keyword, entry);
      } else if (block.type === 'host') {
        if (!identical.has(block.key)) identical.set(block.key, new Map());
        if (!same) identical.get(block.key).set(keyword, entry);
        if (literalOnly) {
          if (!explicit.has(keyword)) explicit.set(keyword, new Map());
          const hosts = explicit.get(keyword);
          for (const target of block.positive) {
            if (!hosts.has(target)) hosts.set(target, entry);
          }
        } else {
          if (!wildcard.has(keyword)) wildcard.set(keyword, []);
          wildcard.get(keyword).push(entry);
        }
      }
    }

    function checkRisk(keyword, values, line) {
      const value = values[0].toLowerCase();
      if (keyword === 'stricthostkeychecking' && ['no', 'off', 'false'].includes(value)) {
        add('strict-host-key', '高', line, 'ホスト鍵の厳格な確認が無効です',
          '未知のホスト鍵を自動で受け入れ、鍵の変更時も条件によっては接続を続けるため、なりすましを見逃すおそれがあります。',
          '確認済みのホスト鍵を登録し、StrictHostKeyChecking yes を指定してください。');
      } else if (keyword === 'userknownhostsfile' && values.includes('/dev/null')) {
        const onlyNull = values.every(path => path === '/dev/null');
        add('known-hosts-file', onlyNull ? '高' : '低', line, 'UserKnownHostsFile に /dev/null が指定されています',
          '/dev/null からホスト鍵は読み込めず、書き込んでも保持されません。照合にはほかのホスト鍵の取得元が必要です。',
          'UserKnownHostsFile ~/.ssh/known_hosts など、鍵を保持するファイルを使ってください。');
      } else if (keyword === 'forwardagent' && ['yes', 'true'].includes(value) && block.wide) {
        add('forward-agent', '中', line, '広い範囲で ForwardAgent が有効です',
          '接続先で転送ソケットを使える利用者が、接続している間にローカルのエージェントへ署名を要求できる場合があります。',
          '必要な接続先のブロックにだけ ForwardAgent yes を置き、その後ろの Host * に ForwardAgent no を指定してください。');
      }
    }

    for (const [index, raw] of lines.entries()) {
      const line = index + 1;
      const text = (index === 0 ? raw.replace(/^\uFEFF/, '') : raw).trim();
      if (!text || text.startsWith('#')) continue;
      hasDirectives = true;
      const parts = /^([^\s=#]+)[ \t]*(?:=[ \t]*)?(.*)$/s.exec(text);
      const label = parts?.[1];
      const lower = label?.toLowerCase();
      const keyword = aliases.get(lower) || lower;
      const values = parts && readValues(parts[2]);
      if (keyword === 'host' || keyword === 'match') {
        finishHost();
        block = { type: 'invalid', first: new Map() };
      }
      if (block.type === 'match' && !['include', 'stricthostkeychecking', 'userknownhostsfile', 'forwardagent'].includes(keyword)) continue;
      if (!parts || !values || !values.length || !values[0] || text.includes('\0') ||
          parts[2].startsWith('=') || (oneValue.has(keyword) && values.length !== 1) ||
          (keyword === 'host' && values.some(pattern => !pattern || pattern === '!'))) {
        add('syntax', '中', line, '設定行を読み取れません',
          'キーワードと値の区切り、値の個数、引用符の閉じ忘れを確認してください。',
          '例として User ubuntu や IdentityFile "~/.ssh/example key" のように記述してください。');
        continue;
      }
      if (keyword === 'host') {
        block = hostScope(line, values);
        continue;
      }
      if (keyword === 'match') {
        block = { type: 'match', wide: values.length === 1 && values[0].toLowerCase() === 'all' };
        add('match', '案内', line, 'Match の条件はここでは評価しません',
          '条件に合うかは接続時の状況によって決まります。ブロック内にはホスト鍵やエージェント転送の注意点を表示します。',
          '実際の接続先に Match の条件が当てはまるか確認してください。');
        continue;
      }
      if (keyword === 'include') {
        add('include', '案内', line, 'Include 先はここでは確認できません',
          '読み込まれるファイルは、この入力の判定に含まれません。',
          'Include 先の設定も確認し、読み込まれる順番を見直してください。');
        continue;
      }
      if (legacy.has(keyword)) continue;
      if (!known.has(keyword)) {
        add('unknown', '低', line, `不明なキーワード（綴り間違いかも）: ${label}`,
          'このツールが参照する OpenSSH クライアントのキーワード一覧にありません。',
          '利用中のバージョンの ssh_config(5) でキーワードの綴りを確認してください。');
        continue;
      }
      if (block.inactive) continue;
      checkRisk(keyword, values, line);
      if (block.type === 'match' || block.type === 'invalid') continue;
      if (keyword === 'port' && (!/^\+?[0-9]+$/.test(values[0]) || Number(values[0]) < 1 || Number(values[0]) > 65535)) {
        add('port', '中', line, 'Port が 1〜65535 の整数ではありません',
          'SSH の接続先ポートにはこの範囲のポート番号を指定します。',
          '例として Port 22 や Port 2222 のように指定してください。');
        continue;
      }
      if (keyword === 'identityfile' && /\.pub$/i.test(values[0])) {
        add('public-key', '案内', line, 'IdentityFile に .pub が指定されています',
          '対応する秘密鍵が ssh-agent に読み込まれていれば、公開鍵ファイルの指定でその鍵を選べます。',
          'ssh-agent を使う場合は対応する鍵が登録済みか確認してください。秘密鍵をファイルから使う場合は、例として IdentityFile ~/.ssh/id_ed25519 を指定します。');
      }
      const otherProxy = keyword === 'proxyjump' ? 'proxycommand' : 'proxyjump';
      if ((keyword === 'proxycommand' || keyword === 'proxyjump') &&
          block.first.has(otherProxy) && !block.first.has(keyword)) {
        const previous = block.first.get(otherProxy).line;
        add('proxy-conflict', '中', line, '同じブロックに ProxyJump と ProxyCommand があります',
          `${previous}行目の指定が先に適用されるため、後ろの ${label} は効きません。`,
          '踏み台を指定する場合は ProxyJump bastion など、使う方法を一つにしてください。');
      }
      // Precedence between ForwardAgent flags and socket paths varies by OpenSSH version.
      const agentPath = keyword === 'forwardagent' && !/^(yes|no|true|false)$/i.test(values[0]);
      if (!repeatable.has(keyword) && !agentPath) checkRepeated(keyword, label, line);
    }
    finishHost();
    findings.sort((a, b) => a.line - b.line);
    const issueCount = findings.filter(finding => finding.severity !== '案内').length;
    const message = !hasDirectives ? emptyMessage : issueCount
      ? `見直し候補 ${issueCount}件。行番号と修正例を確認してください。`
      : '大きな問題は見つかりませんでした。';
    return { findings, message };
  }

  const checker = { analyze };
  if (typeof module === 'object' && module.exports) module.exports = checker;
  else globalThis.SshConfigChecker = checker;
})();
