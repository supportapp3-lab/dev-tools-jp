(function (root) {
  'use strict';

  const MAX_LENGTH = 200000;
  const MAX_FINDINGS = 300;
  const LEVELS = { high: '高', medium: '中', low: '低' };
  const TRUE_VALUES = new Set(['yes', 'true', 't', '1', 'on']);
  const HIGH_CAPABILITIES = new Set([
    'CAP_DAC_OVERRIDE', 'CAP_DAC_READ_SEARCH', 'CAP_FOWNER', 'CAP_FSETID', 'CAP_IPC_LOCK',
    'CAP_NET_ADMIN', 'CAP_NET_RAW', 'CAP_SETGID', 'CAP_SETUID', 'CAP_SYS_ADMIN', 'CAP_SYS_BOOT',
    'CAP_SYS_CHROOT', 'CAP_SYS_MODULE', 'CAP_SYS_PTRACE', 'CAP_SYS_RAWIO', 'CAP_SYS_TIME'
  ]);

  const unsafeSample = `[Unit]
Description=危ない例（内容は架空です）

[Service]
Environment=API_TOKEN="dummy-example-token"
EnvironmentFile=/tmp/demo.env
ExecStart=+/home/demo/bin/worker
Restart=always
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target`;

  const safeSample = `[Unit]
Description=安全寄りの例（環境に合わせて調整してください）

[Service]
User=service-user
EnvironmentFile=/etc/<name>/env
ExecStart=/usr/local/bin/example-service
NoNewPrivileges=YeS
ProtectSystem=strict
ProtectHome=true
PrivateTmp=1
CapabilityBoundingSet=~
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallFilter=@system-service
Restart=on-failure
RestartSec=5s
Type=simple

[Install]
WantedBy=multi-user.target`;

  function logicalLines(input) {
    const physical = input.replace(/\r\n?/g, '\n').split('\n');
    const lines = [];
    let text = '', first = 1, continuing = false;
    physical.forEach((part, index) => {
      if (!continuing) first = index + 1;
      const trimmed = part.replace(/[\t ]+$/, '');
      if (trimmed.endsWith('\\')) {
        text += `${trimmed.slice(0, -1)} `;
        continuing = true;
      } else {
        lines.push({ text: text + part, line: first });
        text = '';
        continuing = false;
      }
    });
    if (continuing) lines.push({ text: text.replace(/[\t ]+$/, ''), line: first, incomplete: true });
    return lines;
  }

  function splitWords(value) {
    const words = [];
    let word = '', quote = '', escaped = false, active = false;
    for (const char of value) {
      if (escaped) { word += char; escaped = false; active = true; continue; }
      if (char === '\\') { escaped = true; active = true; continue; }
      if (quote) {
        if (char === quote) quote = '';
        else word += char;
        active = true;
        continue;
      }
      if (char === '"' || char === "'") { quote = char; active = true; continue; }
      if (/\s/.test(char)) {
        if (active) words.push(word);
        word = ''; active = false; continue;
      }
      word += char; active = true;
    }
    if (escaped) word += '\\';
    if (active) words.push(word);
    return { words, incomplete: Boolean(quote) };
  }

  function parse(input) {
    const sections = new Map();
    let section = '';
    const incompleteLines = new Set();
    for (const entry of logicalLines(input)) {
      const raw = entry.text;
      const trimmed = raw.trim();
      if (entry.incomplete) incompleteLines.add(entry.line);
      if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) continue;
      const header = /^\[([^\]]+)\]$/.exec(trimmed);
      if (header) {
        section = header[1];
        if (!sections.has(section)) sections.set(section, []);
        continue;
      }
      const match = /^([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*)$/.exec(trimmed);
      if (!section || !match) { incompleteLines.add(entry.line); continue; }
      const split = splitWords(match[2]);
      if (split.incomplete) incompleteLines.add(entry.line);
      if (!sections.has(section)) sections.set(section, []);
      sections.get(section).push({ key: match[1], value: match[2], words: split.words, line: entry.line });
    }
    return { sections, incompleteLines: [...incompleteLines].sort((a, b) => a - b) };
  }

  function entries(parsed, section, key) {
    return (parsed.sections.get(section) || []).filter((item) => item.key === key);
  }

  function effective(parsed, section, key) {
    const found = entries(parsed, section, key);
    return found.length ? found[found.length - 1] : null;
  }

  function booleanIsTrue(item) {
    return Boolean(item && TRUE_VALUES.has((item.words[0] || '').toLowerCase()));
  }

  function isSecretAssignment(assignment) {
    const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(assignment);
    if (!match) return false;
    const [, name, value] = match;
    return /(KEY|TOKEN|SECRET|PASSWORD)/i.test(name)
      || /(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,})/i.test(value);
  }

  function isWritableLocation(value) {
    const normalized = value.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
    return /^(?:\/tmp(?:\/|$)|\/var\/tmp(?:\/|$)|\/dev\/shm(?:\/|$)|\/run\/user(?:\/|$))/i.test(normalized);
  }

  function isRoot(service) {
    const user = effective(service, 'Service', 'User');
    return !user || !user.words[0] || user.words[0].toLowerCase() === 'root';
  }

  function hasCapability(item) {
    return item && item.words.some((word) => {
      const token = word.toUpperCase();
      return !token.startsWith('~') && HIGH_CAPABILITIES.has(token);
    });
  }

  function add(findings, seen, severity, id, line, title, why, fix) {
    const signature = `${id}:${line}`;
    if (seen.has(signature)) return;
    seen.add(signature);
    if (findings.length >= MAX_FINDINGS) { findings.truncated = true; return; }
    findings.push({ id, line: Math.max(1, line), severity, severityLabel: LEVELS[severity], title, why, fix });
  }

  function analyze(input) {
    if (typeof input !== 'string') throw new TypeError('設定を文字列で入力してください。');
    if (input.length > MAX_LENGTH) throw new RangeError('入力は20万文字以内にしてください。');
    const parsed = parse(input), findings = [], seen = new Set();
    const noService = !parsed.sections.has('Service');
    if (noService) return { findings, incomplete: true, incompleteLines: parsed.incompleteLines, noService, truncated: false };
    const service = parsed.sections.get('Service') || [];
    const install = parsed.sections.get('Install') || [];
    const serviceLine = service.length ? service[0].line : 1;
    const installLine = install.length ? install[0].line : 1;

    const user = effective(parsed, 'Service', 'User');
    if (!user || !user.words[0]) {
      add(findings, seen, 'high', 'userMissing', serviceLine, 'User= がありません',
        'system service は既定で root として実行されます。', '専用の非rootユーザーを作成し、User=service-user のように指定してください。');
    } else if (user.words[0].toLowerCase() === 'root') {
      add(findings, seen, 'high', 'userRoot', user.line, 'User=root が指定されています',
        'サービスがroot権限で動くため、侵害時の影響が大きくなります。', '専用の非rootユーザーを用意し、User=service-user を指定してください。');
    }

    for (const item of entries(parsed, 'Service', 'Environment')) {
      for (const assignment of item.words) {
        if (isSecretAssignment(assignment)) {
          add(findings, seen, 'high', 'inlineSecret', item.line, 'Environment= に秘密値の直書きがあります',
            'キー名または値がAPIキー・トークン・パスワードらしい形式です。値は画面に表示しません。',
            'EnvironmentFile=/etc/<name>/env を使い、rootだけが読める権限でファイルを管理してください。');
          break;
        }
      }
    }

    for (const item of entries(parsed, 'Service', 'EnvironmentFile')) {
      for (const word of item.words) {
        const path = word.startsWith('-') ? word.slice(1) : word;
        if (isWritableLocation(path)) {
          add(findings, seen, 'high', 'environmentFileWritable', item.line, 'EnvironmentFile= が誰でも書ける場所を指す可能性があります',
            '一時領域などのファイルは、別ユーザーに差し替えられるおそれがあります。値やパスは表示しません。',
            'root管理の /etc/<name>/env など、サービスユーザー以外が変更できない場所を使ってください。');
          break;
        }
      }
    }

    for (const item of entries(parsed, 'Service', 'ExecStart')) {
      const command = item.words[0] || '';
      if (command === '+' || /^[-@!:]*\+/.test(command)) {
        add(findings, seen, 'high', 'execPrivileged', item.line, 'ExecStart= に特権実行プレフィックスがあります',
          '先頭の + は User= の権限を無視してコマンドを特権実行します。コマンド値は表示しません。',
          '特権実行が本当に必要か確認し、通常は + を外して専用ユーザーで実行してください。');
      }
      if (isRoot(parsed) && /\/(?:tmp|var\/tmp|home)\//i.test(item.value)) {
        add(findings, seen, 'high', 'execWritablePath', item.line, 'ExecStart= が一時領域またはホーム配下を参照しています',
          'rootで動くコマンドやスクリプトが、ユーザー書込可能な場所から置き換えられるおそれがあります。値は表示しません。',
          'root管理の /usr/local/libexec などへ配置し、実行ファイルと親ディレクトリの所有者・権限を確認してください。');
      }
    }

    if (!booleanIsTrue(effective(parsed, 'Service', 'NoNewPrivileges'))) {
      add(findings, seen, 'medium', 'noNewPrivileges', effective(parsed, 'Service', 'NoNewPrivileges')?.line || serviceLine,
        'NoNewPrivileges=yes が確認できません', '子プロセスが追加権限を得る経路を抑える設定です。', 'NoNewPrivileges=yes を検討してください。');
    }
    const protectSystem = effective(parsed, 'Service', 'ProtectSystem');
    if (!protectSystem || !['full', 'strict'].includes((protectSystem.words[0] || '').toLowerCase())) {
      add(findings, seen, 'medium', 'protectSystem', protectSystem?.line || serviceLine, 'ProtectSystem=full/strict が確認できません',
        'サービスから見えるシステム領域への書込みを制限できます。', '可能なら ProtectSystem=strict を使い、必要な書込先だけ ReadWritePaths= で追加してください。');
    }
    const protectHome = effective(parsed, 'Service', 'ProtectHome');
    if (!protectHome || !['yes', 'true', '1', 'on', 'read-only', 'tmp'].includes((protectHome.words[0] || '').toLowerCase())) {
      add(findings, seen, 'medium', 'protectHome', protectHome?.line || serviceLine, 'ProtectHome= が確認できません',
        'サービスからユーザーのホームディレクトリへのアクセスを制限できます。', '必要性を確認し、ProtectHome=yes または read-only を検討してください。');
    }
    if (!booleanIsTrue(effective(parsed, 'Service', 'PrivateTmp'))) {
      add(findings, seen, 'medium', 'privateTmp', effective(parsed, 'Service', 'PrivateTmp')?.line || serviceLine,
        'PrivateTmp=yes が確認できません', '他のサービスと共有しない一時領域を使えます。', '互換性を確認し、PrivateTmp=yes を検討してください。');
    }

    for (const key of ['CapabilityBoundingSet', 'AmbientCapabilities']) {
      for (const item of entries(parsed, 'Service', key)) {
        if (hasCapability(item)) add(findings, seen, 'medium', 'strongCapability', item.line, '強いLinux capabilityが指定されています',
          'CAP_SYS_ADMIN などは広い権限を与えます。値は表示しません。', '不要なcapabilityを削除し、必要な場合も最小限の権限だけにしてください。');
      }
    }

    const restart = effective(parsed, 'Service', 'Restart');
    if ((restart?.words[0] || '').toLowerCase() === 'always' && !effective(parsed, 'Service', 'RestartSec')) {
      add(findings, seen, 'medium', 'restartLoop', restart.line, 'Restart=always に RestartSec= がありません',
        '異常終了を短い間隔で繰り返す負荷ループになるおそれがあります。', '用途を確認して RestartSec=5s などの待機を設けてください。');
    }

    for (const [key, title, why, fix] of [
      ['ProtectKernelTunables', 'ProtectKernelTunables= が未設定です', 'カーネル設定の変更を制限する候補です。', '互換性を確認し ProtectKernelTunables=yes を検討してください。'],
      ['ProtectKernelModules', 'ProtectKernelModules= が未設定です', 'カーネルモジュール操作を制限する候補です。', 'モジュール操作が不要なら ProtectKernelModules=yes を検討してください。'],
      ['ProtectControlGroups', 'ProtectControlGroups= が未設定です', 'control group の変更を制限する候補です。', '必要性を確認し ProtectControlGroups=yes を検討してください。'],
      ['RestrictSUIDSGID', 'RestrictSUIDSGID= が未設定です', 'setuid/setgid プログラムの実行を制限する候補です。', '互換性を確認し RestrictSUIDSGID=yes を検討してください。'],
      ['LockPersonality', 'LockPersonality= が未設定です', 'プロセス実行パーソナリティの変更を制限する候補です。', '互換性を確認し LockPersonality=yes を検討してください。'],
      ['MemoryDenyWriteExecute', 'MemoryDenyWriteExecute= が未設定です', '書込み可能かつ実行可能なメモリ領域を制限する候補です。', '互換性を確認し MemoryDenyWriteExecute=yes を検討してください。'],
      ['RestrictAddressFamilies', 'RestrictAddressFamilies= が未設定です', '利用するネットワークアドレス族を制限する候補です。', '必要な AF_INET/AF_INET6/AF_UNIX などだけを指定してください。'],
      ['SystemCallFilter', 'SystemCallFilter= が未設定です', 'プロセスが使えるシステムコールを制限する候補です。', '実際の呼出しを確認してから system call filter を追加してください。']
    ]) {
      const item = effective(parsed, 'Service', key);
      if (!item || !item.words.length) add(findings, seen, 'low', `missing${key}`, serviceLine, title, why, fix);
    }
    if (!effective(parsed, 'Service', 'Type')) {
      add(findings, seen, 'low', 'missingType', serviceLine, 'Type= が未指定です',
        '既定値に依存しています。明示すると unit の起動完了判定を確認しやすくなります。', '常駐プロセスなら Type=simple など、プログラムの動作に合う値を指定してください。');
    }
    if (!entries(parsed, 'Install', 'WantedBy').some((item) => item.words.length)) {
      add(findings, seen, 'low', 'missingWantedBy', installLine, '[Install] の WantedBy= が未設定です',
        'enable 時にどの target へ接続するか指定されていません。', '起動方法に合わせて WantedBy=multi-user.target などを検討してください。');
    }

    findings.sort((a, b) => a.line - b.line || a.id.localeCompare(b.id));
    return { findings: findings.slice(0, MAX_FINDINGS), incomplete: parsed.incompleteLines.length > 0,
      incompleteLines: parsed.incompleteLines, noService, truncated: findings.truncated === true };
  }

  function recommendation(input, analysis = analyze(input)) {
    if (analysis.noService) return '# [Service] セクションを確認できません。入力を修正してから再チェックしてください。';
    if (!analysis.findings.length) return input.replace(/\r\n?/g, '\n');

    const logical = logicalLines(input);
    const lines = logical.map((entry) => entry.text);
    const ids = new Set(analysis.findings.map((finding) => finding.id));
    const serviceValues = new Map();
    const installValues = new Map();
    const notes = [];
    const settingMap = [
      ['userMissing', 'userRoot', 'User', 'service-user'],
      ['noNewPrivileges', null, 'NoNewPrivileges', 'yes'],
      ['protectSystem', null, 'ProtectSystem', 'strict'],
      ['protectHome', null, 'ProtectHome', 'yes'],
      ['privateTmp', null, 'PrivateTmp', 'yes'],
      ['restartLoop', null, 'RestartSec', '5s'],
      ['missingProtectKernelTunables', null, 'ProtectKernelTunables', 'yes'],
      ['missingProtectKernelModules', null, 'ProtectKernelModules', 'yes'],
      ['missingProtectControlGroups', null, 'ProtectControlGroups', 'yes'],
      ['missingRestrictSUIDSGID', null, 'RestrictSUIDSGID', 'yes'],
      ['missingLockPersonality', null, 'LockPersonality', 'yes'],
      ['missingMemoryDenyWriteExecute', null, 'MemoryDenyWriteExecute', 'yes'],
      ['missingRestrictAddressFamilies', null, 'RestrictAddressFamilies', 'AF_UNIX AF_INET AF_INET6'],
      ['missingSystemCallFilter', null, 'SystemCallFilter', '@system-service'],
      ['missingType', null, 'Type', 'simple']
    ];
    for (const [firstId, secondId, key, value] of settingMap) {
      if (ids.has(firstId) || (secondId && ids.has(secondId))) serviceValues.set(key, value);
    }
    if (ids.has('inlineSecret') || ids.has('environmentFileWritable')) {
      serviceValues.set('EnvironmentFile', '/etc/<name>/env');
    }
    if (ids.has('strongCapability')) {
      serviceValues.set('CapabilityBoundingSet', '~');
      serviceValues.set('AmbientCapabilities', '');
      notes.push('# capability は必要なものだけ個別に許可してください。');
    }
    if (ids.has('execPrivileged')) notes.push('# ExecStart の + を外し、User= で指定した専用ユーザーで動かす例です。');
    if (ids.has('execWritablePath')) notes.push('# ExecStart の実行ファイルは root 管理の場所へ移し、所有者と親ディレクトリの権限を確認してください。');
    if (ids.has('missingWantedBy')) installValues.set('WantedBy', 'multi-user.target');

    const secretLines = new Set(analysis.findings.filter((finding) => finding.id === 'inlineSecret').map((finding) => finding.line));
    const unsafeEnvFileLines = new Set(analysis.findings.filter((finding) => finding.id === 'environmentFileWritable').map((finding) => finding.line));
    const privilegedLines = new Set(analysis.findings.filter((finding) => finding.id === 'execPrivileged').map((finding) => finding.line));
    let section = '';
    for (let i = 0; i < lines.length; i += 1) {
      const header = /^\s*\[([^\]]+)\]\s*$/.exec(lines[i].trim());
      if (header) section = header[1];
      if (section !== 'Service') continue;
      const sourceLine = logical[i]?.line;
      if (secretLines.has(sourceLine) && /^\s*Environment\s*=/i.test(lines[i])) {
        const value = lines[i].slice(lines[i].indexOf('=') + 1);
        const assignments = splitWords(value).words.map((assignment) => {
          const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(assignment);
          if (!match) return '***';
          const safeValue = isSecretAssignment(assignment) ? '***' : match[2];
          return `${match[1]}=${/\s/.test(safeValue) ? `"${safeValue.replace(/"/g, '\\"')}"` : safeValue}`;
        });
        lines[i] = `Environment=${assignments.join(' ')}`;
      }
      if (unsafeEnvFileLines.has(sourceLine) && /^\s*EnvironmentFile\s*=/i.test(lines[i])) {
        lines[i] = 'EnvironmentFile=/etc/<name>/env';
      }
      if (privilegedLines.has(sourceLine) && /^\s*ExecStart\s*=/i.test(lines[i])) {
        lines[i] = lines[i].replace(/^(\s*ExecStart\s*=\s*)(\S+)(.*)$/i, (_, prefix, command, rest) => {
          const markers = command.match(/^[-@!:+]*/)[0];
          return `${prefix}${markers.replace(/\+/g, '')}${command.slice(markers.length)}${rest}`;
        });
      }
    }

    const replaceOrInsert = (target, values) => {
      if (!values.size) return;
      let targetStart = -1;
      let current = '';
      const lastDirective = new Map();
      for (let i = 0; i < lines.length; i += 1) {
        const header = /^\s*\[([^\]]+)\]\s*$/.exec(lines[i].trim());
        if (header) {
          current = header[1];
          if (current === target && targetStart < 0) targetStart = i;
        }
        const directive = /^\s*([A-Za-z][A-Za-z0-9]*)\s*=/.exec(lines[i]);
        if (current === target && directive) lastDirective.set(directive[1], i);
      }
      if (targetStart < 0) {
        lines.push('', `[${target}]`);
        for (const [key, value] of values) lines.push(`${key}=${value}`);
        return;
      }
      for (const [key, value] of values) {
        const existing = lastDirective.get(key);
        if (existing !== undefined) {
          lines[existing] = `${key}=${value}`;
          continue;
        }
        let insertAt = lines.length;
        for (let i = targetStart + 1; i < lines.length; i += 1) {
          if (/^\s*\[[^\]]+\]\s*$/.test(lines[i].trim())) { insertAt = i; break; }
        }
        lines.splice(insertAt, 0, `${key}=${value}`);
        for (const [storedKey, index] of lastDirective) if (index >= insertAt) lastDirective.set(storedKey, index + 1);
      }
    };

    replaceOrInsert('Service', serviceValues);
    replaceOrInsert('Install', installValues);
    if (notes.length) {
      const serviceStart = lines.findIndex((line) => /^\s*\[Service\]\s*$/.test(line.trim()));
      lines.splice(serviceStart + 1, 0, ...notes);
    }
    return lines.join('\n');
  }

  const api = { MAX_LENGTH, MAX_FINDINGS, analyze, recommendation, unsafeSample, safeSample };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.SystemdCheck = api;
}(typeof globalThis !== 'undefined' ? globalThis : this));
