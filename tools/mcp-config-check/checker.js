/* Local lint only: never start, connect to, or fetch anything from a config. */
(function () {
  'use strict';
  const MAX_INPUT = 500000;
  const MAX_FINDINGS = 400;
  const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const own = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  const isRef = value => /^(?:\$\{(?:env:)?[A-Z_][\w]*\}|\$[A-Z_][\w]*|%[A-Z_][\w]*%|\*{3,}|<[^<>]+>)$/i.test(value);
  const keyLike = key => /(?:^|[^a-z])(?:api[_-]?key|access[_-]?key|token|secret|authorization|password|passwd|credentials?|auth)(?:$|[^a-z])/i.test(key.replace(/([a-z\d])([A-Z])/g, '/(?:^|[^a-z])(?:api[_-]?key|access[_-]?key|token|secret|authorization|password|passwd|credentials?|auth)(?:$|[^a-z])/i_$2'));
  const knownSecret = /(?:\bsk-(?:ant-)?[A-Za-z0-9_-]{8,}|\b(?:ghp_|github_pat_|xox[bp]-)[A-Za-z0-9_-]{8,}|\bAKIA[A-Z0-9]{16}\b|\bAIza[A-Za-z0-9_-]{20,})/;
  const knownPackage = /^(?:@modelcontextprotocol\/server-[\w-]+|mcp-server-(?:fetch|git|sqlite|time))$/;
  const bullets = '••••••••';
  const ref = name => '${' + name + '}';
  const cmdPart = value => String(value).split(/[\\/]/).pop().toLowerCase().replace(/\.(?:exe|cmd|bat)$/, '');
  const broadPath = /^(?:\/+|~(?:[\\/])?|[a-z]:[\\/]+|\/(?:root|home|Users)(?:\/[^/]+)?\/?|[a-z]:[\\/]Users(?:[\\/][^\\/]+)?[\\/]?|\$(?:HOME|USERPROFILE)(?:[\\/])?|\$\{(?:HOME|USERPROFILE)\}(?:[\\/])?|%USERPROFILE%(?:[\\/])?)$/i;

  // Blank out comment/trailing comma characters, preserving source positions.
  function cleanJsonc(input) {
    const chars = input.split('');
    let quoted = false, escaped = false, previous = -1, used = false;
    for (let i = 0; i < input.length; i++) {
      const c = input[i], n = input[i + 1];
      if (quoted) {
        if (escaped) escaped = false;
        else if (c === '\\') escaped = true;
        else if (c === '"') quoted = false;
        continue;
      }
      if (c === '/' && (n === '/' || n === '*')) {
        let end = i + 2;
        if (n === '/') {
          while (end < input.length && !/[\r\n]/.test(input[end])) end++;
        } else {
          const close = input.indexOf('*/', end);
          if (close < 0) return { unclosed: i };
          end = close + 2;
        }
        for (let j = i; j < end; j++) if (!/[\r\n]/.test(input[j])) chars[j] = ' ';
        used = true;
        i = end - 1;
      } else if (!/\s/.test(c)) {
        if (/^[}\]]$/.test(c) && previous >= 0 && input[previous] === ',') {
          // Never turn an empty object/array with a comma into valid JSON.
          let before = previous - 1;
          while (before >= 0 && /\s/.test(chars[before])) before--;
          if (before >= 0 && !/[{[,]/.test(chars[before])) {
            chars[previous] = ' ';
            used = true;
          }
        }
        previous = i;
        if (c === '"') quoted = true;
      }
    }
    return { source: chars.join(''), used };
  }

  function coordinates(input, offset) {
    const lines = input.slice(0, offset).split(/\r\n|\r|\n/);
    return [lines.length, lines.at(-1).length + 1];
  }

  // JSON.parse messages are browser-specific and can contain the original text.
  // Locate the first unexpected token ourselves rather than echoing that text.
  function syntaxOffset(source) {
    let i = 0;
    const ws = /[ \t\r\n]*/y;
    const number = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
    const hex = /^[0-9a-f]{4}$/i;
    function space() { ws.lastIndex = i; ws.exec(source); i = ws.lastIndex; }
    function expect(ch) { if (source[i] !== ch) throw i; i++; }
    function string() {
      expect('"');
      while (i < source.length) {
        if (source[i] === '"') { i++; return; }
        if (source.charCodeAt(i) < 32) throw i;
        if (source[i++] !== '\\') continue;
        if (source[i] === 'u') {
          i++;
          if (!hex.test(source.slice(i, i + 4))) throw i;
          i += 4;
        } else {
          if (!/^[\\"/bfnrt]$/.test(source[i] || '')) throw i;
          i++;
        }
      }
      throw i;
    }
    function value(depth) {
      space();
      if (depth > 64) throw i;
      const c = source[i];
      if (c === '"') return string();
      if (c === '{' || c === '[') {
        const end = c === '{' ? '}' : ']';
        i++; space();
        if (source[i] === end) { i++; return; }
        while (i < source.length) {
          if (c === '{') { string(); space(); expect(':'); }
          value(depth + 1);
          space();
          if (source[i] === end) { i++; return; }
          expect(','); space();
        }
        throw i;
      }
      const literal = c === 't' ? 'true' : c === 'f' ? 'false' : c === 'n' ? 'null' : '';
      if (literal) { for (const ch of literal) expect(ch); return; }
      number.lastIndex = i;
      if (!number.exec(source)) throw i;
      i = number.lastIndex;
    }
    try { value(0); space(); return i; } catch (offset) { return offset; }
  }

  function analyze(input) {
    const error = (message, location) => ({ error: location ? location.join('行 ') + '列：' + message : message });
    if (input.length > MAX_INPUT) return error('入力が50万文字を超えています。設定を分けて確認してください。');
    if (!input.trim()) return error('MCP設定のJSONを貼り付けてください。');
    const cleaned = cleanJsonc(input);
    if (cleaned.unclosed !== undefined) return error('ブロックコメントが閉じていません。', coordinates(input, cleaned.unclosed));
    let data;
    try {
      data = JSON.parse(cleaned.source);
    } catch {
      return error('JSONの構文を確認してください。引用符、カンマ、括弧などが正しくありません。', coordinates(input, syntaxOffset(cleaned.source)));
    }
    if (!isObject(data)) return error('JSONの最上位にはオブジェクトを指定してください。');
    // Bound the depth before JSON.stringify and before scanning nested fields.
    const stack = [[data, 0]];
    while (stack.length) {
      const [value, depth] = stack.pop();
      if (value === null || typeof value !== 'object') continue;
      if (depth > 64) return error('JSONの入れ子が深すぎます。設定を分けて確認してください。');
      for (const child of Object.values(value)) if (child !== null && typeof child === 'object') stack.push([child, depth + 1]);
    }
    const groups = [];
    const exampleConfig = Object.create(null);
    let projectNumber = 0;
    const warnings = [];
    if (cleaned.used) warnings.push('JSONCのコメントまたは末尾カンマを無視して読み取りました。修正例は標準JSONです。');
    if (own(data, 'mcpServers')) {
      exampleConfig.mcpServers = data.mcpServers;
      groups.push(['mcpServers', data.mcpServers]);
    }
    if (isObject(data.projects)) for (const [projectPath, project] of Object.entries(data.projects)) {
      if (isObject(project) && own(project, 'mcpServers')) {
        exampleConfig.projects ||= Object.create(null);
        exampleConfig.projects[projectPath] = { mcpServers: project.mcpServers };
        groups.push(['プロジェクト ' + (++projectNumber), project.mcpServers]);
      }
    }
    if (!groups.length) return error('mcpServers または projects 内の mcpServers が見つかりません。');
    if (groups.some(([, g]) => !isObject(g))) return error('mcpServers にはサーバー名ごとのオブジェクトを指定してください。');
    const findings = [], keyOwners = new Map(), reserved = new Set();
    let total = 0, serverNumber = 0;
    for (const [, servers] of groups) for (const server of Object.values(servers)) {
      if (isObject(server?.env)) for (const key of Object.keys(server.env)) reserved.add(key.toUpperCase());
    }
    const vars = new Set(), nextSuffix = new Map();
    function variable(key, category) {
      let name = key.replace(/^--?/, '').replace(/[^A-Za-z0-9_]/g, '_').toUpperCase();
      if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(name) || !keyLike(name) || knownSecret.test(key)) name = 'MCP_' + category + '_TOKEN';
      const base = name;
      let i = nextSuffix.get(base) || 2;
      while (vars.has(name) || (category !== 'ENV' && reserved.has(name))) name = base + '_' + i++;
      nextSuffix.set(base, i);
      vars.add(name);
      return ref(name);
    }
    for (const [group, servers] of groups) for (const [name, server] of Object.entries(servers)) {
      serverNumber++;
      const label = group + ' / ' + (knownSecret.test(name) || name.length > 100 ? 'サーバー ' + serverNumber : name);
      function add(level, code, reason, fix, masked = '') {
        total++;
        if (findings.length < MAX_FINDINGS) findings.push({ server: label, level, code, reason, fix, masked });
      }
      if (!isObject(server)) {
        add('low', 'shape', 'サーバーの設定がオブジェクトではありません。', 'サーバー名の値を設定オブジェクトにします。');
        continue;
      }
      let hasSecret = false;
      function secret(value, key, category) {
        if (typeof value !== 'string') return value;
        const v = value.trim(), bearer = v.match(/^Bearer\s+(.+)$/i);
        if (!v || isRef(v) || (bearer && isRef(bearer[1]))) return value;
        const generic = /^[A-Za-z0-9_+/=-]{24,}$/.test(v) && /[A-Za-z]/.test(v) &&
          /[0-9]/.test(v) && new Set(v).size >= 12;
        if (!(bearer || knownSecret.test(v) || generic || (keyLike(key) && v.length >= 4))) return value;
        hasSecret = true;
        const replacement = variable(key, category);
        add('high', 'secret', category + ' にキーやトークンらしき値が直書きされています。',
          '値を ' + replacement + ' に置き換え、利用するクライアントの環境変数設定を確認します。', bullets);
        return bearer ? 'Bearer ' + replacement : replacement;
      }
      function scanFields(obj, category, parentKey = '') {
        if (!obj || typeof obj !== 'object') return;
        for (const [key, val] of Object.entries(obj)) {
          if (val && typeof val === 'object') scanFields(val, category, Array.isArray(obj) ? parentKey : key);
          else obj[key] = secret(val, Array.isArray(obj) ? parentKey : key, category);
        }
      }
      if (isObject(server.env)) {
        for (const key of Object.keys(server.env)) {
          const id = key.toUpperCase();
          if (keyOwners.has(id)) add('low', 'duplicate-env', '同じ環境変数名が別のサーバーでも設定されています。', '意図した共有か確認し、用途が異なるなら変数を分けます。');
          else keyOwners.set(id, serverNumber);
        }
        scanFields(server.env, 'ENV');
      }
      if (isObject(server.headers)) scanFields(server.headers, 'HEADERS');
      for (const [field, value] of Object.entries(server)) {
        if (['env', 'headers', 'args', 'url', 'serverUrl'].includes(field)) continue;
        if (value && typeof value === 'object') scanFields(value, 'OTHER', field);
        else if (typeof value === 'string') server[field] = secret(value, field, 'OTHER');
      }
      const args = Array.isArray(server.args) ? server.args : [];
      const originalArgs = args.map(arg => typeof arg === 'string' ? arg : '');
      for (let i = 0; i < args.length; i++) {
        if (typeof args[i] !== 'string') continue;
        const pair = args[i].match(/^(-{1,2}[\w-]+)=(.*)$/s);
        if (pair) args[i] = pair[1] + '=' + secret(pair[2], pair[1], 'ARGS');
        else {
          const previous = originalArgs[i - 1] || '';
          const flag = /^--?[\w-]+$/.test(previous) ? previous : '';
          if (keyLike(flag) || !/^--?[\w-]+$/.test(args[i]) || knownSecret.test(args[i])) {
            args[i] = secret(args[i], flag, 'ARGS');
          }
        }
      }
      for (const field of ['url', 'serverUrl']) {
        if (typeof server[field] !== 'string') continue;
        const original = server[field].trim();
        let noUser = original;
        try {
          const url = new URL(original);
          const host = url.hostname;
          if (url.protocol === 'http:' && !/^(?:localhost\.?|127(?:\.\d{1,3}){3}|\[::1\])$/i.test(host)) {
            add('high', 'http', 'ループバック以外の接続先がHTTPです。', '正規のHTTPSエンドポイントを指定します。');
          }
          if (url.username || url.password) {
            url.username = '';
            url.password = '';
            noUser = url.href;
            hasSecret = true;
            add('high', 'url-userinfo', 'URLに認証情報が含まれています。', 'URLから認証情報を外し、クライアントの認証設定を使います。', bullets);
          }
        } catch {
          add('low', 'url-format', field + ' が有効な絶対URLとして認識できません。', 'URLまたは環境変数の展開方法を確認します。');
        }
        noUser = noUser.replace(/^([a-z][a-z\d+.-]*:\/\/)[^/?#]*@/i, '$1');
        const match = noUser.match(/^([^?#]*)(?:\?([^#]*))?(#.*)?$/s);
        const decode = (s, query = false) => {
          try { return decodeURIComponent(query ? s.replace(/\+/g, ' ') : s); } catch { return s; }
        };
        if (match && [match[1].replace(/^[a-z][a-z\d+.-]*:\/\/[^/]*/i, ''), match[3] || '']
          .some(part => knownSecret.test(decode(part)))) {
          hasSecret = true;
          const replacement = variable('', 'URL');
          add('high', 'url-component', 'URLのパスまたはフラグメントに認証情報らしき値が含まれています。',
            '認証情報を除き、必要に応じて接続先全体を ' + replacement + ' で管理します。', bullets);
          server[field] = replacement;
          continue;
        }
        if (!match || match[2] === undefined) {
          server[field] = noUser;
          continue;
        }
        const query = match[2].split('&').map(pair => {
          const sep = pair.indexOf('=');
          if (sep < 0) return pair;
          const key = decode(pair.slice(0, sep), true), val = decode(pair.slice(sep + 1), true);
          const next = secret(val, key, 'URL');
          return next === val ? pair : pair.slice(0, sep + 1) + next;
        });
        server[field] = match[1] + '?' + query.join('&') + (match[3] || '');
      }

      const argv = originalArgs, command = typeof server.command === 'string' ? cmdPart(server.command) : '';
      if (/^(?:bash|sh|zsh|dash|fish|powershell|pwsh|cmd)$/.test(command) &&
        argv.some(arg => /^(?:-[a-z]*c|--command|-command|-encodedcommand|-enc|\/[ck])$/i.test(arg))) {
        add('medium', 'shell', 'シェルが文字列をコマンドとして実行します。', '可能なら実行ファイルと引数を直接指定します。');
      }
      if (command === 'filesystem' || [command, ...argv].some(arg => /\b(?:server-filesystem|mcp-server-filesystem|filesystem-mcp)\b/i.test(arg)) ||
        /^(?:filesystem|fs-server)$/i.test(name)) {
        if (argv.some(arg => broadPath.test(arg.trim()))) add('high', 'wide-path', 'filesystemサーバーにルートまたはホーム全体を許可しています。', '必要なプロジェクトのフォルダーだけを許可します。');
      }
      if (command === 'npx' || command === 'uvx') {
        const takesValue = command === 'npx' ?
          /^(?:--registry|--cache|--userconfig|--script-shell|--node-options|--call|-c)$/ :
          /^(?:--python|-p|--index|--index-url|--extra-index-url|--default-index|--with|--with-editable|--with-requirements|--directory|--cache-dir|--config-file|--index-strategy|--resolution)$/;
        let position, explicit;
        for (let i = 0; i < argv.length; i++) {
          const arg = argv[i];
          const spec = command === 'npx' ? /^(?:--package|-p)(?:=(.*))?$/ : /^(?:--from)(?:=(.*))?$/;
          const match = arg.match(spec);
          if (match) { explicit = match[1] ?? argv[++i]; continue; }
          if (takesValue.test(arg)) { i++; continue; }
          if (arg === '--') { position = argv[i + 1]; break; }
          if (arg && !arg.startsWith('-')) { position = arg; break; }
        }
        const pkg = explicit || position;
        const pinned = pkg && (command === 'npx' ?
          /@\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?$/.test(pkg) :
          /==\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)?(?:\+[\w.-]+)?$/.test(pkg));
        if (pkg && !pinned) add('medium', 'unpinned', command + ' でパッケージのバージョンが固定されていません。', '確認済みのバージョンを厳密に指定します。');
        if (command === 'npx' && argv.some(arg => arg === '-y' || arg === '--yes')) add('medium', 'auto-install', 'npx が確認なしでパッケージを取得します。', '発行元とバージョンを確認し、不要なら自動承認を外します。');
        if (pkg && !pinned && !knownPackage.test(pkg.replace(/@[^/@]*$/, ''))) add('low', 'package', 'パッケージ名だけでは提供元を確認できません。', 'レジストリと公式の配布元で名前・発行者を確認します。');
      }
      if (command === 'docker' && argv.includes('run')) {
        if (argv.some(arg => /^--privileged(?:=true)?$/i.test(arg))) add('medium', 'docker-privileged', 'Dockerコンテナに特権が付与されます。', '特権を外し、必要な権限だけを個別に指定します。');
        if (argv.some(arg => /\/var\/run\/docker\.sock(?=[:=,]|$)/i.test(arg))) add('medium', 'docker-socket', 'Dockerソケットがコンテナに渡されています。', '不要ならマウントを外し、Dockerへの操作権限を渡さないようにします。');
        if (argv.some((arg, i) => /^(?:--net|--network)=host$/i.test(arg) ||
          (/^(?:--net|--network)$/.test(arg) && argv[i + 1] === 'host'))) add('medium', 'docker-network', 'ホストのネットワークを共有します。', '専用のネットワークを使い、必要なポートだけを公開します。');
        if (argv.some((arg, i) => /^(?:-v|--volume=)?\/:/.test(arg) ||
          (/^(?:-v|--volume)$/.test(arg) && /^\/:/.test(argv[i + 1] || '')) ||
          /(?:^|,)(?:src|source)=\/(?:,|$)/.test(arg.replace(/^--mount=/, '')))) add('medium', 'docker-root', 'ホストのルートをマウントします。', '作業に必要なフォルダーだけに絞ります。');
      }
      if (hasSecret && (server.disabled === true || server.enabled === false)) add('low', 'disabled-secret', '無効なサーバーにも認証情報が残っています。', '使っていなければ設定から削除し、直書きした認証情報は失効させます。');
    }
    if (total > findings.length) warnings.push('指摘は先頭400件まで表示します。残りは入力を分けて確認してください。');
    if (serverNumber === 0) warnings.push('mcpServers が空です。');
    return { findings, warnings, total, serverCount: serverNumber, example: JSON.stringify(exampleConfig, null, 2) };
  }
  const api = { analyze, MAX_INPUT };
  if (typeof module === 'object' && module.exports) module.exports = api;
  else globalThis.McpConfigCheck = api;
}());