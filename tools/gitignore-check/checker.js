(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.GitignoreCheck = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const MAX_TEXT = 200000;
  const MAX_LINES = 5000;
  const MAX_PATHS = 4000;
  const MAX_MATCH_OPERATIONS = 25000000;
  const DEFAULT_PATHS = [
    ['.env', 'high', '環境変数に使う秘密値が含まれることがあります。'],
    ['.env.local', 'high', 'ローカル用の秘密値や接続先が含まれることがあります。'],
    ['.env.production', 'high', '本番環境の認証情報が含まれることがあります。'],
    ['config/.env', 'high', 'サブディレクトリ内の環境変数ファイルです。'],
    ['id_rsa', 'high', 'SSH秘密鍵です。'],
    ['id_ed25519', 'high', 'SSH秘密鍵です。'],
    ['server.pem', 'high', '証明書や秘密鍵が含まれる形式です。'],
    ['server.key', 'high', '秘密鍵が含まれる形式です。'],
    ['bundle.p12', 'high', '秘密鍵や証明書を含むことがあります。'],
    ['credentials.json', 'high', 'サービスやアプリの認証情報が含まれることがあります。'],
    ['service-account-prod.json', 'high', 'サービスアカウントの秘密鍵が含まれることがあります。'],
    ['.aws/credentials', 'high', 'AWSの認証情報ファイルです。'],
    ['.npmrc', 'high', 'npmの認証トークンが含まれることがあります。'],
    ['.pypirc', 'high', 'Pythonパッケージレジストリの認証情報が含まれることがあります。'],
    ['.netrc', 'high', '接続先の認証情報が含まれることがあります。'],
    ['.claude/settings.local.json', 'medium', '端末固有のClaude Code設定です。秘密値が入っていないか確認してください。'],
    ['.codex/auth.json', 'high', 'Codexの認証情報が含まれる可能性があります。'],
    ['.codex/credentials.json', 'high', 'Codexの認証情報が含まれる可能性があります。'],
    ['database.sqlite', 'medium', 'ローカルDBに個人情報やアプリのデータが含まれることがあります。'],
    ['application.db', 'medium', 'ローカルDBに個人情報やアプリのデータが含まれることがあります。'],
    ['terraform.tfstate', 'high', 'クラウド資源の値や秘密情報がstateに含まれることがあります。'],
    ['.DS_Store', 'low', 'OSが作成するディレクトリ情報です。'],
    ['.env.example', 'sample', '共有用の例ファイルです。通常は追跡できる状態にします。'],
    ['.env.sample', 'sample', '共有用の例ファイルです。通常は追跡できる状態にします。']
  ].map(function (item) { return { path: item[0], severity: item[1], reason: item[2] }; });

  function escapedAt(value, index) {
    let slashes = 0;
    for (let i = index - 1; i >= 0 && value[i] === '\\'; i--) slashes++;
    return slashes % 2 === 1;
  }

  function stripUnescapedTrailingSpace(value) {
    let end = value.length;
    while (end > 0 && (value[end - 1] === ' ' || value[end - 1] === '\t')) {
      if (escapedAt(value, end - 1)) break;
      end--;
    }
    return value.slice(0, end);
  }

  function escapeRegex(character) {
    return /[\\^$.*+?()[\]{}|]/.test(character) ? '\\' + character : character;
  }

  function compileClass(pattern, start) {
    let end = start + 1;
    if (pattern[end] === '!' || pattern[end] === '^') end++;
    if (pattern[end] === ']') end++;
    while (end < pattern.length) {
      if (pattern[end] === ']' && !escapedAt(pattern, end)) break;
      end++;
    }
    if (end >= pattern.length || end === start + 1) return null;
    let content = pattern.slice(start + 1, end);
    let negate = '';
    if (content[0] === '!' || content[0] === '^') {
      negate = '^';
      content = content.slice(1);
    }
    if (!content) return null;
    let body = '';
    for (let i = 0; i < content.length; i++) {
      const character = content[i];
      if (character === '\\' && i + 1 < content.length) {
        i++;
        body += '\\' + content[i];
      } else if (character === ']' || character === '^') {
        body += '\\' + character;
      } else {
        body += character;
      }
    }
    return { source: '[' + negate + body + ']', end: end };
  }

  function compileSegment(segment) {
    let source = '';
    for (let i = 0; i < segment.length; i++) {
      const character = segment[i];
      if (character === '\\' && i + 1 < segment.length) {
        i++;
        source += escapeRegex(segment[i]);
      } else if (character === '*') {
        source += '[^/]*';
      } else if (character === '?') {
        source += '[^/]';
      } else if (character === '[') {
        const characterClass = compileClass(segment, i);
        if (characterClass) {
          source += characterClass.source;
          i = characterClass.end;
        } else {
          source += '\\[';
        }
      } else {
        source += escapeRegex(character);
      }
    }
    return source;
  }

  function compileGlob(pattern) {
    const segments = pattern.split('/');
    let source = '';
    for (let i = 0; i < segments.length; i++) {
      const segment = segments[i];
      const previous = segments[i - 1];
      const last = i === segments.length - 1;
      if (segment === '**') {
        if (i === 0 && last) source += '.*';
        else if (i === 0) source += '(?:[^/]+/)*';
        else if (last) source += (previous === '**' ? '' : '/') + '.*';
        else source += (previous === '**' ? '' : '/') + '(?:[^/]+/)*';
      } else {
        if (i > 0 && previous !== '**') source += '/';
        source += compileSegment(segment);
      }
    }
    return new RegExp('^(?:' + source + ')$');
  }

  function parsePatterns(text) {
    return text.split('\n').slice(0, MAX_LINES).map(function (raw, index) {
      let value = stripUnescapedTrailingSpace(raw.replace(/\r$/, ''));
      if (!value || /^\s+$/.test(value)) return null;
      if (value[0] === '#' && !escapedAt(value, 0)) return null;
      let negative = false;
      if (value[0] === '!' && !escapedAt(value, 0)) {
        negative = true;
        value = value.slice(1);
      }
      if (!value) return null;
      let anchored = false;
      if (value[0] === '/') {
        anchored = true;
        value = value.slice(1);
      }
      let directoryOnly = false;
      if (value.endsWith('/') && !escapedAt(value, value.length - 1)) {
        directoryOnly = true;
        value = value.slice(0, -1);
      }
      if (!value) return null;
      const hasSlash = value.includes('/');
      let regex;
      try {
        regex = compileGlob(value);
      } catch (_) {
        regex = /^$/;
      }
      return { line: index + 1, source: raw.replace(/\r$/, ''), pattern: value, negative: negative,
        anchored: anchored, hasSlash: hasSlash, directoryOnly: directoryOnly, regex: regex };
    }).filter(Boolean);
  }

  function normalizePath(value) {
    let path = value.replace(/\\/g, '/');
    let directory = path.endsWith('/');
    while (path.startsWith('./')) path = path.slice(2);
    if (path.startsWith('/') || /^[A-Za-z]:\//.test(path)) return { error: 'リポジトリ直下からの相対パスを入力してください。' };
    path = path.replace(/\/+/g, '/');
    if (directory) path = path.replace(/\/+$/, '');
    const parts = path.split('/');
    if (!path || parts.some(function (part) { return part === '..' || part === '.' || part === ''; })) {
      return { error: '空のパスや .. を含むパスは確認できません。' };
    }
    return { path: path, directory: directory };
  }

  function matches(rule, path, isDirectory) {
    if (rule.directoryOnly && !isDirectory) return false;
    if (rule.anchored || rule.hasSlash) return rule.regex.test(path);
    return path.split('/').some(function (part) { return rule.regex.test(part); });
  }

  function decisionFor(path, isDirectory, rules) {
    let ignored = false;
    let rule = null;
    for (const candidate of rules) {
      if (matches(candidate, path, isDirectory)) {
        ignored = !candidate.negative;
        rule = candidate;
      }
    }
    return { ignored: ignored, rule: rule };
  }

  function ancestors(path) {
    const segments = path.split('/');
    const result = [];
    for (let i = 1; i < segments.length; i++) result.push(segments.slice(0, i).join('/'));
    return result;
  }

  function evaluate(path, directory, rules) {
    for (const parent of ancestors(path)) {
      const parentDecision = decisionFor(parent, true, rules);
      if (parentDecision.ignored) {
        const blocked = rules.filter(function (rule) {
          return rule.negative && matches(rule, path, directory);
        });
        return { ignored: true, rule: parentDecision.rule, inheritedFrom: parent,
          blockedNegations: blocked.map(function (rule) { return rule.line; }) };
      }
    }
    const own = decisionFor(path, directory, rules);
    return { ignored: own.ignored, rule: own.rule, inheritedFrom: null, blockedNegations: [] };
  }

  function metadataFor(path) {
    const base = path.slice(path.lastIndexOf('/') + 1);
    if (base === '.env.example' || base === '.env.sample') {
      return { severity: 'sample', reason: '共有用の例ファイルです。通常は追跡できる状態にします。', suggestion: '!' + path };
    }
    if (base === '.env' || /^\.env\.(?!example$|sample$).+/.test(base)) {
      return { severity: 'high', reason: '環境変数に使う秘密値が含まれることがあります。', suggestion: base === '.env' ? '.env' : path };
    }
    if (/^(id_rsa|id_ed25519|.*\.(pem|key|p12|pfx))$/i.test(base)) {
      const ext = base.match(/\.(pem|key|p12|pfx)$/i);
      return { severity: 'high', reason: '秘密鍵や証明書を含む可能性があります。', suggestion: ext ? '*.' + ext[1].toLowerCase() : base };
    }
    if (/^(credentials|service-account.*)\.json$/i.test(base)) {
      return { severity: 'high', reason: 'サービスやアプリの認証情報が含まれることがあります。', suggestion: base.toLowerCase().startsWith('service-account') ? 'service-account*.json' : 'credentials.json' };
    }
    if (/^(\.npmrc|\.pypirc|\.netrc)$/.test(base) || path === '.aws/credentials') {
      return { severity: 'high', reason: 'レジストリやクラウドの認証情報が含まれることがあります。', suggestion: path };
    }
    if (path === '.codex/auth.json' || path === '.codex/credentials.json') {
      return { severity: 'high', reason: 'Codexの認証情報が含まれる可能性があります。', suggestion: path };
    }
    if (path === '.claude/settings.local.json') {
      return { severity: 'medium', reason: '端末固有のAIエージェント設定です。', suggestion: path };
    }
    if (/\.(sqlite|sqlite3|db)$/i.test(base)) {
      return { severity: 'medium', reason: 'ローカルDBに個人情報やアプリのデータが含まれることがあります。', suggestion: '*.' + base.split('.').pop().toLowerCase() };
    }
    if (/\.tfstate(?:\.backup)?$/.test(base)) {
      return { severity: 'high', reason: 'Terraform stateにクラウド資源の値や秘密情報が含まれることがあります。', suggestion: '*.tfstate*' };
    }
    if (base === '.DS_Store') return { severity: 'low', reason: 'OSが作成するディレクトリ情報です。', suggestion: '.DS_Store' };
    return { severity: 'medium', reason: '認証情報や端末固有のファイルに該当する可能性があります。', suggestion: path };
  }

  function inputPaths(pathText) {
    if (!pathText || !pathText.trim()) {
      return { paths: DEFAULT_PATHS.map(function (item) { return { path: item.path, directory: false }; }), invalid: [], usedDefaults: true };
    }
    const paths = [];
    const invalid = [];
    const seen = new Set();
    const lines = pathText.split('\n');
    if (lines.length > MAX_LINES) return { error: 'ファイル一覧は5,000行以内に分けてください。' };
    for (const raw of lines) {
      const line = raw.replace(/\r$/, '');
      if (!line.trim()) continue;
      const normalized = normalizePath(line);
      if (normalized.error) {
        invalid.push({ path: line.slice(0, 160), reason: normalized.error });
        continue;
      }
      const key = normalized.path + (normalized.directory ? '/' : '');
      if (!seen.has(key)) {
        seen.add(key);
        paths.push(normalized);
      }
      if (paths.length > MAX_PATHS) return { error: 'ファイル一覧は4,000件以内に分けてください。' };
    }
    return { paths: paths, invalid: invalid, usedDefaults: false };
  }

  function analyze(ignoreText, pathText) {
    if (typeof ignoreText !== 'string' || typeof pathText !== 'string') {
      return { error: '入力をテキストとして確認できませんでした。' };
    }
    if (ignoreText.length > MAX_TEXT || pathText.length > MAX_TEXT) {
      return { error: '入力はそれぞれ20万文字以内に分けてください。' };
    }
    const patterns = ignoreText.split('\n');
    if (patterns.length > MAX_LINES) return { error: 'gitignoreは5,000行以内に分けてください。' };
    const requested = inputPaths(pathText);
    if (requested.error) return { error: requested.error };
    const rules = parsePatterns(ignoreText);
    const operations = rules.length * requested.paths.reduce(function (total, item) {
      return total + item.path.split('/').length;
    }, 0);
    if (operations > MAX_MATCH_OPERATIONS) return { error: '入力が大きいため一度に確認できません。ファイル一覧を分けてください。' };
    const results = requested.paths.map(function (item) {
      const result = evaluate(item.path, item.directory, rules);
      const meta = metadataFor(item.path);
      return { path: item.path + (item.directory ? '/' : ''), ignored: result.ignored,
        severity: meta.severity, reason: meta.reason, suggestion: meta.suggestion,
        ruleLine: result.rule ? result.rule.line : null,
        ruleText: result.rule ? result.rule.source : null,
        inheritedFrom: result.inheritedFrom,
        blockedNegations: result.blockedNegations };
    });
    const diagnostics = [];
    const byPath = new Map(results.map(function (item) { return [item.path.replace(/\/$/, ''), item]; }));
    const env = byPath.get('.env');
    const localEnv = byPath.get('.env.local');
    const nestedEnv = byPath.get('config/.env');
    if (env && env.ignored && localEnv && !localEnv.ignored) {
      diagnostics.push({ severity: 'high', text: '「.env」だけでは「.env.local」や「.env.production」は除外されません。共有用サンプルを残すなら「.env*」の後に「!.env.example」「!.env.sample」を並べてください。', suggestions: ['.env*', '!.env.example', '!.env.sample'] });
    }
    if (env && env.ignored && env.ruleText && /^\s*\//.test(env.ruleText) && nestedEnv && !nestedEnv.ignored) {
      diagnostics.push({ severity: 'medium', text: '「/.env」はリポジトリ直下だけに効きます。サブディレクトリにも同名ファイルがあるなら、先頭の「/」を外した「.env」を検討してください。', suggestions: ['.env'] });
    }
    const samples = results.filter(function (item) { return item.severity === 'sample' && item.ignored; });
    for (const sample of samples) diagnostics.push({ severity: 'low', text: sample.path + ' は共有用サンプルです。共有する場合は除外後に否定パターンを追加してください。', suggestions: ['!' + sample.path] });
    for (const item of results) {
      if (item.blockedNegations.length) diagnostics.push({ severity: 'medium', text: item.path + ' は除外ディレクトリ ' + item.inheritedFrom + ' の配下です。子だけを「!」で戻してもGitは再追跡しません。必要なら親ディレクトリも戻す順序を見直してください。', suggestions: [] });
    }
    const suggestions = [];
    const add = function (line) { if (line && !suggestions.includes(line)) suggestions.push(line); };
    for (const item of results) {
      if (!item.ignored && item.severity !== 'sample') add(item.suggestion);
    }
    return { error: null, results: results, diagnostics: diagnostics, suggestions: suggestions,
      invalidPaths: requested.invalid, usedDefaults: requested.usedDefaults,
      truncated: false, patternCount: rules.length };
  }

  return { analyze: analyze, parsePatterns: parsePatterns, defaultPaths: DEFAULT_PATHS.map(function (item) { return Object.assign({}, item); }),
    limits: { text: MAX_TEXT, lines: MAX_LINES, paths: MAX_PATHS } };
}));
