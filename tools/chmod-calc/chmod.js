(function (root, factory) {
  'use strict';
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.ChmodCalc = api;
})(typeof globalThis === 'object' ? globalThis : this, function () {
  'use strict';

  const WHO_BITS = { u: 6, g: 3, o: 0 };

  function fail(message) {
    const error = new Error(message);
    error.name = 'ChmodInputError';
    throw error;
  }

  function parseNumeric(text) {
    if (!/^[0-7]{3,4}$/.test(text)) return null;
    return parseInt(text, 8);
  }

  function parseLong(text) {
    const value = text.length === 9 ? `-${text}` : text;
    if (!/^[bcdlps-][r-][w-][xSs-][r-][w-][xSs-][r-][w-][xTt-]$/.test(value)) return null;
    const chars = value.slice(1);
    let mode = 0;
    for (const [i, shift] of [6, 3, 0].entries()) {
      const offset = i * 3;
      if (chars[offset] === 'r') mode |= 4 << shift;
      if (chars[offset + 1] === 'w') mode |= 2 << shift;
      const execute = chars[offset + 2];
      if (execute === 'x' || execute === 's' || execute === 't') mode |= 1 << shift;
      if ((i === 0 && (execute === 's' || execute === 'S')) || (i === 1 && (execute === 's' || execute === 'S'))) {
        mode |= i === 0 ? 0o4000 : 0o2000;
      }
      if (i === 2 && (execute === 't' || execute === 'T')) mode |= 0o1000;
    }
    return mode;
  }

  function parseSymbolic(text) {
    if (!/^[ugoa]+=[rwxst]*([,][ugoa]+=[rwxst]*)*$/.test(text)) return null;
    let mode = 0;
    for (const clause of text.split(',')) {
      const [who, permissions] = clause.split('=');
      const classes = new Set(who.includes('a') ? ['u', 'g', 'o'] : who.split(''));
      for (const klass of classes) {
        const shift = WHO_BITS[klass];
        if (permissions.includes('r')) mode |= 4 << shift;
        if (permissions.includes('w')) mode |= 2 << shift;
        if (permissions.includes('x')) mode |= 1 << shift;
        if (permissions.includes('s') && klass === 'u') mode |= 0o4000;
        if (permissions.includes('s') && klass === 'g') mode |= 0o2000;
        if (permissions.includes('t') && klass === 'o') mode |= 0o1000;
      }
    }
    return mode;
  }

  function parseMode(value) {
    const text = String(value == null ? '' : value).trim();
    if (!text) fail('権限を入力してください。');
    const mode = parseNumeric(text) ?? parseLong(text) ?? parseSymbolic(text);
    if (mode === null) fail('3桁/4桁の8進数、ls -l形式、または u=rwx,g=rx,o=rx 形式で入力してください。');
    return mode;
  }

  function toOctal(mode) {
    const value = Number(mode) & 0o7777;
    const body = (value & 0o777).toString(8).padStart(3, '0');
    const special = (value >> 9).toString(8);
    return special === '0' ? body : special + body;
  }

  function toSymbolic(mode) {
    const value = Number(mode) & 0o7777;
    let result = '';
    const classes = [
      { shift: 6, read: 'r', write: 'w', execute: 'x', special: 0o4000, specialLower: 's', specialUpper: 'S' },
      { shift: 3, read: 'r', write: 'w', execute: 'x', special: 0o2000, specialLower: 's', specialUpper: 'S' },
      { shift: 0, read: 'r', write: 'w', execute: 'x', special: 0o1000, specialLower: 't', specialUpper: 'T' }
    ];
    for (const item of classes) {
      const bits = (value >> item.shift) & 7;
      result += bits & 4 ? item.read : '-';
      result += bits & 2 ? item.write : '-';
      const hasSpecial = Boolean(value & item.special);
      result += hasSpecial ? (bits & 1 ? item.specialLower : item.specialUpper) : (bits & 1 ? item.execute : '-');
    }
    return result;
  }

  function toSymbolicCommand(mode) {
    const value = Number(mode) & 0o7777;
    const clauses = [
      `u=${basePermissions((value >> 6) & 7)}`,
      `g=${basePermissions((value >> 3) & 7)}`,
      `o=${basePermissions(value & 7)}`
    ];
    if (value & 0o4000) clauses.push('u+s');
    if (value & 0o2000) clauses.push('g+s');
    if (value & 0o1000) clauses.push('o+t');
    return clauses.join(',');
  }

  function basePermissions(bits) {
    return `${bits & 4 ? 'r' : ''}${bits & 2 ? 'w' : ''}${bits & 1 ? 'x' : ''}`;
  }

  function describe(mode) {
    const value = Number(mode) & 0o7777;
    const labels = [
      ['所有者', 6], ['グループ', 3], ['その他', 0]
    ];
    const meanings = { 0: '権限なし', 1: '実行', 2: '書き込み', 3: '書き込み・実行', 4: '読み取り', 5: '読み取り・実行', 6: '読み取り・書き込み', 7: '読み取り・書き込み・実行' };
    const rows = labels.map(([label, shift]) => ({ label, bits: (value >> shift) & 7, meaning: meanings[(value >> shift) & 7] }));
    const special = [];
    if (value & 0o4000) special.push('setuid: 実行時にファイル所有者の権限で動く場合があります');
    if (value & 0o2000) special.push('setgid: 実行時のグループ権限やディレクトリ内のグループ継承に影響します');
    if (value & 0o1000) special.push('sticky: 主に共有ディレクトリで、利用者が他人のファイルを削除しにくくします');
    return { rows, special };
  }

  function warnings(mode, target) {
    const value = Number(mode) & 0o7777;
    const owner = (value >> 6) & 7;
    const group = (value >> 3) & 7;
    const other = value & 7;
    const result = [];
    const add = (level, title, reason, fix) => result.push({ level, title, reason, fix });
    if (other & 2) add('danger', 'その他に書き込み権限があります', 'ログインできる利用者の範囲によっては、ファイルの改変やディレクトリへの追加・削除を許します。', '共有が必要か確認し、不要なら chmod o-w（例: 755 や 644）で外してください。');
    if (target === 'file' && (group & 1 || other & 1)) add('caution', 'ファイルをグループまたはその他も実行できます', 'スクリプトや実行ファイルを広い範囲で実行できる設定です。データファイルでは不要なことがあります。', '実行者を限定するなら chmod g-x,o-x を検討してください。');
    if (value & 0o4000) add('danger', 'setuid が付いています', '実行可能ファイルでは所有者権限で動くため、意図しない権限昇格につながる場合があります。', '必要性とファイルの出所を確認し、不要なら chmod u-s。');
    if (value & 0o2000) add('caution', 'setgid が付いています', '実行時のグループ権限や、ディレクトリ内のグループ継承が変わります。', '共有設計で必要か確認し、不要なら chmod g-s。');
    if (target === 'directory' && (other & 2) && !(value & 0o1000)) add('danger', '共有書き込みディレクトリに sticky bit がありません', '他の利用者が置いたファイルを削除・名前変更できる場合があります。', '共有用途なら chmod +t を検討してください（例: /tmp 相当の 1777）。');
    if (target === 'secret' && (value & 0o077)) add('danger', '秘密情報をグループ/その他へ公開しています', 'SSH秘密鍵や .env の値が他の利用者から読める設定です。', '秘密鍵や .env は通常 chmod 600、読み取りだけなら chmod 400。公開鍵など共有するファイルには 644 が使われます。');
    if (!result.length) add('ok', '強い権限警告はありません', '入力されたモードから一般的な危険パターンは見つかりませんでした。実際の安全性を保証するものではありません。', '所有者・グループ、ACL、親ディレクトリ、サービスの実行ユーザーも確認してください。');
    return result;
  }

  return { parseMode, toOctal, toSymbolic, toSymbolicCommand, describe, warnings };
});
