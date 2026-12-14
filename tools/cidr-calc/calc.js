(function () {
  'use strict';

  const MAX_IP = 2 ** 32 - 1;

  function rejectIPv6(text) {
    if (text.includes(':')) throw new Error('IPv6には対応していません。IPv4アドレスを入力してください。');
  }

  function parseIPv4(text) {
    rejectIPv6(text);
    const octets = text.split('.');
    if (octets.length !== 4 || octets.some(octet => !/^\d{1,3}$/.test(octet) || Number(octet) > 255)) {
      throw new Error('IPv4アドレスは0〜255の10進数4つをドットで区切って入力してください。');
    }
    return octets.reduce((value, octet) => value * 256 + Number(octet), 0);
  }

  function formatIPv4(value) {
    return [24, 16, 8, 0].map(shift => (value >>> shift) & 255).join('.');
  }

  function binaryIPv4(value) {
    return formatIPv4(value).split('.').map(octet => Number(octet).toString(2).padStart(8, '0')).join('.');
  }

  function prefixInfo(prefix) {
    const total = 2 ** (32 - prefix);
    return {
      prefix,
      mask: formatIPv4(MAX_IP + 1 - total),
      total,
      usableCount: prefix < 31 ? total - 2 : total
    };
  }

  function parseMask(text) {
    const mask = parseIPv4(text);
    const hostBits = Math.log2(MAX_IP - mask + 1);
    if (!Number.isInteger(hostBits)) {
      throw new Error('サブネットマスクの1ビットは先頭から連続している必要があります。');
    }
    return 32 - hostBits;
  }

  // Check specific exceptions before their enclosing special-purpose ranges.
  const categories = [
    ['192.0.0.9', 32, 'グローバル（PCP Anycast）'],
    ['192.0.0.10', 32, 'グローバル（TURN Anycast）'],
    ['255.255.255.255', 32, '限定ブロードキャスト'],
    ['10.0.0.0', 8, 'プライベート'],
    ['172.16.0.0', 12, 'プライベート'],
    ['192.168.0.0', 16, 'プライベート'],
    ['127.0.0.0', 8, 'ループバック'],
    ['169.254.0.0', 16, 'リンクローカル'],
    ['100.64.0.0', 10, '共有アドレス（CGNAT）'],
    ['192.0.2.0', 24, '文書・例示用'],
    ['198.51.100.0', 24, '文書・例示用'],
    ['203.0.113.0', 24, '文書・例示用'],
    ['198.18.0.0', 15, 'ベンチマーク用'],
    ['224.0.0.0', 4, 'マルチキャスト'],
    ['240.0.0.0', 4, '予約済み'],
    ['0.0.0.0', 8, '特殊用途（このネットワーク）'],
    ['192.0.0.0', 24, '特殊用途（IETFプロトコル割り当て）'],
    ['192.88.99.0', 24, '特殊用途（旧6to4リレーなど）']
  ].map(([address, prefix, label]) => {
    const start = parseIPv4(address);
    return { start, end: start + 2 ** (32 - prefix) - 1, label };
  });

  function calculate(input) {
    const text = input.trim();
    rejectIPv6(text);
    const cidr = /^(\S+?)\s*\/\s*([^\s/]+)$/.exec(text);
    const dotted = /^(\S+)\s+(\S+)$/.exec(text);
    let address;
    let prefix;
    if (cidr) {
      address = parseIPv4(cidr[1]);
      if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(cidr[2])) {
        prefix = parseMask(cidr[2]);
      } else {
        prefix = Number(cidr[2]);
        if (!/^\d{1,2}$/.test(cidr[2]) || prefix > 32) {
          throw new Error('プレフィックス長は0〜32の整数で入力してください。');
        }
      }
    } else if (dotted) {
      address = parseIPv4(dotted[1]);
      prefix = parseMask(dotted[2]);
    } else {
      throw new Error('IPv4/プレフィックス長、またはIPv4とサブネットマスクを空白で区切って入力してください。');
    }

    const info = prefixInfo(prefix);
    const start = Math.floor(address / info.total) * info.total;
    const end = start + info.total - 1;
    const category = categories.find(range => address >= range.start && address <= range.end);
    return {
      ...info,
      start,
      end,
      address: formatIPv4(address),
      cidr: `${formatIPv4(start)}/${prefix}`,
      network: formatIPv4(start),
      broadcast: prefix < 31 ? formatIPv4(end) : null,
      first: formatIPv4(prefix < 31 ? start + 1 : start),
      last: formatIPv4(prefix < 31 ? end - 1 : end),
      wildcard: formatIPv4(info.total - 1),
      binary: {
        address: binaryIPv4(address),
        network: binaryIPv4(start),
        mask: binaryIPv4(MAX_IP + 1 - info.total)
      },
      category: category ? category.label : 'グローバル'
    };
  }

  function checkMembership(subnet, input) {
    return input.split(/\r\n?|\n/).flatMap((line, index) => {
      const address = line.trim();
      if (!address) return [];
      const row = { line: index + 1, address };
      try {
        const value = parseIPv4(address);
        return [{ ...row, address: formatIPv4(value), inside: value >= subnet.start && value <= subnet.end }];
      } catch (error) {
        return [{ ...row, error: error.message }];
      }
    });
  }

  const api = { calculate, checkMembership, prefixInfo };
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  } else {
    globalThis.CidrCalc = api;
  }
})();
