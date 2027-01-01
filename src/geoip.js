// Zero-dependency offline GeoIP & ASN resolver for dashboard display.
// Supports:
//   1. MaxMind MMDB v2 binary databases (DB-IP Lite / GeoLite2 Country, City, ASN)
//   2. Lightweight tab/comma-separated CIDR files (e.g., data/geoip/geoip.tsv)
//   3. Built-in RFC/special-use network detection (loopback, RFC1918, CGNAT, etc.)
// Strictly offline (zero network calls), read-only, bounded LRU cache.

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const MMDB_METADATA_MARKER = Buffer.from([0xab, 0xcd, 0xef, ...Buffer.from('MaxMind.com', 'ascii')]);
const MAX_CACHE = 4_096;

const COUNTRY_NAMES_ZH = Object.freeze({
  US: '美国', CN: '中国', HK: '中国香港', TW: '中国台湾', SG: '新加坡', JP: '日本', KR: '韩国',
  DE: '德国', GB: '英国', FR: '法国', NL: '荷兰', RU: '俄罗斯', CA: '加拿大', AU: '澳大利亚',
  IN: '印度', BR: '巴西', IE: '爱尔兰', SE: '瑞典', FI: '芬兰', CH: '瑞士', PL: '波兰',
  VN: '越南', TH: '泰国', ID: '印度尼西亚', MY: '马来西亚', UA: '乌克兰', IT: '意大利',
  ES: '西班牙', TR: '土耳其', MX: '墨西哥', ZA: '南非', AE: '阿联酋', IL: '以色列',
});

export function countryCodeToFlag(cc) {
  const code = String(cc || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(code)) return '🌐';
  return String.fromCodePoint(0x1f1e6 + code.charCodeAt(0) - 65, 0x1f1e6 + code.charCodeAt(1) - 65);
}

function normalizeIp(rawIp) {
  let clean = String(rawIp || '').trim();
  if (!clean) return '';
  if (clean.includes('/')) clean = clean.split('/')[0];
  clean = clean.replace(/^\[|\]$/g, '');
  if (clean.toLowerCase().startsWith('::ffff:')) {
    const rest = clean.slice(7);
    if (net.isIP(rest) === 4) return rest;
  }
  return clean;
}

function ipv4ToInt(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function ipToBytes16(ip) {
  const ver = net.isIP(ip);
  if (ver === 4) {
    const buf = Buffer.alloc(16);
    const n = ipv4ToInt(ip);
    if (n === null) return null;
    buf.writeUInt32BE(n, 12);
    return { bytes: buf, isV4: true };
  }
  if (ver === 6) {
    const buf = Buffer.alloc(16);
    const halves = ip.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    const groups = [...left, ...Array(missing).fill('0'), ...right];
    if (groups.length !== 8) return null;
    for (let i = 0; i < 8; i += 1) {
      const v = Number.parseInt(groups[i] || '0', 16);
      if (!Number.isFinite(v) || v < 0 || v > 0xffff) return null;
      buf.writeUInt16BE(v, i * 2);
    }
    return { bytes: buf, isV4: false };
  }
  return null;
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

function detectSpecialIp(ip, lang = 'en') {
  const isZh = lang === 'zh-CN';
  const ver = net.isIP(ip);
  if (ver === 4) {
    const n = ipv4ToInt(ip);
    if (n === null) return null;
    if (inCidr4(n, '127.0.0.0', 8)) {
      return { cc: 'LO', country: isZh ? '本机回环' : 'Loopback', city: '', asn: null, org: '', flag: '🏠', special: true };
    }
    if (inCidr4(n, '10.0.0.0', 8) || inCidr4(n, '172.16.0.0', 12) || inCidr4(n, '192.168.0.0', 16)) {
      return { cc: 'LAN', country: isZh ? '私网内网' : 'Private LAN', city: '', asn: null, org: '', flag: '🔒', special: true };
    }
    if (inCidr4(n, '100.64.0.0', 10)) {
      return { cc: 'CGN', country: isZh ? '运营商内网' : 'CGNAT', city: '', asn: null, org: '', flag: '🔒', special: true };
    }
    if (inCidr4(n, '169.254.0.0', 16)) {
      return { cc: 'LL', country: isZh ? '链路本地' : 'Link-Local', city: '', asn: null, org: '', flag: '🔗', special: true };
    }
    if (inCidr4(n, '192.0.2.0', 24) || inCidr4(n, '198.51.100.0', 24) || inCidr4(n, '203.0.113.0', 24)) {
      return { cc: 'DOC', country: isZh ? '测试保留段' : 'TEST-NET', city: '', asn: null, org: '', flag: '🧪', special: true };
    }
    return null;
  }
  if (ver === 6) {
    const lower = ip.toLowerCase();
    if (lower === '::1') {
      return { cc: 'LO', country: isZh ? '本机回环' : 'Loopback', city: '', asn: null, org: '', flag: '🏠', special: true };
    }
    if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:')) {
      return { cc: 'LAN', country: isZh ? '私网内网' : 'Private IPv6', city: '', asn: null, org: '', flag: '🔒', special: true };
    }
  }
  return null;
}

// Pure-JS MaxMind MMDB v2 reader (zero dependencies)
export function openMmdbBuffer(buf) {
  const markerIdx = buf.lastIndexOf(MMDB_METADATA_MARKER);
  if (markerIdx === -1) {
    throw new Error('Invalid MMDB file: metadata marker not found');
  }
  const metaStart = markerIdx + MMDB_METADATA_MARKER.length;

  function readUint(offset, size) {
    if (size === 0) return 0;
    let val = 0;
    for (let i = 0; i < size; i += 1) {
      val = val * 256 + buf[offset + i];
    }
    return val;
  }

  function decodeAt(offset, dataBase, depth = 0) {
    if (depth > 16 || offset < 0 || offset >= buf.length) {
      return { value: null, next: offset + 1 };
    }
    const ctrl = buf[offset];
    let pos = offset + 1;
    let type = ctrl >> 5;
    if (type === 0) {
      type = buf[pos] + 7;
      pos += 1;
    }

    // Type 1: Pointer
    if (type === 1) {
      const ptrSize = (ctrl >> 3) & 0x03;
      const baseVal = ctrl & 0x07;
      let ptr = 0;
      if (ptrSize === 0) {
        ptr = (baseVal << 8) | buf[pos];
        pos += 1;
      } else if (ptrSize === 1) {
        ptr = ((baseVal << 16) | (buf[pos] << 8) | buf[pos + 1]) + 2048;
        pos += 2;
      } else if (ptrSize === 2) {
        ptr = ((baseVal << 24) | (buf[pos] << 16) | (buf[pos + 8 - 7] << 8) | buf[pos + 2]) + 526336;
        pos += 3;
      } else {
        ptr = buf.readUInt32BE(pos);
        pos += 4;
      }
      const target = decodeAt(dataBase + ptr, dataBase, depth + 1);
      return { value: target.value, next: pos };
    }

    let size = ctrl & 0x1f;
    if (size === 29) {
      size = 29 + buf[pos];
      pos += 1;
    } else if (size === 30) {
      size = 285 + buf.readUInt16BE(pos);
      pos += 2;
    } else if (size === 31) {
      size = 65821 + ((buf[pos] << 16) | (buf[pos + 1] << 8) | buf[pos + 2]);
      pos += 3;
    }

    switch (type) {
      case 2: // UTF-8 string
        return { value: buf.toString('utf8', pos, pos + size), next: pos + size };
      case 3: // Double
        return { value: buf.readDoubleBE(pos), next: pos + 8 };
      case 4: // Bytes
        return { value: buf.subarray(pos, pos + size), next: pos + size };
      case 5: // uint16
      case 6: // uint32
      case 9: // uint64
      case 10: // uint128
        return { value: readUint(pos, size), next: pos + size };
      case 7: { // Map
        const obj = {};
        let cur = pos;
        for (let i = 0; i < size; i += 1) {
          const k = decodeAt(cur, dataBase, depth + 1);
          const v = decodeAt(k.next, dataBase, depth + 1);
          if (typeof k.value === 'string') obj[k.value] = v.value;
          cur = v.next;
        }
        return { value: obj, next: cur };
      }
      case 8: { // int32
        const v = size === 0 ? 0 : buf.readIntBE(pos, size);
        return { value: v, next: pos + size };
      }
      case 11: { // Array
        const arr = [];
        let cur = pos;
        for (let i = 0; i < size; i += 1) {
          const item = decodeAt(cur, dataBase, depth + 1);
          arr.push(item.value);
          cur = item.next;
        }
        return { value: arr, next: cur };
      }
      case 14: // Boolean
        return { value: size !== 0, next: pos };
      case 15: // Float
        return { value: buf.readFloatBE(pos), next: pos + 4 };
      default:
        return { value: null, next: pos + size };
    }
  }

  const metadata = decodeAt(metaStart, metaStart).value;
  if (!metadata || !Number.isInteger(metadata.node_count) || !Number.isInteger(metadata.record_size)) {
    throw new Error('Invalid MMDB metadata');
  }

  const nodeCount = metadata.node_count;
  const recordSize = metadata.record_size;
  const ipVersion = metadata.ip_version || 6;
  const nodeByteSize = (recordSize * 2) / 8;
  const searchTreeSize = nodeCount * nodeByteSize;
  const dataSectionStart = searchTreeSize + 16;

  function readNode(nodeNumber, bit) {
    const base = nodeNumber * nodeByteSize;
    if (recordSize === 24) {
      const off = base + (bit ? 3 : 0);
      return (buf[off] << 16) | (buf[off + 1] << 8) | buf[off + 2];
    }
    if (recordSize === 28) {
      const mid = buf[base + 3];
      if (!bit) {
        return (((mid & 0xf0) << 20) | (buf[base] << 16) | (buf[base + 1] << 8) | buf[base + 2]) >>> 0;
      }
      return (((mid & 0x0f) << 24) | (buf[base + 4] << 16) | (buf[base + 5] << 8) | buf[base + 6]) >>> 0;
    }
    if (recordSize === 32) {
      return buf.readUInt32BE(base + (bit ? 4 : 0));
    }
    throw new Error(`Unsupported MMDB record_size: ${recordSize}`);
  }

  // Precompute IPv4 start node for IPv6 databases (96 zero bits)
  let ipv4StartNode = 0;
  if (ipVersion === 6) {
    let node = 0;
    for (let i = 0; i < 96 && node < nodeCount; i += 1) {
      node = readNode(node, 0);
    }
    ipv4StartNode = node;
  }

  function lookup(ip) {
    const parsed = ipToBytes16(ip);
    if (!parsed) return null;
    if (!parsed.isV4 && ipVersion === 4) return null;

    let node = parsed.isV4 ? ipv4StartNode : 0;
    const startBit = parsed.isV4 ? 96 : 0;
    for (let bitIdx = startBit; bitIdx < 128; bitIdx += 1) {
      if (node >= nodeCount) break;
      const byte = parsed.bytes[bitIdx >> 3];
      const bit = (byte >> (7 - (bitIdx & 7))) & 1;
      node = readNode(node, bit);
    }

    if (node === nodeCount) return null;
    if (node > nodeCount) {
      const offset = node - nodeCount - 16;
      if (offset < 0) return null;
      return decodeAt(dataSectionStart + offset, dataSectionStart).value;
    }
    return null;
  }

  return Object.freeze({ metadata, lookup });
}

// Lightweight sorted IPv4 CIDR table parser (TSV or CSV: cidr,cc,city,org,asn)
export function parseCidrTable(text) {
  const ranges = [];
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const sep = line.includes('\t') ? '\t' : ',';
    const parts = line.split(sep).map((s) => s.trim());
    if (parts.length < 2) continue;
    const [cidr, cc, city = '', org = '', asnRaw = ''] = parts;
    const [baseIp, prefixStr] = cidr.split('/');
    const base = ipv4ToInt(baseIp);
    const prefix = Number.parseInt(prefixStr, 10);
    if (base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) continue;
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const start = (base & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;
    const asn = /^\d+$/.test(asnRaw) ? Number.parseInt(asnRaw, 10) : null;
    ranges.push({ start, end, cc: cc.toUpperCase().slice(0, 4), city: city.slice(0, 64), org: org.slice(0, 96), asn });
  }
  ranges.sort((a, b) => a.start - b.start || (a.end - a.start) - (b.end - b.start));

  function lookup(ip) {
    const n = ipv4ToInt(ip);
    if (n === null || ranges.length === 0) return null;
    let lo = 0;
    let hi = ranges.length - 1;
    let best = null;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      const r = ranges[mid];
      if (n < r.start) {
        hi = mid - 1;
      } else if (n > r.end) {
        lo = mid + 1;
      } else {
        best = r;
        break;
      }
    }
    return best;
  }

  return Object.freeze({ count: ranges.length, lookup });
}

function findFirstExisting(candidates) {
  for (const p of candidates) {
    if (!p) continue;
    try {
      if (fs.statSync(p).isFile()) return p;
    } catch {
      // skip missing
    }
  }
  return null;
}

export function createGeoIpResolver({ dataDir = null, dbPath = '', asnDbPath = '' } = {}) {
  const geoDir = dataDir ? path.join(dataDir, 'geoip') : null;
  let cityDb = null;
  let asnDb = null;
  let cidrTable = null;
  let source = 'builtin';

  const resolvedCity = findFirstExisting([
    dbPath,
    geoDir && path.join(geoDir, 'GeoLite2-City.mmdb'),
    geoDir && path.join(geoDir, 'dbip-city-lite.mmdb'),
    geoDir && path.join(geoDir, 'GeoLite2-Country.mmdb'),
    geoDir && path.join(geoDir, 'dbip-country-lite.mmdb'),
  ]);

  const resolvedAsn = findFirstExisting([
    asnDbPath,
    geoDir && path.join(geoDir, 'GeoLite2-ASN.mmdb'),
    geoDir && path.join(geoDir, 'dbip-asn-lite.mmdb'),
  ]);

  const resolvedCidr = findFirstExisting([
    geoDir && path.join(geoDir, 'geoip.tsv'),
    geoDir && path.join(geoDir, 'geoip.csv'),
  ]);

  if (resolvedCity) {
    try {
      cityDb = openMmdbBuffer(fs.readFileSync(resolvedCity));
      source = 'mmdb';
    } catch (err) {
      process.stderr.write(`[geoip] failed to load MMDB (${resolvedCity}): ${err.message}\n`);
    }
  }
  if (resolvedAsn) {
    try {
      asnDb = openMmdbBuffer(fs.readFileSync(resolvedAsn));
      if (source === 'builtin') source = 'mmdb';
    } catch (err) {
      process.stderr.write(`[geoip] failed to load ASN MMDB (${resolvedAsn}): ${err.message}\n`);
    }
  }
  if (!cityDb && resolvedCidr) {
    try {
      cidrTable = parseCidrTable(fs.readFileSync(resolvedCidr, 'utf8'));
      if (cidrTable.count > 0) source = 'cidr';
    } catch (err) {
      process.stderr.write(`[geoip] failed to load CIDR table (${resolvedCidr}): ${err.message}\n`);
    }
  }

  const cache = new Map();

  function formatLabel(info, lang) {
    const isZh = lang === 'zh-CN';
    const countryName = info.country || (isZh ? COUNTRY_NAMES_ZH[info.cc] : info.cc) || '';
    const parts = [];
    if (countryName) parts.push(countryName);
    if (info.city && info.city !== countryName) parts.push(info.city);
    if (info.org) parts.push(info.org);
    else if (info.asn) parts.push(`AS${info.asn}`);
    return parts.join(' · ') || (isZh ? '未知归属' : 'Unknown');
  }

  function lookup(rawIp, lang = 'en') {
    const ip = normalizeIp(rawIp);
    if (!ip) return null;
    const key = `${lang}:${ip}`;
    const hit = cache.get(key);
    if (hit !== undefined) {
      cache.delete(key);
      cache.set(key, hit);
      return hit;
    }

    const isZh = lang === 'zh-CN';
    let res = detectSpecialIp(ip, lang);

    if (!res) {
      let cc = '';
      let country = '';
      let city = '';
      let asn = null;
      let org = '';

      if (cityDb) {
        const rec = cityDb.lookup(ip);
        if (rec && typeof rec === 'object') {
          cc = String(rec.country?.iso_code || rec.registered_country?.iso_code || '').toUpperCase();
          const cNames = rec.country?.names || rec.registered_country?.names || {};
          country = String((isZh ? cNames['zh-CN'] || COUNTRY_NAMES_ZH[cc] : null) || cNames.en || cc);
          const cityNames = rec.city?.names || {};
          city = String((isZh ? cityNames['zh-CN'] : null) || cityNames.en || '');
        }
      } else if (cidrTable) {
        const rec = cidrTable.lookup(ip);
        if (rec) {
          cc = rec.cc;
          country = (isZh && COUNTRY_NAMES_ZH[cc]) || cc;
          city = rec.city || '';
          org = rec.org || '';
          asn = rec.asn || null;
        }
      }

      if (asnDb) {
        const arec = asnDb.lookup(ip);
        if (arec && typeof arec === 'object') {
          if (Number.isInteger(arec.autonomous_system_number)) asn = arec.autonomous_system_number;
          if (typeof arec.autonomous_system_organization === 'string') org = arec.autonomous_system_organization;
        }
      }

      if (cc || asn || org) {
        res = {
          cc: cc || '??',
          country: country || (isZh ? COUNTRY_NAMES_ZH[cc] : '') || cc || '',
          city,
          asn,
          org: org.slice(0, 48),
          flag: countryCodeToFlag(cc),
          special: false,
        };
      }
    }

    const out = res
      ? Object.freeze({
          ...res,
          label: formatLabel(res, lang),
          source: res.special ? 'special' : source,
        })
      : Object.freeze({
          cc: '',
          country: '',
          city: '',
          asn: null,
          org: '',
          flag: '🌐',
          special: false,
          label: isZh ? '未挂载 GeoIP 库' : 'No GeoIP DB',
          source,
        });

    if (cache.size >= MAX_CACHE) {
      const oldest = cache.keys().next().value;
      cache.delete(oldest);
    }
    cache.set(key, out);
    return out;
  }

  return Object.freeze({
    lookup,
    hasDatabase: Boolean(cityDb || asnDb || (cidrTable && cidrTable.count > 0)),
    source,
  });
}
