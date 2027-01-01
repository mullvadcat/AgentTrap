// Control-plane & CLI bilingual runtime (zero third-party dependencies).

import en from './locales/en.js';
import zhCN from './locales/zh-CN.js';

const DICTS = Object.freeze({
  en,
  'zh-CN': zhCN,
});

export function normalizeLang(input) {
  if (!input) return null;
  const s = String(input).trim().toLowerCase();
  if (s === 'zh' || s === 'zh-cn' || s === 'zh-hans' || s.startsWith('zh-')) return 'zh-CN';
  if (s === 'en' || s.startsWith('en-')) return 'en';
  return null;
}

function parseAcceptLanguage(header) {
  if (!header) return null;
  const parts = String(header)
    .split(',')
    .map((item) => {
      const [tag, qPart] = item.trim().split(';');
      let q = 1;
      if (qPart) {
        const m = qPart.trim().match(/^q=([0-9.]+)$/);
        if (m) q = Number.parseFloat(m[1]);
      }
      return { lang: normalizeLang(tag), q: Number.isFinite(q) ? q : 0 };
    })
    .filter((item) => item.lang && item.q > 0)
    .sort((a, b) => b.q - a.q);
  return parts.length > 0 ? parts[0].lang : null;
}

export function resolveLang({ queryLang, cookieLang, envLang, acceptLanguage } = {}) {
  const fromQuery = normalizeLang(queryLang);
  if (fromQuery) return fromQuery;

  const fromCookie = normalizeLang(cookieLang);
  if (fromCookie) return fromCookie;

  if (envLang && envLang !== 'auto') {
    const fromEnv = normalizeLang(envLang);
    if (fromEnv) return fromEnv;
  }

  const fromHeader = parseAcceptLanguage(acceptLanguage);
  if (fromHeader) return fromHeader;

  return 'en';
}

function lookup(dict, key) {
  const segments = String(key).split('.');
  let node = dict;
  for (const seg of segments) {
    if (!node || typeof node !== 'object' || !Object.hasOwn(node, seg)) {
      return undefined;
    }
    node = node[seg];
  }
  return typeof node === 'string' ? node : undefined;
}

export function t(lang, key, vars = null) {
  const resolved = normalizeLang(lang) || 'en';
  const template = lookup(DICTS[resolved], key) ?? lookup(DICTS.en, key) ?? String(key);
  if (!vars || typeof vars !== 'object') return template;
  return template.replace(/\{\{([a-zA-Z0-9_]+)\}\}/g, (_match, name) =>
    Object.hasOwn(vars, name) ? String(vars[name]) : '',
  );
}

export function formatDate(lang, tsMs, timeZone = 'UTC') {
  const locale = normalizeLang(lang) === 'zh-CN' ? 'zh-CN' : 'en-US';
  return new Intl.DateTimeFormat(locale, {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZone,
  }).format(new Date(tsMs));
}

export function formatNumber(lang, value) {
  const locale = normalizeLang(lang) === 'zh-CN' ? 'zh-CN' : 'en-US';
  return new Intl.NumberFormat(locale).format(value);
}
