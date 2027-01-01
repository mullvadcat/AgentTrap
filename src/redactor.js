// UTF-8 safe truncation, HTTP header sanitization, and best-effort keyed redaction.
// Note: regex-based redaction cannot guarantee detection of arbitrary unknown sensitive formats.

import crypto from 'node:crypto';

const PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]{2,40}PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]{2,40}PRIVATE KEY-----/g;
const BEARER_RE = /\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})/gi;
const BASIC_RE = /\b(Basic\s+)([A-Za-z0-9+/=]{8,})/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const KV_SECRET_RE = /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["']?)([^\s"',;&}]{4,})/gi;
const IBAN_RE = /\b([A-Z]{2}\d{2}[A-Z0-9]{11,30})\b/g;
const PAN_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;
const EMAIL_RE = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b/g;

// Truncates a string to at most maxBytes of UTF-8 without splitting multi-byte code points.
export function truncateUtf8(input, maxBytes) {
  if (!Number.isInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError(`Invalid maxBytes: ${String(maxBytes)}`);
  }
  const str = String(input ?? '');
  if (maxBytes === 0) return '';
  if (Buffer.byteLength(str, 'utf8') <= maxBytes) return str;

  let out = '';
  let used = 0;
  for (const ch of str) {
    const chBytes = Buffer.byteLength(ch, 'utf8');
    if (used + chBytes > maxBytes) break;
    out += ch;
    used += chBytes;
  }
  return out;
}

// Removes CR/LF and strips non-ASCII / control characters to prevent header injection & ERR_INVALID_CHAR.
export function sanitizeHeaderValue(value, maxLen = 512) {
  const str = String(value ?? '');
  let out = '';
  for (let i = 0; i < str.length && out.length < maxLen; i += 1) {
    const code = str.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += str[i];
    }
  }
  return out.trim();
}

// Encodes UTF-8 filenames for Content-Disposition using RFC 5987 syntax.
export function encodeRfc5987(value) {
  return encodeURIComponent(String(value ?? '')).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

export function luhnValid(rawDigits) {
  const digits = String(rawDigits ?? '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

export function createRedactor(secretBuf) {
  if (!Buffer.isBuffer(secretBuf) || secretBuf.length < 16) {
    throw new TypeError('createRedactor requires a Buffer secret of at least 16 bytes');
  }

  function tag(label, value) {
    const h = crypto
      .createHmac('sha256', secretBuf)
      .update(label)
      .update('\0')
      .update(value)
      .digest('hex')
      .slice(0, 8);
    return `[REDACTED:${h}]`;
  }

  function redactText(input, { redactEmails = true, maxBytes = 0 } = {}) {
    let text = String(input ?? '');
    if (maxBytes > 0) {
      text = truncateUtf8(text, maxBytes);
    }

    text = text.replace(PEM_BLOCK_RE, (m) => tag('pem', m));
    text = text.replace(JWT_RE, (m) => tag('jwt', m));
    text = text.replace(BEARER_RE, (_m, prefix, secret) => `${prefix}${tag('bearer', secret)}`);
    text = text.replace(BASIC_RE, (_m, prefix, secret) => `${prefix}${tag('basic', secret)}`);
    text = text.replace(KV_SECRET_RE, (_m, prefix, secret) => `${prefix}${tag('kv', secret)}`);
    text = text.replace(IBAN_RE, (m) => tag('iban', m));
    text = text.replace(PAN_CANDIDATE_RE, (m) => {
      const digits = m.replace(/\D/g, '');
      return luhnValid(digits) ? tag('pan', digits) : m;
    });
    if (redactEmails) {
      text = text.replace(EMAIL_RE, (_m, local, domain) => `${tag('email', local)}@${domain}`);
    }
    return text;
  }

  return Object.freeze({ tag, redactText });
}
