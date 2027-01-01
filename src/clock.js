// Controllable clock abstraction for reproducible time-dependent derivation and testing.

function formatDateAtOffset(ms, offsetMinutes) {
  const shifted = new Date(ms + offsetMinutes * 60_000);
  const y = String(shifted.getUTCFullYear()).padStart(4, '0');
  const m = String(shifted.getUTCMonth() + 1).padStart(2, '0');
  const d = String(shifted.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function parseTimestamp(input) {
  if (typeof input === 'number' && Number.isFinite(input)) {
    return Math.trunc(input);
  }
  if (typeof input === 'string') {
    const parsed = Date.parse(input);
    if (Number.isFinite(parsed)) {
      return Math.trunc(parsed);
    }
  }
  throw new TypeError(`Invalid clock timestamp: ${String(input)}`);
}

export function createClock(nowFn = () => Date.now()) {
  if (typeof nowFn !== 'function') {
    throw new TypeError('clock nowFn must be a function');
  }
  return Object.freeze({
    now: () => Math.trunc(nowFn()),
    iso: () => new Date(Math.trunc(nowFn())).toISOString(),
    dateUTC: () => formatDateAtOffset(Math.trunc(nowFn()), 0),
    dateInOffset: (offsetMinutes) => {
      if (!Number.isFinite(offsetMinutes) || offsetMinutes < -840 || offsetMinutes > 840) {
        throw new RangeError(`Invalid UTC offset in minutes: ${String(offsetMinutes)}`);
      }
      return formatDateAtOffset(Math.trunc(nowFn()), Math.trunc(offsetMinutes));
    },
  });
}

export const systemClock = createClock(() => Date.now());

export function createFixedClock(initialIsoOrMs) {
  let currentMs = parseTimestamp(initialIsoOrMs);
  const base = createClock(() => currentMs);
  return Object.freeze({
    ...base,
    advance(deltaMs) {
      if (!Number.isFinite(deltaMs)) {
        throw new TypeError(`Invalid advance deltaMs: ${String(deltaMs)}`);
      }
      currentMs = Math.trunc(currentMs + deltaMs);
      return currentMs;
    },
    set(nextIsoOrMs) {
      currentMs = parseTimestamp(nextIsoOrMs);
      return currentMs;
    },
  });
}

// Clamps elapsed post-epoch time to >= 0 to handle NTP / wall-clock rollbacks safely.
export function clampPostEpochMs(nowMs, epochMs) {
  if (!Number.isFinite(nowMs) || !Number.isFinite(epochMs)) {
    throw new TypeError('clampPostEpochMs requires finite numbers');
  }
  return Math.max(0, Math.trunc(nowMs) - Math.trunc(epochMs));
}
