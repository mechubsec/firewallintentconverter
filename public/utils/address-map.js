/**
 * Structure-preserving address placeholders, and the restore step that inverts them.
 *
 * Every address block in a document moves to a synthetic block of the same size,
 * so containment, overlap, ranges and host bits survive parsing and conversion.
 * Blocks shorter than the "rigid" prefix (/16, IPv6 /48) only keep containment:
 * what is inside them is repositioned, so a supernet does not give hosts away.
 */

import { sanitizeJunosName } from '../../src/parsers/parser-utils.js';

const SUBNET_MASKS = new Set(Array.from({ length: 33 }, (_, prefix) =>
  formatV4((0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn)));

const V4_SOURCE = String.raw`(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)`;
const V6_SOURCE = String.raw`(?<![\w:])[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?![\w:]|\.\d)`;
const ADDRESS_RE = new RegExp(`${V6_SOURCE}|${V4_SOURCE}`, 'g');
// Restore is stricter than replace: never touch digits inside a longer dotted string.
const RESTORE_RE = new RegExp(
  `${V6_SOURCE}|(?<!\\d\\.)${V4_SOURCE}(?!\\.\\d)|(?<![A-Za-z0-9])(?:zone|obj|intf)-\\d+`, 'g');

const PREFIX_AFTER_RE = /\/(\d{1,3})(?![\d.])/y;
const MASK_AFTER_RE = /(?:\/|[ \t]+)(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/y;
// "netmask 255.255.255.0", "mask 24", "mask-length4": 24
const KEYWORD_MASK_RE = /["',]{0,2}\s{0,40}["']?[\w-]{0,20}mask[\w-]{0,20}["']?\s{0,4}[:=]?\s{0,4}["']?(\d{1,3}(?:\.\d{1,3}){3}|\d{1,2}(?![\d.]))/yi;
// Huawei writes the length bare: "ip address 10.1.1.1 24"
const BARE_LENGTH_AFTER_RE = /[ \t]+(\d{1,2})(?![\d.])/y;
const BARE_LENGTH_BEFORE_RE = /(?:ip address|route-static)\s+$/i;
const RANGE_GAP_RE = /^(?:\s*-\s*|\s+to\s+)$|^["']?[\s,]*(?:set\s+)?["']?end-?ip[\w-]*["']?\s*[:=]?\s*["']?$/i;
const RANGE_BEFORE_RE = /(?:range|start-?ip[\w-]*["']?\s*[:=]?)\s*["']?$/i;

const FAMILY = {
  4: { bits: 32, rigid: 16, shortest: 8, pad: 24 },
  6: { bits: 128, rigid: 48, shortest: 16, pad: 64 },
};

function formatV4(value) {
  return [24n, 16n, 8n, 0n].map(shift => (value >> shift) & 255n).join('.');
}

function formatV6(value) {
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt(112 - 16 * i)) & 0xffffn).toString(16));
  let best = { start: 0, length: 0 };
  for (let start = 0; start < 8; start += 1) {
    let length = 0;
    while (groups[start + length] === '0') length += 1;
    if (length > best.length) best = { start, length };
  }
  if (best.length < 2) return groups.join(':');
  return `${groups.slice(0, best.start).join(':')}::${groups.slice(best.start + best.length).join(':')}`;
}

/** @returns {{family: 4|6, value: bigint}|null} */
function parseAddress(text) {
  if (!text.includes(':')) {
    const octets = text.split('.').map(Number);
    if (octets.length !== 4 || !octets.every(octet => octet <= 255)) return null;
    return { family: 4, value: BigInt(((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0) };
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const [head, tail] = halves.map(half => (half ? half.split(':') : []));
  const missing = 8 - head.length - (tail?.length || 0);
  if (tail ? missing < 1 : missing !== 0) return null;
  const groups = tail ? [...head, ...Array(missing).fill('0'), ...tail] : head;
  if (!groups.every(group => /^[0-9a-f]{1,4}$/i.test(group))) return null;
  return { family: 6, value: BigInt(`0x${groups.map(group => group.padStart(4, '0')).join('')}`) };
}

const formatAddress = (family, value) => (family === 4 ? formatV4(value) : formatV6(value));
const sizeOf = (family, prefix) => 1n << BigInt(FAMILY[family].bits - prefix);
const networkOf = (family, value, prefix) => value - (value % sizeOf(family, prefix));

/** Addresses that are not sensitive and stay in the text. */
function staysInText(text, { family, value }) {
  if (family === 6) return value <= 1n || value >> 112n === 0xfe80n || value >> 96n === 0x20010db8n;
  const [first, second, third] = formatV4(value).split('.').map(Number);
  return SUBNET_MASKS.has(text) || first === 0 || first === 127 || first >= 224
    || (first === 169 && second === 254)
    || (first === 192 && second === 0 && third === 2)
    || (first === 198 && second === 51 && third === 100)
    || (first === 203 && second === 0 && third === 113);
}

const isPrivateV4 = (value) => {
  const [first, second] = formatV4(value).split('.').map(Number);
  return first === 10 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168);
};

/** Prefix length of a dotted netmask or wildcard mask, or null. */
function maskPrefix(text) {
  const parsed = parseAddress(text);
  if (!parsed || parsed.value === 0n) return null;
  for (let prefix = 1; prefix <= 32; prefix += 1) {
    const hostMask = sizeOf(4, prefix) - 1n;
    if (parsed.value === 0xffffffffn - hostMask || parsed.value === hostMask) return prefix;
  }
  return null;
}

function matchAt(regex, text, index) {
  regex.lastIndex = index;
  return regex.exec(text);
}

/** Prefix length written next to the address that ends at `end`. */
function prefixAt(text, start, end, family) {
  const slash = matchAt(PREFIX_AFTER_RE, text, end);
  if (slash) return Number(slash[1]) <= FAMILY[family].bits ? Number(slash[1]) : null;
  if (family === 6) return null;
  const dotted = matchAt(MASK_AFTER_RE, text, end);
  if (dotted && maskPrefix(dotted[1]) !== null) return maskPrefix(dotted[1]);
  let written = matchAt(KEYWORD_MASK_RE, text, end)?.[1];
  if (!written && BARE_LENGTH_BEFORE_RE.test(text.slice(Math.max(0, start - 24), start))) {
    written = matchAt(BARE_LENGTH_AFTER_RE, text, end)?.[1];
  }
  if (!written) return null;
  if (written.includes('.')) return maskPrefix(written);
  return Number(written) <= 32 ? Number(written) : null;
}

/** Every address occurrence with the block its context declares. */
function scanAddresses(text) {
  const found = [];
  for (const match of text.matchAll(ADDRESS_RE)) {
    const parsed = parseAddress(match[0]);
    if (!parsed) continue;
    const start = match.index;
    const end = start + match[0].length;
    const { family, value } = parsed;
    const { bits, shortest } = FAMILY[family];
    let prefix = prefixAt(text, start, end, family) ?? bits;
    // A very short summary (0.0.0.0/1, 2000::/3) names no one and has nowhere to move to.
    let stays = staysInText(match[0], parsed);
    if (prefix < shortest) {
      stays ||= value === networkOf(family, value, prefix);
      if (!stays) prefix = bits;
    }
    found.push({ text: match[0], start, end, family, value, prefix, stays });
  }
  return found;
}

/** The blocks to reserve: what each address declares, plus one block around each range. */
function declaredBlocks(text, found) {
  const blocks = new Map();
  const add = (family, value, prefix) => {
    const base = networkOf(family, value, prefix);
    const key = `${family}/${base}/${prefix}`;
    const block = blocks.get(key) || { family, base, prefix, whole: false };
    // A host written with a supernet mask ("10.0.1.1/8") pins that supernet: its offset must hold.
    const { rigid } = FAMILY[family];
    block.whole ||= prefix < rigid && value !== base && value !== base + sizeOf(family, prefix) - 1n;
    blocks.set(key, block);
  };
  found.forEach((item, index) => {
    if (item.stays) return;
    add(item.family, item.value, item.prefix);
    const next = found[index + 1];
    if (!next || next.stays || next.family !== item.family || next.value < item.value
        || next.start - item.end > 80) return;
    const gap = text.slice(item.end, next.start);
    const isRange = RANGE_GAP_RE.test(gap)
      || (/^\s+$/.test(gap) && RANGE_BEFORE_RE.test(text.slice(Math.max(0, item.start - 24), item.start)));
    if (!isRange) return;
    const { bits, shortest } = FAMILY[item.family];
    let prefix = bits;
    while (networkOf(item.family, item.value, prefix) !== networkOf(item.family, next.value, prefix)) prefix -= 1;
    // A wider range is kept only when it is exactly a block; its ends then move with it.
    const wholeBlock = item.value === networkOf(item.family, item.value, prefix)
      && next.value === item.value + sizeOf(item.family, prefix) - 1n;
    if (prefix >= FAMILY[item.family].rigid || (prefix >= shortest && wholeBlock)) {
      add(item.family, item.value, prefix);
    }
  });
  // The first and last address of a declared block (10.0.0.0 of 10.0.0.0/8) move with it.
  const edges = new Set();
  for (const { family, base, prefix } of blocks.values()) {
    const { bits } = FAMILY[family];
    if (prefix === bits) continue;
    edges.add(`${family}/${base}/${bits}`);
    edges.add(`${family}/${base + sizeOf(family, prefix) - 1n}/${bits}`);
  }
  return [...blocks].filter(([key]) => !edges.has(key)).map(([, block]) => block);
}

/** Merged, sorted [first, last] intervals that no synthetic block may touch. */
function forbiddenIntervals(family, blocks, found) {
  const { pad, rigid, bits } = FAMILY[family];
  const intervals = [];
  const add = (value, prefix) => {
    const widened = Math.min(prefix, pad);
    const base = networkOf(family, value, widened);
    intervals.push([base, base + sizeOf(family, widened) - 1n]);
  };
  for (const block of blocks) {
    if (block.family === family) add(block.base, block.prefix >= rigid ? block.prefix : bits);
  }
  for (const item of found) {
    if (item.family === family && item.stays) add(item.value, item.prefix >= rigid ? item.prefix : bits);
  }
  intervals.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const merged = [];
  for (const [first, last] of intervals) {
    const previous = merged[merged.length - 1];
    if (previous && first <= previous[1] + 1n) {
      if (last > previous[1]) previous[1] = last;
    } else merged.push([first, last]);
  }
  return merged;
}

/** First aligned slot at or after `from` that clears the forbidden intervals and ends by `limit`. */
function freeSlot(from, size, limit, forbidden, skipsEdges) {
  let candidate = ((from + size - 1n) / size) * size;
  while (candidate + size - 1n <= limit) {
    let low = 0;
    let high = forbidden.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (forbidden[middle][1] < candidate) low = middle + 1;
      else high = middle;
    }
    if (low < forbidden.length && forbidden[low][0] <= candidate + size - 1n) {
      candidate = ((forbidden[low][1] + size) / size) * size;
      continue;
    }
    // Never hand a lone host an address ending in .0 or .255.
    if (skipsEdges && (candidate % 256n === 0n || candidate % 256n === 255n)) {
      candidate += 1n;
      continue;
    }
    return candidate;
  }
  return null;
}

const pool = (text) => {
  const [address, prefix] = text.split('/');
  const { family, value } = parseAddress(address);
  return { family, base: value, last: value + sizeOf(family, Number(prefix)) - 1n };
};
// The /8s after the usual ranges only fill up with very large or supernet-heavy documents.
const SPILL_POOLS = Array.from({ length: 80 }, (_, i) => pool(`${20 + i}.0.0.0/8`));
const PRIVATE_POOLS = [pool('10.0.0.0/8'), ...SPILL_POOLS];
const PUBLIC_POOLS = [...['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '198.18.0.0/15'].map(pool), ...SPILL_POOLS];
const V6_POOLS = ['2001:db8::/32', '3fff::/20', 'fd00::/8'].map(pool);

/** Deepest block in `index` that contains the address. */
function containing(index, family, value, maxPrefix = FAMILY[family].bits) {
  for (let prefix = maxPrefix; prefix >= FAMILY[family].shortest; prefix -= 1) {
    const block = index.get(`${family}/${networkOf(family, value, prefix)}/${prefix}`);
    if (block) return block;
  }
  return null;
}

/**
 * Supernets that move as one piece, like a small block: one that its declared
 * blocks mostly fill (10.0.0.0/15 over two /16s) has no room to reposition them,
 * and one written with host bits set needs every offset kept.
 */
function crowdedBlocks(sorted) {
  const declared = new Map(sorted.map(block => [`${block.family}/${block.base}/${block.prefix}`, block]));
  const filled = new Map();
  for (const { family, base, prefix } of sorted) {
    const parent = containing(declared, family, base, prefix - 1);
    if (parent) filled.set(parent, (filled.get(parent) || 0n) + sizeOf(family, prefix));
  }
  return new Set(sorted
    .filter(block => block.whole || (filled.get(block) || 0n) * 4n > sizeOf(block.family, block.prefix))
    .map(parent => `${parent.family}/${parent.base}/${parent.prefix}`));
}

/** Assign a synthetic base to every block that is not inside one that moves whole. */
function allocate(blocks, found) {
  const index = new Map();
  const forbidden = { 4: forbiddenIntervals(4, blocks, found), 6: forbiddenIntervals(6, blocks, found) };
  const cursors = new Map();
  // Shortest prefix first, so a parent is placed before its children; otherwise document order.
  const sorted = [...blocks].sort((a, b) => a.prefix - b.prefix);
  const crowded = crowdedBlocks(sorted);
  for (const block of sorted) {
    const { family, base, prefix } = block;
    const { bits, rigid, pad } = FAMILY[family];
    const parent = containing(index, family, base, prefix - 1);
    // Moves with its parent.
    if (parent && (parent.prefix >= rigid || crowded.has(`${family}/${parent.base}/${parent.prefix}`))) continue;
    const size = sizeOf(family, prefix);
    const skipsEdges = family === 4 && prefix === bits;
    let synthetic = null;
    if (parent) {
      // Keep clear of the ends: network, first and last host of the parent map through the parent.
      const margin = sizeOf(family, pad);
      synthetic = freeSlot(cursors.get(parent) ?? parent.synthetic + margin, size,
        parent.synthetic + sizeOf(family, parent.prefix) - 1n - margin, [], skipsEdges);
      if (synthetic !== null) cursors.set(parent, synthetic + size);
    } else {
      const pools = family === 6 ? V6_POOLS : isPrivateV4(base) ? PRIVATE_POOLS : PUBLIC_POOLS;
      for (const candidate of pools) {
        synthetic = freeSlot(cursors.get(candidate) ?? candidate.base + (family === 6 ? 1n : 0n),
          size, candidate.last, forbidden[family], skipsEdges);
        if (synthetic === null) continue;
        cursors.set(candidate, synthetic + size);
        break;
      }
    }
    if (synthetic === null) {
      throw new Error(`Cannot sanitize safely: no free placeholder range for a /${prefix} block`);
    }
    index.set(`${family}/${base}/${prefix}`, { family, base, prefix, synthetic });
  }
  return index;
}

/** True when the text is nothing but an IPv4 or IPv6 address, with or without a prefix. */
export function isAddressLiteral(text) {
  return /^[\da-f.:]+(?:\/\d{1,3})?$/i.test(text) && parseAddress(text.split('/')[0]) !== null;
}

/**
 * Replace the sensitive IPv4 and IPv6 addresses in a config with placeholders.
 * @param {string} text - Config text.
 * @returns {{text: string, replacements: Array<object>, counts: {publicIPs: number, privateIPs: number, ipv6s: number}}}
 */
export function replaceAddresses(text) {
  const found = scanAddresses(text);
  const index = allocate(declaredBlocks(text, found), found);
  const replacements = [];
  const counts = { publicIPs: 0, privateIPs: 0, ipv6s: 0 };
  const placeholders = new Map();
  const pieces = [];
  let cursor = 0;
  for (const item of found) {
    if (item.stays) continue;
    // The same address maps by the block it declares: 10.0.0.0/8 is not 10.0.0.0/24.
    const key = `${item.text}/${item.prefix}`;
    let placeholder = placeholders.get(key);
    if (placeholder === undefined) {
      const block = containing(index, item.family, item.value, item.prefix)
        ?? containing(index, item.family, item.value);
      placeholder = formatAddress(item.family, block.synthetic + item.value - block.base);
      placeholders.set(key, placeholder);
      const type = item.family === 6 ? 'ipv6' : isPrivateV4(item.value) ? 'private_ip' : 'public_ip';
      counts[{ ipv6: 'ipv6s', private_ip: 'privateIPs', public_ip: 'publicIPs' }[type]] += 1;
      replacements.push({ type, placeholder, original: item.text, restore: true });
    }
    pieces.push(text.slice(cursor, item.start), placeholder);
    cursor = item.end;
  }
  pieces.push(text.slice(cursor));
  for (const { family, base, prefix, synthetic } of index.values()) {
    if (prefix === FAMILY[family].bits) continue;
    replacements.push({
      type: 'ip_block',
      placeholder: `${formatAddress(family, synthetic)}/${prefix}`,
      original: `${formatAddress(family, base)}/${prefix}`,
      restore: true,
    });
  }
  return { text: pieces.join(''), replacements, counts };
}

/**
 * Put original names and addresses back into generated output. One pass, so a
 * restored value is never replaced again. Also reads tables saved by earlier versions.
 * @param {string} text - Output that contains placeholders.
 * @param {Array<object>|null|undefined} table - Sanitization table.
 * @returns {string}
 */
export function restoreSanitized(text, table) {
  if (!table?.length) return text;
  const exact = new Map();
  const blocks = new Map();
  for (const { type, placeholder, original, restore } of table) {
    if (!restore) continue;
    if (type === 'ip_block') {
      const [address, prefix] = placeholder.split('/');
      const from = parseAddress(address);
      const to = parseAddress(original.split('/')[0]);
      if (!from || !to) continue;
      blocks.set(`${from.family}/${from.value}/${Number(prefix)}`,
        { synthetic: from.value, base: to.value });
    } else if (type === 'ipv6') {
      // Earlier versions stored the prefix length with the address.
      exact.set(placeholder.split('/')[0], original.split('/')[0]);
    } else {
      exact.set(placeholder, original);
    }
  }
  for (const [placeholder, original] of exact) {
    const from = parseAddress(placeholder);
    const to = from && parseAddress(original);
    if (!to) continue;
    const key = `${from.family}/${from.value}/${FAMILY[from.family].bits}`;
    if (!blocks.has(key)) blocks.set(key, { synthetic: from.value, base: to.value });
  }
  const restoreAddress = (token) => {
    if (exact.has(token)) return exact.get(token);
    const parsed = parseAddress(token);
    if (!parsed) return token;
    const block = containing(blocks, parsed.family, parsed.value);
    return block ? formatAddress(parsed.family, block.base + parsed.value - block.synthetic) : token;
  };
  // Names were recorded after the addresses in them were replaced ("h-10.0.0.1").
  for (const { type, placeholder, original, restore } of table) {
    if (!restore || (type !== 'zone' && type !== 'object')) continue;
    // Addresses only: a user's own name such as "obj-1" is not a placeholder.
    const name = original.replace(ADDRESS_RE, restoreAddress);
    // The converter cleans source names this way (no spaces, no leading digit).
    exact.set(placeholder, sanitizeJunosName(name));
  }
  return text.replace(RESTORE_RE, restoreAddress);
}
