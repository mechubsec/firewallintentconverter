/**
 * Structure-preserving address placeholders, and the restore step that inverts them.
 *
 * Placeholders come only from never-routed space (240.0.0.0/4, fec0::/10), so one
 * that is left in the output is recognisable. Every address moves with at least its
 * /24 (IPv6 /64), and every declared block to a block of the same size, so
 * containment, overlap, ranges and host bits survive parsing and conversion.
 * Supernets (shorter than /16, IPv6 /48) keep containment only: what is inside them
 * is repositioned, so a supernet does not give hosts away.
 */

import { sanitizeJunosName } from '../../src/parsers/parser-utils.js';

const SUBNET_MASKS = new Set(Array.from({ length: 33 }, (_, prefix) =>
  formatV4((0xffffffffn << BigInt(32 - prefix)) & 0xffffffffn)));

const V4_SOURCE = String.raw`(?<!\d)\d{1,3}(?:\.\d{1,3}){3}(?!\d)`;
const V6_SOURCE = String.raw`(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4})(?![\w:]|\.\d)`;
const ADDRESS_RE = new RegExp(`${V6_SOURCE}|${V4_SOURCE}`, 'g');
// Hidden domains, e-mail addresses and AS numbers (see sanitizeConfig)
const VALUE_SOURCE = String.raw`(?<![A-Za-z0-9])example-\d+\.net(?![A-Za-z0-9-]|\.[A-Za-z0-9])`
  + String.raw`|(?<![A-Za-z0-9._%+-])user-\d+@example\.net(?![A-Za-z0-9-])|(?<!\d)42000\d{5}(?!\d)`
  + String.raw`|(?<![A-Za-z0-9_-])sanitized-fw(?![A-Za-z0-9_-])`
  // The GCP parser names a service account's group "sa-" and the part before the "@"
  + String.raw`|(?<![A-Za-z0-9_-])sa-user-\d+(?![A-Za-z0-9_@-])`;
const VALUE_RE = new RegExp(VALUE_SOURCE, 'g');
// What such a value may be when written back unescaped into set commands or XML
const SAFE_VALUE = { domain: /^[\p{L}\p{N}_.-]+$/u, email: /^[A-Za-z0-9._%+@-]+$/, bgp: /^\d+(?:\.\d+)?$/,
  device_hostname: /^[\p{L}\p{N}_.-]+$/u };
// The same digit boundaries as ADDRESS_RE, so whatever was replaced can be restored.
// The third form is an address spelled into a name with "-" or "_".
const RESTORE_RE = new RegExp(`${V6_SOURCE}|${V4_SOURCE}|(?<!\\d)\\d{3}([-_])\\d{1,3}\\1\\d{1,3}\\1\\d{1,3}(?!\\d)`
  + `|(?<![A-Za-z0-9])(?:zone|obj|intf)-\\d+|${VALUE_SOURCE}`, 'g');

const PREFIX_AFTER_RE = /\/(\d{1,3})(?![\d.])/y;
const MASK_AFTER_RE = /(?:\/|[ \t]+)(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/y;
// A mask named by a key or element, before or after its address: "mask-length4": 24, <subnet>24
const MASK_KEY_RE = /(?:mask|<subnet)[\w-]{0,20}[\s"':=>]{0,12}(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})(?![\d.])/gi;
// Huawei writes the length bare: "ip address 10.1.1.1 24"
const BARE_LENGTH_AFTER_RE = /[ \t]+(\d{1,2})(?![\d.])/y;
const WORD_BREAK_RE = /[\s"'<>:=,]+/;
// Whole words only: "backend" and "endpoint" are not the end of a range.
const START_WORDS = new Set(['range', 'iprange', 'start', 'startip', 'startaddress', 'startipaddress', 'begin']);
const END_WORDS = new Set(['end', 'endip', 'endaddress', 'endipaddress', 'last']);
const hasWord = (token, words) => token.split(/[^a-z]+/).some(word => words.has(word));

const slash8 = first => `${first}.0.0.0/8`;
const FAMILY = {
  // The /8s of 240.0.0.0/4 in which no block address reads as a netmask.
  4: { bits: 32, rigid: 16, shortest: 8, pad: 24, pools: [241, 242, 243, 244, 245, 246, 247, 249, 250, 251, 253].map(slash8) },
  6: { bits: 128, rigid: 48, shortest: 16, pad: 64, pools: ['fec0::/10'] },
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
  const dotted = text.slice(text.lastIndexOf(':') + 1);
  if (dotted.includes('.')) {
    const tail = parseAddress(dotted);
    if (!tail) return null;
    const hex = [tail.value >> 16n, tail.value & 0xffffn].map(group => group.toString(16)).join(':');
    return parseAddress(text.slice(0, -dotted.length) + hex);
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
  if (family === 6) {
    if (text.includes('.')) return false; // an embedded IPv4 address is as sensitive as a bare one
    return value <= 1n || value >> 112n === 0xfe80n || value >> 96n === 0x20010db8n || isPlaceholder(family, value, text);
  }
  const [first, second, third] = formatV4(value).split('.').map(Number);
  return SUBNET_MASKS.has(text) || first === 0 || first === 127 || first >= 224
    || (first === 169 && second === 254)
    || (first === 192 && second === 0 && third === 2)
    || (first === 198 && second === 51 && third === 100)
    || (first === 203 && second === 0 && third === 113);
}

/** True when an address in generated output can only be one of our placeholders. */
function isPlaceholder(family, value, text) {
  if (family === 6) return value >> 118n === 0x3fbn;
  const first = value >> 24n;
  return first >= 240n && first < 255n && !SUBNET_MASKS.has(text);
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

/** A mask or length as written, as a prefix length valid for the family, or null. */
function toPrefix(written, family) {
  if (written.includes('.')) return family === 4 ? maskPrefix(written) : null;
  return Number(written) <= FAMILY[family].bits ? Number(written) : null;
}

/** Prefix length written right after the address that spans start..end. */
function prefixAt(text, start, end, family) {
  const slash = matchAt(PREFIX_AFTER_RE, text, end);
  if (slash) return toPrefix(slash[1], family);
  if (family === 6) return null;
  const dotted = matchAt(MASK_AFTER_RE, text, end);
  if (dotted && maskPrefix(dotted[1]) !== null) return maskPrefix(dotted[1]);
  const before = text.slice(Math.max(0, start - 24), start).trimEnd().toLowerCase();
  if (!before.endsWith('ip address') && !before.endsWith('route-static')) return null;
  const bare = matchAt(BARE_LENGTH_AFTER_RE, text, end);
  return bare ? toPrefix(bare[1], family) : null;
}

/** Give each keyed mask to the address just before it and the one just after it. */
function applyKeyedMasks(text, addresses) {
  let next = 0;
  for (const match of text.matchAll(MASK_KEY_RE)) {
    const end = match.index + match[0].length;
    while (next < addresses.length && addresses[next].start < end) next += 1;
    let previous = next - 1;
    while (previous >= 0 && addresses[previous].end > match.index) previous -= 1;
    for (const item of [addresses[previous], addresses[next]]) {
      if (!item || item.direct !== null) continue;
      const gap = item.start > match.index ? text.slice(end, item.start) : text.slice(item.end, match.index);
      if (gap.length > 120 || gap.includes('{') || gap.includes('}')) continue;
      const prefix = toPrefix(match[1], item.family);
      if (prefix !== null && prefix < item.prefix) item.prefix = prefix;
    }
  }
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
    const direct = prefixAt(text, start, end, family);
    const prefix = direct ?? FAMILY[family].bits;
    const stays = staysInText(match[0], parsed);
    found.push({ text: match[0], start, end, family, value, direct, prefix, stays });
  }
  applyKeyedMasks(text, found.filter(item => !item.stays));
  for (const item of found) {
    const { bits, shortest } = FAMILY[item.family];
    if (item.prefix >= shortest) continue;
    // A very short summary (0.0.0.0/1, 2000::/3) names no one and has nowhere to move to.
    item.stays ||= item.value === networkOf(item.family, item.value, item.prefix);
    if (!item.stays) item.prefix = bits;
  }
  return found;
}

/** Whether two neighbouring addresses are written as the ends of a range. */
function isRange(text, first, second) {
  if (first.stays || second.stays || first.family !== second.family || second.start - first.end > 80) return false;
  const gap = text.slice(first.end, second.start).toLowerCase().split(WORD_BREAK_RE).filter(Boolean);
  const before = text.slice(Math.max(0, first.start - 24), first.start).toLowerCase().split(WORD_BREAK_RE).filter(Boolean);
  if (gap.length === 0) {
    const word = before[before.length - 1] || '';
    return hasWord(word, START_WORDS);
  }
  // "a-b", "a to b", "set end-ip b", "ipv4-address-last": "b", <from>a</from><to>b
  const last = gap[gap.length - 1];
  return gap.length <= 2 && (last === '-' || last === 'to' || hasWord(last, END_WORDS));
}

/** The blocks to reserve, and the ends of the ranges that no single block holds. */
function declaredBlocks(text, found) {
  const blocks = new Map();
  const split = [];
  const add = (family, value, prefix, whole = false) => {
    const base = networkOf(family, value, prefix);
    const key = `${family}/${base}/${prefix}`;
    const block = blocks.get(key) || { family, base, prefix, whole: false };
    block.whole ||= whole;
    blocks.set(key, block);
  };
  for (let index = 0; index + 1 < found.length; index += 1) {
    const first = found[index];
    const second = found[index + 1];
    if (!isRange(text, first, second)) continue;
    const { family } = first;
    const { bits, shortest, rigid, pad } = FAMILY[family];
    const low = first.value < second.value ? first.value : second.value;
    const high = first.value < second.value ? second.value : first.value;
    // No block holds a range that leaves its /8: hide the ends as hosts, with a guard between them.
    if (networkOf(family, low, shortest) !== networkOf(family, high, shortest)) {
      split.push(first, second);
      continue;
    }
    let prefix = bits;
    while (networkOf(family, low, prefix) !== networkOf(family, high, prefix)) prefix -= 1;
    // A range that all but fills a supernet is that supernet: its contents still move.
    const fills = prefix < rigid && low - networkOf(family, low, prefix) < sizeOf(family, pad)
      && networkOf(family, low, prefix) + sizeOf(family, prefix) - high <= sizeOf(family, pad);
    add(family, low, prefix, !fills);
    if (fills) {
      first.summaryEnd = prefix;
      second.summaryEnd = prefix;
    }
  }
  for (const { family, value, prefix, stays, summaryEnd } of found) {
    if (stays || summaryEnd !== undefined) continue;
    const { pad } = FAMILY[family];
    add(family, value, Math.min(prefix, pad));
    // A host written with a supernet mask (10.1.1.1/8) also needs its own block inside it.
    if (prefix < pad && value !== networkOf(family, value, prefix)) add(family, value, pad);
  }
  // An end on the edge of a declared network stays on that edge, not among the network's contents.
  for (const end of split) {
    const { family, value } = end;
    for (let prefix = FAMILY[family].shortest; prefix < FAMILY[family].pad && end.summaryEnd === undefined; prefix += 1) {
      const base = networkOf(family, value, prefix);
      const onEdge = value === base || value === base + sizeOf(family, prefix) - 1n;
      if (onEdge && blocks.has(`${family}/${base}/${prefix}`)) end.summaryEnd = prefix;
    }
  }
  return { blocks: [...blocks.values()], split };
}

/** [first, last] intervals of never-routed space that are already taken. */
function takenIntervals(found, otherTables) {
  const taken = { 4: [], 6: [] };
  const add = (family, value, prefix, after = 0n) => {
    const base = networkOf(family, value, prefix);
    taken[family].push([base, base + sizeOf(family, prefix) - 1n + after]);
  };
  for (const item of found) {
    if (item.stays && isPlaceholder(item.family, item.value, item.text)) add(item.family, item.value, FAMILY[item.family].pad);
  }
  for (const { type, placeholder } of otherTables.flat()) {
    if (type !== 'ip_block' && type !== 'ip_supernet') continue;
    const [address, prefix] = placeholder.split('/');
    const parsed = parseAddress(address);
    // One pad further, to keep the other table's guard blocks empty.
    if (parsed) add(parsed.family, parsed.value, Number(prefix), sizeOf(parsed.family, FAMILY[parsed.family].pad));
  }
  return { 4: merged(taken[4]), 6: merged(taken[6]) };
}

/** Sort intervals and join those that touch, so freeSlot can search them. */
function merged(intervals) {
  const result = [];
  for (const [first, last] of intervals.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    const previous = result[result.length - 1];
    if (!previous || first > previous[1] + 1n) result.push([first, last]);
    else if (last > previous[1]) previous[1] = last;
  }
  return result;
}

/** First aligned slot at or after `from` that clears the taken intervals and ends by `limit`. */
function freeSlot(from, size, limit, taken) {
  let candidate = ((from + size - 1n) / size) * size;
  let low = 0;
  let high = taken.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (taken[middle][1] < candidate) low = middle + 1;
    else high = middle;
  }
  for (let index = low; candidate + size - 1n <= limit; index += 1) {
    const clash = taken[index];
    if (!clash || clash[0] > candidate + size - 1n) return candidate;
    if (clash[1] >= candidate) candidate = ((clash[1] + size) / size) * size;
  }
  return null;
}

const pool = (text) => {
  const [address, prefix] = text.split('/');
  const { family, value } = parseAddress(address);
  return { family, base: value, last: value + sizeOf(family, Number(prefix)) - 1n };
};
const POOLS = { 4: FAMILY[4].pools.map(pool), 6: FAMILY[6].pools.map(pool) };

/** Add a block to an index, noting its length so that lookups only try lengths in use. */
function put(index, key, block) {
  index.set(key, block);
  index.lengths ??= [];
  if (!index.lengths.includes(block.prefix)) index.lengths = [...index.lengths, block.prefix].sort((a, b) => b - a);
}

/** Deepest block in `index` that contains the address. */
function containing(index, family, value, maxPrefix = FAMILY[family].bits) {
  for (const prefix of index.lengths || []) {
    if (prefix > maxPrefix) continue;
    const block = index.get(`${family}/${networkOf(family, value, prefix)}/${prefix}`);
    if (block) return block;
  }
  return null;
}

/**
 * Supernets that move as one piece, like a small block: a range, and one that its
 * declared blocks mostly fill (10.0.0.0/15 over two /16s), which has no room to
 * reposition them.
 */
function crowdedBlocks(sorted) {
  const declared = new Map();
  for (const block of sorted) put(declared, `${block.family}/${block.base}/${block.prefix}`, block);
  const filled = new Map();
  for (const { family, base, prefix } of sorted) {
    const parent = containing(declared, family, base, prefix - 1);
    if (parent) filled.set(parent, (filled.get(parent) || 0n) + sizeOf(family, prefix));
  }
  return new Set(sorted
    .filter(block => block.whole || (filled.get(block) || 0n) * 4n > sizeOf(block.family, block.prefix)));
}

const refuse = ({ family, base, prefix }) => new Error(
  `Cannot sanitize safely: no free placeholder range for ${formatAddress(family, base)}/${prefix}`);

/**
 * Assign a synthetic base to every block that is not inside one that moves whole.
 * A short summary left without a slot gets none, and stays as written.
 */
function allocate({ blocks, split }, taken) {
  const index = new Map();
  const cursors = new Map();
  // Shortest prefix first, so a parent is placed before its children; otherwise document order.
  // Address order when a range crosses a /8, so that what lies inside the range stays inside it.
  const ordered = new Set(split.map(({ family }) => family));
  const sorted = [...blocks].sort((a, b) => a.family - b.family
    || (ordered.has(a.family) ? Number(a.base > b.base) - Number(a.base < b.base) : 0)
    || a.prefix - b.prefix);
  const crowded = crowdedBlocks(sorted);
  const declared = new Map();
  for (const block of sorted) put(declared, `${block.family}/${block.base}/${block.prefix}`, block);
  const parentOf = (lookup, { family, base, prefix }) => containing(lookup, family, base, prefix - 1);
  const filled = new Set(sorted.map(block => parentOf(declared, block)));
  // A short summary with nothing inside names no one: it may give up its slot.
  const spare = block => !ordered.has(block.family) && block.prefix === FAMILY[block.family].shortest && !filled.has(block);
  const place = (block, synthetic) => {
    const { family, base, prefix } = block;
    const supernet = prefix < FAMILY[family].rigid && !crowded.has(block);
    put(index, `${family}/${base}/${prefix}`, { family, base, prefix, synthetic, supernet });
  };

  // Around the ends of a split range lies unmapped space: nothing derived across it can be restored.
  const holdsEnd = new Set(split.map(({ family, value }) => {
    let block = containing(declared, family, value);
    for (let outer = block; outer; outer = parentOf(declared, outer)) block = outer;
    return block;
  }));
  const last = { 4: { end: 0n }, 6: { end: 0n } };

  for (const block of [...sorted.filter(block => !spare(block)), ...sorted.filter(spare)]) {
    const { family, base, prefix } = block;
    const { pad } = FAMILY[family];
    const parent = parentOf(index, block);
    if (parent && !parent.supernet) continue; // moves with its parent
    const size = sizeOf(family, prefix);
    let synthetic = null;
    if (parent) {
      // Keep clear of the ends: network, first and last host of the parent map through the parent.
      const margin = sizeOf(family, pad);
      synthetic = freeSlot(cursors.get(parent) ?? parent.synthetic + margin, size,
        parent.synthetic + sizeOf(family, parent.prefix) - 1n - margin, []);
      if (synthetic !== null) cursors.set(parent, synthetic + size);
    } else {
      const { block: previous, end } = last[family];
      const guard = holdsEnd.has(block) || holdsEnd.has(previous) ? sizeOf(family, pad) : 0n;
      for (const candidate of POOLS[family]) {
        const from = cursors.get(candidate) ?? candidate.base;
        synthetic = freeSlot(from > end + guard ? from : end + guard, size, candidate.last, taken[family]);
        if (synthetic === null) continue;
        cursors.set(candidate, synthetic + size);
        if (ordered.has(family)) last[family] = { block, end: synthetic + size };
        break;
      }
    }
    if (synthetic !== null) place(block, synthetic);
    else if (!spare(block)) throw refuse(block);
  }
  return index;
}

const NAME_PLACEHOLDER_RE = /\b(?:zone|obj|intf)-\d+\b/g;
const ADDRESS_TYPES = new Set(['public_ip', 'private_ip', 'ipv6']);

/** True for a table saved by an earlier version: addresses listed, but not the blocks they moved in. */
export function isLegacyTable(table) {
  return !!table?.some(entry => entry.restore && ADDRESS_TYPES.has(entry.type))
    && !table.some(entry => entry.type === 'ip_block' || entry.type === 'ip_supernet');
}

/**
 * Why `text` must not be hidden: it holds placeholders of the table that hiding it would
 * replace, as edited hidden text does. Their originals would be lost, and placeholders of
 * an earlier version, which look like real addresses, would be recorded as originals.
 * @param {string} text - Text about to be hidden.
 * @param {{hiddenText?: string|null, sanitizationTable?: Array<object>|null}} state
 * @returns {string|null}
 */
export function hiddenTextRefusal(text, { hiddenText, sanitizationTable: table }) {
  if (text === hiddenText || !table) return null;
  const present = new Set(text.match(ADDRESS_RE));
  const entries = table.filter(entry => entry.restore && ADDRESS_TYPES.has(entry.type));
  const count = key => entries.filter(entry => present.has(entry[key].split('/')[0])).length;
  const placeholders = count('placeholder');
  const legacy = isLegacyTable(table);
  // Old placeholders can also be real addresses, and a name such as "zone-1" can be the user's
  // own: a few of the first prove nothing, nor does the second next to the name it stands for.
  const addressesLost = legacy
    ? placeholders * 2 >= entries.length && placeholders > count('original')
    : placeholders > 0;
  const names = new Set(text.match(NAME_PLACEHOLDER_RE));
  for (const value of text.match(VALUE_RE) || []) names.add(value);
  if (!addressesLost && !table.some(entry => entry.restore && names.has(entry.placeholder) && !text.includes(entry.original))) return null;
  return `This text still holds placeholders${legacy ? ' from a project saved by an earlier version' : ''}, and what they stand for would be lost. `
    + 'Load the original configuration with your changes, or reload the page first if this is another configuration.';
}

/** True when the text is nothing but an IPv4 or IPv6 address, with or without a prefix. */
export function isAddressLiteral(text) {
  return /^[\da-f.:]+(?:\/\d{1,3})?$/i.test(text) && parseAddress(text.split('/')[0]) !== null;
}

/**
 * Replace the sensitive IPv4 and IPv6 addresses in a config with placeholders.
 * @param {string} text - Config text.
 * @param {Array<Array<object>>} [otherTables] - Tables whose placeholders must not be reused.
 * @returns {{text: string, replacements: Array<object>, counts: {publicIPs: number, privateIPs: number, ipv6s: number}}}
 */
export function replaceAddresses(text, otherTables = []) {
  const found = scanAddresses(text);
  const index = allocate(declaredBlocks(text, found), takenIntervals(found, otherTables));
  const replacements = [];
  const counts = { publicIPs: 0, privateIPs: 0, ipv6s: 0 };
  const placeholders = new Map();
  const pieces = [];
  let cursor = 0;
  for (const item of found) {
    if (item.stays) continue;
    const { family, value, prefix, summaryEnd } = item;
    // The same address maps by the block it declares: 10.0.0.0/8 is not 10.0.0.0/24.
    const declared = summaryEnd
      ?? (prefix < FAMILY[family].pad && value === networkOf(family, value, prefix) ? prefix : FAMILY[family].bits);
    const key = `${item.text}/${declared}`;
    let placeholder = placeholders.get(key);
    if (placeholder === undefined) {
      const block = containing(index, family, value, declared) ?? containing(index, family, value);
      if (!block) continue; // a short summary that found no slot
      placeholder = formatAddress(family, block.synthetic + value - block.base);
      placeholders.set(key, placeholder);
      const type = family === 6 ? 'ipv6' : isPrivateV4(value) ? 'private_ip' : 'public_ip';
      counts[{ ipv6: 'ipv6s', private_ip: 'privateIPs', public_ip: 'publicIPs' }[type]] += 1;
      replacements.push({ type, placeholder, original: item.text, restore: true });
    }
    pieces.push(text.slice(cursor, item.start), placeholder);
    cursor = item.end;
  }
  pieces.push(text.slice(cursor));
  for (const { family, base, prefix, synthetic, supernet } of index.values()) {
    replacements.push({
      type: supernet ? 'ip_supernet' : 'ip_block',
      placeholder: `${formatAddress(family, synthetic)}/${prefix}`,
      original: `${formatAddress(family, base)}/${prefix}`,
      restore: true,
    });
  }
  return { text: pieces.join(''), replacements, counts };
}

/** Index a table for restoring. A placeholder with two different originals is a conflict. */
function readTable(table) {
  const exact = new Map();
  const blocks = new Map();
  const names = [];
  const conflicts = new Set();
  const set = (placeholder, original) => {
    if (exact.has(placeholder) && exact.get(placeholder) !== original) conflicts.add(placeholder);
    exact.set(placeholder, original);
  };
  for (const { type, placeholder, original, restore } of table || []) {
    // Earlier versions did not mark domains and e-mail addresses as restorable.
    if (Object.hasOwn(SAFE_VALUE, type)) {
      if (SAFE_VALUE[type].test(original)) set(placeholder, original);
      else conflicts.add(placeholder);
      continue;
    }
    if (!restore) continue;
    if (type === 'ip_block' || type === 'ip_supernet') {
      const [address, prefix] = placeholder.split('/');
      const from = parseAddress(address);
      const to = parseAddress(original.split('/')[0]);
      if (!from || !to) continue;
      const key = `${from.family}/${from.value}/${Number(prefix)}`;
      const conflict = blocks.has(key) && blocks.get(key).base !== to.value;
      put(blocks, key, { synthetic: from.value, base: to.value, prefix: Number(prefix), supernet: type === 'ip_supernet', conflict });
    } else if (type === 'ipv6') {
      // Earlier versions stored the prefix length with the address.
      set(placeholder.split('/')[0], original.split('/')[0]);
    } else if (type === 'zone' || type === 'object') {
      names.push({ placeholder, original });
    } else {
      set(placeholder, original);
    }
  }
  const accounts = (table || []).filter(entry => entry.type === 'email');
  for (const { placeholder, original } of accounts) {
    const [local] = original.split('@');
    const short = `sa-${placeholder.split('@')[0]}`;
    // Two accounts of one name must not be written as two definitions of it.
    if (accounts.some(other => other.original !== original && other.original.split('@')[0] === local)) conflicts.add(short);
    else set(short, sanitizeJunosName(`sa-${local}`));
  }
  return { exact, blocks, names, conflicts, set };
}

/** The original of one address token, or null when it cannot be restored exactly. */
function restoreAddress(token, parsed, prefix, { exact, blocks, conflicts }) {
  if (conflicts.has(token)) return null;
  const { family, value } = parsed;
  // Outside never-routed space only tables saved by earlier versions have placeholders.
  if (!isPlaceholder(family, value, token)) return exact.get(token) ?? token;
  const { bits, pad } = FAMILY[family];
  const block = containing(blocks, family, value);
  if (!block) return exact.has(token) && (prefix ?? bits) === bits ? exact.get(token) : null;
  if (block.conflict) return null;
  const offset = value - block.synthetic;
  // A host written with a summary's mask (10.0.0.1/0): the source says so, nothing is derived.
  if (prefix !== null && prefix < FAMILY[family].shortest && offset !== 0n && exact.has(token)) return exact.get(token);
  if (block.supernet) {
    // Between the ends of a supernet lie its repositioned contents, not its own offsets.
    const margin = sizeOf(family, pad);
    const atEnds = offset < margin || offset >= sizeOf(family, block.prefix) - margin;
    if (!atEnds || (prefix !== null && prefix !== block.prefix && prefix !== bits)) return null;
  }
  const original = exact.has(token) ? parseAddress(exact.get(token)).value : block.base + offset;
  if (prefix !== null && prefix < block.prefix) {
    // The whole prefix must lie in one mapped block, and lead to the same network.
    const outer = containing(blocks, family, value, prefix);
    if (!outer || outer.conflict || (outer.supernet && prefix !== outer.prefix)
        || networkOf(family, original, prefix) !== outer.base + networkOf(family, value, prefix) - outer.synthetic) return null;
  }
  return exact.get(token) ?? formatAddress(family, original);
}

/**
 * Put original names and addresses back into generated output. One pass, so a
 * restored value is never replaced again. Also reads tables saved by earlier versions.
 * @param {string} text - Output that contains placeholders.
 * @param {Array<object>|null|undefined} table - Sanitization table.
 * @returns {{text: string, unresolved: string[]}} Restored text, and the placeholders left in it.
 */
export function restoreSanitized(text, table) {
  const data = readTable(table);
  const unresolved = new Set();
  const replace = (token, separator, offset, source) => {
    if (data.conflicts.has(token)) {
      unresolved.add(token);
      return token;
    }
    if (separator) {
      const first = Number(token.slice(0, 3));
      if (first >= 240 && first < 255) unresolved.add(token);
      return token;
    }
    const parsed = parseAddress(token);
    if (!parsed) return data.exact.get(token) ?? token;
    const slash = matchAt(PREFIX_AFTER_RE, source, offset + token.length);
    const prefix = slash ? Number(slash[1]) : null;
    const original = restoreAddress(token, parsed, prefix, data);
    if (original !== null) return original;
    unresolved.add(prefix === null ? token : `${token}/${prefix}`);
    return token;
  };
  // Names were recorded after the addresses in them were replaced ("h-10.0.0.1").
  for (const { placeholder, original } of data.names) {
    // Addresses only: a user's own name such as "obj-1" is not a placeholder.
    const name = original.replace(ADDRESS_RE, token => restoreAddress(token, parseAddress(token) ?? { family: 4, value: 0n }, null, data) ?? token)
      .replace(VALUE_RE, token => data.exact.get(token) ?? token);
    // The converter cleans source names this way (no spaces, no leading digit).
    data.set(placeholder, sanitizeJunosName(name));
  }
  return { text: text.replace(RESTORE_RE, replace), unresolved: [...unresolved] };
}
