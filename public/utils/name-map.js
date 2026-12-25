/**
 * Hides zone, interface and object names in a config, so that every use of a name changes
 * together: a rule that still says "web" next to an object that became "obj-0" refers to nothing.
 *
 * Names are collected where a config defines or uses them, and replaced wherever the text
 * clearly means a name. A name that is still there afterwards, as a word of its own, is shown
 * everywhere instead: hiding only some of its uses would change what the config does.
 */

import { mapAppToJunos } from '../../src/parsers/parser-utils.js';
import { isAddressLiteral } from './address-map.js';

const PREFIX = { zone: 'zone', object: 'obj', interface: 'intf' };

/** Words that a name follows, in the vendors that write names without quotes. */
const NAME_WORDS = new Set(['source-address', 'destination-address', 'source-address-name', 'destination-address-name',
  'address', 'address-set', 'application', 'application-set', 'security-zone', 'from-zone', 'to-zone', 'zone',
  'object', 'object-group', 'group-object', 'interface', 'interfaces', 'nameif', 'pool']);

/** Never hidden: syntax that can stand next to a name, and common services. */
const NO_NAME = new Set([...NAME_WORDS,
  'any', 'global', 'local', 'self', 'all', 'none', 'network', 'service', 'protocol', 'user', 'security', 'icmp-type',
  'port', 'range', 'range-address', 'dns-name', 'wildcard-address', 'source', 'destination', 'static', 'dynamic', 'pat-pool',
  'tcp', 'udp', 'icmp', 'http', 'https', 'ssh', 'ftp', 'dns', 'smtp', 'snmp', 'bgp', 'ospf', 'ldap', 'ntp', 'dhcp', 'tftp',
  'pop3', 'imap', 'sip', 'rtsp', 'gre', 'ipsec', 'l2tp', 'pptp', 'ping', 'traceroute']);

/** Zone names that the converters and screen presets go by, and that reveal nothing. */
const USUAL_ZONES = new Set(['trust', 'untrust', 'inside', 'outside', 'internet', 'public', 'guest']);

/** Interface names of the hardware: they reveal nothing, and the parsers map them to SRX ports. */
const HARDWARE = /^(?:port\d+|wan\d*|lan\d*|dmz\d*|mgmt\d*|lo\d*|loopback\d*|(?:ge|xe|et)-\d+\/\d+\/\d+|ae\d+|irb\d*|vlan\d*|st\d+|reth\d+|em\d+|fxp\d+|me\d+|management\d*|(?:(?:gigabit|fast|tengigabit)?ethernet|tunnel|bvi|null)\d*(?:\/\d+)*(?:\.\d+)?)$/i;

const PLACEHOLDER = /^(?:SANITIZED_|zone-|obj-|intf-|example-)|^(?:sanitized-fw|\(sanitized\))$/;

/** One name in vendor text; a quote that closes a surrounding JSON string is not part of it. */
const NAME = /"[^"\n]+"|[^\s"{};]+/g;
const QUOTED = /"[^"\n]+"/g;
const EDIT = /(?<=^[ \t]{0,40}edit[ \t]{1,9})"[^"\n]+"/gm;
const ENTRY = /(?<=<entry\s{1,9}name=)"[^"\n]+"/g;
const MEMBER = /(?<=<member>)[^<>]+(?=<\/member>)/g;

/** Where names stand: [type, a place whose group "names" ends it, one name in that group]. */
const PLACES = [
  // Cisco ASA
  ['zone', /\bnameif[ \t]+(?<names>\S+)/gi, NAME],
  ['zone', /\baccess-group[ \t]+\S+[ \t]+(?:in|out)[ \t]+interface[ \t]+(?<names>\S+)/gi, NAME],
  ['object', /\bobject(?:-group)?[ \t]+(?:network|service)[ \t]+(?<names>\S+)/gi, NAME],
  ['object', /\baccess-(?:list|group)[ \t]+(?<names>\S+)/gi, NAME],
  ['zone', /^[ \t]*nat[ \t]+\((?<names>[^\s()]+)(?=\))/gim, /[^,]+/g],
  ['object', /^[ \t]*nat[ \t]+\(\S+\)[^\n]*?[ \t]static[ \t]+(?<names>\S+[ \t]+\S+)/gim, NAME],
  ['object', /^[ \t]*nat[ \t]+\(\S+\)[^\n]*?[ \t]dynamic[ \t]+(?<names>\S+[ \t]+\S+)/gim, NAME],
  ['object', /^[ \t]*nat[ \t]+\(\S+\)[^\n]*[ \t]destination[ \t]+static[ \t]+(?<names>\S+[ \t]+\S+)/gim, NAME],
  // FortiGate
  ['zone', /^[ \t]*set[ \t]+(?:srcintf|dstintf|associated-interface)[ \t]+(?<names>"[^\n]*)/gim, QUOTED],
  ['zone', /^([ \t]*)config[ \t]+system[ \t]+zone[ \t]*\n(?<names>[\s\S]*?^\1end\b)/gim, EDIT],
  ['interface', /^[ \t]*set[ \t]+interface[ \t]+(?<names>"[^\n]*)/gim, QUOTED],
  ['object', /^([ \t]*)config[ \t]+firewall[ \t]+(?:address|addrgrp|service[ \t]+custom|service[ \t]+group|vip|ippool)[ \t]*\n(?<names>[\s\S]*?^\1end\b)/gim, EDIT],
  ['object', /^[ \t]*set[ \t]+(?:srcaddr|dstaddr|service|poolname|groups|member)[ \t]+(?<names>"[^\n]*)/gim, QUOTED],
  // PAN-OS
  ['zone', /<zone>\s*(?<names><entry\s[\s\S]*?<\/zone>)/gi, ENTRY],
  ['zone', /<(to|from)>\s*(?<names><member>[\s\S]*?<\/\1>)/gi, MEMBER],
  ['interface', /<interface>\s*(?<names><entry\s[^>]*>)/gi, ENTRY],
  ['object', /<(address|address-group|service|service-group|application-group|tag)>\s*(?<names><entry\s[\s\S]*?<\/\1>)/gi, ENTRY],
  ['object', /<(source|destination|source-user|tag)>\s*(?<names><member>[\s\S]*?<\/\1>)/gi, MEMBER],
  // Juniper SRX
  ['zone', /\b(?:security-zone|from-zone|to-zone)[ \t]+(?<names>"[^"\n]+"|[^\s"{};]+)/gi, NAME],
  ['interface', /\bset[ \t]+interfaces[ \t]+(?<names>\S+)(?=[ \t]+unit)/gi, NAME],
  ['object', /\b(?:address|application)-set[ \t]+(?<names>"[^"\n]+"|[^\s"{};]+)/gi, NAME],
  // Not FortiGate's "config application list"
  ['object', /(?<![^ \t\n])(?<!config[ \t]{1,9})(?:address|application)[ \t]+(?<names>"[^"\n]+"|[^\s"{};]+)/gi, NAME],
];

/** A quoted text, a tag with its text, or a word. */
const TOKEN = /"([^"\n]+)"|'([^'\n]+)'|<([\w-]+)>([^<>\n]+)(?=<)|[^\s"'<>{}()[\];,=]+/g;

/** Tags whose text is a name. */
const NAME_TAGS = new Set(['member', 'zone', 'service', 'translated-address']);

/**
 * Replaces zone, interface and object names with placeholders.
 * @param {string} text - Config text whose addresses are already replaced.
 * @param {Array<Array<object>>} [otherTables] - Tables of other merge slots: a name they hide
 *   keeps its placeholder and a name they show stays shown, since zones link the slots by name.
 * @returns {{text: string, replacements: Array<object>, counts: {zone: number, object: number, interface: number}}}
 */
export function replaceNames(text, otherTables = []) {
  // JSON exports have none of these places, only prose that looks like them
  if ('{['.includes(text.trimStart()[0])) return { text, replacements: [], counts: { zone: 0, object: 0, interface: 0 } };
  const shared = new Map();
  const shown = new Set();
  const first = { zone: 0, object: 0, interface: 0 };
  for (const { type, placeholder, original } of otherTables.flat()) {
    if (type === 'shown_name') shown.add(original);
    else if (Object.hasOwn(PREFIX, type) && (type === 'zone' || !shared.has(original))) shared.set(original, placeholder);
  }
  // The config's own "zone-3" must not become the placeholder of another name
  for (const [, prefix, number] of `${text} ${[...shared.values()].join(' ')}`.matchAll(/\b(zone|obj|intf)-(\d{1,9})\b/g)) {
    const type = Object.keys(PREFIX).find(key => PREFIX[key] === prefix);
    first[type] = Math.max(first[type], Number(number) + 1);
  }

  for (;;) {
    const result = hideOnce(text, shared, shown, first);
    if (result.left.size === 0) {
      for (const name of shown) if (result.seen.has(name)) result.replacements.push({ type: 'shown_name', placeholder: name, original: name });
      return result;
    }
    for (const name of result.left) shown.add(name);
  }
}

/** One attempt with the names in `shown` left alone; `left` holds names that did not change everywhere. */
function hideOnce(text, shared, shown, first) {
  const names = new Map();
  const spellings = new Map();
  const seen = new Set();
  const left = new Set();
  const next = { ...first };
  const replacements = [];

  const hide = (type, written) => {
    const name = written.replace(/^"(.*)"$/, '$1').trim();
    if (NO_NAME.has(name.toLowerCase()) || PLACEHOLDER.test(name)) return written;
    if (type !== 'object' && (USUAL_ZONES.has(name.toLowerCase()) || HARDWARE.test(name))) {
      // An object of the same name has to stay readable too
      shown.add(name);
      if (names.has(name)) left.add(name);
      return written;
    }
    if (names.has(name)) return written.replace(name, () => names.get(name));
    // An address or range can stand where a name can, and Huawei numbers its address lines.
    // "lan.20" is unit 20 of an interface, which a placeholder would lose.
    if (name.split('-').every(isAddressLiteral) || /^\d+$/.test(name) || /^[^.]+\.\d+$/.test(name) || (type === 'object' && mapAppToJunos(name))) return written;
    seen.add(name);
    if (shown.has(name)) return written;
    // Some parsers ignore case: two spellings may be one name
    const other = spellings.get(name.toLowerCase());
    if (other !== undefined) left.add(name).add(other);
    spellings.set(name.toLowerCase(), name);
    const placeholder = shared.get(name) ?? `${PREFIX[type]}-${next[type]++}`;
    names.set(name, placeholder);
    replacements.push({ type, placeholder, original: name, restore: true });
    return written.replace(name, () => placeholder);
  };

  let hidden = text;
  for (const [type, place, name] of PLACES) {
    hidden = hidden.replace(place, (found, ...rest) => {
      const { names: list } = rest.at(-1);
      return found.slice(0, found.length - list.length) + list.replace(name, written => hide(type, written));
    });
  }

  let previous = '';
  let leader = '';
  let end = 0;
  let inList = false;
  hidden = hidden.replace(TOKEN, (token, quoted, single, tag, content, offset, whole) => {
    const word = quoted ?? single ?? content?.trim() ?? token;
    // The word before this one; it also leads the rest of "[ a b ]" and of "(a,b)"
    const gap = whole.slice(end, offset);
    if (gap.includes('[') || !(inList && !gap.includes(']') || gap.includes(','))) leader = previous;
    inList = gap.includes('[') || (inList && !gap.includes(']'));
    end = offset + token.length;
    previous = word.toLowerCase();

    // "uplink.0" is unit 0 of the interface "uplink"
    const base = names.has(word) ? word : word.replace(/\.\d+$/, '');
    const name = names.has(base) ? base : spellings.get(base.toLowerCase());
    if (name === undefined) return token;
    const isName = quoted !== undefined || (tag ? NAME_TAGS.has(tag) : single === undefined && (NAME_WORDS.has(leader) || word.includes('_') || word !== word.toLowerCase()));
    if (base === name && (isName || shared.has(name))) {
      // The last one: "<member>r" has an r in its tag too
      const at = token.lastIndexOf(word);
      return token.slice(0, at) + names.get(name) + token.slice(at + name.length);
    }
    left.add(name);
    return token;
  });

  const counts = Object.fromEntries(Object.keys(next).map(type => [type, replacements.filter(entry => entry.type === type).length]));
  return { text: hidden, replacements, counts, seen, left };
}
