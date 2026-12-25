/**
 * OPNsense config.xml Parser
 * ==========================
 *
 * Parses an OPNsense configuration backup into the intermediate JSON schema.
 * Built from OPNsense 26.7 source and synthetic data.
 *
 * Covers interfaces/zones, aliases, services, filter rules, NAT and static
 * routes; everything else is listed in one "not converted" warning.
 *
 * Secrets: only the named fields below are ever read, so no password, key or
 * certificate reaches the result.
 *
 * Invariant: a converted rule never matches more than its source rule. A
 * condition that cannot be expressed leaves the rule in place but disabled.
 */

import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { ensureArray, createWarning, detectIpVersion, detectVendor, buildStaticNatFields } from './parser-utils.js';

const xmlParser = new XMLParser({
  parseTagValue: false,
  trimValues: true,
  // Security: no entity processing (XXE / expansion DoS); the five XML built-ins are decoded in text().
  processEntities: false,
});

const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&#13;': '\n', '&#10;': '\n' };
const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:3[0-2]|[12]?\d))?$/;
const IPV6 = /^[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:\/(?:12[0-8]|1[01]\d|[1-9]?\d))?$/i;
// A hostname with at least one letter and one dot.
const FQDN = /^(?=.{1,253}$)(?=.*[a-z])[a-z0-9_-]+(?:\.[a-z0-9_-]+)+\.?$/i;
const BUILTIN_GROUPS = new Set(['openvpn', 'wireguard', 'enc0', 'ipsec']);
const MAX_ALIAS_DEPTH = 32;
const BSD_DEVICE = /^(vtnet|igb|igc|em|re|vmx|hn|bge|xn|ix|ixl|ice|ax|cxl|mce)(\d+)$/;
const FAST_DRIVERS = new Set(['ix', 'ixl', 'ice', 'ax', 'cxl', 'mce']);
const STATE_LIMITS = ['max', 'max-src-conn', 'max-src-nodes', 'max-src-states', 'max-src-conn-rate', 'max-src-conn-rates', 'overload'];
// A Map, so an action such as "constructor" cannot reach an object prototype.
const ACTIONS = new Map([['pass', 'allow'], ['block', 'deny'], ['reject', 'reset-both']]);
const PORT_NAMES = {
  ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, tftp: 69, http: 80, pop3: 110, ntp: 123,
  imap: 143, snmp: 161, snmptrap: 162, ldap: 389, https: 443, 'microsoft-ds': 445, submission: 587,
  ldaps: 636, imaps: 993, pop3s: 995, openvpn: 1194, radius: 1812, sip: 5060, 'ms-wbt-server': 3389,
};
const IP_PROTOCOLS = { igmp: 2, ipencap: 4, gre: 47, esp: 50, ah: 51, ospf: 89, etherip: 97, pim: 103, carp: 112, vrrp: 112, l2tp: 115, sctp: 132 };
const PRIVATE_NETWORKS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fd00::/8', 'fe80::/10'];
// Rule fields that narrow the match and have no SRX equivalent here.
const INEXPRESSIBLE = ['tcpflags1', 'tcpflags2', 'icmptype', 'icmp6type', 'tagged', 'os', 'tos', 'prio',
  'max-pkt-rate-pkts', 'max-pkt-rate-seconds', 'received-on', 'received_on', 'sched'];
const NOT_CONVERTED = [
  ['IPsec VPN', ['ipsec', 'OPNsense.IPsec', 'OPNsense.Swanctl']],
  ['OpenVPN', ['openvpn', 'OPNsense.OpenVPN']],
  ['WireGuard', ['OPNsense.wireguard']],
  ['DHCP', ['dhcpd', 'dhcpdv6', 'dnsmasq', 'OPNsense.Kea']],
  ['DNS resolver', ['unbound', 'OPNsense.unboundplus']],
  ['IDS/IPS (Suricata)', ['OPNsense.IDS']],
  ['traffic shaper', ['OPNsense.TrafficShaper']],
  ['captive portal', ['OPNsense.captiveportal']],
  ['virtual IPs / CARP', ['virtualip']],
  ['HA sync', ['hasync']],
  ['link aggregation', ['laggs']],
  ['bridges', ['bridges']],
  ['schedules', ['schedules']],
  ['gateway groups', ['gateways.gateway_group']],
  ['SNMP', ['snmpd', 'OPNsense.netsnmp']],
  ['syslog', ['syslog', 'OPNsense.Syslog']],
  ['routing protocols', ['OPNsense.quagga']],
  ['users and authentication servers', ['system.user', 'system.authserver']],
  ['system settings (hostname, DNS, NTP)', ['system.hostname']],
  ['IPv6 prefix translation (NPTv6)', ['OPNsense.Firewall.Filter.npt', 'nat.npt']],
  ['legacy 1:1 NAT (unmigrated backup)', ['nat.onetoone']],
  ['rules from an old model (FilterRule)', ['OPNsense.Firewall.FilterRule']],
];

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const text = (value) => (typeof value === 'string'
  ? value.replace(/&(?:amp|lt|gt|quot|apos|#13|#10);/g, (entity) => ENTITIES[entity]).trim()
  : '');
// indexOf keeps this linear; `:[^@]*@` is quadratic on a long run of colons.
const carriesCredentials = (word) => {
  const colon = word.indexOf(':');
  const query = word.indexOf('?');
  return word.includes('://') || (colon >= 0 && word.lastIndexOf('@') > colon) || (query >= 0 && word.lastIndexOf('=') > query);
};
/** URLs and user:password@host words can carry credentials, so they never reach the output. */
const scrub = (value) => value.split(/(\s+)/).map((word) => (carriesCredentials(word) ? '[URL]' : word)).join('');
const oneLine = (value) => scrub(text(value).replace(/[\u0000-\u001f\u007f\s]+/g, ' ').trim());
const list = (value) => text(value).split(',').map((item) => item.trim()).filter(Boolean);
/** Legacy flags are presence flags (`<disabled/>`), MVC booleans are 0/1. */
const flag = (node, key) => node?.[key] !== undefined && text(node[key]) !== '0';
const nodes = (value) => ensureArray(value).filter((item) => item && typeof item === 'object');
const at = (root, path) => path.split('.').reduce((node, key) => node?.[key], root);
const familyOf = (value) => (detectIpVersion(value) === 'v6' ? 'inet6' : 'inet');
const isAddressLiteral = (value) => IPV4.test(value) || IPV6.test(value);
const unique = (values) => [...new Set(values)];

/** Network address of an interface prefix (host bits cleared). */
function networkOf(address, bits) {
  if (address.includes(':')) {
    const [head, tail = ''] = address.split('::');
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const groups = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
    const masked = groups.map((group, index) => {
      const keep = Math.min(16, Math.max(0, Number(bits) - (index * 16)));
      return (Number.parseInt(group, 16) & (0xFFFF << (16 - keep)) & 0xFFFF).toString(16);
    });
    return `${masked.join(':').replace(/(?::0)+$/, '::')}/${bits}`;
  }
  const mask = Number(bits) === 0 ? 0 : (0xFFFFFFFF << (32 - Number(bits))) >>> 0;
  const network = (address.split('.').reduce((sum, octet) => (sum * 256) + Number(octet), 0) & mask) >>> 0;
  return `${[24, 16, 8, 0].map((shift) => (network >>> shift) & 255).join('.')}/${bits}`;
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

function parseInterfaces(root, context) {
  const vlans = new Map(nodes(root.vlans?.vlan).map((vlan) => [text(vlan.vlanif), vlan]));
  const gatewayInterfaces = new Set(context.gateways.map((gateway) => gateway.interface));

  for (const [key, node] of Object.entries(root.interfaces || {})) {
    if (!node || typeof node !== 'object' || text(node.type) === 'group' || key === 'lo0') continue;
    const device = text(node.if);
    const vlan = vlans.get(device);
    const tag = vlan ? text(vlan.tag) : '';
    const name = vlan && /^\d+$/.test(tag) ? `${text(vlan.if)}.${tag}` : device;
    const enabled = flag(node, 'enable');
    const address = text(node.ipaddr);
    const address6 = text(node.ipaddrv6);
    const entry = {
      key,
      enabled,
      name: /^[\w.-]+$/.test(name) ? name : '',
      ip: IPV4.test(address) && text(node.subnet) ? `${address}/${text(node.subnet)}` : '',
      ipv6: IPV6.test(address6) && text(node.subnetv6) ? `${address6}/${text(node.subnetv6)}` : '',
      dynamic: Boolean(address) && !IPV4.test(address),
      hasGateway: Boolean(text(node.gateway) || gatewayInterfaces.has(key) || ['dhcp', 'pppoe', 'pptp', 'l2tp'].includes(address)),
      blockPrivate: flag(node, 'blockpriv'),
      blockBogons: flag(node, 'blockbogons'),
    };
    const vips = nodes(root.virtualip?.vip)
      .filter((vip) => text(vip.interface) === key && ['ipalias', 'carp'].includes(text(vip.mode)))
      .map((vip) => text(vip.subnet));
    entry.unlistedV4 = vips.some((vip) => !vip.includes(':')) ? 'IP alias/CARP addresses' : '';
    entry.unlistedV6 = [address6 && !entry.ipv6 ? 'tracked or dynamic IPv6 addresses' : '',
      vips.some((vip) => vip.includes(':')) ? 'IPv6 alias/CARP addresses' : ''].filter(Boolean).join(' and ');
    context.interfaces.set(key, entry);
    context.zones.push({ name: key, description: oneLine(node.descr), interfaces: enabled && entry.name ? [entry.name] : [] });
    if (!enabled || !entry.name) continue;

    context.intermediateInterfaces.push({
      name: entry.name,
      ip: entry.ip,
      ...(entry.ipv6 ? { ipv6: entry.ipv6 } : {}),
      ...(address === 'dhcp' ? { mode: 'dhcp' } : {}),
      zone: key,
      vlan: vlan ? tag : '',
      type: vlan ? 'vlan' : 'physical',
      description: oneLine(node.descr),
      status: 'up',
      speed: '',
    });
  }
}

/**
 * Default SRX ports for FreeBSD device names (vtnet1 -> ge-0/0/1, ix0 -> xe-0/0/0).
 * A device whose unit number is taken gets the next free port.
 */
function defaultInterfaceMappings(context) {
  const devices = unique(context.intermediateInterfaces.map((iface) => iface.name.split('.')[0]))
    .map((device) => ({ device, match: device.match(BSD_DEVICE) }))
    .filter(({ match }) => match)
    .map(({ device, match }) => ({ device, media: FAST_DRIVERS.has(match[1]) ? 'xe' : 'ge', unit: Number(match[2]) }));
  const mappings = {};
  const taken = new Set();
  const assign = ({ device, media }, port) => {
    mappings[device] = `${media}-0/0/${port}`;
    taken.add(mappings[device]);
  };
  const displaced = devices.filter((entry) => {
    if (taken.has(`${entry.media}-0/0/${entry.unit}`)) return true;
    assign(entry, entry.unit);
    return false;
  });
  for (const entry of displaced) {
    let port = 0;
    while (taken.has(`${entry.media}-0/0/${port}`)) port += 1;
    assign(entry, port);
    context.warn(`interfaces/${entry.device}`, `Interface ${entry.device} maps to ${mappings[entry.device]} by default because its own port number is taken.`,
      'Check the SRX ports in the interface mapper.');
  }
  return mappings;
}

/** Interface groups: name -> { members, sequence }. Built-in VPN groups become their own zone. */
function parseInterfaceGroups(root, context) {
  for (const entry of nodes(root.ifgroups?.ifgroupentry)) {
    context.groups.set(text(entry.ifname), { members: text(entry.members).split(/[ |,]+/).filter(Boolean), sequence: Number(text(entry.sequence)) || 0 });
  }
}

function ensureZone(context, name, description) {
  if (context.zones.some((zone) => zone.name === name)) return;
  context.zones.push({ name, description, interfaces: [] });
}

// ---------------------------------------------------------------------------
// Address objects and aliases
// ---------------------------------------------------------------------------

function addObject(context, name, type, value, ownAlias = false) {
  // A generated name must not take over a user alias or an object with another definition.
  for (let attempt = 1; ; attempt += 1) {
    const candidate = attempt === 1 ? name : `${name}_${attempt}`;
    if (!ownAlias && context.aliases.has(candidate)) continue;
    const existing = context.objects.get(candidate);
    if (existing && (existing.type !== type || existing.value !== value)) continue;
    context.objects.set(candidate, { name: candidate, type, value, ip_version: type === 'fqdn' ? 'any' : detectIpVersion(value) || 'any' });
    return candidate;
  }
}

function addDynamic(context, name, kind, selector) {
  context.objects.set(name, {
    name,
    type: 'dynamic',
    value: `${kind}:${name}`,
    ip_version: 'any',
    dynamic_source: { kind, selector, feed_name: '', feed_url: '', feed_transport: '' },
  });
  return name;
}

/** Adds an object for an IP, prefix, range or (inside aliases) FQDN; null when the entry is none of those. */
function addLiteral(context, name, entry, allowName, ownAlias = false) {
  if (isAddressLiteral(entry)) {
    const bits = entry.split('/')[1];
    const host = !bits || bits === (entry.includes(':') ? '128' : '32');
    return addObject(context, name, host ? 'host' : 'subnet', host ? `${entry.split('/')[0]}/${entry.includes(':') ? 128 : 32}` : entry, ownAlias);
  }
  const range = entry.split('-');
  if (range.length === 2 && range.every(isAddressLiteral)) return addObject(context, name, 'range', entry, ownAlias);
  if (allowName && FQDN.test(entry)) return addObject(context, name, 'fqdn', entry, ownAlias);
  return null;
}

/**
 * Resolves one alias once. `leaves` are the static address objects it expands
 * to; `complete` is false when pf loads less than written (missing or disabled
 * member); `dynamic` means its addresses are not in the backup.
 */
function resolveAlias(context, name, stack = new Set()) {
  if (context.resolved.has(name)) return context.resolved.get(name);
  const definition = context.aliases.get(name);
  const result = { leaves: [], complete: true, dynamic: false, disabled: false };
  const done = () => {
    context.resolved.set(name, result);
    return result;
  };
  if (!definition.enabled) {
    addDynamic(context, name, 'unresolved', [name]);
    result.disabled = true;
    result.complete = false;
    return done();
  }
  const { type, entries } = definition;
  const unresolved = (kind, selector) => {
    addDynamic(context, name, kind, selector);
    result.dynamic = true;
    result.leaves = [];
    return done();
  };
  if (type === 'geoip') return unresolved('geoip', entries.map(oneLine));
  // The URL can carry credentials, so it is never copied.
  if (['url', 'urltable', 'urljson'].includes(type)) return unresolved('feed', [name]);
  if (!['host', 'network', 'networkgroup'].includes(type) || entries.some((entry) => entry.startsWith('!'))) {
    return unresolved('unresolved', [name]);
  }

  stack.add(name);
  const members = [];
  for (const [index, entry] of entries.entries()) {
    if (context.aliases.has(entry) && context.aliases.get(entry).type !== 'port') {
      if (stack.has(entry) || stack.size >= MAX_ALIAS_DEPTH) {
        context.warn(`aliases/${name}`, `Alias "${name}" nests "${entry}" in a loop or too deeply; that member is ignored.`);
        result.complete = false;
        continue;
      }
      const child = resolveAlias(context, entry, stack);
      if (child.dynamic) {
        stack.delete(name);
        return unresolved('unresolved', [name]);
      }
      if (!child.complete) result.complete = false;
      if (child.leaves.length === 0) continue;
      members.push(entry);
      result.leaves.push(...child.leaves);
      continue;
    }
    const objectName = entries.length === 1 ? name : `${name}_${index + 1}`;
    const added = addLiteral(context, objectName, entry, true, entries.length === 1);
    if (!added) {
      context.warn(`aliases/${name}`, `Alias "${name}" entry "${oneLine(entry)}" is not an address, range, hostname or known alias; it is not loaded.`);
      result.complete = false;
      continue;
    }
    members.push(added);
    result.leaves.push(added);
  }
  stack.delete(name);
  result.leaves = unique(result.leaves);
  // A single literal is the object named after the alias; anything else is a group of that name.
  if (members.length > 0 && !(members.length === 1 && members[0] === name)) context.addressGroups.push({ name, members });
  return done();
}

function parseAliases(root, context) {
  for (const alias of nodes(root.OPNsense?.Firewall?.Alias?.aliases?.alias)) {
    const name = text(alias.name);
    if (!name) continue;
    context.aliases.set(name, {
      type: text(alias.type),
      enabled: text(alias.enabled) !== '0',
      entries: text(alias.content).split(/\s+/).filter(Boolean),
    });
  }
  for (const [name, alias] of context.aliases) {
    if (alias.type !== 'port') resolveAlias(context, name);
  }
}

/**
 * Turns one source/destination value into policy address names.
 * @returns {{ names: string[], problem?: string, missing?: string, empty?: boolean, partial?: boolean }}
 */
function resolveValue(context, value, family) {
  const fits = (name) => {
    const object = context.objects.get(name);
    return family === 'inet46' || !object || object.ip_version === 'any' || (object.ip_version === 'v6') === (family === 'inet6');
  };
  if (context.aliases.has(value) && context.aliases.get(value).type !== 'port') {
    const alias = resolveAlias(context, value);
    if (alias.disabled) return { names: [], empty: true, partial: true, missing: `disabled alias "${value}"` };
    if (alias.dynamic) return { names: [value], problem: `alias "${value}" is resolved at runtime and is not in the backup` };
    const matching = alias.leaves.filter(fits);
    if (matching.length === 0) return { names: [], empty: true, partial: true };
    const names = matching.length === alias.leaves.length ? [value] : matching;
    return { names, partial: !alias.complete };
  }
  if (value === '(self)') {
    addDynamic(context, value, 'unresolved', [value]);
    return { names: [value], problem: '(self), the firewall\'s own addresses (use host-inbound-traffic on the SRX)' };
  }
  const own = context.interfaces.get(value) ? { key: value, address: false }
    : value.endsWith('ip') && context.interfaces.get(value.slice(0, -2)) ? { key: value.slice(0, -2), address: true } : null;
  if (own) {
    const iface = context.interfaces.get(own.key);
    if (!iface.enabled) return { names: [], missing: `disabled interface "${own.key}"` };
    const prefixes = [iface.ip, iface.ipv6].filter(Boolean);
    const macroName = own.address ? value : `__${own.key}_network`;
    const base = context.aliases.has(macroName) ? `${macroName}_if` : macroName;
    if (prefixes.length === 0 || (iface.dynamic && !iface.ip)) {
      addDynamic(context, base, 'unresolved', [base]);
      return { names: [base], problem: `${own.address ? 'address' : 'network'} of interface "${own.key}" is assigned at runtime` };
    }
    const names = prefixes.map((prefix) => {
      const [address, bits] = prefix.split('/');
      const name = prefix.includes(':') && iface.ip ? `${base}_v6` : base;
      if (own.address) return addObject(context, name, 'host', `${address}/${address.includes(':') ? 128 : 32}`);
      return addObject(context, name, 'subnet', networkOf(address, bits));
    }).filter(fits);
    const unlisted = [family !== 'inet6' ? iface.unlistedV4 : '', family !== 'inet' ? iface.unlistedV6 : ''].filter(Boolean).join(' and ');
    return { names, empty: names.length === 0, partial: Boolean(unlisted), unlisted };
  }
  const literal = addLiteral(context, value, value, false);
  if (literal) return fits(literal) ? { names: [literal] } : { names: [], missing: `"${value}" (other address family)` };
  return { names: [], missing: `unknown alias or interface "${value}"` };
}

/**
 * Resolves a rule's source or destination list. `conditions` receives whatever
 * prevents an exact match; `notes` receives parts pf does not load.
 */
function resolveField(context, values, negated, family, label, conditions, notes, narrowed) {
  const wildcard = family === 'inet' ? 'any-ipv4' : family === 'inet6' ? 'any-ipv6' : 'any';
  if (values.length === 0 || values.includes('any')) {
    if (negated) conditions.push(`inverted any ${label}`);
    return { names: [wildcard], negate: false, wildcard: true };
  }
  const results = values.map((value) => resolveValue(context, value, family));
  for (const result of results) {
    if (result.problem) conditions.push(`${label}: ${result.problem}`);
    if (result.missing) notes.push(`${label} ${result.missing} is not loaded`);
  }
  for (const [index, result] of results.entries()) {
    if (!result.partial || result.missing) continue;
    narrowed.push(`${label} "${values[index]}" leaves out ${result.unlisted || 'members that are not converted'}`);
  }
  const names = unique(results.flatMap((result) => result.names));
  if (negated && (values.length > 1 || results.some((result) => result.missing || result.partial || result.empty))) {
    conditions.push(`inverted ${label} over a list or an incomplete address (${values.join(', ')})`);
    return { names: names.length > 0 ? names : values.map(oneLine), negate: true };
  }
  if (names.length === 0) {
    conditions.push(`${label} ${values.join(', ')} matches nothing that is loaded`);
    return { names: values.map(oneLine), negate: negated };
  }
  return { names, negate: negated };
}

// ---------------------------------------------------------------------------
// Services
// ---------------------------------------------------------------------------

function addService(context, name, fields) {
  if (!context.services.has(name)) context.services.set(name, { name, ...fields });
  return name;
}

/** One port, range or port alias -> ["80", "8000-8010"]; null when something in it is unknown. */
function portList(context, value, seen = new Set(), depth = 0) {
  const alias = context.aliases.get(value);
  if (alias?.type === 'port') {
    // The result is a union, so an alias that was read before adds nothing.
    if (seen.has(value)) return [];
    if (depth >= MAX_ALIAS_DEPTH) return null;
    seen.add(value);
    if (!alias.enabled) return [];
    const parts = alias.entries.map((entry) => portList(context, entry, seen, depth + 1));
    return parts.some((part) => part === null) ? null : unique(parts.flat());
  }
  const ports = value.split(/[-:]/).map((part) => (Object.hasOwn(PORT_NAMES, part) ? PORT_NAMES[part] : part));
  const valid = ports.length <= 2 && ports.every((port) => /^\d{1,5}$/.test(String(port)) && port > 0 && port <= 65535);
  // "ms-wbt-server" and "microsoft-ds" contain the range separator.
  if (!valid) return Object.hasOwn(PORT_NAMES, value) ? [String(PORT_NAMES[value])] : null;
  return [ports.join('-')];
}

/** Protocol + destination port of a rule -> service references; problems go to `conditions`. */
function resolveServices(context, protocol, port, family, conditions) {
  const proto = protocol.toLowerCase();
  if (!proto || proto === 'any') {
    if (port) conditions.push(`destination port ${port} without a TCP/UDP protocol`);
    return ['any'];
  }
  const icmp = () => addService(context, 'icmp', { protocol: 'icmp', port_range: '' });
  const icmp6 = () => addService(context, 'icmpv6', { protocol: 'icmp6', port_range: '' });
  // pf reads "icmp" as ICMPv6 on the inet6 half of a rule.
  if (proto === 'icmp') return family === 'inet6' ? [icmp6()] : family === 'inet46' ? [icmp(), icmp6()] : [icmp()];
  if (proto === 'icmpv6' || proto === 'ipv6-icmp') return [icmp6()];
  if (!['tcp', 'udp', 'tcp/udp'].includes(proto)) {
    if (port || !Object.hasOwn(IP_PROTOCOLS, proto)) {
      conditions.push(`protocol: ${proto}`);
      return ['any'];
    }
    return [addService(context, proto, { protocol: 'ip', protocol_number: IP_PROTOCOLS[proto], port_range: '' })];
  }
  const ports = port ? portList(context, port) : ['1-65535'];
  if (!ports || ports.length === 0) {
    conditions.push(`destination port "${port}" is unknown, disabled or empty`);
    return [oneLine(port)];
  }
  return proto.split('/').map((single) => {
    const members = ports.map((range) => addService(context, port ? `${single}-${range}` : `${single}-all`, { protocol: single, port_range: range }));
    if (context.aliases.get(port)?.type !== 'port') return members[0];
    const groupName = `${port}-${single}`;
    context.serviceGroups.set(groupName, { name: groupName, members });
    return groupName;
  });
}

// ---------------------------------------------------------------------------
// Filter rules
// ---------------------------------------------------------------------------

/** Legacy `<source>`/`<destination>` node -> { value, not, port }. */
function legacyEndpoint(node) {
  const value = node?.any !== undefined ? 'any' : text(node?.network) || text(node?.address) || 'any';
  return { values: list(value), not: flag(node, 'not'), port: text(node?.port) };
}

function collectFilterRules(root) {
  const mvc = nodes(root.OPNsense?.Firewall?.Filter?.rules?.rule).map((node, index) => ({
    origin: 'mvc',
    node,
    description: oneLine(node.description),
    position: Number(text(node.sequence)) || 0,
    index,
    disabled: text(node.enabled) === '0',
    action: text(node.action) || 'pass',
    quick: text(node.quick) !== '0',
    interfaces: list(node.interface),
    interfaceNot: flag(node, 'interfacenot'),
    direction: text(node.direction) || 'in',
    source: { values: list(node.source_net), not: flag(node, 'source_not'), port: text(node.source_port) },
    destination: { values: list(node.destination_net), not: flag(node, 'destination_not'), port: text(node.destination_port) },
  })).sort((left, right) => left.position - right.position || left.index - right.index);

  const legacy = nodes(root.filter?.rule).map((node, index) => ({
    origin: 'legacy',
    node,
    description: oneLine(node.descr),
    position: index + 1,
    disabled: flag(node, 'disabled'),
    action: text(node.type) || 'pass',
    // Without a <quick> element, floating rules are last-match and all others quick.
    quick: node.quick !== undefined ? ['1', 'yes'].includes(text(node.quick)) : !flag(node, 'floating'),
    floating: flag(node, 'floating'),
    interfaces: list(node.interface),
    interfaceNot: flag(node, 'interfacenot'),
    direction: text(node.direction) || 'in',
    source: legacyEndpoint(node.source),
    destination: legacyEndpoint(node.destination),
  }));
  return [...mvc, ...legacy];
}

function priorityOf(context, rule) {
  if (rule.priority !== undefined) return rule.priority;
  const single = rule.interfaces.length === 1 && !rule.interfaceNot;
  const group = single ? context.groups.get(rule.interfaces[0]) : null;
  const floating = rule.origin === 'mvc' ? !single : rule.floating;
  if (floating) return 200000;
  if (group) return 300000 + group.sequence;
  // An MVC rule on a built-in VPN group sorts with the groups.
  if (rule.origin === 'mvc' && BUILTIN_GROUPS.has(rule.interfaces[0])) return 300000;
  return 400000;
}

/** Interface list -> zones pf actually loads. `configured` is kept when nothing survives. */
function resolveZones(context, rule, conditions, notes) {
  if (rule.interfaceNot) {
    conditions.push(`inverted interface list (not ${rule.interfaces.join(', ')})`);
    return ['any'];
  }
  if (rule.interfaces.length === 0) return ['any'];
  const zones = [];
  for (const name of rule.interfaces) {
    const members = context.groups.get(name)?.members || [name];
    for (const member of members) {
      if (context.interfaces.get(member)?.enabled) {
        zones.push(member);
      } else if (BUILTIN_GROUPS.has(member) && !context.interfaces.has(member)) {
        ensureZone(context, member, 'OPNsense built-in interface group');
        context.warn(`interfaces/${member}`, `Zone "${member}" is a built-in OPNsense VPN group with no interfaces; assign the SRX tunnel interfaces to it.`);
        zones.push(member);
      } else {
        notes.push(`${context.interfaces.has(member) ? 'disabled' : 'unknown'} interface "${member}" is not loaded`);
      }
    }
  }
  if (zones.length > 0) return unique(zones);
  conditions.push(`no enabled interface (${rule.interfaces.join(', ')})`);
  return unique(rule.interfaces.map(oneLine));
}

/** Builds the intermediate policy (before direction splitting) for one source rule. */
function buildPolicy(context, rule) {
  const { node } = rule;
  const conditions = [...(rule.conditions || [])];
  const notes = [];
  const narrowed = [];
  const family = text(node.ipprotocol) || 'inet';
  const zones = resolveZones(context, rule, conditions, notes);
  const source = resolveField(context, rule.source.values, rule.source.not, family, 'source', conditions, notes, narrowed);
  const destination = resolveField(context, rule.destination.values, rule.destination.not, family, 'destination', conditions, notes, narrowed);
  // Excluding addresses only stays within one family when the other side pins the family.
  if (family !== 'inet46' && source.negate && destination.negate) conditions.push('source and destination both inverted');
  if (family !== 'inet46' && [source, destination].every((side) => !side.wildcard && side.names.every((name) => context.objects.get(name)?.type === 'fqdn'))) {
    conditions.push(`address family ${family} between two hostname lists`);
  }
  const protocol = text(node.protocol);
  const services = resolveServices(context, protocol, rule.destination.port, family, conditions);
  if (rule.source.port) conditions.push(`source port: ${rule.source.port}`);
  for (const key of INEXPRESSIBLE) {
    if (text(node[key])) conditions.push(`${key}: ${oneLine(node[key])}`);
  }
  // State limits only restrict what a pass rule admits.
  for (const key of rule.action === 'pass' ? STATE_LIMITS : []) {
    if (text(node[key])) conditions.push(`${key}: ${oneLine(node[key])}`);
  }
  const action = ACTIONS.get(rule.action);
  if (!action) conditions.push(`unknown action "${oneLine(rule.action)}"`);

  const priority = priorityOf(context, rule);
  const name = rule.description || (rule.origin === 'legacy' ? `legacy-${rule.position}` : `${rule.origin}-${rule.position}`);
  const tags = [`origin:${rule.origin}`, rule.quick ? 'quick' : 'last-match', `priority:${priority}`];
  if (rule.position) tags.push(`source-position:${rule.position}`);
  for (const interfaceName of rule.interfaces) {
    if (context.groups.has(interfaceName)) tags.push(`group:${interfaceName}`);
  }

  return {
    rule,
    priority,
    conditions,
    notes,
    narrowed,
    family,
    zones,
    policy: {
      name,
      src_zones: zones,
      dst_zones: ['any'],
      src_addresses: source.names,
      dst_addresses: destination.names,
      negate_source: source.negate,
      negate_destination: destination.negate,
      applications: [],
      services: unique(services),
      action: action || 'deny',
      log_start: flag(node, 'log'),
      log_end: false,
      description: rule.description,
      tags,
      disabled: Boolean(rule.disabled),
      schedule: '',
      _implicit: Boolean(rule.implicit),
    },
  };
}

/** Why an outbound pass or NAT makes an outbound deny match less in pf than a plain SRX deny would. */
function outboundConditions(context, entry, entries) {
  const reasons = [];
  const { rule, policy, zones } = entry;
  const shares = (other) => other.rule.interfaceNot || other.zones.includes('any') || zones.includes('any')
    || other.zones.some((zone) => zones.includes(zone));
  const position = entries.indexOf(entry);
  for (const [otherPosition, other] of entries.entries()) {
    if (other.rule.action !== 'pass' || other.rule.disabled || !['out', 'any'].includes(other.rule.direction) || !shares(other)) continue;
    const decidesFirst = rule.quick
      ? other.rule.quick && otherPosition < position
      : other.rule.quick || otherPosition > position;
    if (decidesFirst) reasons.push(`outbound pass "${other.policy.name}" is an exception to it`);
  }
  const natted = zones.some((zone) => zone === 'any' ? context.natZones.size > 0 : context.natZones.has(zone));
  if (natted && !(policy.src_addresses.length === 1 && policy.src_addresses[0].startsWith('any'))) {
    reasons.push('pf matches its source after outbound NAT, the SRX before');
  }
  return reasons;
}

/** Disables a policy with unmet conditions and records why. */
function finishPolicy(context, entry, policy, extraConditions = []) {
  const conditions = [...entry.conditions, ...extraConditions];
  const element = `security_policies/${policy.name}`;
  if (entry.notes.length > 0 && !policy.disabled) {
    context.warn(element, `Rule "${policy.name}": ${unique(entry.notes).join('; ')}.`);
  }
  const deny = policy.action !== 'allow';
  if (policy.disabled) return policy;
  if (conditions.length === 0) {
    if (deny && entry.narrowed.length > 0) {
      context.warn(element, `Rule "${policy.name}" is a deny that matches less than in the source: ${unique(entry.narrowed).join('; ')}. A later allow may now pass this traffic.`,
        'Add the missing addresses to the rule.');
    }
    return policy;
  }
  context.warn(element,
    `Rule "${policy.name}" is deactivated; it cannot be expressed exactly: ${unique([...conditions, ...entry.notes]).join('; ')}.`
    + (deny ? ' It is a deny rule, so a later allow could now pass that traffic.' : ''),
    'Rewrite the condition by hand before activating the rule.');
  return { ...policy, disabled: true };
}

/** pf verdict order -> first-match order: quick rules as they are, then last-match rules reversed. */
function buildPolicies(context, rules) {
  const entries = rules
    .map((rule, order) => ({ ...buildPolicy(context, rule), order }))
    .sort((left, right) => left.priority - right.priority || left.order - right.order);
  const firstMatch = [
    ...entries.filter((entry) => entry.rule.quick),
    ...entries.filter((entry) => !entry.rule.quick).reverse(),
  ];
  const outbound = [];
  const inbound = [];
  for (const entry of firstMatch) {
    const { rule, policy } = entry;
    if (rule.gateway) context.warn(`security_policies/${policy.name}`, `Rule "${policy.name}" policy routes through gateway ${rule.gateway}; that routing is not converted.`);
    const both = rule.direction === 'any';
    if (rule.direction !== 'out') {
      inbound.push(finishPolicy(context, entry, { ...policy, name: both ? `${policy.name} (in)` : policy.name }));
    }
    if (rule.direction === 'in') continue;
    if (policy.action === 'allow') {
      // An outbound pass is not a permit: traffic still has to pass inbound.
      context.warn(`security_policies/${policy.name}`, rule.disabled
        ? `Outbound pass rule "${policy.name}" is disabled in the source and was left out.`
        : `Outbound pass rule "${policy.name}" is not in the policy list; an outbound pass does not permit traffic by itself.`);
      continue;
    }
    const converted = finishPolicy(context, entry,
      { ...policy, name: both ? `${policy.name} (out)` : policy.name, src_zones: ['any'], dst_zones: entry.zones },
      outboundConditions(context, entry, entries));
    if (!converted.disabled) {
      context.warn(`security_policies/${converted.name}`, `Rule "${converted.name}" filters outbound; it is placed above the inbound rules so it applies on top of them.`);
    }
    outbound.push(converted);
  }
  return { outbound, inbound };
}

/** Automatic block rules that depend on settings in the backup. */
function automaticRules(root, context) {
  const rules = [];
  const block = (description, interfaces, sourceValues, family, extra = {}) => rules.push({
    origin: 'automatic',
    node: { ipprotocol: family, log: '1' },
    description,
    position: 0,
    priority: 5,
    implicit: true,
    action: 'block',
    quick: true,
    interfaces,
    direction: 'in',
    source: { values: sourceValues, not: false, port: '' },
    destination: { values: ['any'], not: false, port: '' },
    ...extra,
  });
  // The bogon lists are downloaded at runtime, so they behave like any other unresolved alias.
  for (const name of ['bogons', 'bogonsv6']) {
    if (!context.aliases.has(name)) context.aliases.set(name, { type: 'internal', enabled: true, entries: [] });
  }
  if (text(root.OPNsense?.Interfaces?.settings?.disableipv6) === '1') block('block-all-ipv6', [], [], 'inet6', { priority: 1 });
  for (const [key, iface] of context.interfaces) {
    if (!iface.enabled) continue;
    if (iface.blockBogons) block(`block-bogons-${key}`, [key], ['bogons', 'bogonsv6'], 'inet46');
    if (iface.blockPrivate) block(`block-private-${key}`, [key], PRIVATE_NETWORKS, 'inet46');
  }
  return rules;
}

// ---------------------------------------------------------------------------
// NAT
// ---------------------------------------------------------------------------

/** True when the NAT plan could not match an exemption's addresses in full. */
function narrowsExemption(context, sources, destinations, singleDestination) {
  return (singleDestination && destinations.length > 1) || sources.length > 8 || destinations.length > 8
    || [...sources, ...destinations].some((name) => context.objects.get(name)?.type === 'range');
}

/** NAT needs literal addresses: every value must expand to static, non-hostname objects. */
function natAddresses(context, values, family, exemption = false) {
  if (values.length === 0 || values.includes('any')) return ['any'];
  const names = [];
  for (const value of values) {
    const result = resolveValue(context, value, family);
    if (result.problem || result.missing || result.empty || (result.partial && (exemption || !result.unlisted))) return null;
    const alias = context.aliases.get(value);
    names.push(...(alias ? result.names.flatMap((name) => (name === value ? resolveAlias(context, value).leaves : [name])) : result.names));
  }
  return names.some((name) => context.objects.get(name)?.type === 'fqdn') ? null : unique(names);
}

/** Interface list of a NAT rule -> zones pf loads it on; groups are expanded, `skipped` names the rest. */
function natInterfaces(context, interfaces) {
  const members = unique(interfaces.flatMap((name) => context.groups.get(name)?.members || [name]));
  const enabled = (name) => context.interfaces.get(name)?.enabled;
  return { zones: members.filter(enabled), skipped: members.filter((name) => !enabled(name)), members };
}

function warnSkippedInterfaces(context, element, label, { zones, skipped }) {
  if (zones.length === 0 || skipped.length === 0) return;
  context.warn(element, `${label} is not converted for interface(s) ${skipped.join(', ')}: disabled, unknown or a built-in group.`);
}

/**
 * Port forwards: NAT rules plus the filter rules their `pass` option creates.
 * `blocked` holds interfaces with an exemption that could not be expressed, so
 * later forwards there would translate traffic the source leaves alone.
 */
function parsePortForwards(root, context, filterRules) {
  const natRules = [];
  const topAllows = [];
  const translations = [];
  const blocked = new Set();
  const forwards = nodes(root.nat?.rule)
    .map((node, index) => ({ node, index, sequence: Number(text(node.sequence)) || index + 1 }))
    .sort((left, right) => left.sequence - right.sequence || left.index - right.index);

  for (const { node, index, sequence } of forwards) {
    const name = oneLine(node.descr) || `port-forward-${index + 1}`;
    if (flag(node, 'disabled')) {
      context.warn(`nat_rules/${name}`, `Port forward "${name}" is disabled in the source and was left out.`);
      continue;
    }
    const nordr = flag(node, 'nordr');
    const interfaces = list(node.interface);
    const bound = natInterfaces(context, interfaces);
    const { zones, members } = bound;
    const family = text(node.ipprotocol) || 'inet46';
    const source = legacyEndpoint(node.source);
    const destination = legacyEndpoint(node.destination);
    const protocol = text(node.protocol).toLowerCase();
    const sources = natAddresses(context, source.values, family, nordr);
    const destinations = natAddresses(context, destination.values, family, nordr);
    const targetValue = text(node.target);
    const targets = nordr || !targetValue ? [] : natAddresses(context, [targetValue], family);
    const ports = destination.port ? portList(context, destination.port) : [null];
    const localPort = text(node['local-port']);
    const localPorts = localPort ? portList(context, localPort) : null;
    const keepsPort = !localPort || localPort === destination.port;

    const problems = [];
    if (zones.length === 0) problems.push('no enabled interface');
    if (!sources) problems.push('its source is not a static address');
    if (!destinations) problems.push('its destination is not a static address');
    if (source.not || destination.not) problems.push('inverted address');
    if (source.port) problems.push('source port match');
    if (text(node.tagged)) problems.push('tag match');
    if (family === 'inet6' && sources?.includes('any') && destinations?.includes('any')) problems.push('IPv6-only rule with no IPv6 address to match');
    if (!['', 'any', 'tcp', 'udp', 'tcp/udp'].includes(protocol)) problems.push(`protocol ${protocol}`);
    if (!ports || ports.length === 0 || (destination.port && !['tcp', 'udp', 'tcp/udp'].includes(protocol))) problems.push('unknown destination port');
    if (!nordr && !targets) problems.push('its target is not a static address');
    if (!nordr && targets && targets.length !== 1) problems.push('it needs exactly one target address');
    if (!nordr && !keepsPort && (localPorts?.length !== 1 || localPorts[0].includes('-') || ports?.some((port) => !port || port.includes('-')))) {
      problems.push('port range translation');
    }
    if (nordr && sources && destinations && narrowsExemption(context, sources, destinations, true)) problems.push('its address list is too large to exempt exactly');
    const shadowed = !nordr && members.some((iface) => blocked.has(iface));
    if (shadowed) problems.push('an earlier NAT exemption on its interface could not be converted');

    const passOption = text(node.pass);
    const usable = problems.length === 0;
    if (!usable) {
      context.warn(`nat_rules/${name}`, `Port forward "${name}" was not converted: ${problems.join('; ')}.`, 'Build this destination NAT rule by hand.');
      if (nordr) members.forEach((iface) => blocked.add(iface));
    }
    warnSkippedInterfaces(context, `nat_rules/${name}`, `Port forward "${name}"`, bound);

    const protocols = protocol === 'tcp/udp' ? ['tcp', 'udp'] : [protocol === 'any' ? '' : protocol];
    if (usable) {
      for (const single of protocols) {
        for (const port of ports) {
          natRules.push({
            name: protocols.length * ports.length > 1 ? `${name}-${single}-${port}` : name,
            type: 'destination',
            src_zones: zones,
            dst_zones: ['any'],
            src_addresses: sources,
            dst_addresses: destinations,
            translated_src: null,
            translated_dst: nordr ? null : targets[0],
            translated_port: nordr || keepsPort ? null : localPorts[0],
            match_port: port,
            match_protocol: single || null,
            ...(nordr ? { no_rdr: true } : {}),
            description: name,
          });
        }
      }
    }

    const translation = !nordr && targets ? {
      name,
      index,
      zones,
      sources: source.not ? [] : source.values,
      targets,
      ports: keepsPort ? ports : localPorts,
      protocols: ['tcp', 'udp'].includes(protocol) ? [protocol] : ['tcp', 'udp'],
      pass: passOption === 'pass' && usable,
    } : null;
    if (translation) translations.push(translation);

    if (nordr || !['pass', 'rule'].includes(passOption)) continue;
    // The filter sees the address and port after translation, as the SRX does.
    const rule = {
      origin: 'nat',
      node: { ipprotocol: text(node.ipprotocol), protocol, log: node.log },
      description: name,
      position: sequence,
      priority: passOption === 'pass' ? 0 : 500000,
      action: 'pass',
      quick: true,
      interfaces,
      direction: 'in',
      source,
      destination: { values: [targetValue], not: false, port: keepsPort ? destination.port : localPort },
      conditions: usable ? [] : [`its port forward was not converted (${problems.join('; ')})`],
      dropUntranslated: passOption === 'pass',
      translation,
    };
    (passOption === 'pass' ? topAllows : filterRules).push(rule);
  }
  return { natRules, topAllows, translations };
}

/** True when an address object name covers another one's address (both static). */
function addressesOverlap(context, left, right) {
  const [first, second] = [left, right].map((name) => context.objects.get(name)?.value.split('/'));
  if (!first || !second) return false;
  const bits = Math.min(Number(first[1]), Number(second[1]));
  return networkOf(first[0], String(bits)) === networkOf(second[0], String(bits));
}

function portsOverlap(left, right) {
  const bounds = (range) => (range ? range.split('-').map(Number) : [1, 65535]);
  return (left || [null]).some((one) => (right || [null]).some((other) => {
    const [low, high = low] = bounds(one);
    const [otherLow, otherHigh = otherLow] = bounds(other);
    return low <= otherHigh && otherLow <= high;
  }));
}

/**
 * The SRX permit of a "pass" forward matches the translated address, so it also
 * admits its source through any other NAT rule that reaches the same service.
 */
function deactivateSharedPassPermits(context, forwards, oneToOne) {
  for (const rule of forwards.topAllows) {
    const own = rule.translation;
    if (!own) continue;
    const sameServer = (name) => own.targets.some((target) => addressesOverlap(context, name, target));
    const sharedForwards = forwards.translations.filter((other) => other.index !== own.index
      && other.zones.some((zone) => own.zones.includes(zone))
      && other.targets.some(sameServer)
      && portsOverlap(own.ports, other.ports)
      && other.protocols.some((protocol) => own.protocols.includes(protocol))
      // A pass forward that already admits this source on these zones adds nothing.
      && !(other.pass && own.zones.every((zone) => other.zones.includes(zone))
        && (other.sources.includes('any') || own.sources.every((source) => other.sources.includes(source)))));
    const pairs = oneToOne.filter((nat) => nat.type === 'static' && nat.src_zones.some((zone) => own.zones.includes(zone))
      && sameServer(nat.translated_src.address));
    const names = [...sharedForwards, ...pairs].map((other) => `"${other.name}"`);
    if (names.length > 0) rule.conditions.push(`NAT rule(s) ${unique(names).join(', ')} translate to the same server and port, and the SRX policy cannot tell them apart`);
  }
}

/** Interfaces on which pf translates the source of outbound traffic, and the rules that do it. */
function parseOutboundNat(root, context) {
  const mode = text(root.nat?.outbound?.mode) || 'automatic';
  const natRules = [];
  const manualActive = mode === 'hybrid' || mode === 'advanced';
  let exemptionLost = false;

  const mvc = nodes(root.OPNsense?.Firewall?.Filter?.snatrules?.rule)
    .sort((left, right) => (Number(text(left.sequence)) || 0) - (Number(text(right.sequence)) || 0))
    .map((node) => ({
      node,
      name: oneLine(node.description),
      disabled: text(node.enabled) === '0',
      source: { values: list(node.source_net), not: flag(node, 'source_not'), port: text(node.source_port) },
      destination: { values: list(node.destination_net), not: flag(node, 'destination_not'), port: text(node.destination_port) },
    }));
  const legacy = nodes(root.nat?.outbound?.rule).map((node) => ({
    node,
    name: oneLine(node.descr),
    disabled: flag(node, 'disabled'),
    source: { ...legacyEndpoint(node.source), port: text(node.sourceport) || text(node.source?.port) },
    destination: { ...legacyEndpoint(node.destination), port: text(node.dstport) || text(node.destination?.port) },
  }));

  for (const [index, entry] of [...mvc, ...legacy].entries()) {
    const { node, source, destination } = entry;
    const name = entry.name || `outbound-${index + 1}`;
    const element = `nat_rules/${name}`;
    if (entry.disabled || !manualActive) {
      context.warn(element, entry.disabled
        ? `Manual NAT rule "${name}" is disabled in the source and was left out.`
        : `Manual NAT rule "${name}" is inactive in outbound mode ${mode} and was left out.`);
      continue;
    }
    const bound = natInterfaces(context, list(node.interface));
    const { zones } = bound;
    const family = text(node.ipprotocol) || 'inet';
    const noNat = flag(node, 'nonat');
    const sources = natAddresses(context, source.values, family, noNat);
    const destinations = natAddresses(context, destination.values, family, noNat);
    const protocol = text(node.protocol).toLowerCase();
    const ports = destination.port ? portList(context, destination.port) : [];
    const target = text(node.target);
    const ownInterface = !target || zones.some((zone) => target === `${zone}ip`);
    const targets = noNat || ownInterface ? [] : natAddresses(context, [target], family);

    const problems = [];
    if (zones.length === 0) problems.push('no enabled interface');
    if (!sources) problems.push('its source is not a static address');
    if (!destinations) problems.push('its destination is not a static address');
    if (source.not || destination.not) problems.push('inverted address');
    if (source.port) problems.push('source port match');
    if (text(node.tagged)) problems.push('tag match');
    if (family === 'inet6' && sources?.includes('any') && destinations?.includes('any')) problems.push('IPv6-only rule with no IPv6 address to match');
    if (!['', 'any', 'tcp', 'udp'].includes(protocol)) problems.push(`protocol ${protocol}`);
    if (!ports || (destination.port && ports.length === 0)) problems.push('its destination port is unknown, disabled or empty');
    if (!targets || targets.includes('any')) problems.push('its translation address is not static');
    if (noNat && sources && destinations && narrowsExemption(context, sources, destinations, false)) problems.push('its address list is too large to exempt exactly');
    if (exemptionLost && !noNat) problems.push('an earlier NAT exemption could not be converted');
    if (problems.length > 0) {
      context.warn(element, `Outbound NAT rule "${name}" was not converted: ${problems.join('; ')}.`, 'Build this source NAT rule by hand.');
      if (noNat) exemptionLost = true;
      continue;
    }
    warnSkippedInterfaces(context, element, `Outbound NAT rule "${name}"`, bound);
    if (flag(node, 'staticnatport')) context.warn(element, `Outbound NAT rule "${name}" keeps the source port; the SRX rule translates it.`);
    natRules.push({
      name,
      type: 'source',
      src_zones: ['any'],
      dst_zones: zones,
      src_addresses: sources,
      dst_addresses: destinations,
      translated_src: noNat ? { type: 'no-nat' }
        : ownInterface ? { type: 'interface' } : { type: 'dynamic-ip-pool', addresses: targets },
      translated_dst: null,
      translated_port: null,
      ...(protocol === 'tcp' || protocol === 'udp' ? { match_protocol: protocol } : {}),
      ...(ports.length > 0 ? { match_ports: ports } : {}),
      description: name,
    });
  }

  if (mode !== 'automatic' && mode !== 'hybrid') return natRules;
  if (exemptionLost) {
    context.warn('nat_rules/automatic', 'Automatic outbound NAT was not converted: an earlier NAT exemption could not be converted.');
    return natRules;
  }
  const inside = [...context.interfaces].filter(([, iface]) => iface.enabled && !iface.hasGateway);
  const networks = natAddresses(context, inside.filter(([, iface]) => iface.ip && !iface.dynamic).map(([key]) => key), 'inet');
  const outside = [...context.interfaces].filter(([, iface]) => iface.enabled && iface.hasGateway);
  if (!networks || networks.includes('any') || outside.length === 0) {
    context.warn('nat_rules/automatic', 'Automatic outbound NAT was not converted: it needs an interface with a gateway and one without a gateway that has a static IPv4 address.',
      'Build the source NAT rules by hand.');
    return natRules;
  }
  const unaddressed = inside.filter(([, iface]) => !iface.ip || iface.dynamic).map(([key]) => key);
  if (unaddressed.length > 0) context.warn('nat_rules/automatic', `Automatic outbound NAT leaves out ${unaddressed.join(', ')}: no static IPv4 address.`);
  for (const [key] of outside) {
    // Junos takes at most eight source addresses per NAT rule.
    for (let start = 0; start < networks.length; start += 8) {
      natRules.push({
        name: start === 0 ? `automatic-outbound-${key}` : `automatic-outbound-${key}-${(start / 8) + 1}`,
        type: 'source',
        src_zones: ['any'],
        dst_zones: [key],
        src_addresses: networks.slice(start, start + 8),
        dst_addresses: ['any'],
        translated_src: { type: 'interface' },
        translated_dst: null,
        translated_port: null,
        description: 'Automatic outbound NAT (derived from interface settings)',
      });
    }
  }
  context.warn('nat_rules/automatic', 'Automatic outbound NAT is derived from the static interface networks; VPN pools and static-port IKE are not converted.');
  return natRules;
}

function parseOneToOne(root, context) {
  const natRules = [];
  const sequenceOf = (node) => Number(text(node.sequence)) || 0;
  const ordered = nodes(root.OPNsense?.Firewall?.Filter?.onetoone?.rule).sort((left, right) => sequenceOf(left) - sequenceOf(right));
  for (const [index, node] of ordered.entries()) {
    const name = oneLine(node.description) || `one-to-one-${index + 1}`;
    const element = `nat_rules/${name}`;
    if (text(node.enabled) === '0') {
      context.warn(element, `One-to-one NAT rule "${name}" is disabled in the source and was left out.`);
      continue;
    }
    const bound = natInterfaces(context, text(node.interface) ? list(node.interface) : ['wan']);
    const { zones } = bound;
    const external = text(node.external);
    const inside = natAddresses(context, list(node.source_net), 'inet46');
    const destinations = natAddresses(context, list(node.destination_net), 'inet46');
    if (zones.length === 0 || !inside || inside.includes('any') || !destinations || !isAddressLiteral(external)
        || flag(node, 'source_not') || flag(node, 'destination_not')) {
      context.warn(element, `One-to-one NAT rule "${name}" was not converted: it needs an enabled interface and plain static addresses.`, 'Build this NAT rule by hand.');
      continue;
    }
    warnSkippedInterfaces(context, element, `One-to-one NAT rule "${name}"`, bound);
    addLiteral(context, external, external, false);
    const fields = buildStaticNatFields({
      name,
      privateAddresses: inside,
      publicAddresses: [external],
      destinationFilter: destinations,
      insideZones: ['any'],
      outsideZones: zones,
      bidirectional: (text(node.type) || 'binat') === 'binat',
      warnings: context.warnings,
    });
    if (fields) natRules.push({ name, type: 'static', ...fields, translated_dst: null, translated_port: null, description: name });
  }
  return natRules;
}

// ---------------------------------------------------------------------------
// Gateways and static routes
// ---------------------------------------------------------------------------

function parseGateways(root) {
  return [...nodes(root.OPNsense?.Gateways?.gateway_item), ...nodes(root.gateways?.gateway_item)].map((node) => ({
    name: text(node.name),
    address: text(node.gateway),
    interface: text(node.interface),
    isDefault: flag(node, 'defaultgw'),
    disabled: flag(node, 'disabled'),
  }));
}

function parseStaticRoutes(root, context) {
  const routes = [];
  const add = (destination, nextHop, type, description) => routes.push({
    destination, next_hop: nextHop, next_hop_type: type, description, vrf: '', interface: '',
  });
  for (const node of nodes(root.staticroutes?.route)) {
    const network = text(node.network);
    const element = `static_routes/${oneLine(network)}`;
    const gatewayName = text(node.gateway);
    const gateway = context.gateways.find((item) => item.name === gatewayName);
    if (flag(node, 'disabled')) {
      context.warn(element, `Static route to ${oneLine(network)} is disabled in the source and was left out.`);
    } else if (!IPV4.test(network)) {
      // shortcut: the SRX emitters have no inet6.0 rib, so IPv6 routes are listed only.
      context.warn(element, `Static route to ${oneLine(network)} was not converted (IPv6 or alias destination).`, 'Add this route by hand.');
    } else if (/^Null[46]$/i.test(gatewayName)) {
      add(network, '', 'discard', oneLine(node.descr));
    } else if (!gateway || gateway.disabled || !IPV4.test(gateway.address)) {
      context.warn(element, `Static route to ${network} was not converted: gateway "${oneLine(gatewayName)}" has no static address.`, 'Add this route by hand.');
    } else {
      add(network, gateway.address, 'ip-address', oneLine(node.descr));
    }
  }
  const fallback = context.gateways.find((item) => item.isDefault && !item.disabled && IPV4.test(item.address));
  if (fallback && !routes.some((route) => route.destination === '0.0.0.0/0')) {
    add('0.0.0.0/0', fallback.address, 'ip-address', `Default gateway ${oneLine(fallback.name)}`);
    context.warn('static_routes/default', `Default route derived from gateway ${oneLine(fallback.name)}.`);
  }
  for (const item of context.gateways.filter((gateway) => gateway.isDefault && !gateway.disabled && !IPV4.test(gateway.address))) {
    context.warn('static_routes/default', `Default gateway ${oneLine(item.name)} was not converted: it has no static IPv4 address.`, 'Add the default route by hand.');
  }
  return routes;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Parses an OPNsense config.xml backup into the intermediate JSON schema.
 *
 * @param {string} configText - Raw config.xml
 * @returns {{ intermediateConfig: Object, warnings: Object[], parseStats: Object }}
 * @throws {Error} For pfSense, encrypted, malformed or non-OPNsense input
 */
export function parseOpnsenseConfig(configText) {
  if (detectVendor(configText).vendor === 'pfsense') {
    throw new Error('This is a pfSense configuration (root <pfsense>). pfSense is not supported; only OPNsense config.xml backups are.');
  }
  if (configText.trim().startsWith('---- BEGIN')) {
    throw new Error('This backup is encrypted. Export an unencrypted OPNsense config.xml.');
  }
  const validation = XMLValidator.validate(configText);
  if (validation !== true) {
    throw new Error(`Failed to parse XML: ${validation.err.msg} (line ${validation.err.line})`);
  }
  const root = xmlParser.parse(configText).opnsense;
  if (!root || typeof root !== 'object') throw new Error('Invalid OPNsense config: missing <opnsense> root element');

  const warnings = [];
  const context = {
    warnings,
    warn: (element, message, suggestion = '') => warnings.push(createWarning('warning', scrub(element), scrub(message.replace(/[\r\n]+/g, ' ')), suggestion)),
    gateways: parseGateways(root),
    interfaces: new Map(),
    groups: new Map(),
    zones: [],
    intermediateInterfaces: [],
    aliases: new Map(),
    resolved: new Map(),
    objects: new Map(),
    addressGroups: [],
    services: new Map(),
    serviceGroups: new Map(),
    natZones: new Set(),
  };

  parseInterfaces(root, context);
  parseInterfaceGroups(root, context);
  parseAliases(root, context);

  const filterRules = collectFilterRules(root);
  for (const rule of filterRules) {
    const gateway = text(rule.node.gateway);
    if (gateway && !rule.disabled) rule.gateway = oneLine(gateway);
  }
  const forwards = parsePortForwards(root, context, filterRules);
  const oneToOne = parseOneToOne(root, context);
  const outbound = parseOutboundNat(root, context);
  const natRules = [...forwards.natRules, ...oneToOne, ...outbound];
  for (const rule of outbound) {
    if (rule.translated_src.type !== 'no-nat') rule.dst_zones.forEach((zone) => context.natZones.add(zone));
  }
  for (const rule of oneToOne) {
    [...(rule.type === 'source' ? rule.dst_zones : rule.src_zones)].forEach((zone) => context.natZones.add(zone));
  }

  deactivateSharedPassPermits(context, forwards, oneToOne);
  const automatic = automaticRules(root, context);
  const filtered = buildPolicies(context, [...automatic, ...filterRules]);
  // "pass" port forwards skip the inbound rules; an outbound block still applies, so it stays above them.
  const top = buildPolicies(context, forwards.topAllows).inbound
    .map((policy) => ({ ...policy, _drop_untranslated: true }));
  const securityPolicies = [
    ...filtered.outbound,
    ...top,
    ...filtered.inbound,
    {
      name: 'default-deny', src_zones: ['any'], dst_zones: ['any'], src_addresses: ['any'], dst_addresses: ['any'],
      negate_source: false, negate_destination: false, applications: [], services: ['any'], action: 'deny',
      log_start: true, log_end: false, description: 'OPNsense default deny', tags: ['origin:automatic'],
      disabled: false, schedule: '', _implicit: true,
    },
  ];
  const seen = new Map();
  securityPolicies.forEach((policy, index) => {
    const count = (seen.get(policy.name) || 0) + 1;
    seen.set(policy.name, count);
    if (count > 1) policy.name = `${policy.name} #${count}`;
    policy._rule_index = index;
  });
  const staticRoutes = parseStaticRoutes(root, context);

  if (flag(root.system, 'disablefilter')) {
    context.warn('system', 'The packet filter is disabled on the source firewall; these rules are not enforced there. They are converted as configured.');
  }
  if (flag(root.filter, 'bypassstaticroutes')) {
    context.warn('system', 'Static route filter bypass adds inbound passes that are not in the policy list.');
  }
  context.warn('system', 'Rules were reordered to first-match form; original position and quick state are in the tags. Other automatic OPNsense rules (anti-lockout, ICMPv6, DHCP, CARP, lockout tables) are not converted.');
  const absent = NOT_CONVERTED.filter(([, paths]) => paths.some((path) => at(root, path))).map(([label]) => label);
  if (absent.length > 0) context.warn('not-converted', `Not converted: ${absent.join(', ')}.`, 'Configure these on the SRX by hand.');

  const intermediateConfig = {
    zones: context.zones,
    interfaces: context.intermediateInterfaces,
    address_objects: [...context.objects.values()],
    address_groups: context.addressGroups,
    service_objects: [...context.services.values()],
    service_groups: [...context.serviceGroups.values()],
    security_policies: securityPolicies,
    nat_rules: natRules,
    applications: [],
    application_groups: [],
    schedules: [],
    security_profile_objects: [],
    external_lists: [],
    vpn_tunnels: [],
    lag_interfaces: [],
    routing_contexts: [{ name: 'default', type: 'default', virtual_routers: [], zones: [] }],
    static_routes: staticRoutes,
    bgp_config: [],
    ospf_config: [],
    ospf3_config: [],
    evpn_config: [],
    vxlan_config: [],
    target_context: null,
    transparent_mode: false,
    bridge_domains: [],
    l2_interfaces: [],
    vwire_pairs: [],
    metadata: {
      source_vendor: 'opnsense',
      default_interface_mappings: defaultInterfaceMappings(context),
      source_version: '',
      export_date: new Date().toISOString(),
      rule_count: securityPolicies.length,
      nat_rule_count: natRules.length,
      object_count: context.objects.size + context.services.size,
      zone_count: context.zones.length,
      interface_count: context.intermediateInterfaces.length,
      vpn_tunnel_count: 0,
      syslog_server_count: 0,
      dhcp_config_count: 0,
      qos_profile_count: 0,
      routing_context_count: 1,
      static_route_count: staticRoutes.length,
      ha_enabled: false,
      multi_vsys: false,
    },
  };

  return { intermediateConfig, warnings, parseStats: intermediateConfig.metadata };
}
