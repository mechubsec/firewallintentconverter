/**
 * SonicWall SonicOS 7 Configuration Parser
 * =========================================
 *
 * Parses SonicWall SonicOS 7 firewall configurations into the vendor-neutral
 * intermediate JSON schema.
 *
 * Handles two input formats:
 *   - REST API JSON (combined /api/sonicos/* endpoint exports)
 *   - CLI text (`show current-config` output) as a fallback
 *
 * SonicWall is zone-based (like SRX), which makes zone mapping straightforward.
 *
 * Supported config elements:
 *   - Zones (trusted, untrusted, public, custom)
 *   - Interfaces (X0, X1, etc. with IP assignment)
 *   - Address objects (host, network, range, FQDN, MAC)
 *   - Address groups
 *   - Service objects (protocol + port range)
 *   - Service groups
 *   - Access rules (security policies)
 *   - NAT policies (source, destination, and combined)
 *   - Route policies (static routes)
 */

import {
  createWarning, mapAppToJunos, mapServiceToJunos, safeJsonParse, detectIpVersion, isPredefEquivalent,
  JUNOS_PREDEFINED_APPS,
} from './parser-utils.js';


// ---------------------------------------------------------------------------
// Built-in SonicWall Objects
// ---------------------------------------------------------------------------

/**
 * SonicWall predefined objects that appear in rules but not in object exports.
 * Value of null means the object will resolve to an interface IP/subnet at
 * runtime; 'any' means it maps directly to the intermediate 'any' keyword.
 */
const SONICWALL_BUILTINS = {
  'Any': 'any',
  'X0 IP': null,
  'X0 Subnet': null,
  'X1 IP': null,
  'X1 Subnet': null,
  'X2 IP': null,
  'X2 Subnet': null,
  'X3 IP': null,
  'X3 Subnet': null,
  'WAN Primary IP': null,
  'Firewalled Subnets': null,
};


// ---------------------------------------------------------------------------
// Main Parser Entry Point
// ---------------------------------------------------------------------------

/**
 * Parses a SonicWall SonicOS configuration into the intermediate JSON schema.
 *
 * @param {string} configText - Raw SonicWall configuration (JSON or CLI text)
 * @returns {{ intermediateConfig: Object, warnings: Object[], parseStats: Object }}
 */
export function parseSonicWallConfig(configText) {
  const warnings = [];
  const trimmed = configText.trim();

  if (isSettingsExport(trimmed)) {
    warnings.push(createWarning('warning', 'parse/format',
      'This looks like a SonicWall .exp settings export, which is not supported; no access rules were read',
      'Provide "show current-config" CLI output or SonicOS API JSON instead'));
    return buildEmptyResult(warnings);
  }

  // Auto-detect JSON vs CLI format
  const result = trimmed.startsWith('{') ? parseJsonFormat(trimmed, warnings) : parseCliFormat(trimmed, warnings);
  if (result.intermediateConfig.security_policies.length === 0) {
    warnings.push(createWarning('warning', 'parse/format', 'No access rules were read from this input',
      'Provide "show current-config" CLI output or SonicOS API JSON that includes access rules'));
  }
  return result;
}

/** True for a `.exp` preferences export: base64 (possibly URL-encoded) "key=value&..." text. */
function isSettingsExport(text) {
  if (!/^[A-Za-z0-9+/=%\s]{40,}$/.test(text)) return false;
  try {
    const head = decodeURIComponent(text.replace(/\s/g, '')).slice(0, 400);
    const decoded = atob(head.slice(0, head.length - (head.length % 4)));
    return /^[\w-]+=[^&]*&[\w-]+=/.test(decoded);
  } catch {
    return false;
  }
}


// ---------------------------------------------------------------------------
// JSON Format Parser
// ---------------------------------------------------------------------------

function parseJsonFormat(text, warnings) {
  let config;
  try {
    config = safeJsonParse(text);
  } catch (e) {
    warnings.push(createWarning('warning', 'parse', `JSON parse error: ${e.message}`, 'Verify the JSON export is complete and well-formed'));
    return buildEmptyResult(warnings);
  }

  dropUnreadableEntries(config, warnings);

  // Parse each section
  const zones = parseJsonZones(config, warnings);
  const interfaces = parseJsonInterfaces(config, warnings);
  const addressObjects = parseJsonAddressObjects(config, warnings);
  const addressGroups = parseJsonAddressGroups(config, warnings);
  const serviceObjects = parseJsonServiceObjects(config, warnings);
  const serviceGroups = parseJsonServiceGroups(config, warnings);
  const declaredServices = new Set([...safeArray(config.service_objects), ...serviceGroups]
    .map(entry => entry.name).filter(Boolean));
  const securityPolicies = parseJsonAccessRules(config, warnings);
  const natRules = parseJsonNatPolicies(config, {
    serviceObjects, declaredServices, addressObjects, addressGroups,
    ...natTopology(interfaces, [...zones, ...securityPolicies.flatMap(policy => [...policy.src_zones, ...policy.dst_zones])]),
  }, warnings);
  const staticRoutes = parseJsonRoutePolicies(config, addressObjects, warnings);

  deactivateUnfaithfulRules(securityPolicies, {
    addressObjects, addressGroups, serviceObjects, serviceGroups,
    declaredServices,
  }, warnings);

  // Normalize interfaces to standard schema
  const normalizedInterfaces = interfaces.map(iface => ({
    name: iface.name,
    ip: iface.ip,
    zone: iface.zone,
    vlan: iface.vlan || '',
    type: iface.vlan ? 'vlan' : 'physical',
    description: iface.comment || '',
    status: iface.enabled ? 'up' : 'shutdown',
    speed: '',
  }));

  // Parse LAG / aggregate interfaces from JSON
  const lagInterfaces = parseSonicwallLagInterfaces(config, warnings);

  // Detect version if present
  const version = config.firmware_version || config.version || '';

  const intermediateConfig = {
    zones,
    address_objects: addressObjects,
    address_groups: addressGroups,
    service_objects: serviceObjects,
    service_groups: serviceGroups,
    security_policies: securityPolicies,
    nat_rules: natRules,
    applications: [],
    application_groups: [],
    schedules: [],
    security_profile_objects: [],
    external_lists: [],
    vpn_tunnels: [],
    ha_config: null,
    screen_config: [],
    syslog_config: [],
    snmp_config: [],
    aaa_config: [],
    dhcp_config: [],
    qos_config: [],
    flow_monitoring_config: { collectors: [], sampling: { input_rate: 1000, run_length: 0, interfaces: [] }, templates: [] },
    interfaces: normalizedInterfaces,
    lag_interfaces: lagInterfaces,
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
    _sonicwall: {
      builtinObjects: Object.keys(SONICWALL_BUILTINS),
    },
    metadata: {
      source_vendor: 'sonicwall',
      source_version: version,
      export_date: new Date().toISOString(),
      rule_count: securityPolicies.length,
      nat_rule_count: natRules.length,
      object_count: addressObjects.length + serviceObjects.length,
      zone_count: zones.length,
      interface_count: normalizedInterfaces.length,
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

  return {
    intermediateConfig,
    warnings,
    parseStats: intermediateConfig.metadata,
  };
}


const SECTIONS = [
  'zones', 'interfaces', 'address_objects', 'address_groups', 'service_objects', 'service_groups',
  'access_rules', 'access_rule', 'nat_policies', 'route_policies',
];
const FAMILIES = ['ipv4', 'ipv6', 'mac', 'fqdn'];
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);

/**
 * Removes entries that are not objects (with a warning) and makes the text
 * fields every section parser reads either strings or absent. Mutates `config`.
 */
function dropUnreadableEntries(config, warnings) {
  for (const section of SECTIONS) {
    if (config[section] === undefined) continue;
    const skip = () => warnings.push(createWarning('warning', section,
      `An entry in "${section}" is not readable and was skipped`
        + (section.startsWith('access_rule') ? '; if it was a deny, a later allow could now pass that traffic' : ''),
      'Check the export and add the entry by hand'));
    const records = list => safeArray(list === null ? [null] : list).filter(item => {
      if (!isRecord(item)) {
        skip();
        return false;
      }
      for (const key of ['name', 'comment', 'from', 'to', 'security_type']) {
        if (typeof item[key] === 'number') item[key] = String(item[key]);
        else if (item[key] !== undefined && typeof item[key] !== 'string') delete item[key];
      }
      return true;
    });
    const families = item => {
      for (const family of FAMILIES) {
        // "mac" is also a plain field of interface entries
        if (isRecord(item[family]) || Array.isArray(item[family]) || item[family] === null) {
          item[family] = records(item[family]);
        }
      }
      return item;
    };

    const value = config[section];
    if (Array.isArray(value)) config[section] = records(value).map(families);
    else if (isRecord(value) && section !== 'zones') families(value);
    else {
      skip();
      delete config[section];
    }
  }
}


// ---------------------------------------------------------------------------
// JSON Section Parsers
// ---------------------------------------------------------------------------

/**
 * Parses zones from SonicWall JSON export.
 * Maps SonicWall security_type to intermediate zone types:
 *   trusted   -> trust
 *   untrusted -> untrust
 *   public    -> dmz
 *   others    -> kept as-is
 */
function parseJsonZones(config, warnings) {
  const zones = [];
  const rawZones = config.zones || [];

  for (const z of rawZones) {
    const name = z.name || '';
    if (!name) continue;

    const secType = (z.security_type || '').toLowerCase();
    let mappedType = secType;
    if (secType === 'trusted') mappedType = 'trust';
    else if (secType === 'untrusted') mappedType = 'untrust';
    else if (secType === 'public') mappedType = 'dmz';

    zones.push({
      name,
      description: `SonicWall zone (${secType || 'custom'})`,
      interfaces: [],
      _sonicwall: {
        securityType: secType,
        uuid: z.uuid || '',
      },
    });
  }

  return zones;
}

/**
 * Parses interfaces from SonicWall JSON export.
 * Handles the nested ip_assignment.mode.static structure.
 */
function parseJsonInterfaces(config, warnings) {
  const interfaces = [];
  const rawInterfaces = familyItems(config.interfaces, 'ipv4');

  // Build IPv6 lookup from config.interfaces.ipv6 if present
  const ipv6Map = {};
  const rawIpv6 = familyItems(config.interfaces, 'ipv6');
  for (const iface6 of rawIpv6) {
    const name = iface6.name || '';
    if (!name) continue;
    const staticCfg = iface6.ip_assignment?.mode?.static;
    if (staticCfg) {
      const addr6 = staticCfg.ip || '';
      const prefix = staticCfg.prefix_length || staticCfg.prefix || '';
      if (addr6) {
        ipv6Map[name] = prefix ? `${addr6}/${prefix}` : addr6;
      }
    }
  }

  for (const iface of rawInterfaces) {
    const name = iface.name || '';
    if (!name) continue;

    let ip = '';
    const staticConfig = iface.ip_assignment?.mode?.static;
    if (staticConfig) {
      const addr = staticConfig.ip || '';
      const mask = staticConfig.netmask || '255.255.255.255';
      const cidr = swMaskToCidr(mask);
      if (addr && cidr !== null) {
        ip = `${addr}/${cidr}`;
      }
    }

    // Determine zone from interface config
    const zone = iface.zone || iface.ip_assignment?.zone || '';

    interfaces.push({
      name,
      ip,
      ipv6: ipv6Map[name] || '',
      zone,
      enabled: iface.enabled !== false && iface.shutdown_port !== true,
      comment: iface.comment || iface.description || '',
      vlan: iface.vlan || '',
    });

    // Associate interface with its zone
    // (Done in a post-processing step below if zones were already parsed)
  }

  return interfaces;
}

/**
 * Parses address objects from SonicWall JSON export.
 * Handles ipv4 (host, network, range) and fqdn subtypes.
 * MAC address objects are skipped with a warning.
 */
function parseJsonAddressObjects(config, warnings) {
  const objects = [];
  const addrObjs = config.address_objects;

  // IPv4 address objects
  const ipv4Objs = familyItems(addrObjs, 'ipv4');
  for (const obj of ipv4Objs) {
    const name = obj.name || '';
    if (!name) continue;

    if (obj.host && obj.host.ip) {
      objects.push({
        name,
        type: 'host',
        value: `${obj.host.ip}/32`,
        description: obj.description || '',
        tags: [],
      });
    } else if (obj.network && (obj.network.subnet || obj.network.ip) && swMaskToCidr(obj.network.mask) !== null) {
      const cidr = swMaskToCidr(obj.network.mask);
      objects.push({
        name,
        type: 'network',
        value: `${obj.network.subnet || obj.network.ip}/${cidr}`,
        description: obj.description || '',
        tags: [],
      });
    } else if (obj.range && obj.range.begin) {
      objects.push({
        name,
        type: 'range',
        value: `${obj.range.begin}-${obj.range.end || obj.range.begin}`,
        description: obj.description || '',
        tags: [],
      });
    } else {
      warnUnusableAddress(name, warnings);
    }
  }

  // IPv6 address objects (if present)
  const ipv6Objs = familyItems(addrObjs, 'ipv6');
  for (const obj of ipv6Objs) {
    const name = obj.name || '';
    if (!name) continue;

    if (obj.host && obj.host.ip) {
      objects.push({
        name,
        type: 'host',
        value: `${obj.host.ip}/128`,
        description: obj.description || '',
        tags: [],
      });
    } else if (obj.network && (obj.network.subnet || obj.network.ip)
      && swMaskToCidr(obj.network.mask ?? obj.network.prefix, 128) !== null) {
      const prefix = swMaskToCidr(obj.network.mask ?? obj.network.prefix, 128);
      objects.push({
        name,
        type: 'network',
        value: `${obj.network.subnet || obj.network.ip}/${prefix}`,
        description: obj.description || '',
        tags: [],
      });
    } else {
      warnUnusableAddress(name, warnings);
    }
  }

  // FQDN address objects
  const fqdnObjs = familyItems(addrObjs, 'fqdn');
  for (const obj of fqdnObjs) {
    const name = obj.name || '';
    if (!name) continue;

    const domain = obj.domain || '';
    if (domain) {
      objects.push({
        name,
        type: 'fqdn',
        value: domain,
        description: obj.description || '',
        tags: [],
      });
      warnings.push(createWarning(
        'info',
        `address/${name}`,
        `FQDN address "${name}" (${domain}) requires SRX dns-name support (SRX 12.1+)`,
        'Verify SRX version supports dns-name, or replace with static IP'
      ));
    }
  }

  // MAC address objects - skip with warning
  const macObjs = familyItems(addrObjs, 'mac');
  for (const obj of macObjs) {
    const name = obj.name || '';
    if (!name) continue;

    warnings.push(createWarning(
      'warning',
      `address/${name}`,
      `MAC address object "${name}" (${obj.address || obj.mac_address || ''}) skipped - SRX does not support MAC-based address objects`,
      'Replace with IP-based address object or remove rules referencing this object'
    ));
  }

  // Auto-tag ip_version on all address objects
  for (const obj of objects) {
    obj.ip_version = detectIpVersion(obj.value);
  }

  return objects;
}

/** Warns about an address object with no host, range or well-formed network. */
function warnUnusableAddress(name, warnings) {
  warnings.push(createWarning('warning', `address/${name}`,
    `Address object "${name}" skipped - it has no usable host, range, or subnet and mask`,
    'Correct the object before enabling rules that use it'));
}

/**
 * Parses address groups from SonicWall JSON export.
 * Resolves member references from address_object and nested address_group arrays.
 */
function parseJsonAddressGroups(config, warnings) {
  const groups = [];
  const addrGroups = config.address_groups;

  const ipv4Groups = familyItems(addrGroups, 'ipv4');
  for (const grp of ipv4Groups) {
    const name = grp.name || '';
    if (!name) continue;

    const members = groupMemberNames(grp);

    groups.push({
      name,
      members,
      description: grp.description || '',
      tags: [],
    });
  }

  // IPv6 groups (if present)
  const ipv6Groups = familyItems(addrGroups, 'ipv6');
  for (const grp of ipv6Groups) {
    const name = grp.name || '';
    if (!name) continue;

    const members = groupMemberNames(grp);

    groups.push({
      name,
      members,
      description: grp.description || '',
      tags: [],
    });
  }

  return groups;
}

/** Member names of an address group, across every family it nests under. */
function groupMemberNames(grp) {
  return [grp.address_object, grp.address_group].flatMap(section => {
    if (!section) return [];
    const byFamily = ['ipv4', 'ipv6', 'mac', 'fqdn'].filter(family => section[family]);
    const members = byFamily.length > 0 ? byFamily.flatMap(family => safeArray(section[family])) : safeArray(section);
    return members.map(member => (typeof member === 'string' ? member : member?.name)).filter(Boolean);
  });
}

/**
 * Parses service objects from SonicWall JSON export.
 * Maps protocol + port_range to intermediate format.
 */
function parseJsonServiceObjects(config, warnings) {
  const services = [];
  const rawServices = safeArray(config.service_objects);

  for (const svc of rawServices) {
    const name = svc.name || '';
    if (!name) continue;

    const definition = parseServiceDefinition(svc);
    if (!definition) {
      warnings.push(createWarning('warning', `service/${name}`,
        `Service object "${name}" skipped: its protocol or ICMP type cannot be expressed`,
        'Define the application by hand before enabling rules that use it'));
      continue;
    }

    services.push({
      name,
      ...definition,
      source_port: '',
      description: svc.description || '',
    });
  }

  return services;
}

/** IP protocol numbers behind the SonicOS API's flag-style service objects. */
const SERVICE_IP_PROTOCOLS = { igmp: '2', gre: '47', esp: '50', ah: '51' };

/** Returns "N" or "N-M" for a port, "N-M" string, {begin,end} or {port}; null for anything else. */
function parsePortRange(range) {
  let begin = range?.begin ?? range?.port;
  let end = range?.end ?? begin;
  if (typeof range === 'string' || typeof range === 'number') [begin, end = begin] = String(range).split(/-(.*)/);
  if (![begin, end].every(port => /^\d{1,5}$/.test(port))) return null;
  const [low, high] = [Number(begin), Number(end)];
  if (low < 1 || high > 65535 || low > high) return null;
  return low === high ? String(low) : `${low}-${high}`;
}

/**
 * Returns a service object's protocol and ports, or null when they cannot be
 * expressed (never guess TCP or "any port").
 */
function parseServiceDefinition(svc) {
  const withPorts = (protocol, range) => {
    const portRange = parsePortRange(range);
    return portRange ? { protocol, port_range: portRange } : null;
  };
  for (const protocol of ['tcp', 'udp']) {
    if (svc[protocol] !== undefined) return withPorts(protocol, svc[protocol]);
  }
  for (const protocol of ['icmp', 'icmpv6']) {
    if (!svc[protocol]) continue;
    // A specific ICMP type would widen to all ICMP.
    if (svc[protocol] !== true && isSet(svc[protocol])) return null;
    return { protocol: protocol === 'icmp' ? 'icmp' : 'icmp6', port_range: '' };
  }
  const number = svc.custom ?? Object.entries(SERVICE_IP_PROTOCOLS).find(([key]) => svc[key])?.[1];
  if (number !== undefined) {
    const protocolNumber = String(number?.protocol ?? number);
    return /^\d{1,3}$/.test(protocolNumber) ? { protocol: 'ip', protocol_number: protocolNumber, port_range: '' } : null;
  }
  // Earlier accepted layout: { protocol, port_range }
  let protocol = '';
  if (typeof svc.protocol === 'string') protocol = svc.protocol.toLowerCase();
  else protocol = ['tcp', 'udp', 'icmp'].find(key => svc.protocol?.[key]) || '';
  if (protocol === 'icmp') return { protocol, port_range: '' };
  return ['tcp', 'udp'].includes(protocol) ? withPorts(protocol, svc.port_range) : null;
}

/**
 * Parses service groups from SonicWall JSON export.
 */
function parseJsonServiceGroups(config, warnings) {
  const groups = [];
  const rawGroups = safeArray(config.service_groups);

  for (const grp of rawGroups) {
    const name = grp.name || '';
    if (!name) continue;

    const members = [];
    const svcMembers = [...safeArray(grp.service_object), ...safeArray(grp.service_group)];
    for (const m of svcMembers) {
      if (typeof m === 'string') {
        members.push(m);
      } else if (m && m.name) {
        members.push(m.name);
      }
    }

    groups.push({
      name,
      members,
      description: grp.description || '',
    });
  }

  return groups;
}

/**
 * Parses access rules (security policies) from SonicWall JSON export.
 * Handles source/destination address resolution, service mapping,
 * action translation, and sorting by priority.
 */
function parseJsonAccessRules(config, warnings) {
  const policies = [];
  const accessRules = config.access_rules ?? config.access_rule;
  let ruleIndex = 1;

  const ipv4Rules = familyItems(accessRules, 'ipv4');
  const ipv6Rules = familyItems(accessRules, 'ipv6');
  const allRules = [...ipv4Rules, ...ipv6Rules];

  // Manual priority first, in order; automatic ones keep their export order.
  const manualPriority = rule => {
    const value = rule.priority?.manual?.value ?? rule.priority?.manual ?? rule.priority?.auto;
    return typeof value === 'number' || /^\d+$/.test(value) ? Number(value) : null;
  };
  const rank = rule => manualPriority(rule) ?? Number.MAX_SAFE_INTEGER;
  const ipv6Set = new Set(ipv6Rules);
  allRules.sort((a, b) => rank(a) - rank(b));
  // SonicOS orders IPv4 and IPv6 rules separately
  const unknownOrder = new Map([false, true].flatMap(isIpv6 => (
    [...checkMixedPriority(allRules.filter(rule => ipv6Set.has(rule) === isIpv6), manualPriority, warnings)]
  )));

  const uniqueName = uniqueNamer('security-rule', warnings);
  for (const rule of allRules) {
    const ruleName = uniqueName(rule.name || rule.comment || `Rule-${ruleIndex}`);
    const uuid = rule.uuid || '';

    // Zones
    const fromZone = rule.from || '';
    const toZone = rule.to || '';

    // Source addresses
    const srcAddrs = resolveAddress(rule.source?.address);
    const dstAddrs = resolveAddress(rule.destination?.address);

    // Services
    const serviceNames = resolveService(rule.service);

    // Action mapping
    let action = 'deny';
    const rawAction = String(rule.action ?? '').toLowerCase();
    if (rawAction === 'allow' || rawAction === 'permit') {
      action = 'allow';
    } else if (rawAction === 'deny' || rawAction === 'discard' || rawAction === 'drop') {
      action = 'deny';
    }

    // Logging
    const logEnabled = rule.logging === true || rule.logging === 'enable' || rule.logging === 'enabled';

    // Schedule
    const scheduleName = scheduleNameOf(rule);

    // Comment / description
    const comment = rule.comment || rule.description || '';

    // Priority
    const priority = manualPriority(rule);

    // Enabled state
    const enabled = !isSwitchedOff(rule);

    // DPI
    const dpiEnabled = rule.dpi === true;

    // Connection limit
    const connectionLimitEnabled = rule.connection_limit?.enabled === true;

    // User/group identity references
    const srcUsers = [];
    const userRef = rule.source?.user;
    const groupRef = rule.source?.group;
    if (userRef && userRef !== 'all' && userRef !== 'All') srcUsers.push(typeof userRef === 'string' ? userRef : String(userRef));
    if (groupRef && groupRef !== 'all' && groupRef !== 'All') srcUsers.push(`group:${typeof groupRef === 'string' ? groupRef : String(groupRef)}`);

    const policy = {
      name: ruleName,
      src_zones: fromZone ? [fromZone] : [],
      dst_zones: toZone ? [toZone] : [],
      src_addresses: srcAddrs,
      dst_addresses: dstAddrs,
      negate_source: false,
      negate_destination: false,
      applications: [],
      services: serviceNames,
      action,
      log_start: false,
      log_end: logEnabled,
      profile_group: '',
      security_profiles: {},
      description: comment,
      tags: [],
      disabled: !enabled,
      schedule: scheduleName,
      source_users: srcUsers,
      _rule_index: ruleIndex++,
      _sonicwall: {
        unexpressed: [...unexpressedConditions(rule, scheduleName), ...(unknownOrder.get(rule) ?? [])],
        family: ipv6Set.has(rule) ? 'v6' : 'v4',
        uuid,
        priority,
        connectionLimit: connectionLimitEnabled,
        dpi: dpiEnabled,
        schedule: scheduleName,
      },
    };

    if (policy.source_users.length > 0) {
      warnings.push(createWarning(
        'warning',
        `security-rule/${policy.name}`,
        `Rule "${policy.name}" uses identity [${policy.source_users.join(', ')}] — SRX requires JIMS for user identification`,
        'Configure SRX user-identification with JIMS and verify user/group names match Active Directory'
      ));
    }

    if (isSet(rule.reflexive)) {
      warnings.push(createWarning('warning', `security-rule/${policy.name}`,
        `Rule "${policy.name}" is reflexive; the mirrored reverse rule was not generated`,
        'Add the reverse-direction policy by hand'));
    }

    policies.push(policy);
  }

  if (allRules.some(rule => String(rule.action).toLowerCase() === 'deny')) {
    warnings.push(createWarning('info', 'security-rule',
      'SonicOS "deny" answers with a TCP reset and "discard" drops silently; both convert to SRX "deny" (silent)',
      'Use "reject" on rules where clients depend on the reset'));
  }

  return policies;
}

/** Name of the schedule that limits a rule, or '' when it is always on or has no name. */
function scheduleNameOf(rule) {
  if (!rule.schedule || rule.schedule.always_on) return '';
  const name = rule.schedule.name || rule.schedule;
  return typeof name !== 'string' || ALWAYS_SCHEDULE.test(name) ? '' : name;
}

/**
 * Warns when one zone pair mixes numbered and automatic priorities: their relative order is unknown.
 * Returns, for each numbered allow, the automatic denies that may come before it on the SonicWall.
 */
function checkMixedPriority(rules, manualPriority, warnings) {
  const unknownOrder = new Map();
  // SonicOS places automatic rules by how specific they are, so a deny of everything comes last
  const deniesAll = rule => unexpressedConditions(rule, scheduleNameOf(rule)).length === 0
    && [resolveAddress(rule.source?.address), resolveAddress(rule.destination?.address), resolveService(rule.service)]
      .every(names => names.includes('any'));
  const isAllow = rule => /^(allow|permit)$/i.test(rule.action);
  const pairs = new Map();
  for (const rule of rules) {
    const pair = `${rule.from} to ${rule.to}`;
    if (!pairs.has(pair)) pairs.set(pair, []);
    pairs.get(pair).push(rule);
  }
  for (const [pair, members] of pairs) {
    const numbered = members.filter(rule => manualPriority(rule) !== null).length;
    if (numbered === 0 || numbered === members.length) continue;
    const names = members.map(rule => `"${rule.name || rule.comment || 'unnamed'}"`).join(', ');
    warnings.push(createWarning('warning', 'security-rule',
      `Rules from ${pair} mix manual and automatic priority (${names}); manual ones were placed first`,
      'Compare the rule order with the SonicWall GUI before using the output'));
    const denies = members.filter(rule => manualPriority(rule) === null && !isAllow(rule) && !isSwitchedOff(rule) && !deniesAll(rule))
      .map(rule => `"${rule.name || rule.comment || 'unnamed'}"`);
    if (denies.length === 0) continue;
    for (const rule of members.filter(member => manualPriority(member) !== null && isAllow(member))) {
      unknownOrder.set(rule, [`its order relative to the automatic deny ${denies.join(', ')}`]);
    }
  }
  return unknownOrder;
}

const ALWAYS_SCHEDULE = /^always([ _-]?on)?$/i;

/** True when an optional SonicWall setting is switched on or holds a value (no recursion: input is untrusted). */
function isSet(value) {
  const pending = [value];
  while (pending.length > 0) {
    const item = pending.pop();
    if (!item) continue;
    if (typeof item !== 'object') return true;
    if (!Array.isArray(item) && 'enable' in item) {
      if (item.enable === true) return true;
    } else if (item.none !== true) {
      for (const child of Object.values(item)) pending.push(child);
    }
  }
  return false;
}

/** True for `enable: false` in either spelling, as a boolean or a string. */
function isSwitchedOff(rule) {
  return [rule.enable, rule.enabled].some(value => value === false || value === 'false');
}

/** True when an address or service reference is in a shape this parser resolves. Only NAT has `original`. */
function isKnownReference(field, allowOriginal = false) {
  if (field === undefined || field === null || typeof field === 'string') return true;
  const isNamed = item => typeof (item?.name ?? item?.group) === 'string';
  const isFlagged = item => [item?.any, allowOriginal && item?.original].some(flag => flag === true || flag === 'true');
  const isReference = item => isFlagged(item) || isNamed(item);
  if (Array.isArray(field)) return field.length > 0 && field.every(item => typeof item === 'string' || isReference(item));
  return isReference(field);
}

/** Lists the match conditions of one JSON access rule that the schema cannot express. */
function unexpressedConditions(rule, scheduleName) {
  const conditions = [];
  const { included, excluded } = rule.users || {};
  if (isSet(included) && included.all !== true) conditions.push('included users');
  if (isSet(excluded)) conditions.push('excluded users');
  if (isSet(rule.geo_ip_filter)) conditions.push('Geo-IP filter');
  if (isSet(rule.block)) conditions.push('blocked countries');
  if (isSet(rule.botnet_filter)) conditions.push('Botnet filter');
  if (isSet(rule.saas_app_groups)) conditions.push('SaaS application groups');
  if (isSet(rule.ioc_ip_address) || isSet(rule.ioc_block_file)) conditions.push('IOC filter');
  const port = rule.source?.port;
  if (port && port !== 'any' && port.any !== true) conditions.push('source port');
  const schedule = rule.schedule;
  if (scheduleName) conditions.push(`schedule "${scheduleName}"`);
  else if (isSet(schedule) && typeof schedule !== 'string' && !schedule.always_on
    && !ALWAYS_SCHEDULE.test(schedule.name || '')) conditions.push('inline schedule');
  if (!isKnownReference(rule.source?.address)) conditions.push('unrecognised source address');
  if (!isKnownReference(rule.destination?.address)) conditions.push('unrecognised destination address');
  if (!isKnownReference(rule.service)) conditions.push('unrecognised service');
  if (!rule.from || !rule.to) conditions.push('missing from/to zone');
  if (!['allow', 'permit', 'deny', 'discard', 'drop'].includes(String(rule.action).toLowerCase())) conditions.push('unreadable action');
  const unrecognised = rule.unrecognisedSettings ?? [];
  for (const setting of Array.isArray(unrecognised) ? unrecognised : ['unrecognisedSettings']) {
    conditions.push(`unrecognised setting "${setting}"`);
  }
  return conditions;
}

/** Indexes, for each member name, the groups that list it. */
function groupsByMember(groups) {
  const parents = new Map();
  for (const group of groups) {
    for (const member of group.members) {
      if (!parents.has(member)) parents.set(member, []);
      parents.get(member).push(group.name);
    }
  }
  return parents;
}

/** Adds every group that contains a marked name, directly or through other groups (linear, no recursion). */
function spreadToGroups(marked, parents) {
  const pending = [...marked];
  while (pending.length > 0) {
    for (const parent of parents.get(pending.pop()) ?? []) {
      if (marked.has(parent)) continue;
      marked.add(parent);
      pending.push(parent);
    }
  }
  return marked;
}

/** Names of groups that are empty or hold, at any depth, an undefined or incomplete member. */
function incompleteGroups(groups, isComplete) {
  const names = new Set(groups.map(group => group.name));
  const broken = groups.filter(group => (
    group.members.length === 0 || group.members.some(member => !names.has(member) && !isComplete(member))
  ));
  return spreadToGroups(new Set(broken.map(group => group.name)), groupsByMember(groups));
}

/**
 * Returns a test for "this address list can match the given family". "any"
 * matches both, FQDNs only when asked; a group matches whatever a member does.
 */
function familyMatcher(addressObjects, addressGroups, family, withFqdn) {
  const matching = addressObjects.filter(obj => (withFqdn && obj.type === 'fqdn') || obj.ip_version === family)
    .map(obj => obj.name);
  const names = spreadToGroups(new Set(matching), groupsByMember(addressGroups));
  return addresses => addresses.some(name => name === 'any' || names.has(name));
}

/**
 * Points rule services at what will be emitted. A custom object or group wins
 * over a built-in of the same name, so one named like a Junos predefined is
 * renamed; otherwise the converter would substitute the predefined ports.
 */
function resolveServiceReferences(policies, serviceObjects, serviceGroups, declaredNames, warnings) {
  const outputNames = new Map();
  const objects = new Map(serviceObjects.map(service => [service.name, service]));
  const taken = new Set(declaredNames);
  // A skipped object has nothing to rename: keep its SonicWall name.
  const groupNames = new Set(serviceGroups.map(group => group.name));
  for (const name of declaredNames) {
    if (!objects.has(name) && !groupNames.has(name)) continue;
    const predefined = mapAppToJunos(name, 'sonicwall') || mapAppToJunos(name);
    const object = objects.get(name);
    // Same protocol and port as the predefined: substituting it changes nothing
    const isSameAsPredefined = object && isPredefEquivalent('', object.protocol, object.port_range) === predefined;
    let output = name;
    if (predefined && !isSameAsPredefined) {
      output = `${name}-custom`;
      while (taken.has(output)) output += '-custom';
      taken.add(output);
      warnings.push(createWarning('info', `service/${name}`,
        `Service "${name}" is defined on the SonicWall, so it was renamed "${output}" to keep its own ports`,
        'Verify the application definition'));
    }
    outputNames.set(name, output);
  }
  const rename = name => outputNames.get(name) ?? name;
  for (const service of serviceObjects) service.name = rename(service.name);
  for (const group of serviceGroups) {
    group.name = rename(group.name);
    group.members = group.members.map(rename);
  }
  for (const policy of policies) {
    policy.services = policy.services.map(name => (
      name === 'any' || declaredNames.has(name) ? rename(name) : mapAppToJunos(name) ?? name
    ));
  }
  return new Map([...outputNames].map(([source, output]) => [output, source]));
}

/** Returns a function that suffixes repeated names (Junos needs unique ones) and warns. */
function uniqueNamer(kind, warnings) {
  const used = new Set();
  const nextSuffix = new Map();
  return name => {
    let unique = name;
    let suffix = nextSuffix.get(name) ?? 2;
    while (used.has(unique)) unique = `${name}-${suffix++}`;
    nextSuffix.set(name, suffix);
    used.add(unique);
    if (unique !== name) {
      warnings.push(createWarning('warning', `${kind}/${unique}`,
        `Duplicate name "${name}": one entry was renamed "${unique}"`, 'Check which entry is which'));
    }
    return unique;
  };
}

/**
 * Disables every rule that would match more (or, for a deny, stop matching) once
 * converted, names why in a warning, and prunes undefined address-group members.
 */
function deactivateUnfaithfulRules(policies, objects, warnings) {
  const { addressObjects, addressGroups, serviceObjects, serviceGroups, declaredServices } = objects;
  const emitted = new Set([...serviceObjects, ...serviceGroups].map(entry => entry.name));
  const skipped = new Set([...declaredServices].filter(name => !emitted.has(name)));
  const sourceNames = resolveServiceReferences(policies, serviceObjects, serviceGroups, declaredServices, warnings);

  // SRX dns-name has no wildcard form, so a wildcard FQDN cannot be matched faithfully.
  const addresses = new Set(addressObjects.filter(obj => !String(obj.value).startsWith('*.')).map(obj => obj.name));
  const badAddressGroups = incompleteGroups(addressGroups, name => addresses.has(name));
  const addressGroupNames = new Set(addressGroups.map(group => group.name));
  const knownAddress = name => name === 'any' || addresses.has(name)
    || (addressGroupNames.has(name) && !badAddressGroups.has(name));
  const matchesFamily = {
    // An IPv6 rule to an FQDN would also resolve A records; an IPv4 rule to one is the normal case.
    v4: familyMatcher(addressObjects, addressGroups, 'v4', true),
    v6: familyMatcher(addressObjects, addressGroups, 'v6', false),
  };

  const services = new Set(serviceObjects.map(service => service.name));
  const predefinedService = name => {
    const mapped = mapServiceToJunos(name, 'sonicwall');
    return mapped === 'any' || JUNOS_PREDEFINED_APPS.has(mapped);
  };
  const completeService = name => !skipped.has(name) && (services.has(name) || predefinedService(name));
  const badServiceGroups = incompleteGroups(serviceGroups, completeService);
  const serviceGroupNames = new Set(serviceGroups.map(group => group.name));
  const knownService = name => name === 'any'
    || (serviceGroupNames.has(name) ? !badServiceGroups.has(name) : completeService(name));

  const definedAddresses = new Set([...addressObjects, ...addressGroups].map(entry => entry.name));
  for (const group of addressGroups) {
    const missing = group.members.filter(member => !definedAddresses.has(member));
    if (missing.length === 0) continue;
    group.members = group.members.filter(member => definedAddresses.has(member));
    warnings.push(createWarning('warning', `address-group/${group.name}`,
      `Address group "${group.name}" lost member(s) with no IP form or definition: ${missing.join(', ')}`,
      'Add the missing addresses before using this group'));
  }

  for (const policy of policies) {
    // Junos matches by address, not by rule family: flag a rule whose two sides could both be the other one.
    const { family } = policy._sonicwall;
    const other = family === 'v6' ? 'v4' : 'v6';
    const sides = [policy.src_addresses, policy.dst_addresses];
    // IPv4 any-to-any stays "any", as every importer here does
    const crossesFamily = sides.every(matchesFamily[other]) && (family === 'v6' || sides.some(side => !side.includes('any')));
    const conditions = [
      ...policy._sonicwall.unexpressed,
      ...(crossesFamily ? [`${family === 'v6' ? 'IPv6' : 'IPv4'}-only match`] : []),
      ...[...policy.src_addresses, ...policy.dst_addresses].filter(name => !knownAddress(name))
        .map(name => `address "${name}" (missing or incomplete)`),
      ...policy.services.filter(name => !knownService(name))
        .map(name => `service "${sourceNames.get(name) ?? name}" (missing or incomplete)`),
    ];
    if (conditions.length === 0) continue;
    policy._sonicwall.unexpressed = conditions;
    policy.disabled = true;
    const risk = policy.action === 'deny' ? '. A later allow could now pass the traffic this deny blocked' : '';
    warnings.push(createWarning('warning', `security-rule/${policy.name}`,
      `Rule "${policy.name}" deactivated: cannot express ${conditions.join(', ')}${risk}`,
      'Recreate the condition by hand before activating this policy'));
  }
}

/**
 * Parses NAT policies from SonicWall JSON export.
 * Handles source NAT (masquerade/pool), destination NAT, and combined cases.
 */
function parseJsonNatPolicies(config, context, warnings) {
  const { serviceObjects, declaredServices } = context;
  const natRules = [];
  const natPolicies = config.nat_policies;
  let ruleIndex = 1;

  const ipv4Rules = familyItems(natPolicies, 'ipv4');
  const ipv6Rules = familyItems(natPolicies, 'ipv6');
  const allRules = [...ipv4Rules, ...ipv6Rules];

  const ipv6Set = new Set(ipv6Rules);
  const uniqueName = uniqueNamer('nat', warnings);
  for (const rule of allRules) {
    const name = rule.name || rule.comment || `NAT-${ruleIndex}`;
    const source = natMatchField(rule.source ?? rule.original_source, context);
    const destination = natMatchField(rule.destination ?? rule.original_destination, context);

    const match = natServiceMatch(rule.service, serviceObjects, declaredServices);
    const translatedService = natServiceMatch(rule.translated_service, serviceObjects, declaredServices);
    let reason = '';
    if (isSwitchedOff(rule)) reason = 'it is disabled on the SonicWall';
    else if (![source, destination, rule.translated_source, rule.translated_destination]
      .every(field => !Array.isArray(field) && isKnownReference(field, true))) {
      reason = 'an address reference is in an unrecognised shape';
    } else if (match === null) reason = 'its match service is not a single TCP/UDP service';
    else if (translatedService === null || translatedService?.port.includes('-')) reason = 'its translated service is not a single port';
    else if (translatedService && isOriginal(rule.translated_destination)) {
      reason = 'it translates a port without translating the destination';
    } else if (translatedService && translatedService.protocol !== match?.protocol) {
      reason = 'its original and translated service use different protocols';
    } else if (ipv6Set.has(rule) && resolveNatAddress(source) === 'any' && resolveNatAddress(destination) === 'any') {
      reason = 'an IPv6-only any-to-any match would also take IPv4';
    }
    const srcZone = natZone(rule.inbound, context);
    const dstZone = natZone(rule.outbound, context);
    const interfaceNat = isInterfaceNat(rule, dstZone, context);
    if (!reason) reason = natReferenceProblem(rule, source, destination, { srcZone, dstZone, interfaceNat }, context);
    if (reason) {
      const label = field => (Array.isArray(field) ? 'a list' : resolveNatAddress(field));
      const isExemption = isOriginal(rule.translated_source) && isOriginal(rule.translated_destination);
      const exposed = isSwitchedOff(rule) ? ''
        : `. ${isExemption ? 'It was a NAT exemption, so traffic it exempted' : 'Traffic it matched'} (source ${label(source)}, destination ${label(destination)}) may now be translated by a later NAT policy`;
      warnings.push(createWarning('warning', `nat/${name}`,
        `NAT policy "${name}" not converted: ${reason}${exposed}`,
        'Check NAT order and add the rule by hand if it is needed'));
      ruleIndex++;
      continue;
    }
    if (isSet(rule.reflexive)) {
      warnings.push(createWarning('warning', `nat/${name}`,
        `NAT policy "${name}" is reflexive; the reverse NAT rule was not generated`,
        'Add the reverse-direction NAT rule by hand'));
    }

    // Original source/destination addresses
    const origSrc = resolveNatAddress(source);
    const origDst = resolveNatAddress(destination);

    // Translated source/destination
    const xlatedSrc = resolveNatAddress(rule.translated_source);
    const xlatedDst = resolveNatAddress(rule.translated_destination);

    // Determine if source or destination (or both) are being translated
    const srcTranslated = !isOriginal(rule.translated_source);
    const dstTranslated = !isOriginal(rule.translated_destination);

    // Determine NAT type
    let natType = 'source';
    if (srcTranslated && dstTranslated) natType = 'source-and-destination';
    else if (!srcTranslated && dstTranslated) natType = 'destination';
    else if (srcTranslated && !dstTranslated) natType = 'source';

    // Neither side translated: a no-NAT exemption, which later rules must not override.
    let translated_src = srcTranslated || dstTranslated ? null : { type: 'no-nat' };
    if (srcTranslated) {
      const xlatedName = xlatedSrc;
      // Check if translating to an interface IP (e.g., "X1 IP")
      if (interfaceNat) {
        translated_src = { type: 'interface', addresses: [] };
      } else {
        translated_src = { type: 'dynamic-ip-pool', addresses: [xlatedName] };
      }
    }

    // Build translated_dst
    let translated_dst = null;
    if (dstTranslated) {
      translated_dst = xlatedDst;
    }

    natRules.push({
      name: uniqueName(name),
      type: natType,
      src_zones: srcZone ? [srcZone] : [],
      dst_zones: dstZone ? [dstZone] : [],
      src_addresses: [origSrc],
      dst_addresses: [origDst],
      translated_src,
      translated_dst,
      translated_port: translatedService?.port ?? null,
      ...(match ? { match_protocol: match.protocol, match_port: match.port } : {}),
      description: rule.comment || `SonicWall NAT policy: ${name}`,
      _rule_index: ruleIndex++,
    });
  }

  return natRules;
}

/**
 * Parses route policies (static routes) from SonicWall JSON export.
 * Address-object references are resolved to literals. A route policy that also
 * matches on source or service is skipped: a static route would take more traffic.
 */
function parseJsonRoutePolicies(config, addressObjects, warnings) {
  const routes = [];
  const routePolicies = familyItems(config.route_policies, 'ipv4');
  const values = new Map(addressObjects.map(obj => [obj.name, obj.value]));
  const isAny = field => !field || field === 'any' || field.any === true;
  // Returns a literal ("a.b.c.d" or "a.b.c.d/len") or null when the reference cannot be resolved.
  const literal = field => {
    const name = typeof field === 'string' ? field : field?.host ?? field?.name;
    const value = values.get(name) ?? (IP_LITERAL.test(name) ? name : null);
    if (IP_LITERAL.test(value) && !value.includes('/')) return value;
    return value && /^[0-9a-fA-F:.]+\/\d+$/.test(value) ? value : null;
  };
  // A bare address is one host; only an explicit "any" may become the default route.
  const prefixOf = route => {
    if (route.destination === 'any' || route.destination?.any === true) return '0.0.0.0/0';
    const target = literal(route.destination);
    if (!target || target.includes('/')) return target;
    const mask = route.mask?.name || route.mask;
    if (mask) return swMaskToCidr(mask) === null ? null : `${target}/${swMaskToCidr(mask)}`;
    if (target === '0.0.0.0' || target === '::') return null;
    return `${target}/${target.includes(':') ? 128 : 32}`;
  };

  for (const route of familyItems(config.route_policies, 'ipv6')) {
    const label = route.name || route.comment || route.interface || 'route';
    warnings.push(createWarning('warning', `route/${label}`,
      `Route policy "${label}" skipped: IPv6 route policies are not converted`, 'Add this route by hand'));
  }

  for (const [routeIndex, route] of routePolicies.entries()) {
    const iface = route.interface || '';
    const label = route.name || route.comment || `${iface || 'route'} #${routeIndex + 1}`;
    const destination = prefixOf(route);
    const nextHop = route.gateway ? literal(route.gateway) : '';
    let reason = '';
    if (isSwitchedOff(route)) reason = 'it is disabled on the SonicWall';
    else if (!isAny(route.source) || !isAny(route.service)) reason = 'it also matches on source or service';
    else if (!destination) reason = 'its destination is not a single host or network with a usable mask';
    else if (nextHop === null || (nextHop.includes('/') && !/\/(32|128)$/.test(nextHop))) reason = 'its gateway is not a host address';
    if (reason) {
      warnings.push(createWarning('warning', `route/${label}`,
        `Route policy "${label}" skipped: ${reason}`, 'Add this route (or filter-based forwarding) by hand'));
      continue;
    }

    const metric = route.metric || 1;

    routes.push({
      name: `${iface || 'route'}-${routes.length + 1}`,
      destination,
      next_hop: nextHop.split('/')[0],
      next_hop_type: 'ip-address',
      interface: iface,
      metric,
      admin_distance: metric,
      description: route.comment || '',
      vrf: '',
      routing_context: '',
    });
  }

  return routes;
}


// ---------------------------------------------------------------------------
// CLI Format Parser (fallback)
// ---------------------------------------------------------------------------

function parseCliFormat(text, warnings) {
  const lines = text.split('\n').map(l => l.trimEnd());

  const addressObjects = parseCliAddressObjects(lines, warnings);
  const addressGroups = parseCliGroups(lines, 'address');
  const skippedServices = new Set();
  const serviceObjects = parseCliServiceObjects(lines, warnings, skippedServices);
  const serviceGroups = parseCliGroups(lines, 'service').map(({ name, members }) => ({ name, members, description: '' }));
  for (const line of lines) {
    if (!/^\s*route-policy\s/i.test(line)) continue;
    warnings.push(createWarning('warning', 'route', `CLI route-policy line not converted: ${line.trim()}`,
      'Add this route by hand'));
  }
  const securityPolicies = parseCliAccessRules(lines, warnings);
  const declaredServices = new Set([
    ...[...serviceObjects, ...serviceGroups].map(entry => entry.name), ...skippedServices,
  ]);
  const natRules = parseCliNatPolicies(lines, {
    serviceObjects, declaredServices, addressObjects, addressGroups,
    ...natTopology(parseCliInterfaceZones(lines), securityPolicies.flatMap(policy => [...policy.src_zones, ...policy.dst_zones])),
  }, warnings);
  deactivateUnfaithfulRules(securityPolicies, {
    addressObjects, addressGroups, serviceObjects, serviceGroups, declaredServices,
  }, warnings);
  const zones = inferCliZones(securityPolicies, addressObjects);

  const intermediateConfig = {
    zones,
    address_objects: addressObjects,
    address_groups: addressGroups,
    service_objects: serviceObjects,
    service_groups: serviceGroups,
    security_policies: securityPolicies,
    nat_rules: natRules,
    applications: [],
    application_groups: [],
    schedules: [],
    security_profile_objects: [],
    external_lists: [],
    vpn_tunnels: [],
    ha_config: null,
    screen_config: [],
    syslog_config: [],
    snmp_config: [],
    aaa_config: [],
    dhcp_config: [],
    qos_config: [],
    interfaces: [],
    lag_interfaces: [],
    routing_contexts: [{ name: 'default', type: 'default', virtual_routers: [], zones: [] }],
    static_routes: [],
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
    _sonicwall: {
      builtinObjects: Object.keys(SONICWALL_BUILTINS),
    },
    metadata: {
      source_vendor: 'sonicwall',
      source_version: '',
      export_date: new Date().toISOString(),
      rule_count: securityPolicies.length,
      nat_rule_count: natRules.length,
      object_count: addressObjects.length + serviceObjects.length,
      zone_count: zones.length,
      interface_count: 0,
      vpn_tunnel_count: 0,
      syslog_server_count: 0,
      dhcp_config_count: 0,
      qos_profile_count: 0,
      routing_context_count: 1,
      static_route_count: 0,
      ha_enabled: false,
      multi_vsys: false,
    },
  };

  warnings.push(createWarning(
    'info',
    'parse/format',
    'Parsed SonicWall CLI text format (limited fidelity compared to REST API JSON export)',
    'For complete parsing, export configuration via SonicOS REST API in JSON format'
  ));

  return {
    intermediateConfig,
    warnings,
    parseStats: intermediateConfig.metadata,
  };
}


// ---------------------------------------------------------------------------
// CLI Section Parsers
// ---------------------------------------------------------------------------

/** Splits a CLI line into words, keeping "quoted names" whole. */
function cliTokens(line) {
  return [...line.matchAll(/"([^"]*)"|(\S+)/g)]
    .map(found => ({ value: found[1] ?? found[2], quoted: found[1] !== undefined }));
}

/** Commands that start a new section at any indent: no rule or NAT sub-command begins with one. */
const CLI_DEFINITION_COMMANDS = new Set([
  'access-rule', 'nat-policy', 'address-object', 'address-group', 'service-object', 'service-group', 'route-policy',
]);

/** Session commands that close whatever block is open. */
const CLI_SESSION_COMMANDS = new Set(['exit', 'end', 'commit', 'write']);

const isCliComment = word => word.startsWith('!') || word.startsWith('#');

/**
 * Parses address-object lines from CLI text.
 * Format: address-object ipv4|ipv6 <name> host|network|range ... zone <zone>
 *         address-object fqdn <name> domain <domain> / mac <name> address <mac>
 */
function parseCliAddressObjects(lines, warnings) {
  const objects = [];

  for (const { words, indented } of cliDefinitions(lines, 'address-object')) {
    const [, family = '', name] = words;
    // An indented bare name is a group member, not a definition
    if (!name || (indented && words.length <= 3)) continue;
    const at = words.findIndex((word, index) => index > 2 && ['host', 'network', 'range', 'domain'].includes(word.toLowerCase()));
    const type = at < 0 ? '' : words[at].toLowerCase();
    const [first, second] = at < 0 ? [] : words.slice(at + 1);
    const host = family.toLowerCase() === 'ipv6' ? '128' : '32';
    let value = '';
    if (type === 'host' && first) value = `${first}/${host}`;
    else if (type === 'network' && first) {
      const [base, inline] = first.split('/');
      const bits = swMaskToCidr(inline ?? second, Number(host));
      if (bits !== null) value = `${base}/${bits}`;
    }
    else if (type === 'range' && second) value = `${first}-${second}`;
    else if (type === 'domain' && first) value = first;

    if (!value || family.toLowerCase() === 'mac') {
      warnings.push(createWarning('warning', `address/${name}`,
        `Address object "${name}" skipped - it has no IP or FQDN form SRX can match`,
        'Replace with an IP-based address object'));
      continue;
    }
    objects.push({ name, type: type === 'domain' ? 'fqdn' : type, value, description: '', tags: [] });
    if (type !== 'domain') continue;
    warnings.push(createWarning(
      'info',
      `address/${name}`,
      `FQDN address "${name}" (${value}) requires SRX dns-name support (SRX 12.1+)`,
      'Verify SRX version supports dns-name, or replace with static IP'
    ));
  }

  // Auto-tag ip_version on all address objects
  for (const obj of objects) {
    obj.ip_version = detectIpVersion(obj.value);
  }

  return objects;
}

/**
 * Parses address-group or service-group blocks from CLI text.
 * Format:
 *   address-group ipv4 "WebServers"
 *     address-object ipv4 "WebServer1"
 *     exit
 */
function parseCliGroups(lines, kind) {
  const groups = [];
  let currentGroup = null;

  for (const line of lines) {
    const words = cliTokens(line).map(token => token.value);
    if (words.length === 0 || isCliComment(words[0])) continue;
    const command = words[0].toLowerCase();
    const isIndented = line.startsWith(' ') || line.startsWith('\t');

    // Start of a new group (only at top level; an indented line is a nested member)
    if (command === `${kind}-group` && !(currentGroup && isIndented)) {
      currentGroup = { name: words[kind === 'address' ? 2 : 1], members: [], description: '', tags: [] };
      if (currentGroup.name) groups.push(currentGroup);
      continue;
    }
    if (!currentGroup) continue;
    const isMember = command === `${kind}-group`
      || (command === `${kind}-object` && words.length <= (kind === 'address' ? 3 : 2));
    if (!isIndented || CLI_SESSION_COMMANDS.has(command) || (!isMember && CLI_DEFINITION_COMMANDS.has(command))) {
      currentGroup = null;
      continue;
    }
    if (!isMember) continue;
    const member = words[kind === 'address' ? 2 : 1];
    if (member) currentGroup.members.push(member);
  }

  return groups;
}

/**
 * Parses service-object lines from CLI text.
 * Format: service-object <name> [protocol] <proto> <start> <end>
 * Names of objects in any other form are added to `skipped`.
 */
function parseCliServiceObjects(lines, warnings, skipped) {
  const services = [];

  for (const { words, indented } of cliDefinitions(lines, 'service-object')) {
    const name = words[1];
    if (!name || (indented && words.length <= 2)) continue;
    const at = words.findIndex((word, index) => index > 1 && ['tcp', 'udp'].includes(word.toLowerCase()));
    const [protocol, begin, end] = at < 0 ? [] : words.slice(at);
    const portRange = protocol ? parsePortRange({ begin, end }) : null;
    if (!portRange) {
      skipped.add(name);
      warnings.push(createWarning('warning', `service/${name}`,
        `Service object "${name}" skipped: only TCP and UDP port ranges are read from CLI text`,
        'Define the application by hand before enabling rules that use it'));
      continue;
    }
    services.push({
      name,
      protocol: protocol.toLowerCase(),
      port_range: portRange,
      source_port: '',
      description: '',
    });
  }

  return services;
}

/** Commands that open their own section; anything else unindented may still belong to the open block. */
const CLI_TOP_LEVEL = new Set([
  'zone', 'interface', 'hostname', 'firmware-version', 'model', 'serial-number', 'vpn', 'log', 'administration', 'snmp',
  'ntp', 'user', 'high-availability', 'security-services', 'config', 'cli',
]);

/**
 * Collects each `<command> ...` line with its sub-command lines, up to `exit` or the next top-level command.
 * An unknown line stays in the block so the caller flags it; ending there would drop later match conditions.
 */
function cliBlocks(lines, command) {
  const blocks = [];
  let current = null;
  for (const line of lines) {
    const tokens = cliTokens(line);
    if (tokens.length === 0 || isCliComment(tokens[0].value)) continue;
    const first = tokens[0].value.toLowerCase();
    if (first === command) {
      current = { header: line.trim(), lines: [tokens.slice(1)] };
      blocks.push(current);
      continue;
    }
    // "schedule" is also a rule setting, so it is deliberately not a top-level command
    const opensSection = CLI_DEFINITION_COMMANDS.has(first) || (!/^\s/.test(line) && CLI_TOP_LEVEL.has(first));
    if (!current || CLI_SESSION_COMMANDS.has(first) || opensSection) {
      current = null;
      continue;
    }
    current.lines.push(tokens);
  }
  return blocks;
}

/**
 * Returns each `<command>` definition as words, joining block-form
 * sub-commands (`host ...`, `tcp ...`) onto their opening line.
 */
function cliDefinitions(lines, command) {
  const definitions = [];
  let current = null;
  for (const line of lines) {
    const words = cliTokens(line).map(token => token.value);
    if (words.length === 0 || isCliComment(words[0])) continue;
    const first = words[0].toLowerCase();
    const indented = /^\s/.test(line);
    if (first === command) {
      current = { words, indented };
      definitions.push(current);
      continue;
    }
    const continues = indented || CLI_DEFINITION_KEYWORDS.has(first);
    if (current && continues && !CLI_SESSION_COMMANDS.has(first) && !CLI_DEFINITION_COMMANDS.has(first)) {
      for (const word of words) current.words.push(word);
      continue;
    }
    current = null;
  }
  return definitions;
}

const CLI_DEFINITION_KEYWORDS = new Set(['host', 'network', 'range', 'domain', 'address', 'zone', 'uuid', 'tcp', 'udp']);

/** Reads `any | original | name X | group X | <bare name>` from a reversed word stack into the API's reference shape. */
function cliReference(words) {
  const token = words.pop();
  if (!token) return { missing: true };
  const keyword = token.quoted ? '' : token.value.toLowerCase();
  if (keyword === 'any') return { any: true };
  if (keyword === 'original') return { original: true };
  if (keyword === 'name' || keyword === 'group') return { [keyword]: words.pop()?.value };
  // Inline values: kept unrecognised so the rule is not converted as "any"
  if (['host', 'network', 'range', 'fqdn', 'mac', 'protocol'].includes(keyword)) return { inline: words.splice(0).reverse() };
  return { name: token.value };
}

/** Settings that change nothing about which traffic a rule matches. */
const CLI_HARMLESS = new Set(['auto-rule', 'connection-limit', 'max-connections', 'dpi', 'dpi-ssl', 'management']);

/** Turns one CLI access-rule block into the SonicOS API's rule shape. */
function cliAccessRule(block) {
  const rule = { unrecognisedSettings: [] };
  for (const [lineIndex, line] of block.lines.entries()) {
    const words = [...line].reverse();
    while (words.length > 0) {
      const keyword = words.pop().value.toLowerCase();
      const next = () => words.pop()?.value;
      if (keyword === 'ipv4' || keyword === 'ipv6') rule.family = keyword;
      else if (['from', 'to', 'action', 'name', 'comment', 'uuid'].includes(keyword)) rule[keyword] = next();
      else if (keyword === 'source' || keyword === 'destination') {
        if (!words.at(-1)?.quoted && words.at(-1)?.value.toLowerCase() === 'address') words.pop();
        rule[keyword] = { ...rule[keyword], address: cliReference(words) };
      } else if (keyword === 'port') rule.source = { ...rule.source, port: cliReference(words) };
      else if (keyword === 'service') rule.service = cliReference(words);
      else if (keyword === 'enable') rule.enable = true;
      else if (keyword === 'no') {
        if (next()?.toLowerCase() === 'enable') rule.enable = false;
        words.length = 0;
      } else if (keyword === 'schedule') rule.schedule = { name: next() };
      else if (keyword === 'users') {
        const list = next()?.toLowerCase();
        const count = /^(group|name)$/i.test(words.at(-1)?.value) ? 2 : 1;
        const who = words.splice(-count).reverse().map(token => token.value);
        const value = who[0]?.toLowerCase();
        if (list !== 'included' && list !== 'excluded') rule.unrecognisedSettings.push('users');
        else if (value === 'all') rule.users = { ...rule.users, [list]: { all: true } };
        else if (value !== 'none') rule.users = { ...rule.users, [list]: { name: who.join(' ') } };
        if (list === 'excluded' && value === 'all') rule.users.excluded = { name: 'all' };
      } else if (keyword === 'priority') {
        const mode = next()?.toLowerCase();
        rule.priority = mode === 'manual' ? { manual: next() } : { auto: true };
      } else if (keyword === 'logging') rule.logging = true;
      else if (keyword === 'reflexive') rule.reflexive = true;
      else if (keyword === 'geo-ip-filter') rule.geo_ip_filter = true;
      else if (keyword === 'botnet-filter') rule.botnet_filter = true;
      else if (keyword === 'block') rule.block = true;
      else if (CLI_HARMLESS.has(keyword)) {
        // Their arguments reuse words like "source", so drop the rest of a sub-command line
        if (lineIndex > 0) words.length = 0;
      } else {
        rule.unrecognisedSettings.push(keyword);
        words.length = 0;
      }
    }
  }
  return rule;
}

/**
 * Parses access-rule blocks from CLI text.
 * Format: access-rule ipv4|ipv6 from <zone> to <zone> action <action> [match conditions]
 * followed by optional indented sub-commands and `exit`.
 */
function parseCliAccessRules(lines, warnings) {
  const rules = { ipv4: [], ipv6: [] };
  let ruleIndex = 1;

  for (const block of cliBlocks(lines, 'access-rule')) {
    const rule = cliAccessRule(block);
    if (!rule.family || !rule.from || !rule.to || !rule.action) {
      const blocksTraffic = /\baction\s+(deny|discard|drop)\b/i.test(block.header)
        || /^(deny|discard|drop)$/i.test(rule.action || '');
      const risk = blocksTraffic ? '. A later allow could now pass the traffic this deny blocked' : '';
      warnings.push(createWarning('warning', 'access-rule', `Could not parse access-rule line: ${block.header}${risk}`,
        'Review this rule by hand; it was not converted'));
      continue;
    }
    rule.name = rule.name || `Rule-${ruleIndex}`;
    ruleIndex++;
    rules[rule.family].push(rule);
  }

  return parseJsonAccessRules({ access_rules: rules }, warnings);
}

/**
 * Parses nat-policy blocks from CLI text.
 * Format: nat-policy ipv4 inbound <if> outbound <if> source <ref> translated-source <ref>
 *         destination <ref> translated-destination <ref> service <ref> translated-service <ref>
 * The older `original-source` / `original-destination` spelling is also read.
 */
function parseCliNatPolicies(lines, context, warnings) {
  const policies = { ipv4: [], ipv6: [] };
  const references = ['source', 'destination', 'service', 'translated-source', 'translated-destination', 'translated-service'];

  for (const [blockIndex, block] of cliBlocks(lines, 'nat-policy').entries()) {
    const rule = {};
    let family = 'ipv4';
    let unknown = '';
    for (const line of block.lines) {
      const words = [...line].reverse();
      while (words.length > 0) {
        const keyword = words.pop().value.toLowerCase();
        const field = keyword.replace('original-', '');
        if (keyword === 'ipv4' || keyword === 'ipv6') family = keyword;
        else if (['inbound', 'outbound', 'name', 'comment'].includes(keyword)) rule[keyword] = words.pop()?.value;
        else if (references.includes(field)) rule[field.replace('-', '_')] = cliReference(words);
        else if (keyword === 'enable') rule.enable = true;
        else if (keyword === 'reflexive') rule.reflexive = true;
        else if (keyword === 'no') {
          if (words.pop()?.value.toLowerCase() === 'enable') rule.enable = false;
        } else if (keyword === 'priority' || keyword === 'uuid') words.length = 0;
        else {
          unknown = keyword;
          words.length = 0;
        }
      }
    }
    if (unknown) {
      warnings.push(createWarning('warning', `nat/${rule.name || `NAT-${blockIndex + 1}`}`,
        `NAT policy "${rule.name || `NAT-${blockIndex + 1}`}" not converted: unrecognised setting "${unknown}"`,
        'Add the rule by hand if it is needed'));
      continue;
    }
    // A translation naming the original object is no translation
    for (const side of ['source', 'destination']) {
      const original = rule[side]?.name || (rule[side]?.any ? 'any' : '');
      const translated = rule[`translated_${side}`];
      if (!translated || translated.name?.toLowerCase() === original.toLowerCase()) {
        rule[`translated_${side}`] = { original: true };
      }
    }
    rule.name = rule.name || `NAT-${blockIndex + 1}`;
    policies[family].push(rule);
  }

  return parseJsonNatPolicies({ nat_policies: policies }, context, warnings);
}

/**
 * Infers zones from policy references when parsing CLI format.
 * CLI text may not have explicit zone definitions, so we gather
 * zone names from access rules and address objects.
 */
function inferCliZones(policies, addressObjects) {
  const zoneNames = new Set();

  for (const p of policies) {
    for (const z of p.src_zones) if (z) zoneNames.add(z);
    for (const z of p.dst_zones) if (z) zoneNames.add(z);
  }

  return Array.from(zoneNames).map(name => ({
    name,
    description: `Inferred zone from CLI config`,
    interfaces: [],
  }));
}


// ---------------------------------------------------------------------------
// Address / Service Resolution Helpers
// ---------------------------------------------------------------------------

/**
 * Resolves a SonicWall address field to an array of address names.
 * Handles { any: true }, { name: "objName" }, { group: "grpName" },
 * and arrays of those.
 */
function resolveAddress(addrField) {
  if (!addrField) return ['any'];

  if (addrField.any === true || addrField.any === 'true') return ['any'];

  if (addrField.name) {
    const name = addrField.name;
    // Check if it's a built-in that maps to 'any'
    if (SONICWALL_BUILTINS[name] === 'any') return ['any'];
    return [name];
  }

  if (addrField.group) return [addrField.group];

  // Array of address entries
  if (Array.isArray(addrField)) {
    const result = [];
    for (const item of addrField) {
      if (typeof item === 'string') {
        result.push(item === 'Any' ? 'any' : item);
      } else if (item?.name) {
        if (SONICWALL_BUILTINS[item.name] === 'any') result.push('any');
        else result.push(item.name);
      } else if (item?.group) {
        result.push(item.group);
      } else if (item?.any) {
        result.push('any');
      }
    }
    return result.length > 0 ? result : ['any'];
  }

  // Fallback: if it's a plain string
  if (typeof addrField === 'string') {
    if (addrField.toLowerCase() === 'any' || addrField === 'Any') return ['any'];
    return [addrField];
  }

  return ['any'];
}

/**
 * Resolves a SonicWall service field to an array of source service names
 * (mapped to Junos later, once the custom definitions are known).
 */
function resolveService(svcField) {
  if (!svcField) return ['any'];
  if (svcField.any === true || svcField.any === 'true') return ['any'];
  const names = safeArray(svcField)
    .map(item => (typeof item === 'string' ? item : item?.any ? 'any' : item?.name ?? item?.group))
    .filter(name => typeof name === 'string' && name)
    .map(name => (name.toLowerCase() === 'any' ? 'any' : name));
  return names.length > 0 ? names : ['any'];
}

/**
 * Resolves a NAT address field to a single address name string.
 * Handles { any: true }, { name: "..." }, { original: true }, or plain string.
 */
function resolveNatAddress(field) {
  if (!field) return 'any';
  if (field.any === true || field.any === 'true') return 'any';
  if (field.original === true || field.original === 'true') return 'original';
  if (field.name) return field.name;
  if (field.group) return field.group;
  if (typeof field === 'string') return field;
  return 'any';
}

const IP_LITERAL = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+)(\/\d{1,3})?$/;

/** Interface-to-zone facts NAT needs: SonicOS NAT names interfaces, SRX rule-sets name zones. */
function natTopology(interfaces, zones) {
  const zoneByInterface = new Map();
  const interfaceAddresses = new Map();
  const interfaceCount = new Map();
  for (const iface of interfaces) {
    if (!iface.zone || !iface.name) continue;
    const port = iface.vlan ? `${iface.name}:V${iface.vlan}` : iface.name;
    const address = String(iface.ip || '').split('/')[0];
    if (IP_LITERAL.test(address) && address !== '0.0.0.0') interfaceAddresses.set(port, `${address}/32`);
    zoneByInterface.set(port, iface.zone);
    interfaceCount.set(iface.zone, (interfaceCount.get(iface.zone) || 0) + 1);
  }
  const knownZones = new Set([...zones.map(zone => zone.name ?? zone), ...zoneByInterface.values()]);
  return { zoneByInterface, interfaceAddresses, interfaceCount, knownZones };
}

/** "X1" for the built-in address name "X1 IP"; undefined for any other name. */
function interfaceOfIpName(name) {
  const text = String(name);
  return text.length > 3 && text.toUpperCase().endsWith(' IP') ? text.slice(0, -3) : undefined;
}

/**
 * Unwraps the earlier `{ address: [ref] }` layout and turns a built-in
 * "<interface> IP" match into that interface's static address.
 */
function natMatchField(field, { interfaceAddresses, addressObjects }) {
  const reference = field?.address?.length === 1 ? field.address[0] : field;
  const port = interfaceOfIpName(reference?.name);
  if (!interfaceAddresses.has(port) || addressObjects.some(obj => obj.name === reference.name)) return reference;
  return { name: interfaceAddresses.get(port) };
}

/** The zone behind a NAT inbound/outbound value: '' for any, null when unknown. */
function natZone(field, { zoneByInterface, knownZones }) {
  if (field === undefined || field === '' || field?.any === true) return '';
  const value = typeof field === 'string' ? field : field?.name;
  if (value === 'any') return 'any';
  if (zoneByInterface.has(value)) return zoneByInterface.get(value);
  return knownZones.has(value) ? value : null;
}

/**
 * True when the translated source is an interface's own address ("X1 IP",
 * "WAN Primary IP") and the policy provably leaves through that interface.
 */
function isInterfaceNat(rule, dstZone, { zoneByInterface, interfaceCount, addressObjects }) {
  const name = resolveNatAddress(rule.translated_source);
  const port = interfaceOfIpName(name);
  if (!port || addressObjects.some(obj => obj.name === name)) return false;
  if (rule.outbound === port) return true;
  const zone = port === 'WAN Primary' ? 'WAN' : zoneByInterface.get(port);
  return Boolean(zone) && dstZone === zone && interfaceCount.get(zone) === 1;
}


/** Why a NAT policy's zones or addresses cannot be converted, or ''. */
function natReferenceProblem(rule, source, destination, { srcZone, dstZone, interfaceNat }, context) {
  if (srcZone === null) return `the zone of inbound "${rule.inbound}" is unknown`;
  if (dstZone === null) return `the zone of outbound "${rule.outbound}" is unknown`;
  // SRX NAT rule-sets here are zone-wide, so one named interface must be its zone's only one.
  for (const [value, zone] of [[rule.inbound, srcZone], [rule.outbound, dstZone]]) {
    if (context.zoneByInterface.has(value) && context.interfaceCount.get(zone) > 1) {
      return `zone ${zone} holds several interfaces, and the rule would cover more than ${value}`;
    }
  }

  const { addressObjects, addressGroups } = context;
  const objects = new Map(addressObjects.map(obj => [obj.name, obj]));
  const badGroups = incompleteGroups(addressGroups, member => objects.has(member));
  const groups = new Set(addressGroups.map(group => group.name));
  for (const [side, field] of [['source', source], ['destination', destination]]) {
    const name = resolveNatAddress(field);
    const known = name === 'any' || name === 'original' || IP_LITERAL.test(name)
      || objects.has(name) || (groups.has(name) && !badGroups.has(name));
    if (!known) return `its ${side} "${name}" is missing or incomplete`;
  }
  // Translation targets must be plain addresses; anything else would fail or become interface NAT.
  for (const [side, types] of [['source', ['host', 'network', 'range']], ['destination', ['host', 'network']]]) {
    const field = rule[`translated_${side}`];
    if (isOriginal(field) || (side === 'source' && interfaceNat)) continue;
    const name = resolveNatAddress(field);
    if (!IP_LITERAL.test(name) && !types.includes(objects.get(name)?.type)) {
      return `its translated ${side} "${name}" is not a known address, or the egress interface cannot be proved`;
    }
  }
  return '';
}

/**
 * Reads each CLI interface's zone from its `ip-assignment <zone> <mode>` line.
 */
function parseCliInterfaceZones(lines) {
  const interfaces = [];
  let current = null;
  for (const line of lines) {
    const words = cliTokens(line).map(token => token.value);
    if (words.length === 0) continue;
    const command = words[0].toLowerCase();
    if (command === 'interface' || !/^\s/.test(line) || CLI_DEFINITION_COMMANDS.has(command)) {
      current = command === 'interface' && words[1]
        ? { name: words[1], vlan: words[2]?.toLowerCase() === 'vlan' ? words[3] : '' } : null;
    }
    if (current && words[0].toLowerCase() === 'ip-assignment' && words[1]) {
      interfaces.push({ ...current, zone: words[1] });
      current = null;
    }
  }
  return interfaces;
}

/** Ports of the SonicOS built-in services NAT policies commonly name. */
const BUILTIN_NAT_SERVICES = {
  HTTP: { protocol: 'tcp', port: '80' },
  HTTPS: { protocol: 'tcp', port: '443' },
  SSH: { protocol: 'tcp', port: '22' },
};

/**
 * Resolves a NAT service field: undefined for any/original, { protocol, port }
 * for one TCP/UDP service, null when it cannot be expressed.
 */
function natServiceMatch(field, serviceObjects, declaredServices) {
  if (!field || field.any === true || field.original === true) return undefined;
  if (typeof field === 'string' && ['any', 'original'].includes(field.toLowerCase())) return undefined;
  const name = typeof field === 'string' ? field : field.name;
  const service = serviceObjects.find(item => item.name === name);
  if (!service && declaredServices.has(name)) return null;
  if (!service) return Object.hasOwn(BUILTIN_NAT_SERVICES, name) ? BUILTIN_NAT_SERVICES[name] : null;
  if (!['tcp', 'udp'].includes(service.protocol) || service.port_range === 'any') return null;
  return { protocol: service.protocol, port: service.port_range };
}

/**
 * Checks if a NAT field indicates "original" (no translation).
 */
function isOriginal(field) {
  if (!field) return true;
  if (field.original === true || field.original === 'true') return true;
  if (typeof field === 'string' && field.toLowerCase() === 'original') return true;
  return false;
}


// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Converts a SonicWall subnet mask (dotted or prefix length) to a prefix length.
 *
 * @param {string|number} mask - e.g. "255.255.255.0", "/24" or 24
 * @param {number} [maxBits=32] - 128 for IPv6
 * @returns {string|null} Prefix length, or null for a missing, malformed or non-contiguous mask
 */
function swMaskToCidr(mask, maxBits = 32) {
  const text = String(mask ?? '').replace(/^\//, '');
  if (/^\d{1,3}$/.test(text)) return Number(text) <= maxBits ? String(Number(text)) : null;
  const octets = text.split('.');
  if (octets.length !== 4 || !octets.every(octet => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)) return null;
  const bits = octets.map(octet => Number(octet).toString(2).padStart(8, '0')).join('');
  return /^1*0*$/.test(bits) ? String(bits.indexOf('0') < 0 ? 32 : bits.indexOf('0')) : null;
}

/**
 * Ensures a value is always an array.
 * Handles undefined, null, single values, and existing arrays.
 */
function safeArray(value) {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value;
  return [value];
}

/**
 * Returns one address family's items from either layout: the SonicOS API's
 * `[{ ipv4: {...} }]` array (unwrapped items count as ipv4) or `{ ipv4: [...] }`.
 */
function familyItems(section, family) {
  if (!Array.isArray(section)) return safeArray(section?.[family]);
  return section.flatMap(item => {
    if (!item) return [];
    const keys = Object.keys(item);
    const wrapped = keys.length === 1 && ['ipv4', 'ipv6', 'mac', 'fqdn'].includes(keys[0]);
    if (wrapped) return keys[0] === family ? safeArray(item[family]) : [];
    return family === 'ipv4' ? [item] : [];
  });
}

/**
 * Builds an empty result for error cases.
 */
function buildEmptyResult(warnings) {
  const intermediateConfig = {
    zones: [],
    address_objects: [],
    address_groups: [],
    service_objects: [],
    service_groups: [],
    security_policies: [],
    nat_rules: [],
    applications: [],
    application_groups: [],
    schedules: [],
    security_profile_objects: [],
    external_lists: [],
    vpn_tunnels: [],
    ha_config: null,
    screen_config: [],
    syslog_config: [],
    snmp_config: [],
    aaa_config: [],
    dhcp_config: [],
    qos_config: [],
    interfaces: [],
    lag_interfaces: [],
    routing_contexts: [{ name: 'default', type: 'default', virtual_routers: [], zones: [] }],
    static_routes: [],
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
    _sonicwall: {
      builtinObjects: Object.keys(SONICWALL_BUILTINS),
    },
    metadata: {
      source_vendor: 'sonicwall',
      source_version: '',
      export_date: new Date().toISOString(),
      rule_count: 0,
      nat_rule_count: 0,
      object_count: 0,
      zone_count: 0,
      interface_count: 0,
      vpn_tunnel_count: 0,
      syslog_server_count: 0,
      dhcp_config_count: 0,
      qos_profile_count: 0,
      routing_context_count: 1,
      static_route_count: 0,
      ha_enabled: false,
      multi_vsys: false,
    },
  };

  return {
    intermediateConfig,
    warnings,
    parseStats: intermediateConfig.metadata,
  };
}


// ---------------------------------------------------------------------------
// LAG / Aggregate Interface Parser
// ---------------------------------------------------------------------------

/**
 * Parses SonicWall LAG/aggregate interfaces from REST API JSON config.
 *
 * SonicWall JSON may contain LAG configuration in interface objects:
 *   { "interfaces": { "ipv4": [ { "name": "X0", "lag": { ... } } ] } }
 *   or under a "lag" / "port_aggregation" / "link_aggregation" section.
 *
 * @param {Object} config - Parsed SonicWall JSON config
 * @param {Object[]} warnings - Warnings array
 * @returns {Object[]} Array of lag_interfaces in intermediate schema format
 */
function parseSonicwallLagInterfaces(config, warnings) {
  const lagInterfaces = [];

  // Strategy 1: Check for explicit LAG / link_aggregation section
  const lagSection = config.lag || config.link_aggregation || config.port_aggregation || {};
  const lagEntries = Array.isArray(lagSection) ? lagSection : (lagSection.entries || lagSection.groups || []);

  let aeIndex = 0;
  for (const entry of lagEntries) {
    if (!entry || typeof entry !== 'object') continue;

    const sourceName = entry.name || entry.id || `LAG${aeIndex}`;
    const members = Array.isArray(entry.members || entry.interfaces)
      ? (entry.members || entry.interfaces).map(m => typeof m === 'object' ? (m.name || m.interface || '') : String(m)).filter(Boolean)
      : [];

    const lacpMode = entry.lacp_mode || entry.mode || (entry.lacp ? 'active' : 'static');
    const description = entry.description || entry.comment || '';

    lagInterfaces.push({
      name: `ae${aeIndex}`,
      source_name: sourceName,
      members,
      source_members: [...members],
      lacp_mode: lacpMode,
      lacp_priority: null,
      description,
    });
    aeIndex++;
  }

  // Strategy 2: Check interface objects for lag/aggregate type
  const ifaceSections = config.interfaces || {};
  const allIfaces = [
    ...familyItems(ifaceSections, 'ipv4'),
    ...familyItems(ifaceSections, 'ipv6'),
  ];

  for (const iface of allIfaces) {
    if (!iface || typeof iface !== 'object') continue;
    if (!iface.lag && !iface.aggregate && iface.type !== 'lag' && iface.type !== 'aggregate') continue;

    // Avoid duplicates from strategy 1
    const sourceName = iface.name || '';
    if (lagInterfaces.some(l => l.source_name === sourceName)) continue;

    const lagData = iface.lag || iface.aggregate || {};
    const members = Array.isArray(lagData.members || lagData.interfaces)
      ? (lagData.members || lagData.interfaces).map(m => typeof m === 'object' ? (m.name || '') : String(m)).filter(Boolean)
      : [];

    lagInterfaces.push({
      name: `ae${aeIndex}`,
      source_name: sourceName,
      members,
      source_members: [...members],
      lacp_mode: lagData.lacp_mode || lagData.mode || 'static',
      lacp_priority: null,
      description: iface.comment || iface.description || '',
    });
    aeIndex++;
  }

  if (lagInterfaces.length > 0) {
    warnings.push(createWarning('info', 'lag',
      `Parsed ${lagInterfaces.length} LAG/aggregate interface(s) with ${lagInterfaces.reduce((s, l) => s + l.members.length, 0)} member(s)`,
      'LAG interfaces will be converted to SRX ae interfaces'));
  }

  return lagInterfaces;
}
