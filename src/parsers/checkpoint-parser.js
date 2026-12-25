/**
 * Check Point R80+/R81+ Configuration Parser
 * ============================================
 *
 * Parses Check Point firewall configurations (from mgmt_cli JSON exports /
 * ShowPolicyPackage tool) into the vendor-neutral intermediate JSON schema.
 *
 * Handles:
 *   - objects-dictionary → UID resolution (hosts, networks, ranges, services, groups)
 *   - access-rule rulebase with nested access-section / inline-layer flattening
 *   - NAT rulebase (hide/static NAT)
 *   - Gateway topology → zone derivation
 *   - Gaia clish text (interfaces + static routes) appended after JSON
 *   - group-with-exclusion objects
 *   - Service objects: tcp, udp, icmp, icmp6, other, groups
 *   - DNS-domain (FQDN) objects
 *   - Address ranges
 *
 * Input formats:
 *   1. Single mgmt_cli show-access-rulebase JSON response
 *   2. ShowPolicyPackage combined JSON (multiple sections)
 *   3. JSON + Gaia clish text separated by "--- GAIA CLISH ---"
 */

import {
  createWarning, safeJsonParse, detectIpVersion, buildStaticNatFields,
  isPredefEquivalent, mapAppToJunos, JUNOS_PREDEFINED_APPS, WELL_KNOWN_PORTS,
} from './parser-utils.js';

// ---------------------------------------------------------------------------
// Main Parser Entry Point
// ---------------------------------------------------------------------------

/**
 * Parses a Check Point configuration into the intermediate JSON schema.
 *
 * @param {string} configText - Raw Check Point config (JSON, or JSON + Gaia clish text)
 * @returns {{ intermediateConfig: Object, warnings: Object[], parseStats: Object }}
 */
export function parseCheckPointConfig(configText) {
  const warnings = [];

  // 1. Split JSON and optional Gaia clish text
  const { jsonText, gaiaText } = splitJsonAndGaia(configText, warnings);

  // 2. Parse JSON
  let configJson;
  try {
    configJson = safeJsonParse(jsonText);
  } catch (e) {
    throw new Error(`Invalid Check Point configuration: not valid JSON — ${e.message}`);
  }

  // 3. Build UID → object map from objects-dictionary arrays
  const uidMap = buildUidMap(configJson, warnings);

  renameMisleadingServices(uidMap, warnings);
  for (const obj of uidMap.values()) {
    if (obj?.comments) obj.comments = singleLine(obj.comments);
  }

  // 4. Extract version and gateway info
  const version = extractVersion(configJson);
  const gatewayName = extractGatewayName(configJson);

  // 4a. Automatic NAT set on objects but not listed in the export's NAT rulebase.
  // Runs first because it adds the translated addresses to uidMap.
  const autoNatRows = synthesizeAutoNat(configJson, uidMap, warnings);

  // 5. Parse objects by type
  const addressObjects = parseAddressObjects(uidMap, warnings);
  const addressGroups = parseAddressGroups(uidMap, warnings);
  const serviceObjects = parseServiceObjects(uidMap, warnings);
  const serviceGroups = parseServiceGroups(uidMap, warnings);

  // 6. Flatten and parse rulebase → security policies
  const { policies: securityPolicies, layerCount } = parseRulebase(configJson, uidMap, warnings);

  // 7. Parse NAT rulebase
  const natRules = parseNatRulebase(configJson, uidMap, autoNatRows, warnings);

  // 8. Derive zones from gateway topology
  const zones = deriveZones(configJson, uidMap, natRules.length > 0, warnings);

  // 9. Parse Gaia clish text for interfaces and static routes
  const { interfaces: gaiaInterfaces, staticRoutes: gaiaRoutes } = parseGaiaClish(gaiaText, warnings);

  // 10. Normalize interfaces
  const normalizedInterfaces = gaiaInterfaces.map(iface => ({
    name: iface.name,
    ip: iface.ip,
    zone: iface.zone || '',
    vlan: iface.vlan || '',
    type: iface.vlan ? 'vlan' : 'physical',
    description: iface.description || '',
    status: iface.status || 'up',
    speed: '',
  }));

  // 10a. Parse LAG / bonding group interfaces
  const lagInterfaces = parseCheckpointLagInterfaces(gaiaText, warnings);

  // 11. Build intermediate config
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
    static_routes: gaiaRoutes,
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
    _checkpoint: {
      uidMap: null, // don't include the full map, too large
      layerCount: layerCount,
      gatewayName: gatewayName || '',
    },
    metadata: {
      source_vendor: 'checkpoint',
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
      static_route_count: gaiaRoutes.length,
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


/** Check Point comments may span lines, which the Junos serializer rejects. */
function singleLine(text) {
  return String(text ?? '').replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ');
}

/** Renames repeated names to `name-2`, `name-3`, … skipping names another rule already has. */
function makeNamesUnique(rules, element, warnings) {
  const taken = new Set(rules.map(rule => rule.name));
  const nextSuffix = new Map();
  for (const rule of rules) {
    const { name } = rule;
    if (!nextSuffix.has(name)) {
      nextSuffix.set(name, 2);
      continue;
    }
    let suffix = nextSuffix.get(name);
    while (taken.has(`${name}-${suffix}`)) suffix++;
    nextSuffix.set(name, suffix + 1);
    rule.name = `${name}-${suffix}`;
    taken.add(rule.name);
    warnings.push(createWarning('info', `${element}/${rule.name}`,
      `Duplicate name "${name}" — renamed to "${rule.name}"`, 'Rename the rules if you need other names'));
  }
}


// ---------------------------------------------------------------------------
// JSON / Gaia Clish Splitter
// ---------------------------------------------------------------------------

/**
 * Splits input text into a JSON portion and an optional Gaia clish text portion.
 * Supports explicit "--- GAIA CLISH ---" markers, or auto-detects where JSON ends.
 */
function splitJsonAndGaia(configText, warnings) {
  const trimmed = configText.trim();

  // Check for explicit marker
  const markerIndex = trimmed.indexOf('--- GAIA CLISH ---');
  if (markerIndex !== -1) {
    return {
      jsonText: trimmed.substring(0, markerIndex).trim(),
      gaiaText: trimmed.substring(markerIndex + '--- GAIA CLISH ---'.length).trim(),
    };
  }

  // Try parsing as pure JSON first
  try {
    JSON.parse(trimmed);
    return { jsonText: trimmed, gaiaText: '' };
  } catch (_e) {
    // Not pure JSON — find where JSON ends
  }

  // Find end of JSON object/array by tracking brace/bracket depth
  const jsonEnd = findJsonEnd(trimmed);
  if (jsonEnd > 0) {
    const jsonPart = trimmed.substring(0, jsonEnd).trim();
    const rest = trimmed.substring(jsonEnd).trim();

    // Verify the JSON part is valid
    try {
      JSON.parse(jsonPart);
      if (rest) {
        warnings.push(createWarning('info', 'format',
          'Detected Gaia clish text appended after JSON block',
          'Interface and route data extracted from clish commands'));
      }
      return { jsonText: jsonPart, gaiaText: rest };
    } catch (_e2) {
      // Fall through — can't parse
    }
  }

  // Last resort: return as-is and let JSON.parse fail with a useful error
  return { jsonText: trimmed, gaiaText: '' };
}

/**
 * Finds the index just past the end of the first complete JSON object or array.
 * Tracks brace/bracket nesting, respects strings.
 */
function findJsonEnd(text) {
  let depth = 0;
  let inString = false;
  let escape = false;
  let started = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];

    if (escape) {
      escape = false;
      continue;
    }

    if (ch === '\\' && inString) {
      escape = true;
      continue;
    }

    if (ch === '"' && !escape) {
      inString = !inString;
      continue;
    }

    if (inString) continue;

    if (ch === '{' || ch === '[') {
      depth++;
      started = true;
    } else if (ch === '}' || ch === ']') {
      depth--;
      if (depth === 0 && started) {
        return i + 1;
      }
    }
  }

  return -1;
}


// ---------------------------------------------------------------------------
// UID Map Builder
// ---------------------------------------------------------------------------

/**
 * Builds a UID → object lookup map from all objects-dictionary arrays
 * found anywhere in the config JSON.
 */
function buildUidMap(configJson, warnings) {
  const uidMap = new Map();

  // Collect objects-dictionary arrays from various locations
  const dictionaries = [];

  if (Array.isArray(configJson['objects-dictionary'])) {
    dictionaries.push(configJson['objects-dictionary']);
  }

  // ShowPolicyPackage format may have "objects" at top level
  if (Array.isArray(configJson['objects'])) {
    dictionaries.push(configJson['objects']);
  }

  // May be nested in access-layers or other sub-structures
  if (Array.isArray(configJson['access-layers'])) {
    for (const layer of configJson['access-layers']) {
      if (Array.isArray(layer?.['objects-dictionary'])) {
        dictionaries.push(layer['objects-dictionary']);
      }
    }
  }

  // NAT rulebase may have its own objects-dictionary
  if (configJson['nat-rulebase'] && Array.isArray(configJson['nat-rulebase']['objects-dictionary'])) {
    dictionaries.push(configJson['nat-rulebase']['objects-dictionary']);
  }

  // Rulebase entries may embed objects-dictionary
  if (Array.isArray(configJson['rulebase'])) {
    collectNestedDictionaries(configJson['rulebase'], dictionaries);
  }

  // Populate the map
  let duplicateCount = 0;
  for (const dict of dictionaries) {
    for (const obj of dict) {
      if (!obj || !obj.uid) continue;
      if (uidMap.has(obj.uid)) {
        duplicateCount++;
      }
      uidMap.set(obj.uid, obj);
    }
  }

  if (duplicateCount > 0) {
    warnings.push(createWarning('info', 'uid-map',
      `${duplicateCount} duplicate UID(s) encountered in objects-dictionary — last definition wins`,
      'This is normal when multiple layers share objects'));
  }

  // Register well-known special UIDs by scanning for known names/types
  registerSpecialObjects(uidMap);

  const objectCount = uidMap.size;
  if (objectCount === 0) {
    warnings.push(createWarning('warning', 'objects-dictionary',
      'No objects-dictionary found in the configuration — UID resolution will use raw UIDs',
      'Ensure the export includes objects-dictionary (mgmt_cli --show-all or SmartConsole export)'));
  }

  return uidMap;
}

/**
 * Recursively collects objects-dictionary arrays from nested structures.
 */
function collectNestedDictionaries(arr, dictionaries) {
  if (!Array.isArray(arr)) return;
  for (const item of arr) {
    if (!item) continue;
    if (Array.isArray(item['objects-dictionary'])) {
      dictionaries.push(item['objects-dictionary']);
    }
    if (Array.isArray(item['rulebase'])) {
      collectNestedDictionaries(item['rulebase'], dictionaries);
    }
  }
}

/**
 * Registers well-known Check Point objects (Any, Accept, Drop, etc.) in the UID map
 * so they can be resolved by UID when referenced in rules.
 */
function registerSpecialObjects(uidMap) {
  for (const [uid, obj] of uidMap.entries()) {
    if (!obj || !obj.name) continue;
    const name = obj.name;
    const type = obj.type || '';

    // Tag special objects for easy identification during resolution
    if (name === 'Any' || type === 'CpmiAnyObject') {
      obj._special = 'any';
    } else if (name === 'All_Internet') {
      obj._special = 'any';
    }

    // Action objects
    if (name === 'Accept' || name === 'Inner Layer') {
      obj._action = 'allow';
    } else if (name === 'Drop') {
      obj._action = 'deny';
    } else if (name === 'Reject') {
      obj._action = 'deny';
    }

    // Track type objects
    if (name === 'Log' || name === 'Alert') {
      obj._track = true;
    } else if (name === 'None') {
      obj._track = false;
    }
  }
}


// ---------------------------------------------------------------------------
// UID Resolution Helpers
// ---------------------------------------------------------------------------

/**
 * Resolves a UID (string or { uid: "..." } object) to the corresponding object
 * from the UID map. Returns the object or null.
 */
function resolveUid(uidOrObj, uidMap) {
  if (!uidOrObj) return null;
  const uid = typeof uidOrObj === 'string' ? uidOrObj : (uidOrObj.uid || null);
  if (!uid) return null;
  return uidMap.get(uid) || null;
}

/**
 * True when a NAT cell is the built-in "Original" object (type CpmiOriginal), i.e. not translated.
 */
function isOriginalObject(uidOrObj, uidMap) {
  const obj = resolveUid(uidOrObj, uidMap);
  if (obj) return obj.type === 'CpmiOriginal' || obj.name === 'Original';
  return extractUidString(uidOrObj) === 'Original';
}

/**
 * Returns the source name used when referencing an object. Check Point stores
 * DNS-domain definitions with a leading dot that is not part of the emitted
 * definition name, so references must apply the same semantic transformation.
 */
function formatObjectReferenceName(obj, fallback = '') {
  const name = obj?.name || fallback;
  return obj?.type === 'dns-domain' ? name.replace(/^\./, '') : name;
}

/**
 * Resolves a UID to its object name, or the raw UID if unresolved.
 */
function resolveUidToName(uidOrObj, uidMap, warnings, context) {
  const obj = resolveUid(uidOrObj, uidMap);
  if (obj) {
    if (obj._special === 'any') return 'any';
    return formatObjectReferenceName(obj, extractUidString(uidOrObj));
  }
  const raw = extractUidString(uidOrObj);
  if (raw && raw !== 'any') {
    warnings.push(createWarning('warning', context || 'uid-resolve',
      `Could not resolve UID "${raw}" — using UID as name`,
      'Ensure objects-dictionary includes all referenced objects'));
  }
  return raw || 'any';
}

/**
 * Extracts the UID string from either a plain string or { uid: "..." } object.
 */
function extractUidString(uidOrObj) {
  if (!uidOrObj) return '';
  if (typeof uidOrObj === 'string') return uidOrObj;
  return uidOrObj.uid || '';
}

/**
 * Resolves an array of UIDs (strings or objects) to an array of names.
 * Filters out 'any' duplicates and collapses to ['any'] if all are 'any'.
 */
function resolveUidArray(uidArray, uidMap, warnings, context) {
  if (!uidArray || !Array.isArray(uidArray) || uidArray.length === 0) return ['any'];

  const names = [];
  for (const uidOrObj of uidArray) {
    const name = resolveUidToName(uidOrObj, uidMap, warnings, context);
    if (name) names.push(name);
  }

  if (names.length === 0) return ['any'];

  // If all resolved to 'any', collapse
  const nonAny = names.filter(n => n !== 'any');
  if (nonAny.length === 0) return ['any'];

  return nonAny.length > 0 ? nonAny : ['any'];
}

/**
 * Resolves a UID to an action string ('allow' or 'deny').
 */
function resolveAction(uidOrObj, uidMap) {
  const obj = resolveUid(uidOrObj, uidMap);
  if (obj) {
    if (obj._action) return obj._action;
    const name = (obj.name || '').toLowerCase();
    if (name === 'accept') return 'allow';
    if (name === 'drop' || name === 'reject') return 'deny';
  }
  // Check if the UID itself is a known action name
  const raw = extractUidString(uidOrObj);
  const rawLower = (raw || '').toLowerCase();
  if (rawLower === 'accept' || rawLower.includes('accept')) return 'allow';
  if (rawLower === 'drop' || rawLower === 'reject' || rawLower.includes('drop')) return 'deny';
  return null;
}

/**
 * Resolves the track/log setting from a rule's track field.
 * Returns true if logging is enabled (Log or Alert), false otherwise.
 */
function resolveTrack(trackField, uidMap) {
  if (!trackField) return false;

  // track may be { type: { uid: "..." } } or { type: "uid-string" }
  // or directly a UID string
  let trackTypeRef = trackField;
  if (trackField.type) {
    trackTypeRef = trackField.type;
  }

  const obj = resolveUid(trackTypeRef, uidMap);
  if (obj) {
    if (obj._track === true) return true;
    if (obj._track === false) return false;
    const name = (obj.name || '').toLowerCase();
    if (name === 'log' || name === 'alert' || name === 'full log' || name === 'extended log') return true;
    if (name === 'none') return false;
  }

  // Check raw string
  const raw = extractUidString(trackTypeRef);
  const rawLower = (raw || '').toLowerCase();
  if (rawLower === 'log' || rawLower === 'alert') return true;
  if (rawLower === 'none') return false;

  return false;
}

/**
 * Resolves service UIDs to service name strings (protocol/port or name).
 */
function resolveServiceArray(uidArray, uidMap, warnings) {
  if (!uidArray || !Array.isArray(uidArray) || uidArray.length === 0) return ['any'];

  const names = [];
  for (const uidOrObj of uidArray) {
    const obj = resolveUid(uidOrObj, uidMap);
    if (obj) {
      if (obj._special === 'any') {
        names.push('any');
        continue;
      }
      const svcName = formatServiceName(obj);
      if (svcName) names.push(svcName);
    } else {
      const raw = extractUidString(uidOrObj);
      if (raw) names.push(raw);
    }
  }

  if (names.length === 0) return ['any'];
  const nonAny = names.filter(n => n !== 'any');
  if (nonAny.length === 0) return ['any'];
  return nonAny;
}

/**
 * Formats a service object into a name or protocol/port string.
 */
function formatServiceName(obj) {
  if (!obj) return 'any';
  const type = obj.type || '';
  const name = obj.name || '';

  // Any service
  if (name === 'Any' || type === 'CpmiAnyObject') return 'any';

  // For service objects, prefer the object name (will be resolved by service objects)
  if (type.startsWith('service-')) return name;
  if (type === 'group' || type === 'service-group') return name;

  return name || 'any';
}


// ---------------------------------------------------------------------------
// Version / Gateway Extraction
// ---------------------------------------------------------------------------

function extractVersion(configJson) {
  // Check various locations for version info
  if (configJson['api-server-version']) return configJson['api-server-version'];
  if (configJson['current-session'] && configJson['current-session']['api-server-version']) {
    return configJson['current-session']['api-server-version'];
  }
  // Check in gateways
  if (Array.isArray(configJson['gateways'])) {
    for (const gw of configJson['gateways']) {
      if (gw?.version) return gw.version;
      if (gw?.['os-name']) return gw['os-name'];
    }
  }
  return '';
}

function extractGatewayName(configJson) {
  if (configJson['name']) return configJson['name'];
  if (Array.isArray(configJson['gateways']) && configJson['gateways'].length > 0) {
    return configJson['gateways'][0]?.name || '';
  }
  if (configJson['gateway'] && configJson['gateway'].name) {
    return configJson['gateway'].name;
  }
  return '';
}


// ---------------------------------------------------------------------------
// Address Object Parser
// ---------------------------------------------------------------------------

/** The address of a host, network or range object, or '' when the export does not give one. */
function addressValue(obj) {
  if (obj.type === 'host') {
    const ip = obj['ipv4-address'] || obj['ipv6-address'] || '';
    return !ip || ip.includes(':') ? ip : `${ip}/32`;
  }
  if (obj.type === 'network') {
    const subnet = obj['subnet4'] || obj['subnet6'] || '';
    const maskLength = obj['mask-length4'] ?? obj['mask-length6'] ?? obj['mask-length'] ?? '';
    return subnet && maskLength !== '' ? `${subnet}/${maskLength}` : '';
  }
  const first = obj['ipv4-address-first'] || obj['ipv6-address-first'] || '';
  const last = obj['ipv4-address-last'] || obj['ipv6-address-last'] || '';
  return first && last ? `${first}-${last}` : '';
}

function parseAddressObjects(uidMap, warnings) {
  const addressObjects = [];

  for (const [_uid, obj] of uidMap) {
    if (!obj || !obj.type) continue;
    const type = obj.type;
    const name = obj.name || '';

    // Skip special/any objects
    if (obj._special === 'any') continue;
    if (!name || name === 'Any' || name === 'All_Internet') continue;

    if (type === 'host' || type === 'network' || type === 'address-range') {
      const value = addressValue(obj);
      if (!value) continue;
      addressObjects.push({
        name,
        type: { host: 'host', network: 'subnet', 'address-range': 'range' }[type],
        value,
        description: obj.comments || '',
        tags: obj.tags ? resolveTagNames(obj.tags, uidMap) : [],
      });
    } else if (type === 'dns-domain') {
      // DNS domain names in Check Point start with "." (e.g. ".example.com")
      const domain = name.startsWith('.') ? name.substring(1) : name;
      addressObjects.push({
        name: name.replace(/^\./, ''),
        type: 'fqdn',
        value: domain,
        description: obj.comments || '',
        tags: obj.tags ? resolveTagNames(obj.tags, uidMap) : [],
      });
      warnings.push(createWarning('info', `address/${name}`,
        `FQDN/dns-domain "${name}" → SRX dns-name requires SRX 12.1+ and DNS resolution at commit time`,
        'Verify SRX version supports dns-name, or replace with static IP'));
    }
  }

  // Auto-tag ip_version on all address objects
  for (const obj of addressObjects) {
    obj.ip_version = detectIpVersion(obj.value);
  }

  return addressObjects;
}

/**
 * Resolves tag UIDs or objects to tag name strings.
 */
function resolveTagNames(tags, uidMap) {
  if (!tags || !Array.isArray(tags)) return [];
  return tags.map(t => {
    if (typeof t === 'string') {
      const obj = uidMap.get(t);
      return obj ? (obj.name || t) : t;
    }
    if (t && t.name) return t.name;
    if (t && t.uid) {
      const obj = uidMap.get(t.uid);
      return obj ? (obj.name || t.uid) : t.uid;
    }
    return '';
  }).filter(Boolean);
}


// ---------------------------------------------------------------------------
// Address Group Parser
// ---------------------------------------------------------------------------

function parseAddressGroups(uidMap, warnings) {
  const addressGroups = [];

  for (const [_uid, obj] of uidMap) {
    if (!obj || !obj.type) continue;
    const type = obj.type;
    const name = obj.name || '';

    if (type === 'group' && Array.isArray(obj.members)) {
      // Standard group — resolve member UIDs to names
      const members = obj.members.map(m => {
        const memberObj = resolveUid(m, uidMap);
        if (memberObj) {
          if (memberObj._special === 'any') return 'any';
          return formatObjectReferenceName(memberObj, extractUidString(m));
        }
        return extractUidString(m);
      }).filter(Boolean);

      // Only include if it looks like a network/address group (not service group)
      // Heuristic: check first resolved member's type
      const firstMemberUid = obj.members[0];
      const firstMember = resolveUid(firstMemberUid, uidMap);
      if (firstMember && isServiceType(firstMember.type)) continue;
      // An empty address set cannot be written; rules using the group are deactivated
      if (members.length === 0) continue;

      addressGroups.push({
        name,
        members,
        description: obj.comments || '',
        tags: obj.tags ? resolveTagNames(obj.tags, uidMap) : [],
      });
    } else if (type === 'group-with-exclusion') {
      // Use the "include" group, warn about excluded members
      const includeRef = obj.include || obj['include'];
      const exceptRef = obj.except || obj['except'];

      const includeObj = resolveUid(includeRef, uidMap);
      let members = [];
      if (includeObj && Array.isArray(includeObj.members)) {
        members = includeObj.members.map(m => {
          const memberObj = resolveUid(m, uidMap);
          return memberObj
            ? formatObjectReferenceName(memberObj, extractUidString(m))
            : extractUidString(m);
        }).filter(Boolean);
      } else if (includeObj) {
        members = [formatObjectReferenceName(includeObj, extractUidString(includeRef))];
      }

      const exceptName = exceptRef
        ? (resolveUid(exceptRef, uidMap)?.name || extractUidString(exceptRef))
        : 'unknown';

      addressGroups.push({
        name,
        members,
        description: obj.comments || `Exclusion group (excludes: ${exceptName})`,
        tags: obj.tags ? resolveTagNames(obj.tags, uidMap) : [],
      });

      warnings.push(createWarning('warning', `address-group/${name}`,
        `Group-with-exclusion "${name}" — exclusion of "${exceptName}" cannot be represented in SRX address-book`,
        'Manually remove excluded addresses from the group, or use address-set with negate in policy'));
    }
  }

  return addressGroups;
}

/**
 * Checks whether a Check Point object type is a service type.
 */
function isServiceType(type) {
  if (!type) return false;
  return type.startsWith('service-') || type === 'service-group';
}


// ---------------------------------------------------------------------------
// Service Object Parser
// ---------------------------------------------------------------------------

function parseServiceObjects(uidMap, warnings) {
  const serviceObjects = [];

  for (const [_uid, obj] of uidMap) {
    if (!obj || !obj.type?.startsWith('service-') || obj.type === 'service-group') continue;
    const name = obj.name || '';

    // Skip special/any
    if (obj._special === 'any') continue;
    if (!name || name === 'Any') continue;

    // Objects that cannot be matched exactly are left out; rules using them are deactivated
    const { problem, ...service } = describeService(obj);
    if (problem) continue;
    serviceObjects.push({ name, source_port: '', ...service, description: obj.comments || '' });
  }

  return serviceObjects;
}

/**
 * Normalizes a Check Point port ("80", "8000-8100", ">1024", "<1024") to a Junos port or range,
 * or null when it is missing or not one of those forms.
 */
function normalizePort(port) {
  const match = String(port ?? '').trim().match(/^([<>]?)(\d{1,5})(?:-(\d{1,5}))?$/);
  if (!match || (match[1] && match[3])) return null;
  const [, operator, first, last] = match;
  let low = Number(first);
  let high = Number(last ?? first);
  if (operator === '>') [low, high] = [low + 1, 65535];
  if (operator === '<') [low, high] = [1, high - 1];
  if (low < 1 || high > 65535 || low > high) return null;
  return low === high ? String(low) : `${low}-${high}`;
}

/** Returns the service fields that match a Check Point service object exactly, or `{ problem }`. */
function describeService(obj) {
  const type = obj.type || '';
  const has = value => value !== undefined && value !== null && value !== '';
  if (type === 'service-tcp' || type === 'service-udp') {
    const protocol = type.slice('service-'.length);
    const port = normalizePort(obj.port);
    if (!port) return { problem: has(obj.port) ? `port "${obj.port}"` : 'no port' };
    if (obj['match-by-protocol-signature'] === true) return { problem: 'protocol signature match' };
    if (!has(obj['source-port'])) return { protocol, port_range: port };
    const sourcePort = normalizePort(obj['source-port']);
    if (!sourcePort) return { problem: `source port "${obj['source-port']}"` };
    // The converter would replace the object with the predefined application and lose the source port
    if (isPredefEquivalent(obj.name, protocol, port)) return { problem: `source port ${sourcePort}` };
    return { protocol, port_range: port, source_port: sourcePort };
  }
  if (type === 'service-icmp' || type === 'service-icmp6') {
    const fields = {};
    if (has(obj['icmp-type'])) fields.icmp_type = String(obj['icmp-type']);
    if (has(obj['icmp-code'])) fields.icmp_code = String(obj['icmp-code']);
    // Junos ICMPv6 uses icmp6-type/icmp6-code, which the converter does not write
    if (type === 'service-icmp6' && Object.keys(fields).length > 0) return { problem: 'ICMPv6 type or code' };
    return { protocol: type.slice('service-'.length), port_range: '', ...fields };
  }
  if (type === 'service-other') {
    if (has(obj.match)) return { problem: 'match expression' };
    const number = Number(obj['ip-protocol']);
    if (!has(obj['ip-protocol']) || !Number.isInteger(number) || number < 0 || number > 255) {
      return { problem: 'no IP protocol number' };
    }
    if (number === 6 || number === 17) return { protocol: number === 6 ? 'tcp' : 'udp', port_range: '1-65535' };
    if (number === 1) return { protocol: 'icmp', port_range: '' };
    return { protocol: 'ip', protocol_number: String(number), port_range: '' };
  }
  return { problem: `type ${type || 'unknown'}` };
}

/**
 * Renames service objects whose name alone would make the converter use a predefined Junos
 * application with another protocol or port: the object's own definition must win.
 */
function renameMisleadingServices(uidMap, warnings) {
  const taken = new Set([...uidMap.values()].map(obj => obj?.name));
  for (const obj of uidMap.values()) {
    if (!obj?.name || !obj.type?.startsWith('service-') || obj.type === 'service-group') continue;
    const predefined = mapAppToJunos(obj.name);
    if (!JUNOS_PREDEFINED_APPS.has(predefined)) continue;
    const { problem, protocol, port_range: port } = describeService(obj);
    if (problem || WELL_KNOWN_PORTS[`${protocol}/${port}`] === predefined) continue;
    let name = `cp-${obj.name}`;
    while (taken.has(name) || JUNOS_PREDEFINED_APPS.has(mapAppToJunos(name))) name = `cp-${name}`;
    taken.add(name);
    warnings.push(createWarning('info', `service/${name}`,
      `Service "${obj.name}" is not the predefined ${predefined} — renamed to "${name}"`,
      'Keep the custom application definition'));
    obj.name = name;
  }
}


// ---------------------------------------------------------------------------
// Service Group Parser
// ---------------------------------------------------------------------------

function parseServiceGroups(uidMap, warnings) {
  const serviceGroups = [];

  for (const [_uid, obj] of uidMap) {
    if (!obj || !obj.type) continue;

    // Check Point uses both "service-group" and "group" types for service groups.
    // For "group" type, we need to verify members are services.
    if (obj.type === 'service-group' ||
        (obj.type === 'group' && Array.isArray(obj.members) && isServiceGroup(obj, uidMap))) {
      const name = obj.name || '';
      if (!name || name === 'Any') continue;

      const members = (obj.members || []).map(m => {
        const memberObj = resolveUid(m, uidMap);
        if (memberObj) {
          return memberObj.name || extractUidString(m);
        }
        return extractUidString(m);
      }).filter(Boolean);

      serviceGroups.push({
        name,
        members,
        description: obj.comments || '',
      });
    }
  }

  return serviceGroups;
}

/**
 * Heuristic check: is this "group" actually a service group?
 * Checks the type of the first resolvable member.
 */
function isServiceGroup(obj, uidMap) {
  if (!Array.isArray(obj.members) || obj.members.length === 0) return false;
  for (const m of obj.members) {
    const member = resolveUid(m, uidMap);
    if (member && member.type) {
      return isServiceType(member.type);
    }
  }
  return false;
}


// ---------------------------------------------------------------------------
// Rulebase Parser
// ---------------------------------------------------------------------------

/**
 * Parses the access rulebase from the config JSON.
 * Handles flattening of access-sections and inline layers.
 *
 * @returns {{ policies: Object[], layerCount: number }}
 */
function parseRulebase(configJson, uidMap, warnings) {
  const policies = [];
  let ruleIndex = 1;
  let layerCount = 0;

  // Collect all rulebases to process
  const rulebases = [];

  // Format 1: top-level "rulebase" array
  if (Array.isArray(configJson['rulebase'])) {
    rulebases.push({ source: configJson, layerName: 'default' });
  }

  // Format 2: nested in "access-layers". A layer that a rule names as its inline layer is
  // evaluated only under that rule, not as an ordered layer of its own.
  const accessLayers = (Array.isArray(configJson['access-layers']) ? configJson['access-layers'] : [])
    .filter(layer => Array.isArray(layer?.rulebase));
  const inlineRefs = new Set();
  const collectInlineRefs = (rules) => {
    for (const item of rules) {
      if (item?.['inline-layer']) inlineRefs.add(extractUidString(item['inline-layer']));
      if (Array.isArray(item?.rulebase)) collectInlineRefs(item.rulebase);
    }
  };
  for (const { rulebase } of [configJson, ...accessLayers]) {
    if (Array.isArray(rulebase)) collectInlineRefs(rulebase);
  }
  const isInline = layer => inlineRefs.has(layer.uid) || inlineRefs.has(layer.name);
  // If every layer is referenced there is no entry point; keep them all rather than drop rules
  const ordered = accessLayers.filter(layer => !isInline(layer));
  for (const layer of ordered.length > 0 || rulebases.length > 0 ? ordered : accessLayers) {
    rulebases.push({ source: layer, layerName: layer.name || layer.uid || `layer-${rulebases.length + 1}` });
  }
  layerCount = rulebases.length;

  const context = {
    uidMap,
    warnings,
    layers: new Map(accessLayers.flatMap(layer => [[layer.uid, layer], [layer.name, layer]])),
    expanded: 0,
  };

  // Process each rulebase
  const emitted = [];
  for (const { source, layerName } of rulebases) {
    warnPartialExport(source, `rulebase/${layerName}`, warnings);
    const flatRules = flattenRulebase(source.rulebase, context, layerName, '', new Set());
    const allowLimits = [];
    if (rulebases.length > 1) allowLimits.push('the other ordered layers must also accept the traffic');
    if (Number(source.from) > 1) allowLimits.push('earlier rules are missing from this partial export');
    for (const rule of flatRules) {
      rule._allowLimits = [...(rule._allowLimits || []), ...allowLimits];
      emitted.push({ rule, layerName });
    }
  }

  // Junos needs distinct names and Check Point does not; rename before any warning names a rule
  const named = emitted.filter(({ rule }) => !rule._inlineExpanded).map(({ rule }) => rule);
  named.forEach((rule, position) => { rule.name ||= `Rule-${position + 1}`; });
  makeNamesUnique(named, 'rule', warnings);

  for (const { rule, layerName } of emitted) {
    const policy = buildPolicyFromRule(rule, uidMap, ruleIndex, layerName, warnings);
    if (policy) {
      policies.push(policy);
      ruleIndex++;
    }
  }

  if (policies.length === 0 && layerCount === 0) {
    warnings.push(createWarning('warning', 'rulebase',
      'No access rulebase found in configuration',
      'Ensure the export includes the access policy rulebase (show-access-rulebase)'));
  }

  return { policies, layerCount: layerCount || 1 };
}

/** Warns when a paged reply does not carry the whole rulebase. */
function warnPartialExport(source, element, warnings) {
  const { from, to, total } = source;
  if (!(Number(from) > 1 || Number(to) < Number(total))) return;
  warnings.push(createWarning('warning', element,
    `Partial export: rules ${from} to ${to} of ${total} — the rest are not converted`,
    'Export every page (limit/offset) and convert the complete rulebase'));
}

// Far above real policies; stops layers that reference each other repeatedly from exploding
const MAX_INLINE_RULES = 20000;
const MAX_INLINE_DEPTH = 100;

/**
 * Recursively flattens a rulebase, expanding access-section containers
 * and inline-layer references. `openLayers` holds the layers being expanded, to stop cycles.
 *
 * @returns {Object[]} - Flat array of access-rule objects
 */
function flattenRulebase(rules, context, layerName, sectionName, openLayers) {
  const flat = [];

  for (const item of rules) {
    if (!item) continue;
    const type = item.type || '';

    if (type === 'access-section') {
      // Section container — recurse into nested rulebase
      const nestedName = item.name || sectionName;
      if (Array.isArray(item.rulebase)) {
        const nested = flattenRulebase(item.rulebase, context, layerName, nestedName, openLayers);
        flat.push(...nested);
      }
    } else if (type === 'access-rule') {
      // Attach section name for metadata (a copy: a shared layer is expanded once per parent)
      const rule = { ...item, _sectionName: sectionName, _layerName: layerName };
      // A cell is normally a list; read a bare entry as that one entry, never as "any"
      for (const cell of ['source', 'destination', 'service', 'install-on', 'vpn', 'content', 'time']) {
        if (rule[cell] !== undefined && !Array.isArray(rule[cell])) rule[cell] = [rule[cell]];
      }
      flat.push(rule);

      // Check for inline-layer and recurse if found
      if (rule['inline-layer']) {
        flat.push(...expandInlineLayer(rule, context, layerName, sectionName, openLayers));
      }
    } else if (type === 'place-holder') {
      // Skip placeholder rules
    } else {
      // Unknown type — might be a section or rule variant
      if (Array.isArray(item.rulebase)) {
        const nested = flattenRulebase(item.rulebase, context, layerName, item.name || sectionName, openLayers);
        flat.push(...nested);
      }
    }
  }

  return flat;
}

/**
 * Returns the rules of a parent rule's inline layer, followed by the layer's implicit cleanup
 * (drop), which would otherwise be lost and let later rules accept that traffic. Marks the
 * parent as expanded. Returns [] when the layer is unknown or already being expanded.
 */
function expandInlineLayer(parent, context, layerName, sectionName, openLayers) {
  const ref = parent['inline-layer'];
  const fromDictionary = resolveUid(ref, context.uidMap);
  const layer = Array.isArray(fromDictionary?.rulebase)
    ? fromDictionary
    : context.layers.get(extractUidString(ref));
  if (!layer || openLayers.has(layer)) return [];
  if (openLayers.size >= MAX_INLINE_DEPTH) {
    throw new Error(`Invalid Check Point configuration: inline layers nest deeper than ${MAX_INLINE_DEPTH}`);
  }

  warnPartialExport(layer, `rulebase/${layer.name || layerName}`, context.warnings);
  openLayers.add(layer);
  const children = flattenRulebase(layer.rulebase, context, layer.name || layerName, sectionName, openLayers);
  openLayers.delete(layer);
  context.expanded += children.length;
  if (context.expanded > MAX_INLINE_RULES) {
    throw new Error(`Invalid Check Point configuration: inline layers expand past ${MAX_INLINE_RULES} rules`);
  }
  if (Number(layer.from) > 1) {
    for (const child of children) child._allowLimits = ['earlier rules are missing from this partial export'];
  }

  const last = layer.rulebase.flatMap(entry => entry?.rulebase || [entry]).at(-1);
  const endsInCatchAll = last?.type === 'access-rule' && last.enabled !== false && !last['inline-layer']
    && ['source', 'destination', 'service'].every(cell => [last[cell] || []].flat().every(entry => isUnrestricted(entry, context.uidMap)))
    && unexpressedConditions(last, context.uidMap).length === 0
    // An allow of a partial export is deactivated, so it does not end the layer
    && !(Number(layer.from) > 1 && resolveAction(last.action, context.uidMap) === 'allow');
  if (layer['implicit-cleanup-action'] === 'accept') {
    if (!endsInCatchAll) {
      context.warnings.push(createWarning('warning', `rule/${parent.name || 'Rule'}/inline-layer`,
        `Rule "${parent.name || 'Rule'}": inline layer "${layer.name || layerName}" accepts unmatched traffic (implicit-cleanup-action accept). `
          + 'No rule is emitted for it, so later rules or the default deny apply to that traffic',
        'Add a permit for the rest of the parent match if you need it'));
    }
  } else if (!endsInCatchAll) {
    const { 'inline-layer': _ref, comments: _comments, track: _track, ...match } = parent;
    children.push({ ...match, name: `${parent.name || 'Rule'} cleanup`, action: 'Drop', comments: 'Implicit cleanup of the inline layer' });
  }

  for (const child of children) child._inlineParents = [...(child._inlineParents || []), parent];
  parent._inlineExpanded = true;
  return children;
}

const CONVERTED_ADDRESS_TYPES = new Set(['host', 'network', 'address-range', 'dns-domain', 'group']);

/** True when a rule cell entry is the built-in "Any" (or, for install-on, "Policy Targets"). */
function isUnrestricted(ref, uidMap) {
  const obj = resolveUid(ref, uidMap) || (typeof ref === 'object' ? ref : null);
  const name = obj?.name || extractUidString(ref);
  return name === 'Any' || name === 'any' || name === 'Policy Targets' || obj?.type === 'CpmiAnyObject';
}

/**
 * Says why objects in a source, destination or service cell cannot be matched exactly,
 * looking through groups (iteratively, so long group chains cannot overflow the stack).
 * `seen` stops group cycles.
 */
function unexpressedObjects(refs, uidMap, isService, seen) {
  const reasons = [];
  const pending = [refs].flat().reverse();
  while (pending.length > 0) {
    const ref = pending.pop();
    if (isUnrestricted(ref, uidMap)) continue;
    const obj = resolveUid(ref, uidMap);
    if (!obj) {
      reasons.push(`unresolved object "${extractUidString(ref)}"`);
      continue;
    }
    if (seen.has(obj)) continue;
    seen.add(obj);
    if (!obj.name) reasons.push(`unnamed object "${extractUidString(ref)}"`);
    const isGroup = Array.isArray(obj.members) || obj.type === 'group' || obj.type === 'service-group';
    if (obj.type === 'group-with-exclusion') reasons.push(`group with exclusion "${obj.name}"`);
    else if (obj.name === 'All_Internet' || obj.name === 'Internet') reasons.push(`"${obj.name}" (depends on gateway topology)`);
    else if (isGroup && !(obj.members?.length > 0)) reasons.push(`empty group "${obj.name}"`);
    else if (isGroup) {
      for (let i = obj.members.length - 1; i >= 0; i--) pending.push(obj.members[i]);
    } else if (isService) {
      const { problem } = describeService(obj);
      if (problem) reasons.push(`service "${obj.name}" (${problem})`);
    } else if (obj.type !== 'access-role' && !CONVERTED_ADDRESS_TYPES.has(obj.type)) {
      // Access roles are reported separately
      reasons.push(`object "${obj.name}" of type ${obj.type || 'unknown'}`);
    } else if (['host', 'network', 'address-range'].includes(obj.type) && !addressValue(obj)) {
      reasons.push(`object "${obj.name}" has no address`);
    }
  }
  return reasons;
}

/**
 * Lists the conditions of a rule that the converted policy would not enforce, so that
 * emitting it active would make it match more than the source rule does.
 */
function unexpressedConditions(rule, uidMap) {
  const reasons = [];
  for (const [cell, label] of [['vpn', 'VPN community'], ['content', 'content'], ['time', 'time object'], ['install-on', 'install-on']]) {
    const restricted = [rule[cell] || []].flat().filter(ref => !isUnrestricted(ref, uidMap));
    if (restricted.length === 0) continue;
    const names = restricted.map(ref => resolveUid(ref, uidMap)?.name || extractUidString(ref) || 'unknown');
    reasons.push(`${label} ${names.join(', ')}`);
  }
  if (rule['service-negate'] === true) reasons.push('negated service');
  for (const cell of ['source', 'destination', 'service']) {
    if (Array.isArray(rule[cell]) && rule[cell].length === 0) reasons.push(`empty ${cell} cell`);
  }
  const identityRefs = [rule.source || [], rule.destination || []].flat();
  if (identityRefs.some(ref => resolveUid(ref, uidMap)?.type === 'access-role')) reasons.push('access role');
  for (const cell of ['source', 'destination']) {
    if (rule[`${cell}-negate`] === true && (rule[cell] || ['any']).some(ref => isUnrestricted(ref, uidMap))) {
      reasons.push(`negated Any ${cell}`);
    }
  }
  const seen = new Set();
  for (const [cell, isService] of [['source', false], ['destination', false], ['service', true]]) {
    reasons.push(...unexpressedObjects(rule[cell] || [], uidMap, isService, seen));
  }
  return reasons;
}

/**
 * ANDs the match of every enclosing inline-layer parent into a child rule's
 * src/dst/service. 'any' intersected with X is X; two different specific
 * lists, or any negation, cannot be represented, so the child fails closed.
 */
function intersectInlineParents(rule, uidMap, warnings, src, dst, svc) {
  const match = { src, dst, svc, failed: false };
  const intersect = (childList, parentList) => {
    if (parentList.length === 1 && parentList[0] === 'any') return childList;
    if (childList.length === 1 && childList[0] === 'any') return parentList;
    const sameSet = childList.length === parentList.length && childList.every(name => parentList.includes(name));
    if (sameSet) return childList;
    match.failed = true;
    return childList;
  };
  for (const parent of rule._inlineParents || []) {
    const parentName = parent.name || parent.uid || 'parent';
    if (parent.enabled === false) match.failed = true;
    if (parent['source-negate'] === true || parent['destination-negate'] === true || rule['source-negate'] === true || rule['destination-negate'] === true) match.failed = true;
    match.src = intersect(match.src, resolveUidArray(parent.source, uidMap, warnings, `rule/${parentName}/source`));
    match.dst = intersect(match.dst, resolveUidArray(parent.destination, uidMap, warnings, `rule/${parentName}/destination`));
    match.svc = intersect(match.svc, resolveServiceArray(parent.service, uidMap, warnings));
  }
  return match;
}

/**
 * Builds a security policy from a flattened access-rule.
 */
function buildPolicyFromRule(rule, uidMap, ruleIndex, layerName, warnings) {
  if (!rule) return null;

  const ruleUid = rule.uid || '';
  const ruleName = rule.name || `Rule-${ruleIndex}`;
  const ruleNumber = rule['rule-number'] || rule['position'] || ruleIndex;
  const enabled = rule.enabled !== false; // default to enabled
  const comments = singleLine(rule.comments || rule.comment || '');
  const sectionName = rule._sectionName || '';

  // Separate identity references (access-role) from address objects in source
  const srcIdentities = [];
  const srcAddrUids = [];
  if (Array.isArray(rule.source)) {
    for (const uidOrObj of rule.source) {
      const obj = resolveUid(uidOrObj, uidMap);
      if (obj && obj.type === 'access-role') {
        const roleName = obj.name || extractUidString(uidOrObj);
        srcIdentities.push(roleName);
      } else {
        srcAddrUids.push(uidOrObj);
      }
    }
  }
  if (srcIdentities.length > 0) {
    warnings.push(createWarning(
      'warning',
      `rule/${ruleName}/source-identity`,
      `Rule "${ruleName}" uses Access Role [${srcIdentities.join(', ')}] — SRX source-identity supports user/group only, network/machine conditions are lost`,
      'Create separate address-based match conditions for the network/machine parts of the Access Role'
    ));
  }

  // Resolve source and destination addresses
  const srcAddrs = srcAddrUids.length > 0 ? resolveUidArray(srcAddrUids, uidMap, warnings, `rule/${ruleName}/source`) : resolveUidArray(rule.source, uidMap, warnings, `rule/${ruleName}/source`);
  const dstAddrs = resolveUidArray(rule.destination, uidMap, warnings, `rule/${ruleName}/destination`);

  // Resolve services
  const serviceNames = resolveServiceArray(rule.service, uidMap, warnings);

  // Resolve action; an unknown action fails closed. A parent of an inline layer is not
  // emitted: its match is ANDed into the children, and expandInlineLayer adds the
  // layer's implicit cleanup.
  if (rule._inlineExpanded) return null;
  let action = resolveAction(rule.action, uidMap);
  if (!action) {
    action = 'deny';
    warnings.push(createWarning('warning', `rule/${ruleName}/action`,
      `Rule "${ruleName}" has an unresolved or unsupported action; converted as deny`,
      'Review the rule and set the intended action manually'));
  }
  const parentMatch = intersectInlineParents(rule, uidMap, warnings, srcAddrs, dstAddrs, serviceNames);

  const unexpressed = [rule, ...(rule._inlineParents || [])].flatMap(each => unexpressedConditions(each, uidMap));
  if (parentMatch.failed) unexpressed.push('inline layer parent match that cannot be combined with the rule match');
  if (action === 'allow') unexpressed.push(...(rule._allowLimits || []));
  // An "Inner Layer" parent that was not expanded would otherwise permit its whole match
  if (rule['inline-layer'] || resolveUid(rule.action, uidMap)?.name === 'Inner Layer') {
    unexpressed.push('inline layer that is missing from the export or refers to itself');
  }
  if (unexpressed.length > 0) {
    const laterAllow = action === 'deny' ? '. It is a deny: a later allow rule could now pass that traffic' : '';
    warnings.push(createWarning('warning', `rule/${ruleName}/unexpressed`,
      `Rule "${ruleName}" deactivated — cannot express: ${[...new Set(unexpressed)].join('; ')}${laterAllow}`,
      'Rewrite the condition by hand, or check the rule order, before enabling this policy'));
  }

  // Resolve track/log
  const logEnabled = resolveTrack(rule.track, uidMap);

  // Resolve install-on
  const installOnNames = resolveInstallOn(rule['install-on'], uidMap);

  // Negation flags
  const negateSource = rule['source-negate'] === true;
  const negateDest = rule['destination-negate'] === true;

  // Derive zones (Check Point doesn't have traditional zones — use defaults)
  // Zone derivation is done at the config level, not per-rule
  const srcZones = [];
  const dstZones = [];

  return {
    name: ruleName,
    src_zones: srcZones,
    dst_zones: dstZones,
    src_addresses: parentMatch.src,
    dst_addresses: parentMatch.dst,
    negate_source: negateSource,
    negate_destination: negateDest,
    applications: [],  // Check Point doesn't have app-id in traditional rules
    services: parentMatch.svc,
    action,
    log_start: false,
    log_end: logEnabled,
    profile_group: '',
    security_profiles: {},
    description: comments,
    tags: [],
    disabled: !enabled || unexpressed.length > 0,
    schedule: '',
    source_users: srcIdentities,
    _rule_index: ruleIndex,
    _checkpoint: {
      uid: ruleUid,
      layer: layerName,
      ruleNumber,
      installOn: installOnNames,
      section: sectionName,
    },
  };
}

/**
 * Resolves install-on UIDs to object names.
 */
function resolveInstallOn(installOn, uidMap) {
  if (!installOn || !Array.isArray(installOn)) return [];
  return installOn.map(uidOrObj => {
    const obj = resolveUid(uidOrObj, uidMap);
    if (obj) {
      if (obj._special === 'any' || obj.name === 'Policy Targets') return 'all';
      return obj.name || extractUidString(uidOrObj);
    }
    return extractUidString(uidOrObj);
  }).filter(Boolean);
}


// ---------------------------------------------------------------------------
// NAT Rulebase Parser
// ---------------------------------------------------------------------------

function parseNatRulebase(configJson, uidMap, autoNatRows, warnings) {
  const natRules = [];
  let ruleIndex = 1;

  // Look for NAT rulebase in various locations
  const natRulebases = [];

  if (configJson['nat-rulebase']) {
    const natRb = configJson['nat-rulebase'];
    if (Array.isArray(natRb.rulebase)) {
      natRulebases.push(natRb.rulebase);
    } else if (Array.isArray(natRb)) {
      natRulebases.push(natRb);
    }
  }
  if (Array.isArray(configJson['nat-rules'])) {
    natRulebases.push(configJson['nat-rules']);
  }

  const flatRulebases = natRulebases.map(flattenNatRulebase);
  if (autoNatRows.length > 0) {
    if (flatRulebases.length === 0) flatRulebases.push([]);
    flatRulebases[0].push(...autoNatRows);
  }
  if (configJson['nat-rulebase']) warnPartialExport(configJson['nat-rulebase'], 'nat', warnings);

  // Same for NAT rows, including the ones that end up left out
  const rows = flatRulebases.flat();
  rows.forEach((row, position) => { row.name ||= `NAT-${position + 1}`; });
  makeNamesUnique(rows, 'nat', warnings);

  for (const flatRules of flatRulebases) {
    const built = [];
    for (const rule of flatRules) {
      const natRule = buildNatRule(rule, uidMap, ruleIndex, warnings);
      if (natRule) {
        built.push(natRule);
        ruleIndex++;
      }
    }
    natRules.push(...resolveDirectionalStaticNat(built, warnings, uidMap));
  }

  if (natRules.some(rule => rule.translated_src?.type === 'no-nat') && natRules.some(rule => rule.type !== 'source')) {
    warnings.push(createWarning('warning', 'nat',
      'No-NAT rules are converted to source-nat off; Junos still applies static and destination NAT to that traffic',
      'Check that no static or destination NAT rule matches the exempted traffic'));
  }

  if (natRules.length > 0) {
    warnings.push(createWarning('info', 'nat',
      `Parsed ${natRules.length} NAT rule(s) from Check Point config`,
      'Review NAT translations for SRX source/destination NAT compatibility'));
  }

  return natRules;
}

/**
 * Whether a row without the auto-generated flag can be the automatic one of the object in `cell`:
 * the same method, for any peer and service. A narrower row leaves traffic to the automatic one.
 */
function looksAutomatic(row, cell, uidMap) {
  const settings = resolveUid(row[cell], uidMap)?.['nat-settings'];
  const peer = cell === 'original-source' ? 'original-destination' : 'original-source';
  return row.method === settings?.method
    && [peer, 'original-service'].every(other => row[other] === undefined || isUnrestricted(row[other], uidMap));
}

/**
 * Builds NAT rows for objects with automatic NAT (`nat-settings`) that no automatic rule in the
 * export covers, in Check Point's order: static first, then hide from hosts to networks.
 * Translated addresses are added to `uidMap` as objects. Unsupported settings are warned about.
 */
function synthesizeAutoNat(configJson, uidMap, warnings) {
  const natRulebase = configJson['nat-rulebase'];
  const listed = [
    ...flattenNatRulebase(Array.isArray(natRulebase) ? natRulebase : natRulebase?.rulebase),
    ...flattenNatRulebase(configJson['nat-rules']),
  // An exemption row says nothing about whether the object's own translation is listed
  ].filter(row => row['auto-generated'] !== false
    && !(row['auto-generated'] === undefined
    && (isOriginalObject(row['translated-source'], uidMap) || isSameCell(row, 'source'))));
  const covered = new Set(listed.flatMap(row => (
    ['original-source', 'original-destination']
      .filter(cell => row['auto-generated'] === true || looksAutomatic(row, cell, uidMap))
      .map(cell => extractUidString(row[cell]))
  )));

  const rank = obj => (obj['nat-settings'].method === 'static' ? 0 : ['host', 'address-range', 'network'].indexOf(obj.type) + 1);
  const natted = [...uidMap.values()]
    .filter(obj => obj['nat-settings']?.['auto-rule'] === true && !covered.has(obj.uid))
    .sort((left, right) => rank(left) - rank(right));
  const takenNames = new Set([...uidMap.values()].map(obj => obj.name));

  const addTranslatedObject = (obj, address) => {
    const uid = `${obj.uid}#auto-nat`;
    if (uidMap.has(uid)) return uid;
    let name = `${obj.name}-nat`;
    while (takenNames.has(name)) name += '-nat';
    takenNames.add(name);
    uidMap.set(uid, obj['nat-settings'].method === 'static' && obj.type === 'network'
      ? { uid, type: 'network', name, subnet4: address, 'mask-length4': obj['mask-length4'] }
      : { uid, type: 'host', name, 'ipv4-address': address });
    return uid;
  };

  // An automatic hide row may show the object itself as translated source; the real
  // translation is then in the object's nat-settings.
  for (const row of listed) {
    const source = resolveUid(row['original-source'], uidMap);
    const settings = source?.['nat-settings'];
    if (row.method !== 'hide' || !settings || extractUidString(row['translated-source']) !== source.uid) continue;
    if (settings['hide-behind'] === 'gateway') row._behindGateway = true;
    else if (settings['ipv4-address']) row['translated-source'] = addTranslatedObject(source, settings['ipv4-address']);
  }

  const rows = [];
  for (const obj of natted) {
    const settings = obj['nat-settings'];
    const installOn = settings['install-on'] || 'All';
    const behindGateway = settings.method === 'hide' && settings['hide-behind'] === 'gateway';
    const address = settings['ipv4-address'];
    let problem = null;
    if (installOn !== 'All') problem = `it is installed only on ${installOn}`;
    else if (!['host', 'network', 'address-range'].includes(obj.type)) problem = `object type ${obj.type} is not supported`;
    else if (!['hide', 'static'].includes(settings.method)) problem = `method ${settings.method} is not supported`;
    else if (!behindGateway && !address) problem = 'it has no IPv4 translated address';
    else if (settings.method === 'static' && obj.type === 'address-range') problem = 'static NAT of an address range is not supported';
    if (problem) {
      warnings.push(createWarning('warning', `nat/auto/${obj.name}`,
        `Automatic NAT on "${obj.name}" not converted — ${problem}`,
        'Build the NAT rule manually'));
      continue;
    }

    const translated = behindGateway ? null : addTranslatedObject(obj, address);
    const row = {
      type: 'nat-rule', name: `auto-${obj.name}`, method: settings.method, comments: `Automatic NAT of ${obj.name}`,
      'original-source': obj.uid, 'original-destination': 'any', 'original-service': 'any',
      'translated-source': translated || obj.uid, 'translated-destination': 'any', 'translated-service': 'any',
      _behindGateway: behindGateway,
    };
    // Check Point does not hide traffic that stays inside the hidden network or range
    if (settings.method === 'hide' && obj.type !== 'host') {
      rows.push({
        ...row, name: `auto-${obj.name}-intranet`, 'original-destination': obj.uid,
        'translated-source': 'Original', 'translated-destination': 'Original', 'translated-service': 'Original',
        _behindGateway: false,
      });
    }
    rows.push(row);
    if (settings.method === 'static') {
      rows.push({
        ...row, name: `auto-${obj.name}-inbound`,
        'original-source': 'any', 'original-destination': translated,
        'translated-source': 'any', 'translated-destination': obj.uid,
      });
    }
  }
  if (rows.length > 0 && flattenNatRulebase(Array.isArray(natRulebase) ? natRulebase : natRulebase?.rulebase)
    .some(row => row['auto-generated'] === false)) {
    warnings.push(createWarning('warning', 'nat/auto',
      'Automatic NAT built from object settings is placed after the listed manual rules; on Check Point, '
        + 'manual rules below the automatic section come after it',
      'Check the NAT rule order'));
  }
  return rows;
}

/**
 * Flattens NAT rulebase (may have nested sections like access rulebase).
 */
function flattenNatRulebase(rules) {
  if (!Array.isArray(rules)) return [];
  const flat = [];
  for (const item of rules) {
    if (!item) continue;
    if (item.type === 'nat-section' && Array.isArray(item.rulebase)) {
      flat.push(...flattenNatRulebase(item.rulebase));
    } else if (item.type === 'nat-rule') {
      flat.push(item);
    } else if (Array.isArray(item.rulebase)) {
      flat.push(...flattenNatRulebase(item.rulebase));
    } else {
      // Treat as a nat-rule if it has source/destination fields
      if (item['original-source'] || item['original-destination']) {
        flat.push(item);
      }
    }
  }
  return flat;
}

/**
 * Returns the IPv4 [first, last] range of a host or network object, or null when it can't be read
 * as one (groups, ranges, IPv6), so callers treat the object as possibly overlapping anything.
 */
function ipv4RangeOf(obj) {
  const toInt = (address) => {
    const octets = String(address).split('.').map(Number);
    if (octets.length !== 4 || octets.some((octet) => !(octet >= 0 && octet <= 255))) return null;
    return octets.reduce((total, octet) => total * 256 + octet, 0);
  };
  if (obj?.['ipv4-address']) {
    const address = toInt(obj['ipv4-address']);
    return address === null ? null : [address, address];
  }
  const base = obj?.subnet4 ? toInt(obj.subnet4) : null;
  const length = Number(obj?.['mask-length4']);
  if (base === null || !(length >= 0 && length <= 32)) return null;
  const size = 2 ** (32 - length);
  const first = Math.floor(base / size) * size;
  return [first, first + size - 1];
}

/**
 * Converts directional Check Point static rows. An outbound row (translates the source) and an inbound
 * row (translates the destination) over the same objects collapse into one bidirectional Junos static
 * rule; a lone row converts one-way (source pool without port translation, or destination NAT), so a
 * single row never opens a translation direction the source did not have.
 *
 * Check Point is one first-match list; Junos runs static, destination, then source NAT in stages, so
 * a single forward sweep keeps the earlier rules that stay in force and:
 * - keeps a pair one-way when an earlier rule could match its private host (source side) or public
 *   address (destination side), and skips the inbound half when the latter would let a Junos
 *   destination rule steal traffic Check Point gives to the earlier rule;
 * - warns, once per pair, when a later destination-NAT rule could also translate a claimed host.
 * Rows that translate the service/port are skipped: Junos static NAT cannot translate ports.
 *
 * shortcut: rules between the two rows of a pair that are themselves undecided pair rows are not
 * counted as blockers; upgrade if interleaved auto-NAT pairs show up.
 */
function resolveDirectionalStaticNat(rules, warnings, uidMap) {
  const isUnchanged = (value, original) => !value || value === 'any' || value === original;
  const isUnscoped = (meta) => (!meta.origSvc || meta.origSvc === 'any') && isUnchanged(meta.transSvc, meta.origSvc);
  const rangeByName = new Map();
  for (const [uid, obj] of uidMap) {
    if (obj?.name) rangeByName.set(formatObjectReferenceName(obj, uid), ipv4RangeOf(obj));
  }
  const rangesOverlap = (left, right) => left[0] <= right[1] && left[1] >= right[0];
  const singleAddressNames = new Set();
  for (const [uid, obj] of uidMap) {
    if (!obj?.name) continue;
    const isSingleNetwork = Number(obj['mask-length4']) === 32 || Number(obj['mask-length6']) === 128;
    if (obj['ipv4-address'] || obj['ipv6-address'] || (obj.type === 'network' && isSingleNetwork)) {
      singleAddressNames.add(formatObjectReferenceName(obj, uid));
    }
  }

  // Index inbound rows by the (public, private) objects an outbound row must mirror; first in config order wins.
  const inboundByMirror = new Map();
  for (const rule of rules) {
    const meta = rule._static;
    if (meta?.direction !== 'inbound' || !isUnscoped(meta) || meta.origSrc !== 'any') continue;
    const key = `${meta.origDst}|${meta.transDst}`;
    if (!inboundByMirror.has(key)) inboundByMirror.set(key, []);
    inboundByMirror.get(key).push(rule);
  }
  const partnerOf = new Map();
  for (const rule of rules) {
    const meta = rule._static;
    if (meta?.direction !== 'outbound' || !isUnscoped(meta) || meta.origDst !== 'any') continue;
    const inbound = inboundByMirror.get(`${meta.transSrc}|${meta.origSrc}`)?.shift();
    if (!inbound) continue;
    partnerOf.set(rule, inbound);
    partnerOf.set(inbound, rule);
  }
  const positionOf = new Map(rules.map((rule, position) => [rule, position]));

  // Earlier rules still in force, per side, with the position they sit at. Resolvable addresses live in
  // a sorted list of disjoint intervals (merged on insert, keeping the earliest position and rule), so
  // an overlap check is a binary search.
  // shortcut: a merged interval answers with its earliest member's position, so a decision made before
  // a later row can over-block; that only keeps a pair one-way. Upgrade if that bites.
  const newFacet = () => ({ any: null, unknown: null, intervals: [], earliest: null });
  const facets = { destination: newFacet(), source: newFacet() };
  const firstIntervalEnding = (intervals, first) => {
    let low = 0;
    let high = intervals.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (intervals[middle].last < first) low = middle + 1;
      else high = middle;
    }
    return low;
  };
  const addToFacet = (facet, name, at, rule) => {
    const entry = { at, rule: rule.name };
    if (name === 'any') {
      facet.any ??= entry;
      return;
    }
    const range = rangeByName.get(name);
    if (!range) {
      facet.unknown ??= entry;
      return;
    }
    const { intervals } = facet;
    if (!facet.earliest || at < facet.earliest.at) facet.earliest = entry;
    const start = firstIntervalEnding(intervals, range[0]);
    let end = start;
    let merged = { first: range[0], last: range[1], ...entry };
    while (end < intervals.length && intervals[end].first <= merged.last) {
      const other = intervals[end];
      merged = {
        first: Math.min(merged.first, other.first),
        last: Math.max(merged.last, other.last),
        ...(other.at < merged.at ? { at: other.at, rule: other.rule } : { at: merged.at, rule: merged.rule }),
      };
      end++;
    }
    intervals.splice(start, end - start, merged);
  };
  // Earliest generic rule with a specific source and destination "any": it wins for that source's traffic
  // to a public address on Check Point, while a collapsed static rule translates it on the SRX.
  let hairpinRule = null;
  const addBlocker = (rule, at) => {
    const sourceName = rule.src_addresses?.[0] ?? 'any';
    const destinationName = rule.dst_addresses?.[0] ?? 'any';
    addToFacet(facets.source, sourceName, at, rule);
    // Inbound traffic comes from arbitrary sources. A rule limited to a known host or network that matches
    // destination "any" only affects hairpin traffic from that source (residual difference: on the SRX the
    // static rule translates that hairpin traffic instead); one that names the destination is a real rule about it.
    if (sourceName === 'any' || !rangeByName.get(sourceName) || destinationName !== 'any') {
      addToFacet(facets.destination, destinationName, at, rule);
    }
  };
  /** Returns the name of an earlier rule (before position `before`) that could match `name`, else null. */
  const findBlocker = (facet, name, before) => {
    if (facet.any && facet.any.at < before) return facet.any.rule;
    if (facet.unknown && facet.unknown.at < before) return facet.unknown.rule;
    const { intervals } = facet;
    if (intervals.length === 0) return null;
    const range = rangeByName.get(name);
    // An address range or group could overlap any interval, so the earliest rule decides.
    if (!range) return facet.earliest.at < before ? facet.earliest.rule : null;
    const index = firstIntervalEnding(intervals, range[0]);
    const hit = intervals[index];
    return hit && hit.first <= range[1] && hit.at < before ? hit.rule : null;
  };

  // Hosts a collapsed pair or one-way outbound row claims; a later destination NAT rule may also hit them.
  let claimed = [];
  const claimHost = (name, privateName) => claimed.push({ name, privateName });
  const warnLaterDestinationNat = (rule) => {
    if (claimed.length === 0) return;
    const sourceName = rule.src_addresses?.[0] ?? 'any';
    const sourceRange = rangeByName.get(sourceName);
    const remaining = [];
    for (const entry of claimed) {
      const hostRange = rangeByName.get(entry.privateName);
      const overlaps = sourceName === 'any' || sourceName === entry.privateName || !sourceRange || !hostRange
        || rangesOverlap(sourceRange, hostRange);
      if (!overlaps) {
        remaining.push(entry);
        continue;
      }
      warnings.push(createWarning('warning', `nat/static/${entry.name}`,
        `Traffic from ${entry.privateName} to ${rule.dst_addresses?.[0] ?? 'any'} is also destination-translated on the SRX by rule "${rule.name}", which Check Point evaluates after "${entry.name}"`,
        'Review the destination NAT rule; on Check Point the earlier rule wins, on the SRX both apply'));
    }
    claimed = remaining;
  };

  const skipped = (rule, element, message, suggestion) => {
    warnings.push(createWarning('warning', `${element}/${rule.name}`, message, suggestion));
  };
  const oneWayOutbound = (rule, meta) => {
    const staticFields = buildStaticNatFields({
      name: rule.name,
      privateAddresses: [meta.origSrc],
      publicAddresses: [meta.transSrc],
      destinationFilter: [meta.origDst],
      insideZones: [],
      outsideZones: [],
      bidirectional: false,
      services: [meta.origSvc],
      warnings,
    });
    if (!staticFields) return null;
    claimHost(rule.name, meta.origSrc);
    return { ...rule, translated_src: null, ...staticFields };
  };
  const inboundDestination = (rule, meta, earlierRule) => {
    if (earlierRule) {
      skipped(rule, 'nat/destination',
        `Destination NAT rule "${rule.name}" skipped — earlier rule "${earlierRule}" could match ${meta.origDst} first on Check Point, but Junos runs destination NAT before source NAT and would translate that traffic here`,
        'Build the destination NAT rule manually after checking rule order');
      return null;
    }
    // The destination NAT plan carries no source match, and a service name is not a port, so it would widen.
    if (meta.origSrc !== 'any' || !isUnscoped(meta)) {
      skipped(rule, 'nat/destination',
        `Destination NAT rule "${rule.name}" skipped — it is limited to a specific source or service, which would be lost in the SRX destination rule`,
        'Build the destination NAT rule manually with match source-address / destination-port');
      return null;
    }
    // A destination pool maps every address to one, so a subnet or range mapping would lose its host offsets.
    if (!singleAddressNames.has(meta.origDst) || !singleAddressNames.has(meta.transDst)) {
      skipped(rule, 'nat/destination',
        `Destination NAT rule "${rule.name}" skipped — it maps ${meta.origDst} to ${meta.transDst}, and only host-to-host mappings convert to an SRX destination pool`,
        'Build the destination NAT rule manually');
      return null;
    }
    const destinationRule = { ...rule, type: 'destination' };
    warnLaterDestinationNat(destinationRule);
    return destinationRule;
  };

  const converted = [];
  const pending = new Map(); // first-seen row of an undecided pair -> its output slot
  for (const rule of rules) {
    const position = positionOf.get(rule);
    const meta = rule._static;
    delete rule._static;
    if (!meta) {
      const ruleSource = rule.src_addresses?.[0] ?? 'any';
      if (!hairpinRule && ruleSource !== 'any' && rangeByName.get(ruleSource) && (rule.dst_addresses?.[0] ?? 'any') === 'any') {
        hairpinRule = { name: rule.name, source: ruleSource, at: position };
      }
      if (rule.translated_dst) warnLaterDestinationNat(rule);
      addBlocker(rule, position);
      converted.push(rule);
      continue;
    }
    if (!isUnchanged(meta.transSvc, meta.origSvc)) {
      skipped(rule, 'nat/static',
        `Static NAT rule "${rule.name}" skipped — it translates the service/port, which Junos static NAT cannot do`,
        'Build a destination NAT rule manually for port translation');
      addBlocker(rule, position);
      continue;
    }

    const partner = partnerOf.get(rule);
    if (partner && !pending.has(partner)) {
      // Decide when the second row is reached; keep the first row's output slot until then.
      pending.set(rule, { slot: converted.length, meta });
      converted.push(null);
      continue;
    }
    if (partner) {
      const first = pending.get(partner);
      pending.delete(partner);
      const outbound = meta.direction === 'outbound' ? rule : partner;
      const inbound = outbound === rule ? partner : rule;
      const outboundMeta = outbound === rule ? meta : first.meta;
      const inboundMeta = outbound === rule ? first.meta : meta;
      const outboundPosition = positionOf.get(outbound);
      const inboundPosition = positionOf.get(inbound);
      const privateBlocker = findBlocker(facets.source, outboundMeta.origSrc, outboundPosition);
      const publicBlocker = findBlocker(facets.destination, outboundMeta.transSrc, inboundPosition);
      if (!privateBlocker && !publicBlocker) {
        const staticFields = buildStaticNatFields({
          name: outbound.name,
          privateAddresses: [outboundMeta.origSrc],
          publicAddresses: [outboundMeta.transSrc],
          destinationFilter: [outboundMeta.origDst],
          insideZones: [],
          outsideZones: [],
          bidirectional: true,
          services: [outboundMeta.origSvc],
          warnings,
        });
        if (staticFields) {
          converted[first.slot] = { ...outbound, translated_src: null, ...staticFields };
          claimHost(outbound.name, outboundMeta.origSrc);
          if (hairpinRule && hairpinRule.at < inboundPosition) {
            warnings.push(createWarning('warning', `nat/static/${outbound.name}`,
              `Earlier NAT rule "${hairpinRule.name}" (source ${hairpinRule.source}, destination any) takes precedence on Check Point for traffic from ${hairpinRule.source} to ${outboundMeta.transSrc}; on the SRX static NAT translates it`,
              'Review the static NAT rule; security policy still controls access'));
          }
        }
        continue;
      }
      // Demoted: each half converts one-way, and both stay in force for later pairs.
      const outboundOutput = oneWayOutbound(outbound, outboundMeta);
      const inboundOutput = inboundDestination(inbound, inboundMeta, publicBlocker);
      addBlocker(outbound, outboundPosition);
      addBlocker(inbound, inboundPosition);
      const firstIsOutbound = outbound === partner;
      converted[first.slot] = firstIsOutbound ? outboundOutput : inboundOutput;
      converted.push(firstIsOutbound ? inboundOutput : outboundOutput);
      continue;
    }

    if (meta.direction === 'inbound') {
      const output = inboundDestination(rule, meta, null);
      addBlocker(rule, position);
      converted.push(output);
      continue;
    }
    const output = oneWayOutbound(rule, meta);
    addBlocker(rule, position);
    converted.push(output);
  }
  return converted.filter(Boolean);
}

/** True when a NAT row's translated cell repeats its original object. */
function isSameCell(row, cell) {
  const original = extractUidString(row[`original-${cell}`]);
  return original !== '' && extractUidString(row[`translated-${cell}`]) === original;
}

/** Lists the parts of a NAT rule's original match and scope that the converted rule would lose. */
function unexpressedNatConditions(rule, uidMap) {
  const reasons = [];
  // Installed on specific gateways only: converting it would translate traffic on every gateway
  const gateways = [rule['install-on'] || []].flat()
    .filter(ref => !isUnrestricted(ref, uidMap) && (resolveUid(ref, uidMap)?.name || ref) !== 'All');
  if (gateways.length > 0) {
    reasons.push(`install-on ${gateways.map(ref => resolveUid(ref, uidMap)?.name || extractUidString(ref)).join(', ')}`);
  }
  for (const cell of ['source', 'destination', 'service']) {
    if (rule[`${cell}-negate`] === true) reasons.push(`negated ${cell}`);
  }
  for (const cell of ['original-source', 'original-destination']) {
    const refs = [rule[cell] || []].flat();
    if (refs.some(ref => resolveUid(ref, uidMap)?.type === 'access-role')) reasons.push('access role');
    reasons.push(...unexpressedObjects(refs, uidMap, false, new Set()));
  }
  // Junos NAT matches and pools need prefixes, not names
  for (const cell of ['original-source', 'original-destination', 'translated-source', 'translated-destination']) {
    const obj = resolveUid(rule[cell], uidMap);
    if (obj?.type === 'dns-domain') reasons.push(`FQDN object "${formatObjectReferenceName(obj)}"`);
  }
  return reasons;
}

/**
 * Builds a NAT rule from a Check Point nat-rule object.
 */
function buildNatRule(rule, uidMap, ruleIndex, warnings) {
  if (!rule) return null;
  // Converting a disabled rule would make it active on the SRX.
  if (rule.enabled === false) {
    const name = rule.name || `NAT-${ruleIndex}`;
    warnings.push(createWarning('warning', `nat/${name}`,
      `NAT rule "${name}" is disabled — not converted`,
      'Add it to the SRX by hand, deactivated, if you want to keep it'));
    return null;
  }

  const origSrc = resolveUidToName(rule['original-source'], uidMap, warnings, 'nat/orig-src');
  const origDst = resolveUidToName(rule['original-destination'], uidMap, warnings, 'nat/orig-dst');
  const origSvc = resolveUidToName(rule['original-service'], uidMap, warnings, 'nat/orig-svc');
  // R80/R81 exports mark an untouched translated cell with the built-in "Original" object.
  const resolveTranslated = (cell, original, context) => (
    isOriginalObject(cell, uidMap) ? original : resolveUidToName(cell, uidMap, warnings, context)
  );
  const transSrc = resolveTranslated(rule['translated-source'], origSrc, 'nat/trans-src');
  const transDst = resolveTranslated(rule['translated-destination'], origDst, 'nat/trans-dst');
  const transSvc = resolveTranslated(rule['translated-service'], origSvc, 'nat/trans-svc');

  // "Original" (or the original object itself) in every translated column exempts the traffic
  // from NAT. An automatic row naming the object itself hides it behind an address this export
  // does not give.
  const namesItself = !rule._behindGateway && isSameCell(rule, 'source')
    && !isOriginalObject(rule['translated-source'], uidMap) && !isUnrestricted(rule['original-source'], uidMap);
  const isIdentity = !rule._behindGateway && (namesItself || isOriginalObject(rule['translated-source'], uidMap))
    && ['destination', 'service'].every(cell => !rule[`translated-${cell}`]
      || isOriginalObject(rule[`translated-${cell}`], uidMap) || isSameCell(rule, cell));
  const unknownHide = isIdentity && namesItself && rule['auto-generated'] === true;
  const isExemption = isIdentity && !unknownHide;

  // Determine NAT type from method field
  const method = (rule.method || '').toLowerCase();
  let type = 'source';
  if (method === 'static') {
    type = 'static';
  } else if (method === 'hide') {
    type = 'source';
  }
  // If translated-destination differs from original, it's destination NAT
  if (transDst !== origDst && transDst !== 'any' && origDst !== transDst) {
    if (type === 'source' && method !== 'hide') {
      type = 'destination';
    }
  }

  // Build translated_src
  let translated_src = null;
  if (transSrc && transSrc !== 'any' && transSrc !== origSrc) {
    if (method === 'static') {
      translated_src = { type: 'static', address: transSrc, addresses: [transSrc] };
    } else {
      translated_src = { type: 'dynamic-ip-pool', addresses: [transSrc] };
    }
  }

  if (rule._behindGateway) translated_src = { type: 'interface' };
  if (isExemption) {
    type = 'source';
    translated_src = { type: 'no-nat', addresses: [] };
  }

  // A static row translates one direction only; resolveDirectionalStaticNat pairs or converts it.
  const isChanged = (translated, original) => translated && translated !== 'any' && translated !== original;
  const translatesSource = isChanged(transSrc, origSrc);
  const translatesDestination = isChanged(transDst, origDst);
  let staticDirection = null;
  if (method === 'static' && translatesSource !== translatesDestination) {
    staticDirection = translatesSource ? 'outbound' : 'inbound';
  }

  const reasons = unexpressedNatConditions(rule, uidMap);
  if (unknownHide) reasons.push('unknown hide address');
  // The static rows carry their own source and service checks
  if (!staticDirection) {
    if (!isUnrestricted(rule['original-service'] || 'any', uidMap)) reasons.push('a service restriction');
    if (type !== 'source' && origSrc !== 'any') reasons.push('a source restriction on destination or static NAT');
  }
  if (reasons.length > 0) {
    const name = rule.name || `NAT-${ruleIndex}`;
    const [kind, consequence] = isExemption
      ? ['NAT exemption', 'traffic that was exempt may now be translated by a later NAT rule']
      : ['NAT rule', 'a later NAT rule may translate that traffic'];
    warnings.push(createWarning('warning', `nat/${name}`,
      `${kind} "${name}" (cannot express: ${reasons.join('; ')}) not converted; ${consequence}`,
      'Add the rule by hand, and check the rules after it'));
    return null;
  }

  return {
    name: rule.name || `NAT-${ruleIndex}`,
    type,
    ...(staticDirection ? { _static: { direction: staticDirection, origSrc, origDst, transSrc, transDst, origSvc, transSvc } } : {}),
    src_zones: [],
    dst_zones: [],
    src_addresses: [origSrc],
    dst_addresses: [origDst],
    translated_src,
    translated_dst: (transDst && transDst !== 'any' && transDst !== origDst)
      ? transDst : null,
    translated_port: (transSvc && transSvc !== 'any' && transSvc !== origSvc)
      ? transSvc : null,
    description: singleLine(rule.comments) || `NAT rule ${ruleIndex}`,
    _rule_index: ruleIndex,
  };
}


// ---------------------------------------------------------------------------
// Zone Derivation
// ---------------------------------------------------------------------------

/**
 * Derives zones from gateway topology data.
 *
 * Check Point doesn't have traditional firewall zones. We derive them from:
 * 1. Object topology (external/internal markers)
 * 2. Specific zone names set on objects
 * 3. Gateway interface topology
 *
 * Without topology data no zone is invented, except a "checkpoint" placeholder when there
 * are NAT rules: Junos NAT rule-sets need a zone to be generated at all.
 */
function deriveZones(configJson, uidMap, hasNat, warnings) {
  const zones = [];
  // No prototype: zone names come from the input ("constructor" is a legal one)
  const zoneMap = Object.create(null); // zoneName → { interfaces: [], description }

  // Check for gateway topology data
  const gateways = configJson['gateways'] || [];
  if (Array.isArray(gateways)) {
    for (const gw of gateways) {
      if (!gw) continue;

      // Check interfaces within gateway
      const interfaces = gw.interfaces || gw['topology'] || [];
      if (Array.isArray(interfaces)) {
        for (const iface of interfaces) {
          if (!iface) continue;

          const ifaceName = iface.name || '';
          let zoneName = '';

          // Check for specific zone set on the object
          if (iface['specific-zone']) {
            const zoneObj = resolveUid(iface['specific-zone'], uidMap);
            zoneName = zoneObj ? zoneObj.name : extractUidString(iface['specific-zone']);
          } else if (iface['topology']) {
            const topo = (typeof iface['topology'] === 'string')
              ? iface['topology']
              : (iface['topology'].name || '');

            if (topo.toLowerCase() === 'external') {
              zoneName = 'untrust';
            } else if (topo.toLowerCase() === 'internal') {
              zoneName = 'trust';
            } else {
              zoneName = topo;
            }
          }

          if (zoneName) {
            if (!zoneMap[zoneName]) {
              zoneMap[zoneName] = { interfaces: [], description: '' };
            }
            if (ifaceName) {
              zoneMap[zoneName].interfaces.push(ifaceName);
            }
          }
        }
      }
    }
  }

  // Scan UID map for gateway objects and topology data
  for (const [_uid, obj] of uidMap) {
    if (!obj) continue;

    // Simple gateway objects have interfaces with topology info
    if ((obj.type === 'simple-gateway' || obj.type === 'CpmiGatewayPlain' || obj.type === 'checkpoint-host') && obj.interfaces) {
      const gwIfaces = Array.isArray(obj.interfaces) ? obj.interfaces : [];
      for (const iface of gwIfaces) {
        if (!iface) continue;
        const ifaceName = iface.name || '';
        let zoneName = '';

        if (iface['topology']) {
          const topo = iface['topology'];
          // Handle nested leads-to structure: { "leads-to": { "name": "ZoneName" } }
          if (topo['leads-to']) {
            const leadsTo = topo['leads-to'];
            zoneName = typeof leadsTo === 'string' ? leadsTo : (leadsTo.name || '');
          } else {
            zoneName = typeof topo === 'string' ? topo : (topo.name || '');
          }

          // Normalize common zone names
          if (zoneName.toLowerCase().includes('external') || zoneName.toLowerCase().includes('outside')) {
            zoneName = 'untrust';
          } else if (zoneName.toLowerCase().includes('internal') || zoneName.toLowerCase().includes('inside')) {
            zoneName = 'trust';
          }
        }

        if (zoneName) {
          if (!zoneMap[zoneName]) {
            zoneMap[zoneName] = { interfaces: [], description: '' };
          }
          if (ifaceName && !zoneMap[zoneName].interfaces.includes(ifaceName)) {
            zoneMap[zoneName].interfaces.push(ifaceName);
          }
        }
      }
    }

    // Non-gateway objects with direct topology property
    if (obj['topology'] && obj.name && !obj.interfaces) {
      const topo = typeof obj['topology'] === 'string' ? obj['topology'] : (obj['topology'].name || '');
      let zoneName = '';
      if (topo.toLowerCase() === 'external') zoneName = 'untrust';
      else if (topo.toLowerCase() === 'internal') zoneName = 'trust';

      if (zoneName && !zoneMap[zoneName]) {
        zoneMap[zoneName] = { interfaces: [], description: `Derived from topology: ${topo}` };
      }
    }
  }

  // Convert zoneMap to zones array
  for (const [name, data] of Object.entries(zoneMap)) {
    zones.push({
      name,
      description: data.description || `Check Point topology zone: ${name}`,
      interfaces: data.interfaces,
    });
  }

  if (zones.length === 0) {
    if (hasNat) {
      zones.push({
        name: 'checkpoint',
        description: 'Placeholder — zone unknown, assign the real zones',
        interfaces: [],
      });
    }
    warnings.push(createWarning(hasNat ? 'warning' : 'info', 'zones',
      `Zone unknown: the export has no topology data, so assign zones by hand${hasNat
        ? '. NAT uses the placeholder zone "checkpoint", which has no interfaces and matches no traffic until you do'
        : ''}`,
      'Assign zones in the Zone Editor based on your network topology'));
  }

  return zones;
}


// ---------------------------------------------------------------------------
// Gaia Clish Text Parser
// ---------------------------------------------------------------------------

/**
 * Parses Gaia clish text for interface and static route definitions.
 *
 * Expected formats:
 *   set interface eth0 ipv4-address 10.0.0.1 mask-length 24
 *   set interface eth0 state on
 *   set interface eth0 comments "LAN interface"
 *   set static-route 0.0.0.0/0 nexthop gateway address 10.0.0.254 on
 *   set static-route 10.1.0.0/16 nexthop gateway address 10.0.0.1 on
 */
function parseGaiaClish(gaiaText, warnings) {
  const interfaces = [];
  const staticRoutes = [];

  if (!gaiaText || !gaiaText.trim()) {
    return { interfaces, staticRoutes };
  }

  const lines = gaiaText.split('\n').map(l => l.trim()).filter(l => l);
  const ifaceMap = {}; // ifaceName → { ip, maskLen, state, comments, vlan }

  for (const line of lines) {
    // Interface commands
    const ifaceMatch = line.match(
      /^set\s+interface\s+(\S+)\s+ipv4-address\s+(\S+)\s+mask-length\s+(\d+)/
    );
    if (ifaceMatch) {
      const [, name, ip, maskLen] = ifaceMatch;
      if (!ifaceMap[name]) ifaceMap[name] = { name, ip: '', ipv6: '', zone: '', vlan: '', description: '', status: 'up' };
      ifaceMap[name].ip = `${ip}/${maskLen}`;
      continue;
    }

    // IPv6 address: set interface <name> ipv6-address <addr> mask-length <len>
    const iface6Match = line.match(
      /^set\s+interface\s+(\S+)\s+ipv6-address\s+(\S+)\s+mask-length\s+(\d+)/
    );
    if (iface6Match) {
      const [, name, ip6, maskLen] = iface6Match;
      if (!ifaceMap[name]) ifaceMap[name] = { name, ip: '', ipv6: '', zone: '', vlan: '', description: '', status: 'up' };
      ifaceMap[name].ipv6 = `${ip6}/${maskLen}`;
      continue;
    }

    const stateMatch = line.match(/^set\s+interface\s+(\S+)\s+state\s+(on|off)/);
    if (stateMatch) {
      const [, name, state] = stateMatch;
      if (!ifaceMap[name]) ifaceMap[name] = { name, ip: '', ipv6: '', zone: '', vlan: '', description: '', status: 'up' };
      ifaceMap[name].status = state === 'on' ? 'up' : 'shutdown';
      continue;
    }

    const commentMatch = line.match(/^set\s+interface\s+(\S+)\s+comments?\s+"?([^"]*)"?/);
    if (commentMatch) {
      const [, name, comment] = commentMatch;
      if (!ifaceMap[name]) ifaceMap[name] = { name, ip: '', ipv6: '', zone: '', vlan: '', description: '', status: 'up' };
      ifaceMap[name].description = comment;
      continue;
    }

    // VLAN interface
    const vlanMatch = line.match(/^set\s+interface\s+(\S+)\.(\d+)\s+/);
    if (vlanMatch) {
      const fullName = `${vlanMatch[1]}.${vlanMatch[2]}`;
      if (!ifaceMap[fullName]) ifaceMap[fullName] = { name: fullName, ip: '', ipv6: '', zone: '', vlan: vlanMatch[2], description: '', status: 'up' };
      // Re-parse for IP if present
      const vlanIpMatch = line.match(
        /^set\s+interface\s+\S+\s+ipv4-address\s+(\S+)\s+mask-length\s+(\d+)/
      );
      if (vlanIpMatch) {
        ifaceMap[fullName].ip = `${vlanIpMatch[1]}/${vlanIpMatch[2]}`;
      }
      continue;
    }

    // Static routes: set static-route <prefix/len> nexthop gateway address <gw> on
    const routeMatch = line.match(
      /^set\s+static-route\s+(\S+)\s+nexthop\s+gateway\s+address\s+(\S+)\s+(on|off)/
    );
    if (routeMatch) {
      const [, destination, gateway, state] = routeMatch;
      if (state === 'on') {
        staticRoutes.push({
          name: `gaia-route-${staticRoutes.length + 1}`,
          destination,
          next_hop: gateway,
          next_hop_type: 'ip-address',
          interface: '',
          metric: 0,
          admin_distance: 0,
          description: '',
          vrf: '',
          routing_context: '',
        });
      }
      continue;
    }

    // Static routes with interface: set static-route <prefix/len> nexthop gateway logical <iface> on
    const routeIfMatch = line.match(
      /^set\s+static-route\s+(\S+)\s+nexthop\s+gateway\s+logical\s+(\S+)\s+(on|off)/
    );
    if (routeIfMatch) {
      const [, destination, iface, state] = routeIfMatch;
      if (state === 'on') {
        staticRoutes.push({
          name: `gaia-route-${staticRoutes.length + 1}`,
          destination,
          next_hop: '',
          next_hop_type: 'interface',
          interface: iface,
          metric: 0,
          admin_distance: 0,
          description: '',
          vrf: '',
          routing_context: '',
        });
      }
      continue;
    }
  }

  // Convert ifaceMap to array (only interfaces with IP addresses)
  for (const [name, iface] of Object.entries(ifaceMap)) {
    if (iface.ip || iface.ipv6) {
      interfaces.push(iface);
    }
  }

  if (interfaces.length > 0 || staticRoutes.length > 0) {
    warnings.push(createWarning('info', 'gaia-clish',
      `Parsed ${interfaces.length} interface(s) and ${staticRoutes.length} static route(s) from Gaia clish text`,
      'Interface and routing data extracted from Gaia clish configuration'));
  }

  return { interfaces, staticRoutes };
}


// ---------------------------------------------------------------------------
// LAG / Bonding Group Interface Parser
// ---------------------------------------------------------------------------

/**
 * Parses Check Point Gaia bonding group (LAG) interfaces.
 *
 * Gaia clish config patterns:
 *   add bonding group 1
 *   set bonding group 1 interface eth1
 *   set bonding group 1 interface eth2
 *   set bonding group 1 mode 8023AD
 *   set bonding group 1 lacp-rate slow
 *
 * @param {string} gaiaText - Gaia clish configuration text
 * @param {Object[]} warnings - Warnings array
 * @returns {Object[]} Array of lag_interfaces in intermediate schema format
 */
function parseCheckpointLagInterfaces(gaiaText, warnings) {
  const lagInterfaces = [];
  if (!gaiaText) return lagInterfaces;

  const bondGroups = {};
  const lines = gaiaText.split('\n');

  for (const line of lines) {
    const trimmed = line.trim();

    // add bonding group {N}
    const addMatch = trimmed.match(/^add\s+bonding\s+group\s+(\d+)/i);
    if (addMatch) {
      const groupNum = addMatch[1];
      if (!bondGroups[groupNum]) {
        bondGroups[groupNum] = { members: [], mode: 'active', description: '' };
      }
      continue;
    }

    // set bonding group {N} interface {member}
    const ifMatch = trimmed.match(/^set\s+bonding\s+group\s+(\d+)\s+interface\s+(\S+)/i);
    if (ifMatch) {
      const groupNum = ifMatch[1];
      const member = ifMatch[2];
      if (!bondGroups[groupNum]) {
        bondGroups[groupNum] = { members: [], mode: 'active', description: '' };
      }
      bondGroups[groupNum].members.push(member);
      continue;
    }

    // set bonding group {N} mode {mode}
    const modeMatch = trimmed.match(/^set\s+bonding\s+group\s+(\d+)\s+mode\s+(\S+)/i);
    if (modeMatch) {
      const groupNum = modeMatch[1];
      const mode = modeMatch[2].toLowerCase();
      if (!bondGroups[groupNum]) {
        bondGroups[groupNum] = { members: [], mode: 'active', description: '' };
      }
      if (mode === '8023ad' || mode === 'lacp') {
        bondGroups[groupNum].mode = 'active';
      } else if (mode === 'round-robin' || mode === 'xor' || mode === 'activebackup') {
        bondGroups[groupNum].mode = 'static';
      }
    }
  }

  let aeIndex = 0;
  for (const [groupNum, group] of Object.entries(bondGroups)) {
    lagInterfaces.push({
      name: `ae${aeIndex}`,
      source_name: `bond${groupNum}`,
      members: group.members,
      source_members: [...group.members],
      lacp_mode: group.mode,
      lacp_priority: null,
      description: group.description,
    });
    aeIndex++;
  }

  if (lagInterfaces.length > 0) {
    warnings.push(createWarning('info', 'lag',
      `Parsed ${lagInterfaces.length} bonding group (LAG) interface(s) with ${lagInterfaces.reduce((s, l) => s + l.members.length, 0)} member(s)`,
      'Bonding group interfaces will be converted to SRX ae interfaces'));
  }

  return lagInterfaces;
}
