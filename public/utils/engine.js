/**
 * Engine — client-side replacements for the former Express API endpoints.
 *
 * All parsers, converters, validators, and the sanitizer run entirely
 * in the browser.  No server required.
 */

import { detectVendor } from '../../src/parsers/parser-utils.js';
import { normalizeConversionOutput } from '../../src/conversion/conversion-output.js';
import { redactConfigSecrets } from './secret-detection.js';
import { hiddenTextRefusal, replaceAddresses } from './address-map.js';
import { replaceNames } from './name-map.js';

function normalizeEngineOutput(output, format) {
  if (format === 'set' && Array.isArray(output?.commands)) {
    output = {
      ...output,
      commands: output.commands.filter(
        command => typeof command !== 'string' || command.trim().length > 0,
      ),
    };
  }
  return normalizeConversionOutput(output, format);
}

// All parsers, converters, validators, and analysis modules are loaded on
// demand via dynamic import() — see parseConfig / convertConfig / mergeConvert.

// ---------------------------------------------------------------------------
// parseConfig  (replaces POST /api/parse)
// ---------------------------------------------------------------------------
export async function parseConfig(configText) {
  if (!configText || typeof configText !== 'string') {
    throw new Error('configText is required and must be a string');
  }

  const detection = detectVendor(configText);
  let result;

  const parserMap = {
    srx:        () => import('../../src/parsers/srx-parser.js'),
    fortigate:  () => import('../../src/parsers/fortigate-parser.js'),
    cisco_asa:  () => import('../../src/parsers/cisco-asa-parser.js'),
    checkpoint: () => import('../../src/parsers/checkpoint-parser.js'),
    sonicwall:  () => import('../../src/parsers/sonicwall-parser.js'),
    huawei_usg: () => import('../../src/parsers/huawei-parser.js'),
    opnsense:   () => import('../../src/parsers/opnsense-parser.js'),
    pfsense:    () => import('../../src/parsers/opnsense-parser.js'),
    aws_sg:     () => import('../../src/parsers/aws-sg-parser.js'),
    azure_nsg:  () => import('../../src/parsers/azure-nsg-parser.js'),
    gcp_fw:     () => import('../../src/parsers/gcp-fw-parser.js'),
  };

  const fnNameMap = {
    srx:        'parseSrxConfig',
    fortigate:  'parseFortigateConfig',
    cisco_asa:  'parseCiscoAsaConfig',
    checkpoint: 'parseCheckPointConfig',
    sonicwall:  'parseSonicWallConfig',
    huawei_usg: 'parseHuaweiConfig',
    opnsense:   'parseOpnsenseConfig',
    pfsense:    'parseOpnsenseConfig',
    aws_sg:     'parseAwsSecurityGroups',
    azure_nsg:  'parseAzureNsg',
    gcp_fw:     'parseGcpFirewallRules',
  };

  if (parserMap[detection.vendor]) {
    const mod = await parserMap[detection.vendor]();
    result = mod[fnNameMap[detection.vendor]](configText);
  } else {
    const mod = await import('../../src/parsers/panos-parser.js');
    result = mod.parsePanosConfig(configText);
  }

  result.detectedVendor = detection.vendor;
  return result;
}

// ---------------------------------------------------------------------------
// convertConfig  (replaces POST /api/convert)
// ---------------------------------------------------------------------------
export async function convertConfig(intermediateConfig, format = 'set', interfaceMappings = {}, targetContext = null, options = {}) {
  if (!intermediateConfig) {
    throw new Error('intermediateConfig is required');
  }
  if (!['set', 'xml'].includes(format)) {
    throw new Error("format must be 'set' or 'xml'");
  }

  const [converterMod, xmlMod, validatorMod, shadowMod, appMappingsMod, parserUtilsMod, outputValidatorMod] = await Promise.all([
    import('../../src/converters/srx-converter.js'),
    import('../../src/converters/srx-xml-builder.js'),
    import('../../src/validators/srx-validator.js'),
    import('../../src/analysis/shadow-detector.js'),
    import('../../src/utils/app-mappings.js'),
    import('../../src/parsers/parser-utils.js'),
    import('../../src/security/junos-output-validation.js'),
  ]);

  // Preload app mappings and inject into parser-utils for enhanced app resolution
  try {
    await appMappingsMod.loadAppMappings();
    parserUtilsMod.setMapVendorApp(appMappingsMod.mapVendorApp);
  } catch (_) { /* app mappings load failure is non-fatal */ }

  let output;
  if (format === 'xml') {
    output = xmlMod.buildSrxXml(intermediateConfig, interfaceMappings, targetContext, options);
  } else {
    output = converterMod.convertToSrxSetCommands(intermediateConfig, interfaceMappings, targetContext, options);
  }
  if (format === 'xml') outputValidatorMod.validateXmlOutput(output.xml);
  else outputValidatorMod.validateSetOutput(output.commands);
  output = normalizeEngineOutput(output, format);

  // Detect shadowed rules and optimization opportunities
  const analysis = shadowMod.detectShadowedRules(intermediateConfig.security_policies, output.warnings);
  if (output.summary) {
    output.summary.shadowed_rules = analysis.shadowedCount;
    output.summary.reorder_issues = analysis.reorderCount;
    output.summary.optimization_suggestions =
      (analysis.redundantCount || 0) + (analysis.mergeableCount || 0) + (analysis.consolidateCount || 0);
  }

  // Run validation on the generated output
  const validation = validatorMod.validateSrxOutput(intermediateConfig, output);

  return { output, format: output.format, validation };
}

// ---------------------------------------------------------------------------
// mergeConvert  (replaces POST /api/merge-convert)
// ---------------------------------------------------------------------------
export async function mergeConvert(configSlots, crossLsLinks = [], format = 'set', globalConfig = {}) {
  if (!configSlots || !Array.isArray(configSlots) || configSlots.length < 1) {
    throw new Error('configSlots array is required with at least 1 entry');
  }
  if (!['set', 'xml'].includes(format)) {
    throw new Error("format must be 'set' or 'xml'");
  }

  const [converterMod, xmlMod, outputValidatorMod] = await Promise.all([
    import('../../src/converters/srx-converter.js'),
    import('../../src/converters/srx-xml-builder.js'),
    import('../../src/security/junos-output-validation.js'),
  ]);

  let output;
  if (format === 'xml') {
    output = xmlMod.buildMergedSrxXml(configSlots, crossLsLinks, globalConfig);
  } else {
    output = converterMod.convertMergedToSrxSetCommands(configSlots, crossLsLinks, globalConfig);
  }
  if (format === 'xml') outputValidatorMod.validateXmlOutput(output.xml);
  else outputValidatorMod.validateSetOutput(output.commands);
  output = normalizeEngineOutput(output, format);

  return { output, format: output.format };
}

// ---------------------------------------------------------------------------
// sanitizeConfig  (replaces POST /api/sanitize)
// ---------------------------------------------------------------------------

/** Elements whose `<rule>` children are named only by their description. */
const OPNSENSE_RULE_PARENTS = new Set([
  'opnsense/filter', 'opnsense/nat', 'opnsense/nat/outbound',
  ...['rules', 'snatrules', 'onetoone'].map((tag) => `opnsense/OPNsense/Firewall/Filter/${tag}`),
]);

/**
 * Blanks every `<description>`/`<descr>` except a rule's, which stays readable like a PAN-OS rule name.
 * A linear indexOf walk, so CDATA and comments cannot cause backtracking.
 */
function sanitizeOpnsenseDescriptions(text, onRemoved) {
  const path = [];
  const parts = [];
  let copied = 0;
  let contentStart = -1;
  let position = text.indexOf('<');
  while (position >= 0) {
    const closer = text.startsWith('<![CDATA[', position) ? ']]>' : text.startsWith('<!--', position) ? '-->' : '>';
    const end = text.indexOf(closer, position);
    if (end < 0) break;
    const next = text.indexOf('<', end + closer.length);
    const tag = closer === '>' && !'?!'.includes(text[position + 1]) ? text.slice(position + 1, end) : '';
    if (tag.startsWith('/')) {
      const name = path.pop();
      const value = contentStart >= 0 ? text.slice(contentStart, position).trim() : '';
      if ((name === 'description' || name === 'descr') && value && value !== '(sanitized)') {
        onRemoved(value);
        parts.push(text.slice(copied, contentStart), '(sanitized)');
        copied = position;
      }
      contentStart = -1;
    } else if (tag && !tag.endsWith('/')) {
      const name = tag.split(/\s/, 1)[0];
      const isRuleName = path.at(-1) === 'rule' && OPNSENSE_RULE_PARENTS.has(path.slice(0, -1).join('/'));
      path.push(name);
      contentStart = (name === 'description' || name === 'descr') && !isRuleName ? end + 1 : -1;
    }
    position = next;
  }
  parts.push(text.slice(copied));
  return parts.join('');
}

/**
 * sanitizeConfig for the page. The exact text a table was made for is used as it is:
 * hiding it again would rename things and record placeholders as originals.
 * @param {string} text - Config text.
 * @param {{hiddenText?: string|null, sanitizationTable?: Array<object>|null}} state
 * @param {Array<Array<object>>} [otherTables]
 * @returns {{sanitizedText: string, replacements: Array<object>, reused?: boolean}}
 * @throws {Error} For other text that holds placeholders of the table.
 */
export function hideConfig(text, state, otherTables) {
  if (text === state.hiddenText && state.sanitizationTable) {
    return { sanitizedText: text, replacements: state.sanitizationTable, reused: true };
  }
  const refusal = hiddenTextRefusal(text, state);
  if (refusal) throw new Error(refusal);
  return sanitizeConfig(text, otherTables);
}

/**
 * Sanitize sensitive data in a firewall configuration string.
 * Supports PAN-OS XML, FortiGate, Cisco ASA, Juniper SRX, and generic formats.
 * @param {string} configText - Raw configuration text.
 * @param {Array<Array<object>>} [otherTables] - Tables of other merge slots: nothing in them is reused.
 * @returns {{ sanitizedText: string, replacements: Array, stats: Object }}
 */
export function sanitizeConfig(configText, otherTables = []) {
  if (!configText || typeof configText !== 'string') {
    throw new Error('configText is required and must be a string');
  }
  const MAX_SANITIZE_LENGTH = 10 * 1024 * 1024; // 10 MB
  if (configText.length > MAX_SANITIZE_LENGTH) {
    throw new Error(`Config too large to sanitize (${(configText.length / 1024 / 1024).toFixed(1)} MB, max ${MAX_SANITIZE_LENGTH / 1024 / 1024} MB)`);
  }

  const secretResult = redactConfigSecrets(configText);
  const replacements = [...secretResult.replacements];
  const counter = {
    hash: secretResult.counts.hash,
    key: secretResult.counts.key,
    community: secretResult.counts.community,
    cert: secretResult.counts.cert,
    user: 0, host: 0, bgp: 0,
    device_hostname: 0, domain: 0,
    email: 0, url: 0, description: 0,
  };

  // Restored into output: one value keeps one placeholder, also across merge slots.
  const known = new Map();
  const taken = new Set();
  for (const { type, placeholder, original, restore } of otherTables.flat()) {
    taken.add(placeholder);
    if (restore && ['domain', 'email', 'bgp'].includes(type)) known.set(`${type} ${original}`, placeholder);
  }
  const own = new Map();
  const placeholderFor = (type, original, make) => {
    const key = `${type} ${original}`;
    if (own.has(key)) return own.get(key);
    let placeholder = known.get(key);
    // The config's own "example-0.net" must not become the placeholder of another value
    while (placeholder === undefined) {
      const candidate = make(counter[type]++);
      if (!taken.has(candidate) && !configText.includes(candidate)) placeholder = candidate;
    }
    own.set(key, placeholder);
    replacements.push({ type, placeholder, original, restore: true });
    return placeholder;
  };

  let sanitized = secretResult.text;

  // --- Helpers ---------------------------------------------------------------

  const isSanitized = (v) => v.startsWith('SANITIZED_') || v.startsWith('zone-') ||
    v.startsWith('obj-') || v.startsWith('intf-') || v.startsWith('example-') ||
    v === 'sanitized-fw' || v === '(sanitized)';

  const getOrCreateDomain = (original) => {
    // The converter has to see a wildcard, and Check Point's leading dot
    const wildcard = original.match(/^\*?\./)?.[0] ?? '';
    return wildcard + placeholderFor('domain', original.slice(wildcard.length), index => `example-${index}.net`);
  };

  // ==========================================================================
  // PASS 1: Descriptions / comments (early — remove free text before IPs etc.)
  // ==========================================================================

  // ASA: description <text>
  sanitized = sanitized.replace(
    /^(\s*description\s+)(.+)$/gm,
    (match, prefix, value) => {
      if (value.trim() === '(sanitized)') return match;
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original: value.trim() });
      return `${prefix}(sanitized)`;
    }
  );

  // ASA: remark <text>
  sanitized = sanitized.replace(
    /^(\s*remark\s+)(.+)$/gm,
    (match, prefix, value) => {
      if (value.trim() === '(sanitized)') return match;
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original: value.trim() });
      return `${prefix}(sanitized)`;
    }
  );

  // FortiGate: set comment "..." or set comments "..."
  sanitized = sanitized.replace(
    /(set\s+comments?\s+)"([^"]+)"/gi,
    (match, prefix, value) => {
      if (value === '(sanitized)') return match;
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original: value });
      return `${prefix}"(sanitized)"`;
    }
  );

  // OPNsense: see sanitizeOpnsenseDescriptions.
  const isOpnsense = detectVendor(configText).vendor === 'opnsense';
  if (isOpnsense) {
    sanitized = sanitizeOpnsenseDescriptions(sanitized, (original) => {
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original });
    });
    sanitized = sanitized.replace(/(<domain>)([^<\s]+)(<\/domain>)/g, (match, open, value, close) => `${open}${getOrCreateDomain(value)}${close}`);
  }

  // PAN-OS XML: <description>text</description>
  if (!isOpnsense) sanitized = sanitized.replace(
    /(<description>)([^<]+)(<\/description>)/gi,
    (match, open, value, close) => {
      if (value.trim() === '(sanitized)') return match;
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original: value.trim() });
      return `${open}(sanitized)${close}`;
    }
  );

  // SRX / generic: description "text"
  sanitized = sanitized.replace(
    /^(\s*description\s+)"([^"]+)"/gm,
    (match, prefix, value) => {
      if (value === '(sanitized)') return match;
      counter.description++;
      replacements.push({ type: 'description', placeholder: '(sanitized)', original: value });
      return `${prefix}"(sanitized)"`;
    }
  );

  // ==========================================================================
  // PASS 5: Usernames
  // ==========================================================================

  sanitized = sanitized.replace(
    /(<(?:admin-username|radius-username|tacplus-username|ldap-bind-dn)>)([^<]+)(<\/)/gi,
    (match, open, value, close) => {
      const idx = counter.user++;
      const placeholder = `SANITIZED_USER_${idx}`;
      replacements.push({ type: 'username', placeholder, original: value.trim() });
      return `${open}${placeholder}${close}`;
    }
  );

  // PAN-OS <users><entry name="xxx">
  sanitized = sanitized.replace(
    /(<users>\s*(?:<entry\s+name="))([^"]+)(")/gi,
    (match, prefix, name, suffix) => {
      if (name === 'admin' || name.startsWith('SANITIZED_')) return match;
      const idx = counter.user++;
      const placeholder = `SANITIZED_USER_${idx}`;
      replacements.push({ type: 'username', placeholder, original: name });
      return `${prefix}${placeholder}${suffix}`;
    }
  );

  // ASA: username <name> password/privilege/attributes
  sanitized = sanitized.replace(
    /^(\s*username\s+)(\S+)(\s+(?:password|privilege|attributes))/gm,
    (match, prefix, name, suffix) => {
      if (name === 'admin' || name.startsWith('SANITIZED_')) return match;
      const idx = counter.user++;
      const placeholder = `SANITIZED_USER_${idx}`;
      replacements.push({ type: 'username', placeholder, original: name });
      return `${prefix}${placeholder}${suffix}`;
    }
  );

  // FortiGate: config system admin → edit "name"
  sanitized = sanitized.replace(
    /(config\s+system\s+admin[\s\S]*?edit\s+)"([^"]+)"/gi,
    (match, prefix, name) => {
      if (name === 'admin' || name.startsWith('SANITIZED_')) return match;
      const idx = counter.user++;
      const placeholder = `SANITIZED_USER_${idx}`;
      replacements.push({ type: 'username', placeholder, original: name });
      return `${prefix}"${placeholder}"`;
    }
  );

  // SRX: set system login user <name>
  sanitized = sanitized.replace(
    /(set\s+system\s+login\s+user\s+)(\S+)/gi,
    (match, prefix, name) => {
      if (name === 'admin' || name.startsWith('SANITIZED_')) return match;
      const idx = counter.user++;
      const placeholder = `SANITIZED_USER_${idx}`;
      replacements.push({ type: 'username', placeholder, original: name });
      return `${prefix}${placeholder}`;
    }
  );

  // ==========================================================================
  // PASS 7: Server hostnames / FQDNs
  // ==========================================================================

  sanitized = sanitized.replace(
    /(<(?:ldap-server-address|radius-server-ip|tacplus-server-ip|ntp-server-address|dns-server-address|server-address|server-name|server-host|syslog-server)>)([^<]+)(<\/)/gi,
    (match, open, value, close) => {
      if (value.trim().startsWith('SANITIZED_')) return match;
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value.trim())) return match;
      const idx = counter.host++;
      const placeholder = `SANITIZED_HOST_${idx}`;
      replacements.push({ type: 'hostname', placeholder, original: value.trim() });
      return `${open}${placeholder}${close}`;
    }
  );

  sanitized = sanitized.replace(
    /(set\s+system\s+(?:radius-server|tacplus-server|name-server|ntp\s+server|syslog\s+host)\s+)(\S+)/gi,
    (match, prefix, value) => {
      if (value.startsWith('SANITIZED_')) return match;
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value)) return match;
      const idx = counter.host++;
      const placeholder = `SANITIZED_HOST_${idx}`;
      replacements.push({ type: 'hostname', placeholder, original: value });
      return `${prefix}${placeholder}`;
    }
  );

  // ASA: logging host <interface> <hostname>
  sanitized = sanitized.replace(
    /(logging\s+host\s+\S+\s+)(\S+)/gi,
    (match, prefix, value) => {
      if (value.startsWith('SANITIZED_')) return match;
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value)) return match;
      const idx = counter.host++;
      const placeholder = `SANITIZED_HOST_${idx}`;
      replacements.push({ type: 'hostname', placeholder, original: value });
      return `${prefix}${placeholder}`;
    }
  );

  // ==========================================================================
  // PASS 8: BGP AS numbers
  // ==========================================================================

  // A number, so that parsers keep the BGP config. 4200000000 and up is private-use space.
  const hideAs = value => placeholderFor('bgp', value, index => String(4200000000 + index));

  sanitized = sanitized.replace(
    /(<(?:local-as|peer-as|autonomous-system|local-as-number|remote-as)>)(\d+(?:\.\d+)?)(<\/)/gi,
    (match, open, value, close) => `${open}${hideAs(value)}${close}`
  );

  // CLI: router bgp <num>, neighbor X remote-as <num>, peer-as <num>, FortiGate "set as <num>",
  // Huawei "bgp <num>" and "as-number <num>", and the AS lists of path prepends
  sanitized = sanitized.replace(
    /((?:autonomous-system|router\s+bgp|remote-as|local-as|peer-as|set\s+as|as-number|apply\s+as-path|as-path[\s-]+prepend|confederation\s+(?:id|identifier|peer-as)|^[ \t]*bgp(?=[ \t]+\d))\s+"?)(\d+(?:\.\d+)?(?:[ \t]+\d+(?:\.\d+)?)*)/gim,
    (match, prefix, values) => prefix + values.replace(/\d+(?:\.\d+)?/g, hideAs)
  );

  // ==========================================================================
  // PASS 10: Device hostname
  // ==========================================================================

  // One placeholder for every device name: restore reports it when two of them differ
  const hideDeviceName = original => {
    counter.device_hostname++;
    replacements.push({ type: 'device_hostname', placeholder: 'sanitized-fw', original: original.replace(/^"|[";]+$/g, ''), restore: true });
  };

  // Huawei: sysname DEVICE_NAME
  sanitized = sanitized.replace(
    /^(\s*sysname\s+)(\S+)/gm,
    (match, prefix, value) => {
      if (value === 'sanitized-fw') return match;
      hideDeviceName(value);
      return `${prefix}sanitized-fw`;
    }
  );

  // ASA: hostname DEVICE_NAME
  sanitized = sanitized.replace(
    /^(\s*hostname\s+)(\S+)/gm,
    (match, prefix, value) => {
      if (value === 'sanitized-fw') return match;
      hideDeviceName(value);
      return `${prefix}sanitized-fw`;
    }
  );

  // FortiGate: set hostname "NAME" or set hostname NAME
  sanitized = sanitized.replace(
    /(set\s+hostname\s+)"?([^"\n]+)"?/gi,
    (match, prefix, value) => {
      const trimmed = value.trim().replace(/^"|"$/g, '');
      if (trimmed === 'sanitized-fw') return match;
      hideDeviceName(trimmed);
      return `${prefix}"sanitized-fw"`;
    }
  );

  // PAN-OS XML: <hostname>NAME</hostname>
  sanitized = sanitized.replace(
    /(<hostname>)([^<]+)(<\/hostname>)/gi,
    (match, open, value, close) => {
      if (value.trim() === 'sanitized-fw') return match;
      hideDeviceName(value.trim());
      return `${open}sanitized-fw${close}`;
    }
  );

  // SRX: set system host-name NAME  OR  host-name NAME;
  sanitized = sanitized.replace(
    /((?:set\s+system\s+)?host-name\s+)(\S+)/gi,
    (match, prefix, value) => {
      const clean = value.replace(/;$/, '');
      if (clean === 'sanitized-fw') return match;
      hideDeviceName(clean);
      return `${prefix}sanitized-fw${value.endsWith(';') ? ';' : ''}`;
    }
  );

  // ==========================================================================
  // PASS 11: Domain names
  // ==========================================================================

  // FortiGate: set fqdn "domain.com"
  sanitized = sanitized.replace(
    /(set\s+fqdn\s+)"([^"]+)"/gi,
    (match, prefix, value) => {
      if (value.startsWith('example-') && value.endsWith('.net')) return match;
      return `${prefix}"${getOrCreateDomain(value)}"`;
    }
  );

  // ASA: fqdn v4 domain.com / fqdn v6 domain.com
  sanitized = sanitized.replace(
    /(fqdn\s+v[46]\s+)(\S+)/gi,
    (match, prefix, value) => {
      if (value.startsWith('example-') && value.endsWith('.net')) return match;
      return `${prefix}${getOrCreateDomain(value)}`;
    }
  );

  // PAN-OS: <fqdn>domain.com</fqdn>
  sanitized = sanitized.replace(
    /(<fqdn>)([^<]+)(<\/fqdn>)/gi,
    (match, open, value, close) => {
      const trimmed = value.trim();
      if (trimmed.startsWith('example-') && trimmed.endsWith('.net')) return match;
      return `${open}${getOrCreateDomain(trimmed)}${close}`;
    }
  );

  // Generic: domain-name <fqdn> / set domain-name <fqdn>; quotes and ";" stay around the placeholder
  sanitized = sanitized.replace(
    /((?:set\s+)?domain-name\s+"?)([^\s";]+)/gi,
    (match, prefix, value) => {
      if (value.startsWith('example-') && value.endsWith('.net')) return match;
      return `${prefix}${getOrCreateDomain(value)}`;
    }
  );

  // Other settings that hold a domain name or a server's name. Only dotted names
  // that end in letters are hidden, so addresses and interface units stay.
  const hideNames = text => text.replace(
    /(?<![\p{L}\p{N}_.@/-])(?:\*\.|\.)?(?:[\p{L}\p{N}_-]+\.)+\p{L}[\p{L}\p{N}-]*(?![\p{L}\p{N}_.@-])/gu,
    name => (/^example-\d+\.net$|^(?:\*\.)example-\d+\.net$/.test(name) ? name : getOrCreateDomain(name))
  );
  // The rest of the line: FortiGate, ASA and SRX take lists of names
  sanitized = sanitized.replace(
    /^(.*?(?:set[ \t]+(?:domain|server|ddns-domain|remote-gw-ddns)|(?<![\w-])(?:wildcard-)?fqdn(?:[ \t]+v[46])?|(?<![\w-])(?:dns-name|domain-search|smtp-server|loghost|unicast-server|(?:dns|add)[ \t]+domain|ip[ \t]+domain[ \t]+name|ntp[ \t]+server|default-domain[ \t]+value|split-dns[ \t]+value|(?:dynamic|local-identity|remote-identity)[ \t]+hostname))[ \t]+)(.+)$/gm,
    (match, prefix, rest) => prefix + hideNames(rest)
  );

  // PAN-OS XML
  sanitized = sanitized.replace(/(<(domain|domain-name)>)([^<]+)(?=<\/\2>)/g, (match, open, tag, value) => open + hideNames(value));
  sanitized = sanitized.replace(/<dns-suffix>(?:\s*<member>[^<]*<\/member>)*/g, block => block.replace(/>[^<]+</g, hideNames));

  // SonicWall API JSON, and Check Point's DNS-domain objects, whose names start with a dot
  sanitized = sanitized.replace(/("(?:domain|dns-domain|domain-name)"\s*:\s*)("[^"]*")/g, (match, key, value) => key + hideNames(value));
  sanitized = sanitized.replace(/"\.[^"\s]+"/g, hideNames);

  // ==========================================================================
  // PASS 12: Email addresses
  // ==========================================================================

  sanitized = sanitized.replace(
    /\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g,
    (match) => {
      if (match.endsWith('@example.net')) return match;
      return placeholderFor('email', match, index => `user-${index}@example.net`);
    }
  );

  // ==========================================================================
  // PASS 13: URLs
  // ==========================================================================

  sanitized = sanitized.replace(
    /((?:https?|ldaps?|ftp):\/\/)([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})((?::\d+)?(?:\/[^\s"<>]*)?)/gi,
    (match, protocol, domain, pathAndPort) => {
      if (domain.startsWith('example-') && domain.endsWith('.net')) return match;
      const replacementDomain = getOrCreateDomain(domain);
      counter.url++;
      replacements.push({ type: 'url', placeholder: `${protocol}${replacementDomain}${pathAndPort}`, original: match });
      return `${protocol}${replacementDomain}${pathAndPort}`;
    }
  );

  // ==========================================================================
  // PASS 14-16: IPv4 and IPv6 addresses (see address-map.js)
  // ==========================================================================

  const addresses = replaceAddresses(sanitized, otherTables);
  sanitized = addresses.text;
  for (const entry of addresses.replacements) replacements.push(entry);

  // ==========================================================================
  // PASS 17: Zone, interface and object names (see name-map.js)
  // ==========================================================================

  const names = replaceNames(sanitized, otherTables);
  sanitized = names.text;
  for (const entry of names.replacements) replacements.push(entry);

  // ==========================================================================
  // Return
  // ==========================================================================

  return {
    sanitizedText: sanitized,
    replacements,
    stats: {
      hashes: counter.hash,
      keys: counter.key,
      communities: counter.community,
      usernames: counter.user,
      publicIPs: addresses.counts.publicIPs,
      certificates: counter.cert,
      hostnames: counter.host,
      bgpAS: counter.bgp,
      deviceHostnames: counter.device_hostname,
      domains: counter.domain,
      zones: names.counts.zone,
      objects: names.counts.object,
      privateIPs: addresses.counts.privateIPs,
      ipv6s: addresses.counts.ipv6s,
      emails: counter.email,
      urls: counter.url,
      descriptions: counter.description,
      interfaces: names.counts.interface,
      total: replacements.filter(entry => entry.type !== 'shown_name').length,
    },
  };
}
