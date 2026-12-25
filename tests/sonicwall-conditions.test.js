import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const ANY = { address: { any: true }, port: { any: true } };
const rule = (name, extra = {}) => ({ ipv4: { name, from: 'LAN', to: 'WAN', action: 'allow', source: ANY, destination: ANY, service: { any: true }, ...extra } });
const parse = config => parseSonicWallConfig(JSON.stringify(config));

const UNFAITHFUL = {
  usersIn: { users: { included: { group: 'Admins' } } },
  usersOut: { users: { included: { all: true }, excluded: { name: 'bob' } } },
  geo: { geo_ip_filter: { enable: true, global: true } },
  country: { block: { countries: [{ country: 'XX' }] } },
  botnet: { botnet_filter: true },
  saas: { saas_app_groups: { name: 'Office' } },
  ioc: { ioc_block_file: { name: 'list' } },
  srcPort: { source: { address: { any: true }, port: { name: 'HTTPS' } } },
  namedSchedule: { schedule: { name: 'Work Hours' } },
  inlineSchedule: { schedule: { once: { start: 'x' } } },
  inlineAddress: { destination: { address: { host: '192.0.2.9' } } },
  inlineService: { service: { protocol: 'tcp', begin: 1, end: 2 } },
  originalSource: { source: { address: { original: true }, port: { any: true } } },
  originalDestination: { destination: { address: { original: true } } },
  originalService: { service: { original: true } },
  originalServiceText: { service: [{ original: 'true' }] },
  missing: { destination: { address: { name: 'nope' } } },
  macRef: { source: { address: { name: 'ap' }, port: { any: true } } },
  partialGroup: { source: { address: { group: 'mixed' }, port: { any: true } } },
  wildcard: { destination: { address: { name: 'wild' } } },
  badService: { service: { name: 'echoOnly' } },
  badServiceGroup: { service: { group: 'svcMixed' } },
};
const CONFIG = {
  address_objects: [
    { ipv4: { name: 'h', host: { ip: '192.0.2.10' } } },
    { ipv6: { name: 'h6', host: { ip: '2001:db8::1' } } },
    { mac: { name: 'ap', address: '00:00:5E:00:53:01' } },
    { fqdn: { name: 'wild', domain: '*.example.com' } },
  ],
  address_groups: [
    { ipv4: { name: 'mixed', address_object: { ipv4: [{ name: 'h' }], mac: [{ name: 'ap' }] } } },
    { ipv4: { name: 'whole', address_object: { ipv4: [{ name: 'h' }] } } },
  ],
  service_objects: [
    { name: 'web', tcp: { begin: 8443, end: 8443 } }, { name: 'resolver', udp: { begin: 53, end: 54 } },
    { name: 'tunnel', gre: true }, { name: 'proto', custom: 89 }, { name: 'echoOnly', icmp: 'echo-request' },
  ],
  service_groups: [
    { name: 'svcOk', service_object: [{ name: 'web' }], service_group: [{ name: 'svcInner' }] },
    { name: 'svcInner', service_object: [{ name: 'resolver' }] },
    { name: 'svcMixed', service_object: [{ name: 'web' }, { name: 'echoOnly' }] },
  ],
  access_rules: [
    ...Object.entries(UNFAITHFUL).map(([name, extra]) => rule(name, extra)),
    rule('denyGeo', { action: 'deny', geo_ip_filter: { enable: true } }),
    { ipv6: rule('v6any').ipv4 },
    { ipv6: rule('v6host', { destination: { address: { name: 'h6' } } }).ipv4 },
    rule('clean', {
      users: { included: { all: true }, excluded: { none: true } }, geo_ip_filter: { enable: false }, block: { countries: [] },
      botnet_filter: false, schedule: { always_on: true }, source: ANY, destination: { address: { group: 'whole' } }, service: { group: 'svcOk' },
    }),
  ],
};

describe('SonicWall conditions the schema cannot express', () => {
  const { intermediateConfig, warnings } = parse(CONFIG);
  const set = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
  const { xml } = buildSrxXml(intermediateConfig);
  const names = [...Object.keys(UNFAITHFUL), 'denyGeo', 'v6any'];

  it.each(names)('deactivates %s and names it in a warning', name => {
    expect(set).toContain(`deactivate security policies global policy ${name}\n`.trim());
    expect(xml).toMatch(new RegExp(`<policy inactive="inactive">\\s*<name>${name}<`));
    expect(warnings.some(item => item.message.startsWith(`Rule "${name}" deactivated`))).toBe(true);
  });

  it('keeps rules it can express active', () => {
    for (const name of ['clean', 'v6host']) {
      expect(set).not.toMatch(new RegExp(`deactivate .* policy ${name}$`, 'm'));
      expect(xml).toMatch(new RegExp(`<policy>\\s*<name>${name}<`));
    }
  });

  it('says that a later allow could pass traffic a deactivated deny blocked', () => {
    const message = warnings.find(item => item.message.startsWith('Rule "denyGeo"')).message;
    expect(message).toContain('later allow');
  });

  it('keeps the protocol of each service object instead of defaulting to TCP any', () => {
    expect(set).toContain('application web destination-port 8443');
    expect(set).toContain('application resolver protocol udp');
    expect(set).toContain('application tunnel protocol 47');
    expect(set).toContain('application proto protocol 89');
    expect(set).not.toContain('destination-port any');
  });

  it('warns about reflexive rules and mixed manual/automatic priority, and sorts by manual value', () => {
    const result = parse({ access_rules: [
      rule('auto', { priority: { auto: true } }), rule('second', { priority: { manual: { value: 2 } }, reflexive: true }),
      rule('first', { priority: { manual: 1 } }),
    ] });
    expect(result.intermediateConfig.security_policies.map(p => p.name)).toEqual(['first', 'second', 'auto']);
    expect(result.warnings.some(item => item.message.includes('"second" is reflexive'))).toBe(true);
    expect(result.warnings.some(item => item.message.includes('mix manual and automatic priority'))).toBe(true);
  });

  it.each([
    ['a specific automatic deny', { action: 'deny', source: { address: { name: 'h' }, port: { any: true } } }, true],
    ['an automatic deny of everything, which SonicOS puts last', { action: 'deny' }, false],
    ['an automatic deny of everything from one source port', { action: 'deny', source: { address: { any: true }, port: { name: 'HTTPS' } } }, true, true],
    ['an automatic deny of everything on a schedule', { action: 'deny', schedule: { name: 'Work Hours' } }, true, true],
    ['a disabled automatic deny', { action: 'deny', source: { address: { name: 'h' }, port: { any: true } }, enable: false }, false],
    ['an automatic deny of another zone pair', { action: 'deny', source: { address: { name: 'h' }, port: { any: true } }, to: 'DMZ' }, false],
    ['an automatic allow', { source: { address: { name: 'h' }, port: { any: true } } }, false],
  ])('a manual allow whose order is unknown beside %s', (_label, automatic, disabled, deactivated = automatic.enable === false) => {
    const result = parse({ ...CONFIG, access_rules: [
      rule('auto', { priority: { auto: true }, ...automatic }), rule('manual allow', { priority: { manual: 5 } }),
      rule('manual deny', { priority: { manual: 6 }, action: 'deny' }),
    ] });
    const byName = Object.fromEntries(result.intermediateConfig.security_policies.map(p => [p.name, p.disabled]));
    expect(byName).toEqual({ 'manual allow': disabled, 'manual deny': false, auto: deactivated });
    expect(result.warnings.some(item => /"manual allow".*"auto"/.test(item.message) && /order/.test(item.message) && !/mix manual/.test(item.message))).toBe(disabled);
  });

  it('compares priorities within one address family only', () => {
    const result = parse({ ...CONFIG, access_rules: [
      rule('v4 deny', { priority: { auto: true }, action: 'deny', source: { address: { name: 'h' }, port: { any: true } } }),
      { ipv6: { ...rule('v6 allow', { priority: { manual: 1 }, source: { address: { name: 'h6' }, port: { any: true } } }).ipv4 } },
    ] });
    expect(result.intermediateConfig.security_policies.map(p => p.disabled)).toEqual([false, false]);
    expect(result.warnings.some(item => item.message.includes('mix manual'))).toBe(false);
  });

  it('notes that SonicOS deny resets while discard drops', () => {
    const result = parse({ access_rules: [rule('d', { action: 'deny' })] });
    expect(result.warnings.some(item => item.message.includes('TCP reset'))).toBe(true);
  });
});
