import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const iface = (name, zone, extra = {}) => ({ ipv4: { name, ...extra, ip_assignment: { zone } } });
const nat = (name, extra) => ({ name, source: { any: true }, destination: { any: true }, translated_source: { original: true }, translated_destination: { original: true }, ...extra });
const parse = (rules, extra = {}) => parseSonicWallConfig(JSON.stringify({
  zones: [{ name: 'LAN' }, { name: 'WAN' }],
  interfaces: [iface('X0', 'LAN'), iface('X1', 'WAN'), iface('X0', 'LAN', { vlan: 10 })].slice(0, 2),
  address_objects: [{ name: 'w', host: { ip: '192.0.2.10' } }, { name: 'p', host: { ip: '203.0.113.10' } }, { name: 'm', mac: '00:00:5E:00:53:01' }],
  address_groups: [{ name: 'mixed', address_object: [{ name: 'w' }, { name: 'gone' }] }],
  nat_policies: rules,
  ...extra,
}));
const messages = result => result.warnings.map(item => item.message).join('\n');
const convert = result => ({
  set: convertToSrxSetCommands(result.intermediateConfig).commands.join('\n'),
  xml: buildSrxXml(result.intermediateConfig).xml,
});

describe('NAT inbound/outbound interfaces', () => {
  it('become the interfaces\' zones, so an exemption stays ahead of the PAT', () => {
    const result = parse([nat('ex', { inbound: 'X0', outbound: 'X1', source: { name: 'w' } }),
      nat('pat', { inbound: 'any', outbound: 'any', translated_source: { name: 'p' } })]);
    expect(result.intermediateConfig.nat_rules[0]).toMatchObject({ src_zones: ['LAN'], dst_zones: ['WAN'] });
    const { set, xml } = convert(result);
    expect(set).toContain('rule-set LAN-to-WAN rule ex then source-nat off');
    expect(set).not.toMatch(/zone X\d/);
    expect(xml).not.toMatch(/>X[01]</);
  });

  it('omits a policy on an interface with no known zone and says what may now translate it', () => {
    const result = parse([nat('ex', { inbound: 'X7', source: { name: 'w' } })]);
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toMatch(/"ex" not converted.*X7.*source w.*later NAT policy/);
  });

  it('reads interface zones from CLI text', () => {
    const result = parseSonicWallConfig('interface X0\n    ip-assignment LAN static\n        ip 192.0.2.1\n        exit\n    exit\ninterface X1\n    ip-assignment WAN static\n    exit\nnat-policy ipv4 inbound X0 outbound X1 source any translated-source name "X1 IP"\n');
    expect(result.intermediateConfig.nat_rules[0]).toMatchObject({ src_zones: ['LAN'], dst_zones: ['WAN'], translated_src: { type: 'interface' } });
  });
});

describe('NAT translated source set to an interface address', () => {
  const pat = (translated, extra = {}) => nat('n', { inbound: 'X0', outbound: 'X1', translated_source: { name: translated }, ...extra });

  it.each([['X1 IP'], ['WAN Primary IP']])('%s towards that interface is interface NAT', name => {
    const { set, xml } = convert(parse([pat(name)]));
    expect(set).toContain('then source-nat interface');
    expect(xml).toContain('<interface/>');
  });

  it.each([['X1:V10', 10], ['U0', undefined]])('handles the %s IP built-in', (name, vlan) => {
    const [base] = name.split(':');
    const result = parse([pat(`${name} IP`, { outbound: name })], { interfaces: [iface('X0', 'LAN'), iface(base, 'WAN', { vlan })] });
    expect(convert(result).set).toContain('then source-nat interface');
  });

  it.each([
    ['another egress', pat('X0 IP')], ['any egress', pat('WAN Primary IP', { outbound: 'any' })],
    ['a missing object', pat('nope')], ['a group', pat('mixed')],
    ['a group as translated destination', nat('n', { translated_destination: { name: 'mixed' } })],
    ['an interface address as translated destination', nat('n', { translated_destination: { name: 'X0 IP' } })],
    ['an incomplete match group', pat('p', { source: { group: 'mixed' } })],
  ])('omits, without throwing, a policy translating to %s', (_label, rule) => {
    const result = parse([rule]);
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toContain('"n" not converted');
    expect(() => convert(result)).not.toThrow();
  });
});

describe('safeguards', () => {
  const omitted = (rules, text) => {
    const result = parse(rules);
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toContain(text);
  };

  it('skips an IPv6 any-to-any NAT policy', () => {
    omitted([{ ipv6: nat('v6', { translated_source: { name: 'p' } }) }], 'IPv6-only any-to-any');
  });

  it('skips a translated port range', () => {
    omitted([nat('n', { destination: { name: 'p' }, translated_destination: { name: 'w' }, translated_service: { name: 'r' } })],
      'translated service is not a single port');
    const result = parse([nat('n', { destination: { name: 'p' }, translated_destination: { name: 'w' }, translated_service: { name: 'r' } })],
      { service_objects: [{ name: 'r', tcp: { begin: 1, end: 9 } }] });
    expect(result.intermediateConfig.nat_rules).toEqual([]);
  });

  it('skips a translated port with no translated destination', () => {
    omitted([nat('n', { translated_source: { name: 'p' }, translated_service: { name: 'HTTPS' } })], 'without translating the destination');
  });

  it('skips a CLI NAT policy with an unknown setting', () => {
    const result = parseSonicWallConfig('nat-policy ipv4 source any translated-source original destination name "a" translated-destination name "b" frob on\n');
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toContain('unrecognised setting "frob"');
  });

  it('prunes undefined members from an address group', () => {
    expect(parse([]).intermediateConfig.address_groups[0].members).toEqual(['w']);
  });
});

describe('more safeguards', () => {
  const omitted = (rule, extra) => {
    const result = parse([rule], extra);
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toContain('"n" not converted');
  };

  it('omits a policy whose source is a list', () => {
    omitted(nat('n', { source: [{ name: 'w' }], translated_source: { name: 'p' } }));
  });

  it('omits a policy on an unknown outbound interface', () => {
    omitted(nat('n', { outbound: 'X9', translated_source: { name: 'p' } }));
  });

  it('cannot prove the egress when the zone holds several interfaces', () => {
    omitted(nat('n', { outbound: 'X2', translated_source: { name: 'X1 IP' } }),
      { interfaces: [iface('X1', 'WAN'), iface('X2', 'WAN')] });
  });

  it('does not use a built-in for a custom service it could not read', () => {
    omitted(nat('n', { destination: { name: 'p' }, translated_destination: { name: 'w' }, service: { name: 'SSH' } }),
      { service_objects: [{ name: 'SSH', tcp: {} }] });
  });
});
