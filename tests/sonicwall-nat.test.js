import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const ANY = { any: true };
const ORIGINAL = { original: true };
const nat = (name, extra = {}) => ({ ipv4: {
  name, enable: true, inbound: 'WAN', outbound: 'any', source: ANY, translated_source: ORIGINAL,
  destination: { name: 'pub' }, translated_destination: { name: 'web1' }, service: ANY, translated_service: ORIGINAL, ...extra,
} });
const parse = rules => parseSonicWallConfig(JSON.stringify({
  zones: [{ name: 'LAN', security_type: 'trusted' }, { name: 'WAN', security_type: 'untrusted' }],
  address_objects: [{ ipv4: { name: 'pub', host: { ip: '203.0.113.10' } } }, { ipv4: { name: 'web1', host: { ip: '192.0.2.10' } } },
    { ipv4: { name: 'partner', host: { ip: '198.51.100.7' } } }],
  service_objects: [{ name: 'alt', tcp: { begin: 8443, end: 8443 } }, { name: 'altUdp', udp: { begin: 443, end: 443 } }],
  nat_policies: rules,
}));

describe('SonicWall NAT policies from the API', () => {
  it.each([['another protocol', { name: 'altUdp' }], ['any service', ANY]])('leaves out a port translation from %s', (_, service) => {
    const { intermediateConfig, warnings } = parse([nat('n1', { service, translated_service: { name: 'alt' } })]);
    expect(intermediateConfig.nat_rules).toEqual([]);
    expect(warnings.map(item => item.message).join('\n')).toMatch(/"n1" not converted: its original and translated service use different protocols/);
  });

  it('keeps the source, destination and service match of a rule', () => {
    const { intermediateConfig } = parse([nat('n1', { source: { name: 'partner' }, service: { name: 'HTTPS' }, translated_service: { name: 'alt' } })]);
    expect(intermediateConfig.nat_rules[0]).toMatchObject({
      src_addresses: ['partner'], dst_addresses: ['pub'], match_protocol: 'tcp', match_port: '443', translated_port: '8443',
    });
    const set = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
    expect(set).toContain('match destination-address 203.0.113.10/32');
    expect(set).toContain('match destination-port 443');
    expect(set).toContain('match source-address 198.51.100.7/32');
    const { xml } = buildSrxXml(intermediateConfig);
    expect(xml).toContain('203.0.113.10/32');
    expect(xml).toMatch(/<destination-port>\s*(<name>)?443/);
  });

  it.each([
    ['disabled', { enable: false }],
    ['unresolvable service', { service: { group: 'many' } }],
    ['unrecognised destination', { destination: { host: '203.0.113.9' } }],
  ])('omits a %s rule with a warning naming it', (_label, extra) => {
    const { intermediateConfig, warnings } = parse([nat('skipme', extra)]);
    expect(intermediateConfig.nat_rules).toEqual([]);
    expect(warnings.some(item => item.message.includes('"skipme"'))).toBe(true);
  });

  it('keeps a no-translation exemption as source-nat off', () => {
    const { intermediateConfig } = parse([nat('exempt', {
      inbound: 'LAN', outbound: 'WAN', source: { name: 'web1' }, destination: { name: 'partner' }, translated_destination: ORIGINAL,
    })]);
    expect(convertToSrxSetCommands(intermediateConfig).commands.join('\n')).toContain('then source-nat off');
    expect(buildSrxXml(intermediateConfig).xml).toContain('<off/>');
  });

  it('warns that a reflexive rule has no generated reverse', () => {
    const { warnings } = parse([nat('mirror', { reflexive: true })]);
    expect(warnings.some(item => item.message.includes('"mirror" is reflexive'))).toBe(true);
  });
});
