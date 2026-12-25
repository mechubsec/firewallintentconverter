import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

const names = list => list.map(item => item.name);
const messages = result => result.warnings.map(item => item.message).join('\n');

describe('indented CLI definitions', () => {
  it('reads every definition whatever its indent', () => {
    const { intermediateConfig } = parseSonicWallConfig('  address-object ipv4 "a" host 192.0.2.10 zone LAN\n  address-object ipv4 "b" host 192.0.2.11 zone LAN\n  service-object "s" protocol tcp 81 81\n service-object "t" protocol tcp 82 82\n');
    expect(names(intermediateConfig.address_objects)).toEqual(['a', 'b']);
    expect(names(intermediateConfig.service_objects)).toEqual(['s', 't']);
  });

  it('does not switch off a one-line rule followed by an indented definition', () => {
    const { intermediateConfig } = parseSonicWallConfig('  access-rule ipv4 from LAN to WAN action allow source "a" destination any service any\n  address-object ipv4 "a" host 192.0.2.10 zone LAN\n');
    expect(intermediateConfig.security_policies[0].disabled).toBe(false);
    expect(names(intermediateConfig.address_objects)).toEqual(['a']);
  });

  it('keeps group members as members, and a definition after a group out of it', () => {
    const result = parseSonicWallConfig('  address-group ipv4 "g"\n    address-object ipv4 "a"\n  address-object ipv4 "a" host 192.0.2.10 zone LAN\n  service-group "sg"\n    service-object "s"\n  service-object "s" protocol tcp 81 81\n');
    expect(result.intermediateConfig.address_groups[0].members).toEqual(['a']);
    expect(result.intermediateConfig.service_groups[0].members).toEqual(['s']);
    expect(messages(result)).not.toContain('skipped');
  });
});

describe('comment lines and session commands', () => {
  it.each(['! end of rules', '# note', 'write', 'commit', 'end', 'exit', '  ! indented note'])(
    'leaves a one-line rule active before "%s"', line => {
      const { intermediateConfig } = parseSonicWallConfig(`access-rule ipv4 from LAN to WAN action allow source any destination any service any\n${line}\n`);
      expect(intermediateConfig.security_policies[0].disabled).toBe(false);
    });
});

const iface = (name, zone) => ({ name, ip_assignment: { zone, mode: { static: { ip: '203.0.113.1', netmask: '255.255.255.0' } } } });
const nat = extra => ({ name: 'n', source: { any: true }, destination: { any: true }, translated_source: { original: true }, translated_destination: { original: true }, ...extra });
const parseNat = rule => parseSonicWallConfig(JSON.stringify({
  interfaces: { ipv4: [iface('X0', 'LAN'), iface('X1', 'WAN'), iface('X3', 'WAN')] },
  address_objects: [{ name: 'p', host: { ip: '203.0.113.10' } }, { name: 'w', host: { ip: '192.0.2.10' } }],
  nat_policies: [rule],
}));

describe('NAT on a zone with several interfaces', () => {
  it.each([
    ['interface NAT', { inbound: 'X0', outbound: 'X1', translated_source: { name: 'X1 IP' } }],
    ['pool NAT', { inbound: 'X0', outbound: 'X1', translated_source: { name: 'p' } }],
    ['an exemption', { inbound: 'X0', outbound: 'X1' }],
    ['inbound DNAT', { inbound: 'X3', destination: { name: 'p' }, translated_destination: { name: 'w' } }],
  ])('omits %s rather than covering the other interface', (_label, extra) => {
    const result = parseNat(nat(extra));
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toMatch(/"n" not converted: zone WAN holds several interfaces/);
  });

  it('still converts a single-interface zone', () => {
    expect(parseNat(nat({ inbound: 'X0', translated_source: { name: 'p' } })).intermediateConfig.nat_rules).toHaveLength(1);
  });

  it('says when the omitted policy was an exemption', () => {
    expect(messages(parseNat(nat({ inbound: 'X9', source: { name: 'w' } })))).toContain('It was a NAT exemption');
    expect(messages(parseNat(nat({ inbound: 'X9', translated_source: { name: 'p' } })))).not.toContain('exemption');
  });
});

describe('warnings use the SonicWall service name', () => {
  it('for a skipped object named like a predefined, with no invented application', () => {
    const result = parseSonicWallConfig(JSON.stringify({
      service_objects: [{ name: 'HTTP', icmp: 'echo' }],
      service_groups: [{ name: 'g', service_object: [{ name: 'HTTP' }] }],
      access_rules: [{ name: 'r', from: 'LAN', to: 'WAN', action: 'deny', service: { name: 'HTTP' } },
        { name: 'r2', from: 'LAN', to: 'WAN', action: 'deny', service: { group: 'g' } }],
    }));
    const converted = convertToSrxSetCommands(result.intermediateConfig);
    expect(result.intermediateConfig.security_policies.map(p => p.disabled)).toEqual([true, true]);
    expect(`${messages(result)}\n${converted.commands.join('\n')}\n${converted.warnings.map(w => w.message).join('\n')}`).not.toContain('-custom');
  });

  it('for a renamed group that is incomplete', () => {
    const result = parseSonicWallConfig(JSON.stringify({
      service_groups: [{ name: 'HTTPS', service_object: [{ name: 'gone' }] }],
      access_rules: [{ name: 'r', from: 'LAN', to: 'WAN', action: 'allow', service: { group: 'HTTPS' } }],
    }));
    expect(messages(result)).toContain('cannot express service "HTTPS" (');
  });
});
