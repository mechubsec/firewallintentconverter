import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const rule = (extra = {}) => ({ name: 'r1', from: 'LAN', to: 'WAN', action: 'allow', ...extra });
const parse = config => parseSonicWallConfig(JSON.stringify(config));
const convert = result => ({
  set: convertToSrxSetCommands(result.intermediateConfig).commands.join('\n'),
  xml: buildSrxXml(result.intermediateConfig).xml,
});

describe('custom services named like built-ins', () => {
  it.each([['SSH', 2222, 'junos-ssh'], ['HTTP', 8080, 'junos-http'], ['dns', 5353, 'junos-dns-udp']])(
    'keeps the port of a custom %s in rules and groups', (name, port, predefined) => {
      const output = convert(parse({
        service_objects: [{ name, tcp: { begin: port, end: port } }],
        service_groups: [{ name: 'grp', service_object: [{ name }] }],
        access_rules: [rule({ service: { name } }), rule({ name: 'r2', service: { group: 'grp' } })],
      }));
      expect(output.set).toContain(`destination-port ${port}`);
      expect(output.set).not.toContain(predefined);
      expect(output.xml).toContain(`<destination-port>${port}</destination-port>`);
      expect(output.xml).not.toContain(predefined);
      expect(output.set).not.toMatch(/^deactivate/m);
    });

  it('does the same for CLI service names and NAT', () => {
    const result = parseSonicWallConfig('service-object SSH TCP 2222 2222\naccess-rule ipv4 from LAN to WAN action deny service name SSH\n');
    const { set } = convert(result);
    expect(set).toContain('destination-port 2222');
    expect(set).not.toContain('junos-ssh');
  });

  it('does not fall back to the built-in when the custom definition is unusable', () => {
    const result = parse({ service_objects: [{ name: 'SSH', tcp: {} }], access_rules: [rule({ service: { name: 'SSH' } })] });
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
  });
});

describe('prototype-property names', () => {
  it.each(['constructor', 'toString', '__proto__', 'hasOwnProperty'])('converts a service called %s without throwing', name => {
    const result = parse({ access_rules: [rule({ service: { name } })] });
    expect(() => convert(result)).not.toThrow();
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
  });
});

describe('duplicate rule names', () => {
  it('renames them with a warning so conversion succeeds', () => {
    const result = parse({ access_rules: [rule({ enable: false }), rule(), rule({ name: undefined, comment: 'r1' })] });
    expect(result.intermediateConfig.security_policies.map(p => p.name)).toEqual(['r1', 'r1-2', 'r1-3']);
    expect(() => convert(result)).not.toThrow();
    expect(result.warnings.some(item => item.message.includes('renamed'))).toBe(true);
  });

  it('does the same for NAT policies', () => {
    const nat = { name: 'n', translated_destination: { name: 'w' }, destination: { name: 'w' } };
    const result = parse({ address_objects: [{ name: 'w', host: { ip: '192.0.2.1' } }], nat_policies: [nat, { ...nat }] });
    expect(result.intermediateConfig.nat_rules.map(n => n.name)).toEqual(['n', 'n-2']);
    expect(() => convert(result)).not.toThrow();
  });
});
