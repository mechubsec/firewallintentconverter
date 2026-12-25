import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const any = { address: { any: true } };
const rule = (name, source, destination) => ({ name, from: 'LAN', to: 'WAN', action: 'allow', source, destination });
const dst = group => ({ address: { group } });
const CONFIG = {
  address_objects: [{ ipv4: { name: 'h4', host: { ip: '192.0.2.1' } } }, { ipv6: { name: 'h6', host: { ip: '2001:db8::1' } } }],
  address_groups: [
    { ipv6: { name: 'mixed', address_object: { ipv4: [{ name: 'h4' }], ipv6: [{ name: 'h6' }] } } },
    { ipv6: { name: 'nested', address_group: { ipv6: [{ name: 'mixed' }] } } },
  ],
  access_rules: [
    { ipv6: rule('v6mixed', any, dst('mixed')) }, { ipv6: rule('v6nested', any, dst('nested')) },
    { ipv6: rule('v6host', any, { address: { name: 'h6' } }) }, { ipv4: rule('v4mixed', any, dst('mixed')) },
    { ipv4: rule('v4any', any, any) },
  ],
};

describe('address families', () => {
  const { intermediateConfig } = parseSonicWallConfig(JSON.stringify(CONFIG));
  const disabled = Object.fromEntries(intermediateConfig.security_policies.map(p => [p.name, p.disabled]));

  it('deactivates rules that would also match the other family', () => {
    expect(disabled).toEqual({ v6mixed: true, v6nested: true, v6host: false, v4mixed: true, v4any: false });
    const set = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
    expect(set).toMatch(/^deactivate .* policy v6mixed$/m);
    expect(buildSrxXml(intermediateConfig).xml).toMatch(/<policy inactive="inactive">\s*<name>v6mixed</);
  });
});

describe('long group chains', () => {
  it('are checked in linear time', () => {
    const count = 20000;
    const groups = Array.from({ length: count }, (_, index) => ({ name: `g${index}`, address_group: [{ name: `g${index + 1}` }] }));
    const started = Date.now();
    const result = parseSonicWallConfig(JSON.stringify({ address_groups: groups, access_rules: [rule('r', any, dst('g0'))] }));
    expect(Date.now() - started).toBeLessThan(4000);
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
  });
});
