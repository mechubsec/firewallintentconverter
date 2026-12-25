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

describe('FQDN objects and missing zones', () => {
  const parse = access_rules => parseSonicWallConfig(JSON.stringify({
    address_objects: [{ fqdn: { name: 'site', domain: 'www.example.com' } }, { fqdn: { name: 'wild', domain: '*.example.com' } }],
    access_rules,
  })).intermediateConfig.security_policies;

  it('keeps an IPv4 rule to an FQDN active, but not an IPv6 one with any source', () => {
    const policies = parse([{ ipv4: rule('v4', any, { address: { name: 'site' } }) }, { ipv6: rule('v6', any, { address: { name: 'site' } }) }]);
    expect(policies.map(p => p.disabled)).toEqual([false, true]);
  });

  it('deactivates a wildcard FQDN for that reason alone', () => {
    const [policy] = parse([rule('w', any, { address: { name: 'wild' } })]);
    expect(policy._sonicwall.unexpressed).toEqual(['address "wild" (missing or incomplete)']);
  });

  it('deactivates a rule with no from or to zone', () => {
    const policies = parse([{ name: 'nf', to: 'WAN', action: 'allow' }, { name: 'nt', from: 'LAN', action: 'allow' }]);
    expect(policies.map(p => p.disabled)).toEqual([true, true]);
  });
});
