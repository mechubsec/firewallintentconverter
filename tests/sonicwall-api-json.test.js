import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const ANY = { address: { any: true }, port: { any: true } };
const rule = (name, extra = {}) => ({ name, from: 'LAN', to: 'WAN', action: 'allow', source: ANY, destination: ANY, service: { any: true }, ...extra });
const base = {
  zones: [{ name: 'LAN', security_type: 'trusted' }, { name: 'WAN', security_type: 'untrusted' }],
  address_objects: [
    { ipv4: { name: 'web1', host: { ip: '192.0.2.10' } } },
    { ipv4: { name: 'net1', network: { subnet: '198.51.100.0', mask: '255.255.255.0' } } },
    { ipv6: { name: 'net6', network: { subnet: '2001:db8::', mask: '/64' } } },
  ],
};
const parse = extra => parseSonicWallConfig(JSON.stringify({ ...base, ...extra }));
const byName = list => Object.fromEntries(list.map(item => [item.name, item]));

describe('SonicOS API JSON with ipv4/ipv6 item wrappers', () => {
  const { intermediateConfig } = parse({
    access_rules: [{ ipv4: rule('r1', { destination: { address: { name: 'web1' } } }) },
      { ipv4: rule('r2', { action: 'deny', enable: false }) }],
    interfaces: [{ ipv4: { name: 'X0', ip_assignment: { zone: 'LAN', mode: { static: { ip: '192.0.2.1', netmask: '255.255.255.0' } } } } },
      { ipv4: { name: 'X5', shutdown_port: true } }],
    route_policies: [{ ipv4: { interface: 'X1', destination: { name: 'net1' }, gateway: { host: '203.0.113.1' }, source: { any: true }, service: { any: true } } },
      { ipv4: { interface: 'X1', destination: { name: 'net1' }, gateway: { host: '203.0.113.2' }, source: { name: 'web1' }, service: { any: true } } }],
  });

  it('reads rules and every address object shape', () => {
    expect(intermediateConfig.security_policies.map(p => p.name)).toEqual(['r1', 'r2']);
    expect(intermediateConfig.address_objects.map(o => o.value)).toEqual(['192.0.2.10/32', '198.51.100.0/24', '2001:db8::/64']);
  });

  it('keeps a rule disabled by "enable": false deactivated in set and XML output', () => {
    expect(intermediateConfig.security_policies[1].disabled).toBe(true);
    expect(convertToSrxSetCommands(intermediateConfig).commands.join('\n')).toContain('deactivate security policies global policy r2');
    expect(buildSrxXml(intermediateConfig).xml).toMatch(/<policy inactive="inactive">\s*<name>r2</);
  });

  it('reads interface zone and shutdown state', () => {
    const interfaces = byName(intermediateConfig.interfaces);
    expect(interfaces.X0.zone).toBe('LAN');
    expect(interfaces.X5.status).toBe('shutdown');
  });

  it('resolves route objects and never widens a policy route into a static route', () => {
    expect(intermediateConfig.static_routes).toEqual([expect.objectContaining({ destination: '198.51.100.0/24', next_hop: '203.0.113.1' })]);
  });
});
