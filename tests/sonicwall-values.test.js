import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const rule = (extra = {}) => ({ name: 'r1', from: 'LAN', to: 'WAN', action: 'allow', ...extra });
const parse = config => parseSonicWallConfig(JSON.stringify(config));
const messages = result => result.warnings.map(item => item.message).join('\n');
const set = result => convertToSrxSetCommands(result.intermediateConfig).commands.join('\n');

describe('service object shapes', () => {
  const withService = svc => parse({ service_objects: [{ name: 's', ...svc }], access_rules: [rule({ service: { name: 's' } })] });

  it.each([
    ['empty tcp', { tcp: {} }], ['boolean tcp', { tcp: true }], ['no port_range', { protocol: 'tcp' }],
    ['port out of range', { tcp: { begin: 70000 } }], ['reversed range', { tcp: { begin: 9, end: 1 } }], ['junk port', { udp: { begin: 'x' } }],
  ])('skips %s and deactivates its users', (_label, svc) => {
    const result = withService(svc);
    expect(result.intermediateConfig.service_objects).toEqual([]);
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
    expect(set(result)).not.toContain('destination-port any');
  });

  it.each([
    ['tcp.port', { tcp: { port: 443 } }, '443'], ['port_range string', { protocol: 'tcp', port_range: '8080-8090' }, '8080-8090'],
  ])('reads %s', (_label, svc, port) => {
    expect(withService(svc).intermediateConfig.service_objects[0].port_range).toBe(port);
  });
});

describe('subnet masks', () => {
  it.each(['255.255.0', 'a.b.c.d', '255.255.255.O', '255.0.255.0', '33', undefined])('rejects mask %s', mask => {
    const result = parse({
      address_objects: [{ name: 'n', network: { subnet: '192.0.2.0', mask } }],
      access_rules: [rule({ source: { address: { name: 'n' } } })],
    });
    expect(result.intermediateConfig.address_objects).toEqual([]);
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
    expect(messages(result)).toContain('"n"');
  });

  it('rejects a bad CLI mask', () => {
    const result = parseSonicWallConfig('address-object ipv4 n network 192.0.2.0 a.b.c.d zone LAN\n');
    expect(result.intermediateConfig.address_objects).toEqual([]);
    expect(messages(result)).toContain('"n"');
  });
});

describe('route policies', () => {
  const route = extra => ({ interface: 'X1', gateway: '192.0.2.1', ...extra });
  const routes = list => parse({ route_policies: list });

  it('treats a bare host as /32 or /128, never /0', () => {
    const result = routes({ ipv4: [route({ destination: '198.51.100.5' }), route({ destination: { host: '2001:db8::5' } })] });
    expect(result.intermediateConfig.static_routes.map(r => r.destination)).toEqual(['198.51.100.5/32', '2001:db8::5/128']);
    expect(set(result)).not.toContain('/0');
  });

  it.each([
    ['disabled', { enable: false, destination: { any: true } }], ['string-disabled', { enable: 'false', destination: { any: true } }],
    ['no destination', {}], ['bare 0.0.0.0', { destination: '0.0.0.0' }], ['bad mask', { destination: '198.51.100.0', mask: 'x' }],
  ])('skips a %s route with a warning', (_label, extra) => {
    const result = routes({ ipv4: [route(extra)] });
    expect(result.intermediateConfig.static_routes).toEqual([]);
    expect(messages(result)).toMatch(/Route policy .* skipped/);
  });

  it('resolves an address object that is given as plain text, and skips one that does not fit', () => {
    const address_objects = [
      { ipv4: { name: 'RemoteNet', network: { subnet: '198.51.100.0', mask: '255.255.255.0' } } },
      { ipv4: { name: 'NextHop', host: { ip: '192.0.2.7' } } },
    ];
    const pairs = [['RemoteNet', 'NextHop'], ['nope', 'NextHop'], ['RemoteNet', 'nope'], ['RemoteNet', 'RemoteNet']];
    const ipv4 = pairs.map(([destination, gateway]) => route({ destination, gateway }));
    const result = parse({ address_objects, route_policies: { ipv4 } });
    expect(result.intermediateConfig.static_routes.map(r => [r.destination, r.next_hop])).toEqual([['198.51.100.0/24', '192.0.2.7']]);
    expect(messages(result).match(/Route policy .* skipped/g)).toHaveLength(3);
  });

  it('keeps an explicit any destination as the default route', () => {
    expect(routes([{ ipv4: route({ destination: { any: true } }) }]).intermediateConfig.static_routes[0].destination).toBe('0.0.0.0/0');
  });

  it('warns about IPv6 route policies', () => {
    expect(messages(routes([{ ipv6: route({ name: 'v6r', destination: { any: true } }) }]))).toContain('"v6r"');
  });
});

describe('unreadable values', () => {
  it.each([
    ['zones object', { zones: { a: 1 } }], ['null zone', { zones: [null] }], ['null service', { service_objects: [null] }],
    ['null service group', { service_groups: [null] }], ['null rule', { access_rules: { ipv4: [null] } }],
    ['null nat', { nat_policies: { ipv4: [null] } }], ['null address', { address_objects: { ipv4: [null] } }],
    ['text rule', { access_rules: ['x'] }],
  ])('warns instead of throwing on a %s', (_label, config) => {
    expect(messages(parse(config))).toContain('not readable');
  });

  it.each([[{ action: 5 }], [{ unrecognisedSettings: 5 }], [{ action: 'bogus' }]])('never turns %j into an active rule', extra => {
    const result = parse({ access_rules: [rule({ action: 'deny', ...extra })] });
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
    expect(messages(result)).toContain('later allow');
  });

  it('survives numeric names and deeply nested settings', () => {
    expect(() => parse({ zones: [{ name: 5, security_type: 7 }], access_rules: [rule({ name: 5, from: 6 })] })).not.toThrow();
    const nested = `${'['.repeat(100000)}1${']'.repeat(100000)}`;
    expect(() => parseSonicWallConfig(`{"access_rules":[{"from":"a","to":"b","geo_ip_filter":${nested}}]}`)).not.toThrow();
  });

  it('treats enable:"false" as disabled and an empty reference list as unrecognised', () => {
    const result = parse({ access_rules: [rule({ enable: 'false' }), rule({ name: 'r2', source: { address: [] } }), rule({ name: 'r3', service: [] })] });
    expect(result.intermediateConfig.security_policies.map(p => p.disabled)).toEqual([true, true, true]);
    expect(buildSrxXml(result.intermediateConfig).xml).not.toMatch(/<policy>\s*<name>/);
  });
});
