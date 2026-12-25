import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const messages = result => result.warnings.map(item => item.message).join('\n');

describe('unindented CLI sub-commands', () => {
  it('deactivates a rule instead of dropping what follows an unknown line', () => {
    const result = parseSonicWallConfig('access-rule ipv4 from LAN to WAN action allow\nflow-reporting\nusers included group Admins\nschedule "Work Hours"\nexit\n');
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(true);
    expect(messages(result)).toMatch(/flow-reporting.*|included users/);
    expect(messages(result)).toContain('included users');
    expect(convertToSrxSetCommands(result.intermediateConfig).commands.join('\n')).toMatch(/^deactivate security policies/m);
    expect(buildSrxXml(result.intermediateConfig).xml).toContain('<policy inactive="inactive">');
  });

  it('omits a NAT policy with an unknown line', () => {
    const result = parseSonicWallConfig('nat-policy ipv4\ndestination name p\ntranslated-destination name w\nflow-reporting\nservice name HTTPS\nexit\n');
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(messages(result)).toContain('flow-reporting');
  });

  it('still ends a block at the next top-level command', () => {
    const result = parseSonicWallConfig('access-rule ipv4 from LAN to WAN action allow\nzone DMZ\nhostname fw\n');
    expect(result.intermediateConfig.security_policies[0].disabled).toBe(false);
  });
});

describe('block-form CLI objects', () => {
  it('reads address and service definitions given as sub-commands', () => {
    const { intermediateConfig } = parseSonicWallConfig('address-object ipv4 web\n    uuid 1\n    host 192.0.2.10\n    zone LAN\n    exit\nservice-object HTTPS\n  tcp 8443 8443\n  exit\n');
    expect(intermediateConfig.address_objects).toEqual([expect.objectContaining({ name: 'web', value: '192.0.2.10/32' })]);
    expect(intermediateConfig.service_objects[0]).toMatchObject({ protocol: 'tcp', port_range: '8443' });
  });

  it('warns by name about a definition it cannot read', () => {
    const result = parseSonicWallConfig('address-object ipv4 odd\n  zone LAN\n  exit\nservice-object weird\n  exit\n');
    expect(messages(result)).toContain('"odd"');
    expect(messages(result)).toContain('"weird"');
  });
});

describe('skipped CLI lines', () => {
  it.each(['access-rule from LAN to WAN action deny', 'access-rule ipv4 from LAN action discard'])(
    'flags the later-allow risk for: %s', line => {
      expect(messages(parseSonicWallConfig(`${line}\n`))).toContain('later allow');
    });

  it('warns about route-policy lines', () => {
    expect(messages(parseSonicWallConfig('route-policy ipv4 interface X1 destination name "Remote" gateway host 203.0.113.1\n')))
      .toContain('route-policy');
  });

  it('parses a very long line quickly', () => {
    const started = Date.now();
    parseSonicWallConfig(`access-rule ipv4 ${'dpi '.repeat(200000)}`);
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
