import { describe, it, expect } from 'vitest';
import { validateJunosInput } from '../src/security/junos-input-validation.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const config = (gateway, tunnel = {}) => ({
  metadata: {}, zones: [], security_policies: [],
  vpn_tunnels: [{ name: 'to-branch', ike_gateway: { address: '198.51.100.1', ...gateway }, ...tunnel }],
});

describe('VPN local_address', () => {
  it.each(['wan1', 'outside', 'ethernet1/2', '192.0.2.1', '2001:db8::1'])('accepts %s', (localAddress) => {
    expect(() => validateJunosInput(config({ local_address: localAddress }))).not.toThrow();
  });

  it.each(['wan1 extra', 'wan1\nset system', 'wan1"', "wan1'", 'wan1;reboot'])('refuses %j', (localAddress) => {
    expect(() => validateJunosInput(config({ local_address: localAddress }))).toThrow(/local_address/);
  });

  it('skips the VPN in both outputs when no SRX interface can be found', () => {
    const source = config({ local_address: 'mystery-port' }, { tunnel_interface: 'st0.0' });
    const set = convertToSrxSetCommands(structuredClone(source));
    const xml = buildSrxXml(structuredClone(source));
    expect(set.commands.join('\n')).not.toContain('security ike gateway');
    expect(xml.xml).not.toContain('<gateway>');
    expect(xml.xml).not.toContain('mystery-port');
    for (const output of [set, xml]) {
      expect(output.warnings.map(warning => warning.message).join('\n')).toContain('VPN "to-branch" skipped');
    }
  });

  it('emits the XML settings the set output has', () => {
    const source = config({ local_address: '192.0.2.1' }, {
      tunnel_interface: 'st0.2',
      ike_proposal: { authentication: 'sha256' },
      ipsec_proposal: { authentication: 'sha256', pfs_group: 'group14' },
    });
    const { xml } = buildSrxXml(source);
    expect(xml).toContain('<authentication-algorithm>sha-256</authentication-algorithm>');
    expect(xml).toContain('<authentication-algorithm>hmac-sha-256-128</authentication-algorithm>');
    expect(xml).toContain('<perfect-forward-secrecy><keys>group14</keys></perfect-forward-secrecy>');
    expect(xml).toContain('<ascii-text>CHANGE-ME</ascii-text>');
    expect(xml).toContain('<name>st0</name><unit><name>2</name>');
  });

  it('binds the same mapped tunnel interface in both outputs', () => {
    const source = config({ local_address: '192.0.2.1' }, { tunnel_interface: 'tunnel.3' });
    const mappings = { 'tunnel.3': 'st0.3' };
    const set = convertToSrxSetCommands(structuredClone(source), mappings).commands.join('\n');
    const bound = set.match(/bind-interface (\S+)/)[1];
    expect(bound).toBe('st0.3');
    expect(buildSrxXml(structuredClone(source), mappings).xml).toContain(`<bind-interface>${bound}</bind-interface>`);
  });
});
