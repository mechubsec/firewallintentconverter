/** Two source interfaces must never end up on one SRX port. */
import { describe, it, expect } from 'vitest';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';
import { parseConfig, convertConfig } from '../public/utils/engine.js';
import { separateInterfacePorts } from '../src/converters/srx-interface-names.js';

const configOf = (...names) => ({ interfaces: names.map(name => ({ name })), zones: [] });

describe('interfaces whose guessed SRX port is the same', () => {
  it.each([
    [['wan1', 'lan'], { lan: 'ge-0/0/0' }],
    [['dmz', 'internal1', 'port1'], { internal1: 'ge-0/0/1' }],
    [['wan1', 'wan1.100', 'lan.200'], { lan: 'ge-0/0/0' }],
    [['port1', 'port2'], {}],
    [['ethernet1/1', 'Ethernet1/1'], {}],
  ])('%j move to a free port: %j', (names, moved) => {
    const { interfaceMappings, warnings } = separateInterfacePorts(configOf(...names), {});
    expect(interfaceMappings).toEqual(moved);
    expect(warnings).toHaveLength(Object.keys(moved).length);
  });

  it('keeps what the user mapped, also two interfaces on one port', () => {
    const user = { lan: 'ge-0/0/4', dmz: 'ge-0/0/4' };
    expect(separateInterfacePorts(configOf('wan1', 'lan', 'dmz'), user).interfaceMappings)
      .toEqual({ ...user, wan1: 'ge-0/0/0' });
  });

  it('leaves XML interfaces without a mapping on their source names', async () => {
    const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS.fortigate_basic.xml);
    const { output } = await convertConfig(intermediateConfig, 'xml');
    expect(output.xml.match(/<zones>[\s\S]*?<\/zones>/)[0]).toContain('<name>internal1</name>');
    expect(output.xml).not.toContain('<name>ge-0/0/0</name>');
    expect(output.warnings.filter(warning => /maps to/.test(warning.message))).toEqual([]);
  });

  it('gives a VPN on a moved interface the same port in set and XML', async () => {
    const config = {
      ...configOf('wan1', 'lan'),
      metadata: {}, security_policies: [],
      vpn_tunnels: [{ name: 'v', ike_gateway: { address: '192.0.2.1', external_interface: 'lan' } }],
    };
    expect((await convertConfig(config, 'set')).output.commands.join('\n')).toContain('external-interface ge-0/0/0.0');
    expect((await convertConfig(config, 'xml')).output.xml).toContain('<external-interface>ge-0/0/0.0</external-interface>');
  });

  it('gives each zone of the FortiGate sample its own interface and address', async () => {
    const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS.fortigate_basic.xml);
    const { output } = await convertConfig(intermediateConfig, 'set');
    const text = output.commands.join('\n');
    const addressOf = Object.fromEntries([...text.matchAll(/^set interfaces (\S+) unit (\d+) family inet address (\S+)/gm)].map(match => [`${match[1]}.${match[2]}`, match[3]]));
    const zoneOf = Object.fromEntries([...text.matchAll(/^set security zones security-zone (\S+) interfaces (\S+)$/gm)].map(match => [match[2], match[1]]));
    for (const zone of intermediateConfig.zones) {
      const source = zone.interfaces.map(name => intermediateConfig.interfaces.find(item => item.name === name)?.ip).filter(Boolean);
      const converted = Object.keys(addressOf).filter(name => zoneOf[name] === zone.name).map(name => addressOf[name]);
      expect(converted.sort(), zone.name).toEqual(source.sort());
    }
  });
});
