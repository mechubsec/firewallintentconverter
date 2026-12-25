/** XML must name each interface like the set commands do, in every section. */
import { describe, it, expect } from 'vitest';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';
import { parseConfig, convertConfig } from '../public/utils/engine.js';

const outputs = async (config, mappings) => ({
  set: (await convertConfig(config, 'set', mappings)).output,
  xml: (await convertConfig(config, 'xml', mappings)).output,
});
const all = (text, pattern) => [...new Set([...text.matchAll(pattern)].map(match => match[1]))].sort();

const zoneInterfaces = ({ set, xml }) => [
  all(set.commands.join('\n'), /^set security zones security-zone \S+ interfaces ([^\s.]+\.\d+)/gm),
  all(xml.xml.match(/<zones>[\s\S]*?<\/zones>/)[0], /<interfaces>\s*<name>([^<]+)<\/name>/g),
];
const addressedInterfaces = ({ set, xml }) => [
  all(set.commands.join('\n'), /^set interfaces (\S+) unit \d+ family inet address/gm),
  all(xml.xml.match(/<!-- Interface Addresses -->[\s\S]*?<\/interfaces>/)[0], /<interface>\s*<name>([^<]+)<\/name>(?:(?!<\/interface>)[\s\S])*<address>/g),
];

describe('interface names in XML and set output', () => {
  const samples = ['basic', 'fortigate_basic', 'huawei_basic'];
  const mapping = { 'ethernet1/1': 'ge-0/0/20', wan1: 'ge-0/0/21', dmz: 'ge-0/0/22', 'GigabitEthernet0/0/1': 'ge-0/0/23' };

  it.each(samples.flatMap(sample => [[sample, 'no mapping', {}], [sample, 'a user mapping', mapping]]))('%s with %s', async (sample, _label, mappings) => {
    const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS[sample].xml);
    const result = await outputs(intermediateConfig, mappings);
    const [setZones, xmlZones] = zoneInterfaces(result);
    const unit = name => (name.includes('.') ? name : `${name}.0`);
    expect(setZones.length).toBeGreaterThan(0);
    expect(xmlZones.map(unit).sort()).toEqual(setZones);
    if (!/family inet address/.test(result.set.commands.join('\n'))) return;
    const [setAddresses, xmlAddresses] = addressedInterfaces(result);
    expect(xmlAddresses).toEqual(setAddresses);
  });

  it.each([['no mapping', {}, 'ge-0/0/4'], ['a user mapping', { wan1: 'ge-0/0/21' }, 'ge-0/0/21']])(
    'the VPN gateway uses an interface that has its address and zone (%s)',
    async (_label, mappings, port) => {
      const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS.fortigate_basic.xml);
      const { xml } = (await convertConfig(intermediateConfig, 'xml', mappings)).output;
      expect(all(xml, /<external-interface>([^<]+)</g)).toEqual([`${port}.0`]);
      expect(xml.match(/<zones>[\s\S]*?<\/zones>/)[0]).toContain(`<name>${port}.0</name>`);
      expect(xml.match(/<!-- Interface Addresses -->[\s\S]*?<\/interfaces>/)[0]).toContain(`<name>${port}</name>`);
      expect(xml).not.toMatch(/<interfaces?>\s*<name>wan1</);
    },
  );

  it.each([['no mapping', {}, 'ge-0/0/5'], ['a user mapping', { port6: 'ge-0/0/30' }, 'ge-0/0/30']])(
    'every section that names an interface (%s)',
    async (_label, mappings, port) => {
      const config = {
        metadata: {}, security_policies: [], zones: [{ name: 'lan', interfaces: ['port6'] }],
        interfaces: [{ name: 'port6', ip: '192.0.2.1/24' }],
        ospf_config: [{ areas: [{ area_id: '0.0.0.0', interfaces: [{ name: 'port6' }] }] }],
        dhcp_config: [{ type: 'relay', interface: 'port6', servers: ['192.0.2.9'] }],
        qos_config: [{ type: 'interface-cos', name: 'q', interface: 'port6', shaping_rate: '10m' }],
        bridge_domains: [{ name: 'bd', vlan_id: 10, irb_interface: 'irb.10' }],
        l2_interfaces: [{ name: 'port6.10', bridge_domain: 'bd' }],
      };
      const { xml } = (await convertConfig(config, 'xml', mappings)).output;
      expect(xml).not.toContain('port6');
      expect(xml.match(/<ospf>[\s\S]*?<\/ospf>/)[0]).toContain(`<name>${port}.0</name>`);
      expect(xml.match(/<bootp>[\s\S]*?<\/bootp>/)[0]).toContain(`<name>${port}.0</name>`);
      expect(xml).toContain('<routing-interface>irb.10</routing-interface>');
    },
  );

  it.each(['set', 'xml'])('%s warns for every VPN that has the placeholder key', async (format) => {
    const vpn = (name, address) => ({ name, ike_gateway: { name: `${name}-gw`, address, external_interface: 'port6' } });
    const config = {
      metadata: {}, security_policies: [], zones: [], interfaces: [{ name: 'port6', ip: '192.0.2.1/24' }],
      vpn_tunnels: [vpn('one', '198.51.100.1'), vpn('two', '198.51.100.2')],
    };
    const { output } = await convertConfig(config, format);
    const warned = output.warnings.filter(warning => warning.message.includes('CHANGE-ME'));
    expect(warned.map(warning => warning.element ?? warning.path ?? warning.message).join(' ')).toMatch(/one[\s\S]*two/);
    expect(warned).toHaveLength(2);
  });
});
