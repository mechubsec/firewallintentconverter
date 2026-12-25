import { describe, it, expect } from 'vitest';
import { parseConfig, convertConfig } from '../public/utils/engine.js';
import { applyGreenfieldAction } from '../public/utils/greenfield-actions.js';
import { JUNOS_PREDEFINED_APPS, isPredefEquivalent } from '../src/parsers/parser-utils.js';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';

/** Converts a config and lists the applications each output defines and the ones its rules use. */
async function convert(source) {
  const { intermediateConfig } = typeof source === 'string' ? await parseConfig(source) : { intermediateConfig: source };
  const { commands } = (await convertConfig(structuredClone(intermediateConfig), 'set')).output;
  const { xml } = (await convertConfig(structuredClone(intermediateConfig), 'xml')).output;
  const applicationsXml = xml.match(/<applications>[\s\S]*?<\/applications>/)?.[0] || '';
  const names = (text, pattern) => new Set([...text.matchAll(pattern)].map(match => match[1]));
  return {
    config: intermediateConfig,
    set: commands.join('\n'),
    xml,
    outputs: {
      set: {
        defined: names(commands.join('\n'), /^set applications application(?:-set)? (\S+)/gm),
        used: names(commands.join('\n'), /^set security policies .* match application (\S+)/gm),
      },
      xml: {
        defined: names(applicationsXml, /<application(?:-set)?>\s*<name>([^<]+)/g),
        used: names(xml, /<application>([^<\s]+)<\/application>/g),
      },
    },
  };
}

const panos = (serviceName, port, { sourcePort = '', application = 'any' } = {}) => `<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<zone><entry name="a"/><entry name="b"/></zone>
<service><entry name="${serviceName}"><protocol><tcp><port>${port}</port>${sourcePort && `<source-port>${sourcePort}</source-port>`}</tcp></protocol></entry></service>
<rulebase><security><rules><entry name="p"><from><member>a</member></from><to><member>b</member></to><source><member>any</member></source><destination><member>any</member></destination>
<application><member>${application}</member></application><service><member>${serviceName}</member></service><action>allow</action></entry></rules></security></rulebase>
</entry></vsys></entry></devices></config>`;

const fortigate = `config firewall service custom
    edit "SRC-HTTPS"
        set tcp-portrange 443:5000
    next
end
config firewall policy
    edit 1
        set name "p"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "SRC-HTTPS"
    next
end`;

const asa = `object service SRC-HTTPS
 service tcp source eq 5000 destination eq 443
access-list out extended permit object SRC-HTTPS any any
access-group out in interface outside
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 192.0.2.1 255.255.255.0`;

const huawei = `#
sysname FW
#
ip service-set SRC-HTTPS type object 1
 service 0 protocol tcp source-port 5000 destination-port 443
#
firewall zone trust
 set priority 85
#
firewall zone untrust
 set priority 5
#
security-policy
 rule name p
  source-zone trust
  destination-zone untrust
  service SRC-HTTPS
  action permit
#
return`;

const srx = (name, port, sourcePort) => `${sourcePort ? `set applications application ${name} source-port ${sourcePort}\n` : ''}set applications application ${name} protocol tcp
set applications application ${name} destination-port ${port}
set security policies from-zone a to-zone b policy p match source-address any
set security policies from-zone a to-zone b policy p match destination-address any
set security policies from-zone a to-zone b policy p match application ${name}
set security policies from-zone a to-zone b policy p then permit
set security zones security-zone a
set security zones security-zone b`;

const azure = (sourcePortRange, destinationPortRange) => JSON.stringify({
  name: 'n', type: 'Microsoft.Network/networkSecurityGroups',
  properties: { securityRules: [{ name: 'p', properties: {
    protocol: 'Tcp', sourcePortRange, destinationPortRange, sourceAddressPrefix: '198.51.100.0/24',
    destinationAddressPrefix: '203.0.113.0/24', access: 'Allow', priority: 100, direction: 'Inbound',
  } }] },
});

describe('a service that limits the source port', () => {
  it.each([
    ['PAN-OS', panos('SRC-HTTPS', '443', { sourcePort: '5000' }), 'SRC-HTTPS'],
    ['FortiGate', fortigate, 'SRC-HTTPS'],
    ['ASA', asa, 'SRC-HTTPS'],
    ['Huawei', huawei, 'SRC-HTTPS'],
    ['SRX', srx('SRC-HTTPS', '443', '5000'), 'SRC-HTTPS'],
    ['Azure', azure('5000', '443'), 'tcp-5000-443'],
  ])('keeps it on a standard port (%s)', async (vendor, source, name) => {
    const { set, xml, outputs } = await convert(source);
    expect(set).toContain(`set applications application ${name} source-port 5000`);
    expect(set).toContain(`set applications application ${name} destination-port 443`);
    expect(xml).toMatch(new RegExp(`<name>${name}</name>\\s*<protocol>tcp</protocol>\\s*<source-port>5000</source-port>\\s*<destination-port>443</destination-port>`));
    for (const { used } of Object.values(outputs)) {
      expect(used).toContain(name);
      expect(used).not.toContain('junos-https');
    }
  });

  it('does not mix it into the destination ports of an Azure rule', async () => {
    const { set } = await convert(azure('5000', '8080'));
    expect(set.match(/destination-port \S+/g)).toEqual(['destination-port 8080']);
    expect(set).toContain('source-port 5000');
  });

  it.each(['', '5000'])('converts an SRX application on a non-standard port (source port "%s")', async (sourcePort) => {
    const { set, xml } = await convert(srx('APP', '8443', sourcePort));
    expect(set.match(/^set applications .*/gm)).toEqual([
      'set applications application APP protocol tcp',
      'set applications application APP destination-port 8443',
      ...(sourcePort ? [`set applications application APP source-port ${sourcePort}`] : []),
    ]);
    expect(xml.match(/<name>APP<\/name>/g)).toHaveLength(1);
    expect(xml.includes('<source-port>5000</source-port>')).toBe(Boolean(sourcePort));
  });
});

describe('a service named like a standard one', () => {
  it('keeps its own port', async () => {
    const { set, outputs } = await convert(panos('ssh', '2222'));
    expect(set).toContain('set applications application ssh destination-port 2222');
    for (const { used, defined } of Object.values(outputs)) {
      expect(used).toContain('ssh');
      expect(used).not.toContain('junos-ssh');
      expect(defined).toContain('ssh');
    }
  });

  it('keeps all its ports, so a deny rule still blocks them', async () => {
    const { set, xml } = await convert(panos('http', '80,8080').replace('allow', 'deny'));
    for (const port of ['80', '8080']) {
      expect(set).toMatch(new RegExp(`set applications application \\S+ destination-port ${port}$`, 'm'));
      expect(xml).toContain(`<destination-port>${port}</destination-port>`);
    }
  });

  it('is not used for the App-ID of the same name', async () => {
    const { outputs } = await convert(panos('ssh', '2222', { application: 'ssh' }));
    for (const { used } of Object.values(outputs)) expect(used).toContain('junos-ssh');
  });

  it.each([
    ['ssh', 'tcp', '22', '', 'junos-ssh'],
    ['web', 'tcp', '443', '', 'junos-https'],
    ['http', 'tcp', '80,8080', '', null],
    ['ping', 'icmp', '', '', 'junos-ping'],
    ['ssh', 'tcp', '2222', '', null],
    ['ssh', 'udp', '22', '', null],
    ['ssh', 'tcp', '22', '5000', null],
    ['ssh', 'tcp', '2000-2200', '', null],
  ])('%s %s/%s from source port "%s" is %s', (name, protocol, port, sourcePort, expected) => {
    expect(isPredefEquivalent(name, protocol, port, sourcePort)).toBe(expected);
  });
});

describe('applications used by the rules', () => {
  const cloudSamples = Object.entries(SAMPLE_CONFIGS).filter(([key]) => /^(aws|azure|gcp)_/.test(key));

  it.each([
    ...cloudSamples.map(([key, sample]) => [key, sample.xml || sample.config || sample.text || sample.content]),
    ['an SRX application on a standard port', srx('WEB', '443')],
    ['an Azure rule for every port', azure('*', '*')],
  ])('are all defined: %s', async (label, source) => {
    const { outputs } = await convert(source);
    for (const [format, { used, defined }] of Object.entries(outputs)) {
      const missing = [...used].filter(name => name !== 'any' && !defined.has(name) && !JUNOS_PREDEFINED_APPS.has(name));
      expect(missing, format).toEqual([]);
    }
  });

  it('cover a service added in the greenfield interview', async () => {
    const base = (await parseConfig(srx('WEB', '443'))).intermediateConfig;
    const updated = applyGreenfieldAction(base, 'add_service', { name: 'APP', protocol: 'tcp', port: '8443' });
    const { set } = await convert(updated);
    expect(set).toContain('set applications application APP destination-port 8443');
  });

  it('cover a cloud project saved by an earlier version', async () => {
    const config = (await parseConfig(azure('5000', '8080'))).intermediateConfig;
    for (const service of config.service_objects) {
      service.port = service.port_range || service.port;
      delete service.port_range;
    }
    const { set } = await convert(config);
    expect(set.match(/destination-port \S+/g)).toEqual(['destination-port 8080']);
  });
});
