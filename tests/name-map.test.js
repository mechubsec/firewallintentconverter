import { describe, it, expect } from 'vitest';
import { replaceNames } from '../public/utils/name-map.js';
import { restoreSanitized } from '../public/utils/address-map.js';
import { convertConfig, parseConfig, sanitizeConfig } from '../public/utils/engine.js';

const convert = async (text) => {
  const { output } = await convertConfig((await parseConfig(text)).intermediateConfig, 'set');
  return output.commands.filter(line => /^(set|deactivate) /.test(line)).join('\n');
};
/** Converts hidden text and restores the output, as the page does. */
const viaPage = async (text) => {
  const { sanitizedText, replacements } = sanitizeConfig(text);
  return { ...restoreSanitized(await convert(sanitizedText), replacements), hidden: sanitizedText };
};
const originals = ({ replacements }) => replacements.filter(entry => entry.restore).map(entry => entry.original).sort();

const fortigate = ({ zones, addresses, service }) => [
  'config system interface', ...zones.flatMap((zone, index) => [`edit "${zone}"`, `set ip 10.${index + 1}.0.1 255.255.255.0`, 'next']), 'end',
  'config firewall address', ...addresses.flatMap((name, index) => [`edit "${name}"`, `set subnet 10.9.${index}.0 255.255.255.0`, 'next']), 'end',
  'config firewall addrgrp', 'edit "every one"', `set member ${addresses.map(name => `"${name}"`).join(' ')}`, 'next', 'end',
  'config firewall service custom', `edit "${service}"`, 'set tcp-portrange 8443', 'next', 'end',
  'config firewall policy', 'edit 1', 'set name "p"', `set srcintf "${zones[0]}"`, `set dstintf "${zones[1]}"`,
  `set srcaddr ${addresses.map(name => `"${name}"`).join(' ')}`, 'set dstaddr "every one"', 'set action accept', 'set schedule "always"', `set service "${service}"`, 'set nat enable', 'next', 'end',
].join('\n');
const srx = ({ zones, addresses, service }) => [
  ...zones.map((zone, index) => `set security zones security-zone ${zone} interfaces ge-0/0/${index}.0`),
  ...addresses.map((name, index) => `set security address-book global address ${name} 10.9.${index}.0/24`),
  ...addresses.map(name => `set security address-book global address-set ${service} address ${name}`),
  ...addresses.map(name => `set security policies from-zone ${zones[0]} to-zone ${zones[1]} policy p match source-address ${name}`),
  `set security policies from-zone ${zones[0]} to-zone ${zones[1]} policy p match destination-address ${service}`,
  `set security policies from-zone ${zones[0]} to-zone ${zones[1]} policy p match application junos-https`,
  `set security policies from-zone ${zones[0]} to-zone ${zones[1]} policy p then permit`,
  `set security nat source rule-set rs from zone ${zones[0]}`, `set security nat source rule-set rs to zone ${zones[1]}`,
  'set security nat source rule-set rs rule r match source-address 10.9.0.0/24', 'set security nat source rule-set rs rule r then source-nat interface',
].join('\n');
const asa = ({ zones, addresses, service }) => [
  ...zones.flatMap((zone, index) => [`interface GigabitEthernet0/${index}`, ` nameif ${zone}`, ` ip address 10.${index + 1}.0.1 255.255.255.0`]),
  ...addresses.flatMap((name, index) => [`object network ${name}`, ` subnet 10.9.${index}.0 255.255.255.0`]),
  'object-group network everyone', ...addresses.map(name => ` network-object object ${name}`),
  `object service ${service}`, ' service tcp destination eq 8443',
  `access-list acl_in extended permit object ${service} object ${addresses[0]} object-group everyone`,
  `access-group acl_in in interface ${zones[0]}`,
  `nat (${zones[0]},${zones[1]}) source dynamic ${addresses[0]} interface`,
].join('\n');
const panos = ({ zones, addresses, service }) => {
  const members = names => names.map(name => `<member>${name}</member>`).join('');
  return `<?xml version="1.0"?>
<config version="10.1.0"><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<zone>${zones.map((zone, index) => `<entry name="${zone}"><network><layer3><member>ethernet1/${index + 1}</member></layer3></network></entry>`).join('\n')}</zone>
<address>${addresses.map((name, index) => `<entry name="${name}"><ip-netmask>10.9.${index}.0/24</ip-netmask></entry>`).join('\n')}</address>
<address-group><entry name="every one"><static>${members(addresses)}</static></entry></address-group>
<service><entry name="${service}"><protocol><tcp><port>8443</port></tcp></protocol></entry></service>
<rulebase><security><rules><entry name="p"><from>${members([zones[0]])}</from><to>${members([zones[1]])}</to>
<source>${members(addresses)}</source><destination><member>every one</member></destination><application><member>any</member></application>
<service><member>${service}</member></service><action>allow</action></entry></rules></security>
<nat><rules><entry name="n"><from>${members([zones[0]])}</from><to>${members([zones[1]])}</to><source>${members([addresses[0]])}</source><destination><member>any</member></destination>
<service>any</service><source-translation><dynamic-ip-and-port><translated-address>${members([addresses[1]])}</translated-address></dynamic-ip-and-port></source-translation></entry></rules></nat></rulebase>
</entry></vsys></entry></devices></config>`;
};
const VENDORS = [['FortiGate', fortigate], ['SRX', srx], ['ASA', asa], ['PAN-OS', panos]];

describe.each(VENDORS)('%s names', (vendor, config) => {
  it('are hidden at every place and restored', async () => {
    const text = config({ zones: ['branch_A', 'Core-B'], addresses: ['Payroll', 'hr_servers', 'Legal-3'], service: 'Erp_App' });
    const { hidden, text: restored, unresolved } = await viaPage(text);
    for (const name of ['branch_A', 'Core-B', 'Payroll', 'hr_servers', 'Legal-3', 'Erp_App']) expect(hidden).not.toContain(name);
    expect(unresolved).toEqual([]);
    expect(restored).toBe(await convert(text));
    expect(restored).not.toMatch(/^deactivate/m);
  });

  it('converts random configs with awkward names the same, hidden or not', async () => {
    // Keywords, placeholders of ours, spellings that differ in case, predefined services, numbers
    const awkward = ['web', 'Web', 'WEB', 'lan-net', 'LAN', 'zone-0', 'zone-1', 'obj-0', 'obj-7', 'intf-0', 'permit', 'policy', 'match', 'source', 'object',
      'network', 'service', 'member', 'entry', 'static', 'untrust', 'guest', 'port9', 'dns1', 'HTTP-8443', 'v1.2', 'x', 'global-1', 'tcp-8443', 'interface-a', 'everyone-1', 'Ünit', 'p', 'r'];
    let seed = 11;
    const random = limit => (seed = (seed * 48271) % 2147483647) % limit;
    let converted = 0;
    for (let round = 0; round < 150; round += 1) {
      const pool = [...awkward];
      const take = () => pool.splice(random(pool.length), 1)[0];
      const zones = [take(), take()];
      const addresses = [random(4) ? take() : zones[0], take(), take()];
      const text = config({ zones, addresses, service: take() });
      let expected;
      try { expected = await convert(text); } catch { continue; }
      const { text: restored, unresolved, hidden } = await viaPage(text);
      expect(unresolved).toEqual([]);
      const [got, wanted] = [restored, expected].map(output => output.split('\n'));
      const names = JSON.stringify({ zones, addresses, hidden: hidden.split('\n').slice(0, 9) });
      expect({ missing: wanted.filter(line => !got.includes(line)), extra: got.filter(line => !wanted.includes(line)) }, names).toEqual({ missing: [], extra: [] });
      converted += 1;
    }
    expect(converted).toBeGreaterThan(100);
  }, 60000);
});

describe('names that are not hidden', () => {
  it.each([
    ['a word the syntax also uses', 'object network permit\n host 10.1.1.1\naccess-list acl extended permit ip object permit any', 'permit'],
    ['a place the sanitizer does not know', 'set security address-book global address web 10.1.1.1/32\nset services future-thing web', 'web'],
    ['another spelling', 'object network Web\n host 10.1.1.1\nobject-group network g\n network-object object web', 'Web'],
  ])('stay readable everywhere: %s', (_, text, name) => {
    const result = replaceNames(text);
    expect(result.text).toContain(name);
    expect(originals(result)).not.toContain(name);
    expect(result.replacements).toContainEqual({ type: 'shown_name', placeholder: name, original: name });
  });

  it.each([
    ['numbered Huawei addresses', 'ip address-set servers type object\n address 0 10.1.1.0 mask 24\n address 1 range 10.2.0.1 10.2.0.9'],
    ['Junos and vendor services', 'set security policies global policy p match application junos-https\nset applications application-set s application junos-ssh'],
    ['usual zone names', 'nameif outside\nset security zones security-zone untrust interfaces ge-0/0/0.0'],
    ['JSON', '{"description": "address ranges for application servers", "name": "security-zone"}'],
  ])('leaves %s alone', (_, text) => {
    const { text: hidden, replacements } = replaceNames(text);
    expect(restoreSanitized(hidden, replacements).text).toBe(text);
    expect(replacements.map(entry => entry.original).filter(name => name !== 'servers' && name !== 's')).toEqual([]);
  });

  it('are usual zone and interface names, but not objects called the same', () => {
    const object = name => `set security address-book global address ${name} 10.1.1.1/32`;
    expect(originals(replaceNames([object('guest'), object('port9'), object('untrust')].join('\n')))).toEqual(['guest', 'port9', 'untrust']);
    const both = `set security zones security-zone guest interfaces ge-0/0/0.0\n${object('guest')}`;
    expect(replaceNames(both)).toMatchObject({ text: both, replacements: [{ type: 'shown_name', original: 'guest' }] });
    const reversed = both.split('\n').reverse().join('\n');
    expect(replaceNames(reversed)).toMatchObject({ text: reversed, replacements: [{ type: 'shown_name', original: 'guest' }] });
  });

  it('are listed, but not counted as hidden', () => {
    const { stats, replacements } = sanitizeConfig('object network permit\n host 10.1.1.1\nobject network Web_1\n fqdn x\naccess-list acl extended permit ip object permit any');
    expect(replacements.some(entry => entry.type === 'shown_name')).toBe(true);
    expect(stats.total).toBe(replacements.filter(entry => entry.type !== 'shown_name').length);
  });

  it('gives a zone and an object of the same name one placeholder', () => {
    const { text, replacements } = replaceNames('set security zones security-zone Shared_1 interfaces ge-0/0/0.0\nset security address-book global address Shared_1 10.1.1.1/32');
    expect(replacements).toHaveLength(1);
    expect(text.match(/zone-0/g)).toHaveLength(2);
  });

  it('never uses a placeholder that the config has as a name', () => {
    const { text, replacements } = replaceNames('nameif zone-3\nnameif Branch_1');
    expect(text).toBe('nameif zone-3\nnameif zone-4');
    expect(originals({ replacements })).toEqual(['Branch_1']);
  });
});

describe('merge slots', () => {
  const zone = name => `set security zones security-zone ${name} interfaces ge-0/0/0.0`;

  it('hides a name another slot hides, also where it would stay readable', () => {
    const first = replaceNames(zone('dmz-x'));
    const second = replaceNames(`${zone('dmz-x')}\nset services future-thing dmz-x`, [first.replacements]);
    expect(second.text).toBe(`${zone('zone-0')}\nset services future-thing zone-0`);
  });

  it('shows a name another slot shows', () => {
    const first = replaceNames(`${zone('dmz-x')}\nset services future-thing dmz-x`);
    expect(first.text).toContain('security-zone dmz-x');
    expect(replaceNames(zone('dmz-x'), [first.replacements]).text).toBe(zone('dmz-x'));
  });
});
