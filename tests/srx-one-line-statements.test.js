/** SRX parser: several statements on one `set` line mean the same as one per line. */
import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';

const POLICY = 'set security policies from-zone untrust to-zone trust policy web-in';
const SNAT = 'set security nat source rule-set rs1 rule r1';
const DNAT = 'set security nat destination rule-set rs2 rule r2';
const SETUP = [
  'set security nat source rule-set rs1 from zone trust',
  'set security nat source rule-set rs1 to zone untrust',
  `${SNAT} then source-nat interface`,
  'set security nat destination pool web address 10.0.0.10/32',
  'set security nat destination rule-set rs2 from zone untrust',
  `${DNAT} then destination-nat pool web`,
  `${POLICY} then permit`,
];

/** Parses the lines and drops the timestamps, which differ per run. */
function parse(lines) {
  const { intermediateConfig, warnings } = parseSrxConfig([...lines, ...SETUP].join('\n'));
  delete intermediateConfig.metadata.export_date;
  return { intermediateConfig, warnings: warnings.map(({ timestamp, ...warning }) => warning) };
}

const cases = {
  'policy match': [
    [`${POLICY} match source-address any destination-address web application junos-https`],
    [`${POLICY} match source-address any`, `${POLICY} match destination-address web`, `${POLICY} match application junos-https`],
  ],
  'policy match with lists in the middle': [
    [`${POLICY} match source-address [ a b ] destination-address [c d] application [ junos-http junos-https ]`],
    ['source-address a', 'source-address b', 'destination-address c', 'destination-address d',
      'application junos-http', 'application junos-https'].map(rest => `${POLICY} match ${rest}`),
  ],
  'excluded flags': [
    [`${POLICY} match source-address bad source-address-excluded destination-address web destination-address-excluded application any`],
    ['source-address bad', 'source-address-excluded', 'destination-address web', 'destination-address-excluded', 'application any']
      .map(rest => `${POLICY} match ${rest}`),
  ],
  'an address named like a statement': [
    [`${POLICY} match source-address application destination-address protocol application any`],
    ['source-address application', 'destination-address protocol', 'application any'].map(rest => `${POLICY} match ${rest}`),
  ],
  'policy log': [
    [`${POLICY} then log session-init session-close`],
    [`${POLICY} then log session-init`, `${POLICY} then log session-close`],
  ],
  'source NAT match': [
    [`${SNAT} match source-address 10.0.0.0/24 destination-address 192.0.2.0/24`],
    [`${SNAT} match source-address 10.0.0.0/24`, `${SNAT} match destination-address 192.0.2.0/24`],
  ],
  'destination NAT match': [
    [`${DNAT} match source-address 198.51.100.0/24 destination-address 192.0.2.10/32 destination-port 443`],
    [`${DNAT} match source-address 198.51.100.0/24`, `${DNAT} match destination-address 192.0.2.10/32`, `${DNAT} match destination-port 443`],
  ],
  application: [
    ['set applications application app1 description "my app" protocol tcp source-port 1024-65535 destination-port 8443'],
    ['description "my app"', 'protocol tcp', 'source-port 1024-65535', 'destination-port 8443'].map(rest => `set applications application app1 ${rest}`),
  ],
  'application set': [
    ['set applications application-set s1 application junos-http application junos-https'],
    ['set applications application-set s1 application junos-http', 'set applications application-set s1 application junos-https'],
  ],
  'address set': [
    ['set security address-book global address-set s1 address a address b address-set s2'],
    ['address a', 'address b', 'address-set s2'].map(rest => `set security address-book global address-set s1 ${rest}`),
  ],
};

describe('SRX parser: several statements on one set line', () => {
  for (const [name, [oneLine, split]] of Object.entries(cases)) {
    it(name, () => {
      expect(parse(oneLine)).toEqual(parse(split));
    });
  }

  it('reads the destination and application instead of any', () => {
    const [policy] = parse(cases['policy match'][0]).intermediateConfig.security_policies;
    expect(policy).toMatchObject({ src_addresses: ['any'], dst_addresses: ['web'], applications: ['junos-https'] });
  });

  it('does not mix the ports of an application with several terms', () => {
    const { service_objects: services } = parse([
      'set applications application multi term web protocol tcp destination-port 80',
      'set applications application multi term dns protocol udp destination-port 53',
    ]).intermediateConfig;
    // Terms are not read at all yet; a made-up tcp/53 would be worse than nothing
    expect(services).toEqual([]);
  });

  it('is not confused by a logical system named like a keyword', () => {
    const { address_objects: addresses } = parse([
      'set logical-systems address-set security address-book global address web 192.0.2.10/32',
    ]).intermediateConfig;
    expect(addresses.map(address => address.name)).toContain('web');
  });

  it('works inside a logical system', () => {
    const inside = line => line.replace('set security policies', 'set logical-systems ls1 security policies');
    const [oneLine, split] = cases['policy match'];
    expect(parse(oneLine.map(inside))).toEqual(parse(split.map(inside)));
  });
});
