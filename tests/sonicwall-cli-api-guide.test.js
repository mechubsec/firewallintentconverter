import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const CONFIG = `address-object ipv4 "HR Net" network 198.51.100.0 /24 zone LAN
address-object ipv4 Server host 192.0.2.10 zone WAN
address-object ipv4 "Public" host 203.0.113.10 zone WAN
address-object ipv6 "v6host" host 2001:db8::1 zone LAN
address-object mac "AP" address 00:00:5E:00:53:01
address-group ipv4 "Mixed"
    address-object ipv4 Server
    address-object mac "AP"
    exit
service-object "App" TCP 8443 8443
service-group "Apps"
    service-object "App"
    exit
access-rule ipv4 from LAN to WAN action allow source address name "HR Net" port any service name "App" destination address name Server
    exit
access-rule ipv4 from LAN to WAN action deny source address group "Mixed" port any service any destination address any
    name "Deny Mixed"
access-rule ipv4 from LAN to WAN action allow
    name "Off Rule"
    source address any
    service group Apps
    destination address name Server
    no enable
    exit
access-rule ipv4 from LAN to WAN action allow source address any port any service any destination address any
    name Users
    users included group "Admins"
    exit
access-rule ipv4 from LAN to WAN action allow source address any port any service any destination address any schedule "Work" geo-ip-filter
    name Sched
    exit
access-rule ipv4 from LAN to WAN action allow source address any port name HTTPS service any destination address any
    name SrcPort
    exit
access-rule ipv4 from LAN to WAN action allow source address any port any service any destination address any
    name Odd
    frobnicate on
    exit
access-rule ipv4 from LAN to WAN action allow source address host 192.0.2.5 port any service protocol TCP 1 2 destination address any
    name Inline
    exit
access-rule ipv6 from LAN to WAN action allow source address name v6host port any service any destination address any
    name V6
    uuid 00000000-0000-0000-0000-000000000000
    priority manual 1
    logging
    no botnet-filter
    users included all
    connection-limit source threshold 128
    exit
interface X1
    ip-assignment WAN static
        ip 203.0.113.1
        exit
    exit
nat-policy ipv4 inbound X1 outbound any source any translated-source original destination name "Public" translated-destination name Server service name "App" translated-service original
`;

describe('SonicWall CLI in the CLI guide grammar', () => {
  const { intermediateConfig, warnings } = parseSonicWallConfig(CONFIG);
  const policies = Object.fromEntries(intermediateConfig.security_policies.map(p => [p.name, p]));
  const set = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
  const { xml } = buildSrxXml(intermediateConfig);

  it('reads documented rules, names, objects and service groups', () => {
    expect(intermediateConfig.security_policies).toHaveLength(9);
    expect(policies.V6).toMatchObject({ src_addresses: ['v6host'], disabled: false, log_end: true });
    expect(intermediateConfig.security_policies[0].name).toBe('V6');
    expect(set).toContain('address HR-Net 198.51.100.0/24');
    const first = intermediateConfig.security_policies.find(p => p.src_addresses[0] === 'HR Net');
    expect(first).toMatchObject({ dst_addresses: ['Server'], services: ['App'], disabled: false });
    expect(intermediateConfig.service_groups).toEqual([expect.objectContaining({ name: 'Apps', members: ['App'] })]);
  });

  it.each(['Off Rule', 'Users', 'Sched', 'SrcPort', 'Odd', 'Inline', 'Deny Mixed'])('deactivates %s in set and XML', name => {
    expect(policies[name].disabled).toBe(true);
    const output = name.replace(' ', '-');
    expect(set).toMatch(new RegExp(`^deactivate .* policy ${output}$`, 'm'));
    expect(xml).toMatch(new RegExp(`<policy inactive="inactive">\\s*<name>${output}<`));
  });

  it('names the conditions in warnings and flags the deny risk', () => {
    const messages = warnings.map(item => item.message).join('\n');
    expect(messages).toMatch(/"Deny Mixed" deactivated.*"Mixed".*later allow/);
    expect(messages).toMatch(/"Sched" deactivated.*Geo-IP filter.*schedule "Work"/);
    expect(messages).toMatch(/"Odd" deactivated.*frobnicate/);
  });

  it('keeps the NAT destination and service', () => {
    expect(intermediateConfig.nat_rules[0]).toMatchObject({
      dst_addresses: ['Public'], translated_dst: 'Server', match_port: '8443', src_addresses: ['any'],
    });
  });
});
