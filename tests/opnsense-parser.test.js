import { describe, it, expect } from 'vitest';
import { XMLValidator } from 'fast-xml-parser';
import { parseOpnsenseConfig } from '../src/parsers/opnsense-parser.js';
import { detectVendor } from '../src/parsers/parser-utils.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';
import { mapInterfaceName, withDefaultInterfaceMappings } from '../src/converters/srx-interface-names.js';
import { redactConfigSecrets } from '../public/utils/secret-detection.js';
import { sanitizeConfig, parseConfig } from '../public/utils/engine.js';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';

const INTERFACES = `<interfaces>
  <wan><enable>1</enable><if>vtnet0</if><descr>WAN</descr><ipaddr>203.0.113.2</ipaddr><subnet>24</subnet><gateway>WAN_GW</gateway></wan>
  <lan><enable>1</enable><if>vtnet1</if><ipaddr>192.168.10.1</ipaddr><subnet>24</subnet></lan>
  <opt1><enable>1</enable><if>vtnet2</if><ipaddr>192.168.20.1</ipaddr><subnet>24</subnet></opt1>
  <opt2><if>vtnet3</if><ipaddr>192.168.30.1</ipaddr><subnet>24</subnet></opt2>
</interfaces>`;

const xml = ({ aliases = '', mvc = '', legacy = '', nat = '', mvcNat = '', extra = '', interfaces = INTERFACES } = {}) => `<?xml version="1.0"?>
<opnsense>${interfaces}<filter>${legacy}</filter><nat>${nat}</nat>
<OPNsense><Firewall><Alias><aliases>${aliases}</aliases></Alias>
<Filter><rules>${mvc}</rules>${mvcNat}</Filter></Firewall></OPNsense>${extra}</opnsense>`;

const rule = (description, fields = {}) => `<rule>${Object.entries({
  enabled: 1, sequence: 1, action: 'pass', quick: 1, interface: 'lan', direction: 'in', ipprotocol: 'inet',
  protocol: 'any', source_net: 'any', destination_net: 'any', description, ...fields,
}).map(([key, value]) => `<${key}>${value}</${key}>`).join('')}</rule>`;

const alias = (name, type, content, enabled = 1) => `<alias><enabled>${enabled}</enabled><name>${name}</name><type>${type}</type><content>${content}</content></alias>`;

const parse = (parts) => parseOpnsenseConfig(xml(parts));
const policies = (result) => result.intermediateConfig.security_policies;
const policy = (result, name) => policies(result).find((item) => item.name === name);
const messages = (result) => result.warnings.map((warning) => warning.message).join('\n');
const setOutput = (result) => convertToSrxSetCommands(structuredClone(result.intermediateConfig), {}, null, {}).commands;
const xmlOutput = (result) => buildSrxXml(structuredClone(result.intermediateConfig), {}).xml;

describe('detection', () => {
  it('detects an OPNsense backup and refuses pfSense', () => {
    expect(detectVendor(xml()).vendor).toBe('opnsense');
    const pfsense = '<?xml version="1.0"?>\n<pfsense><filter/></pfsense>';
    expect(detectVendor(pfsense).vendor).toBe('pfsense');
    expect(() => parseOpnsenseConfig(pfsense)).toThrow(/pfSense.*not supported/);
    expect(() => parseOpnsenseConfig('<opnsense><filter>')).toThrow(/XML/);
  });
});

describe('rule order', () => {
  it('emits quick rules in order, then non-quick rules reversed, then the default deny', () => {
    const result = parse({
      mvc: rule('nq-first', { sequence: 1, quick: 0 }) + rule('quick-b', { sequence: 3 })
        + rule('nq-last', { sequence: 4, quick: 0 }) + rule('quick-a', { sequence: 2 })
        + rule('floating', { sequence: 9, interface: 'lan,opt1' }),
      legacy: '<rule><type>pass</type><interface>lan</interface><source><any/></source><destination><any/></destination><descr>legacy</descr></rule>',
    });
    expect(policies(result).map((item) => item.name))
      .toEqual(['floating', 'quick-a', 'quick-b', 'legacy', 'nq-last', 'nq-first', 'default-deny']);
  });
});

describe('aliases', () => {
  const aliases = alias('web', 'host', '192.0.2.10\n192.0.2.11')
    + alias('nets', 'network', '198.51.100.0/24')
    + alias('all_web', 'host', 'web\nnets')
    + alias('ports', 'port', '80\n8000:8010')
    + alias('off', 'host', '192.0.2.99', 0)
    + alias('loopA', 'host', 'loopB\n192.0.2.1') + alias('loopB', 'host', 'loopA');

  it('keeps the ports of an alias that two nested aliases share', () => {
    const shared = alias('dns', 'port', '53') + alias('a', 'port', '80\ndns') + alias('b', 'port', 'dns\n443') + alias('both', 'port', 'a\nb');
    const result = parse({ aliases: shared, mvc: rule('r', { action: 'block', protocol: 'TCP', destination_port: 'both' }) });
    expect(result.intermediateConfig.service_groups).toEqual([{ name: 'both-tcp', members: ['tcp-80', 'tcp-53', 'tcp-443'] }]);
    expect(policy(result, 'r')).toMatchObject({ services: ['both-tcp'], disabled: false });
  });

  it('limits how deep port aliases nest, not how many one alias lists', () => {
    const count = 40;
    const names = Array.from({ length: count }, (_, index) => `p${index}`);
    const wide = names.map((name, index) => alias(name, 'port', `${1000 + index}`)).join('') + alias('top', 'port', names.join('\n'));
    const deep = names.map((name, index) => alias(name, 'port', index + 1 < count ? `p${index + 1}` : '80')).join('') + alias('top', 'port', 'p0');
    const mvc = rule('r', { action: 'block', protocol: 'TCP', destination_port: 'top' });
    expect(parse({ aliases: wide, mvc }).intermediateConfig.service_groups[0].members).toHaveLength(count);
    expect(policy(parse({ aliases: deep, mvc }), 'r').disabled).toBe(true);
  });

  it('resolves host, network, port and nested aliases', () => {
    const result = parse({ aliases, mvc: rule('r', { protocol: 'TCP', source_net: 'all_web', destination_port: 'ports' }) });
    const config = result.intermediateConfig;
    expect(config.address_groups.find((group) => group.name === 'all_web').members).toEqual(['web', 'nets']);
    expect(config.service_groups).toEqual([{ name: 'ports-tcp', members: ['tcp-80', 'tcp-8000-8010'] }]);
    expect(policy(result, 'r')).toMatchObject({ src_addresses: ['all_web'], services: ['ports-tcp'], disabled: false });
  });

  it('never turns a missing or disabled alias into any', () => {
    const result = parse({
      aliases,
      mvc: rule('missing', { action: 'block', destination_net: 'nope' })
        + rule('disabled-only', { sequence: 2, destination_net: 'off' })
        + rule('mixed', { sequence: 3, destination_net: 'nope,192.0.2.5' })
        + rule('negated', { sequence: 4, destination_net: 'off', destination_not: 1 }),
    });
    expect(policy(result, 'missing')).toMatchObject({ disabled: true, dst_addresses: ['nope'] });
    expect(policy(result, 'disabled-only')).toMatchObject({ disabled: true, dst_addresses: ['off'] });
    expect(policy(result, 'mixed')).toMatchObject({ disabled: false, dst_addresses: ['192.0.2.5'] });
    expect(policy(result, 'negated').disabled).toBe(true);
    expect(messages(result)).toMatch(/"missing".*later allow could now pass/);
  });

  it('survives alias cycles and prototype-named aliases', () => {
    const result = parse({
      aliases: aliases + alias('__proto__', 'host', '192.0.2.7') + alias('constructor', 'host', '192.0.2.8'),
      mvc: rule('cycle', { source_net: 'loopA' }) + rule('proto', { sequence: 2, source_net: '__proto__,constructor' })
        + rule('unknown-proto', { sequence: 3, source_net: 'toString' }),
    });
    expect(policy(result, 'proto').src_addresses).toEqual(['__proto__', 'constructor']);
    expect(policy(result, 'unknown-proto').disabled).toBe(true);
    expect(policy(result, 'cycle')).toBeDefined();
    expect({}.name).toBeUndefined();
  });
});

describe('conditions', () => {
  it('drops a disabled interface and deactivates a rule that only used it', () => {
    const result = parse({ mvc: rule('two', { interface: 'lan,opt2' }) + rule('only', { interface: 'opt2', sequence: 2 }) });
    expect(policy(result, 'two')).toMatchObject({ src_zones: ['lan'], disabled: false });
    expect(policy(result, 'only').disabled).toBe(true);
  });

  it('uses family-specific any and inverts source and destination', () => {
    const result = parse({
      mvc: rule('v4') + rule('v6', { sequence: 2, ipprotocol: 'inet6' })
        + rule('not', { sequence: 3, source_net: '192.0.2.0/24', source_not: 1 })
        + rule('not-dst', { sequence: 4, destination_net: '192.0.2.0/24', destination_not: 1 }),
    });
    expect(policy(result, 'v4')).toMatchObject({ src_addresses: ['any-ipv4'], dst_addresses: ['any-ipv4'] });
    expect(policy(result, 'v6')).toMatchObject({ src_addresses: ['any-ipv6'], dst_addresses: ['any-ipv6'] });
    expect(policy(result, 'not')).toMatchObject({ negate_source: true, src_addresses: ['192.0.2.0/24'], disabled: false });
    expect(policy(result, 'not-dst')).toMatchObject({ negate_destination: true, disabled: false });
    const commands = setOutput(result);
    expect(commands.join('\n')).not.toMatch(/CAVEAT/);
    expect(commands).toContain('set security policies global policy not match source-address-excluded');
    expect(xmlOutput(result)).toContain('<source-address>any-ipv6</source-address>');
  });

  it.each(['source', 'destination'])('deactivates an inverted any %s, which matches nothing', (side) => {
    const result = parse({ mvc: rule('r', { [`${side}_not`]: 1 }) + rule('empty', { sequence: 2, [`${side}_net`]: '', [`${side}_not`]: 1 }) });
    expect(policies(result).filter((item) => item.name !== 'default-deny').map((item) => item.disabled)).toEqual([true, true]);
    expect(warningsFor(result, 'r')).toContain(`inverted any ${side}`);
  });

  it('deactivates inexpressible conditions', () => {
    const result = parse({
      mvc: rule('flags', { tcpflags1: 'syn' }) + rule('sport', { sequence: 2, protocol: 'TCP', source_port: '1024' })
        + rule('sched', { sequence: 3, sched: 'work' }),
    });
    for (const name of ['flags', 'sport', 'sched']) expect(policy(result, name).disabled).toBe(true);
  });
});

describe('outbound rules', () => {
  it('puts an outbound block above inbound rules and never emits an outbound pass', () => {
    const result = parse({
      mvc: rule('in-allow') + rule('egress-block', { sequence: 2, action: 'block', interface: 'opt1', direction: 'out', protocol: 'TCP', destination_port: 445 })
        + rule('egress-pass', { sequence: 3, interface: 'lan', direction: 'out' }),
    });
    expect(policies(result).map((item) => item.name)).toEqual(['egress-block', 'in-allow', 'default-deny']);
    expect(policy(result, 'egress-block')).toMatchObject({ src_zones: ['any'], dst_zones: ['opt1'], disabled: false });
    expect(messages(result)).toMatch(/Outbound pass rule "egress-pass"/);
  });

  it('deactivates an outbound block that an outbound pass or outbound NAT changes', () => {
    const result = parse({
      mvc: rule('pass-first', { interface: 'opt1', direction: 'out' })
        + rule('excepted', { sequence: 2, action: 'block', interface: 'opt1', direction: 'out' })
        + rule('natted', { sequence: 3, action: 'block', interface: 'wan', direction: 'out', source_net: 'lan' }),
    });
    expect(policy(result, 'excepted').disabled).toBe(true);
    expect(policy(result, 'natted').disabled).toBe(true);
  });
});

describe('NAT', () => {
  const forward = (extra = '', pass = 'rule') => `<rule><interface>wan</interface><ipprotocol>inet</ipprotocol><protocol>tcp</protocol>
    <source><any>1</any></source><destination><network>wanip</network><port>8443</port></destination>
    <target>192.168.10.20</target><local-port>443</local-port><pass>${pass}</pass><descr>web</descr>${extra}</rule>`;

  it('translates a changed port and allows the translated address', () => {
    const result = parse({ nat: forward() });
    expect(result.intermediateConfig.nat_rules[0]).toMatchObject({
      type: 'destination', match_port: '8443', translated_port: '443', translated_dst: '192.168.10.20',
    });
    expect(policy(result, 'web')).toMatchObject({ dst_addresses: ['192.168.10.20'], services: ['tcp-443'], action: 'allow' });
    const commands = setOutput(result).join('\n');
    expect(commands).toMatch(/destination rule-set \S+ rule web match destination-port 8443/);
    expect(commands).toMatch(/destination pool \S+ address port 443/);
  });

  it('puts a pass=pass forward on top and drops untranslated traffic', () => {
    const result = parse({ nat: forward('', 'pass'), mvc: rule('deny', { action: 'block', interface: 'wan' }) });
    expect(policies(result)[0].name).toBe('web');
    expect(setOutput(result).join('\n')).toContain('then permit destination-address drop-untranslated');
    expect(xmlOutput(result)).toContain('<drop-untranslated/>');
  });

  it('emits a nordr row as a destination NAT exemption', () => {
    const exemption = `<rule><nordr>1</nordr><interface>wan</interface><protocol>tcp</protocol><source><address>192.0.2.50</address></source>
      <destination><network>wanip</network><port>8443</port></destination><descr>skip</descr></rule>`;
    const result = parse({ nat: exemption + forward() });
    expect(setOutput(result).join('\n')).toMatch(/rule skip then destination-nat off/);
    expect(xmlOutput(result)).toContain('<destination-nat><off/></destination-nat>');
  });

  it('drops later forwards when an exemption cannot be expressed', () => {
    const exemption = `<rule><nordr>1</nordr><interface>wan</interface><protocol>tcp</protocol><source><address>nope</address></source>
      <destination><network>wanip</network></destination><descr>skip</descr></rule>`;
    const result = parse({ nat: exemption + forward('', '') });
    expect(result.intermediateConfig.nat_rules.filter((item) => item.type === 'destination')).toEqual([]);
    expect(messages(result)).toMatch(/"web".*not converted/);
  });

  const manual = '<rule><interface>wan</interface><sequence>1</sequence><source><network>lan</network></source><destination><any>1</any></destination><target>203.0.113.9</target><descr>manual</descr></rule>';
  const names = (mode) => parse({ nat: `<outbound><mode>${mode}</mode>${manual}</outbound>` })
    .intermediateConfig.nat_rules.map((item) => item.name);

  it.each([
    ['automatic', ['automatic-outbound-wan']],
    ['hybrid', ['manual', 'automatic-outbound-wan']],
    ['advanced', ['manual']],
    ['disabled', []],
  ])('honours outbound mode %s', (mode, expected) => {
    expect(names(mode)).toEqual(expected);
  });

  it('converts a one-to-one rule to static NAT', () => {
    const result = parse({ mvcNat: '<onetoone><rule><enabled>1</enabled><interface>wan</interface><type>binat</type><source_net>192.168.10.30</source_net><destination_net>any</destination_net><external>203.0.113.30</external><description>one</description></rule></onetoone>' });
    expect(setOutput(result).join('\n')).toMatch(/static rule-set \S+ rule one then static-nat prefix 192.168.10.30\/32/);
  });
});

describe('secrets', () => {
  const secrets = ['HASH-SECRET', 'OTP-SECRET', 'API-SECRET', 'KEY-SECRET', 'PSK-SECRET', 'PRV-SECRET', 'ALIAS-SECRET', 'URL-SECRET'];
  const text = xml({
    aliases: `<alias><enabled>1</enabled><name>feed</name><type>urltable</type><content>https://u:URL-SECRET@example.com/l</content><password>ALIAS-SECRET</password></alias>`,
    extra: `<system><user><name>root</name><password>HASH-SECRET</password><otp_seed>OTP-SECRET</otp_seed><apikeys><item><key>API-SECRET</key><secret>KEY-SECRET</secret></item></apikeys></user></system>
      <cert><prv>PRV-SECRET</prv></cert><ipsec><phase1><pre-shared-key>PSK-SECRET</pre-shared-key></phase1></ipsec>`,
    mvc: rule('uses-feed', { source_net: 'feed' }),
  });

  it('keeps secrets out of the config, warnings and output', () => {
    const result = parseOpnsenseConfig(text);
    const everything = JSON.stringify([result.intermediateConfig, result.warnings, setOutput(result), xmlOutput(result)]);
    for (const secret of secrets) expect(everything).not.toContain(secret);
  });

  it('is redacted by the sanitizer', () => {
    const { text: sanitizedText } = redactConfigSecrets(text);
    for (const secret of secrets.filter((value) => value !== 'URL-SECRET')) expect(sanitizedText).not.toContain(secret);
  });
});

describe('interfaces, routes and leftovers', () => {
  const devices = (names) => `<interfaces>${names.map((device, index) => `<opt${index}><enable>1</enable><if>${device}</if><ipaddr>192.0.2.${index * 4 + 1}</ipaddr><subnet>30</subnet></opt${index}>`).join('')}</interfaces>`;

  it('maps BSD device names to distinct SRX ports, for OPNsense only', () => {
    const result = parse({ interfaces: devices(['em0', 'igb0', 're1', 'ix0']) });
    expect(result.intermediateConfig.metadata.default_interface_mappings)
      .toEqual({ em0: 'ge-0/0/0', re1: 'ge-0/0/1', ix0: 'xe-0/0/0', igb0: 'ge-0/0/2' });
    const set = setOutput(result).join('\n');
    for (const port of ['ge-0/0/0', 'ge-0/0/1', 'ge-0/0/2', 'xe-0/0/0']) expect(set).toMatch(new RegExp(`set interfaces ${port} unit 0 family inet address`));
    for (const device of ['vtnet1', 'em0', 'igb0', 're1', 'ix0', 'bge0']) expect(mapInterfaceName(device)).toBe(device);
  });

  it('lets a user mapping override the default port, VLAN units included', () => {
    const interfaces = devices(['vtnet1_vlan5']);
    const result = parse({ interfaces, extra: '<vlans><vlan><if>vtnet1</if><tag>5</tag><vlanif>vtnet1_vlan5</vlanif></vlan></vlans>' });
    expect(setOutput(result).join('\n')).toContain('ge-0/0/1 unit 5');
    const mapped = convertToSrxSetCommands(structuredClone(result.intermediateConfig), { vtnet1: 'ge-0/0/7' }, null, {}).commands;
    expect(mapped.join('\n')).toContain('ge-0/0/7 unit 5');
  });

  it.each([
    ['its own VLAN', { 'vtnet0.100': 'ge-0/0/0.100' }, 'ge-0/0/0'],
    ['its own VLAN on unit 0', { 'vtnet0.100': 'ge-0/0/0.0' }, 'ge-0/0/2'],
    ['its own VLAN without a unit', { 'vtnet0.100': 'ge-0/0/0' }, 'ge-0/0/2'],
    ['its own VLAN on the unit of another', { 'vtnet0.100': 'ge-0/0/0.200' }, 'ge-0/0/2'],
    ['a VLAN of another port', { 'vtnet7.100': 'ge-0/0/0.100' }, 'ge-0/0/2'],
    ['its own VLAN and another port', { 'vtnet0.100': 'ge-0/0/0.100', 'vtnet7': 'ge-0/0/0' }, 'ge-0/0/2'],
  ])('a default port mapped by the user to %s', (_, user, expected) => {
    const config = { metadata: { default_interface_mappings: { vtnet0: 'ge-0/0/0', vtnet1: 'ge-0/0/1' } } };
    expect(withDefaultInterfaceMappings(config, user)).toMatchObject({ ...user, vtnet0: expected, vtnet1: 'ge-0/0/1' });
  });

  it('converts static routes and the default gateway, and lists what is not converted', () => {
    const result = parse({
      extra: `<gateways><gateway_item><name>WAN_GW</name><interface>wan</interface><gateway>203.0.113.1</gateway><defaultgw>1</defaultgw></gateway_item></gateways>
        <staticroutes><route><network>198.51.100.0/24</network><gateway>WAN_GW</gateway></route></staticroutes><openvpn/><dhcpd><lan/></dhcpd>`,
    });
    expect(setOutput(result)).toEqual(expect.arrayContaining([
      'set routing-options static route 0.0.0.0/0 next-hop 203.0.113.1',
      'set routing-options static route 198.51.100.0/24 next-hop 203.0.113.1',
    ]));
    expect(messages(result)).toMatch(/Not converted:.*DHCP/);
  });
});

describe('end to end', () => {
  const result = parse({
    aliases: alias('web_server', 'host', '192.168.10.20') + alias('web_ports', 'port', '80\n443'),
    mvc: rule('Block SMTP', { action: 'block', quick: 0, protocol: 'TCP', source_net: 'lan', destination_port: 25 })
      + rule('Allow web', { sequence: 2, protocol: 'TCP', source_net: 'lan', destination_net: 'web_server', destination_port: 'web_ports', log: 1 }),
    nat: '<outbound><mode>automatic</mode></outbound>',
  });

  it('renders set commands with every reference defined', () => {
    const commands = setOutput(result);
    const text = commands.join('\n');
    expect(text).not.toMatch(/CAVEAT|UNMAPPED|^deactivate/m);
    expect(text).toContain('set security zones security-zone lan interfaces ge-0/0/1.0');
    expect(text).toContain('set security policies global policy Allow-web match source-address lan_network');
    expect(text).toContain('set security nat source rule-set');
    const order = ['policy Allow-web then permit', 'policy Block-SMTP then deny', 'policy default-deny then deny']
      .map((needle) => commands.findIndex((line) => line.includes(needle)));
    expect(order.every((index, position) => index > (order[position - 1] ?? -1))).toBe(true);
  });

  it('renders XML in the same order', () => {
    const output = xmlOutput(result);
    expect(output.indexOf('<name>Allow-web</name>')).toBeLessThan(output.indexOf('<name>Block-SMTP</name>'));
    expect(output).not.toContain('inactive="inactive"');
  });
});

describe('the parsing-skill fixture', () => {
  // skills/parsing-opnsense-configs/references/fixture-minimal-input.md, trimmed to what orders the rules.
  const mvc = (description, sequence, extra) => rule(description, { sequence, ...extra });
  const result = parse({
    interfaces: `${INTERFACES.replace('</interfaces>', '<INSIDE><enable>1</enable><if>INSIDE</if><type>group</type></INSIDE></interfaces>')}
      <ifgroups><ifgroupentry><ifname>INSIDE</ifname><members>lan,opt1</members><sequence>0</sequence></ifgroupentry></ifgroups>`,
    mvc: mvc('Block outbound SMTP', 100, { action: 'block', quick: 0, protocol: 'TCP', source_net: 'lan', destination_port: 25 })
      + mvc('Reject partner range', 200, { action: 'reject', source_net: 'lan', destination_net: '198.51.100.0/24,retired_hosts' })
      + mvc('Block SMB egress', 300, { action: 'block', interface: 'wan', direction: 'out', protocol: 'TCP', destination_port: 445 })
      + mvc('Block telnet from inside', 400, { action: 'block', interface: 'INSIDE', protocol: 'TCP', destination_port: 23 })
      + mvc('Floating NTP', 500, { quick: 0, interface: 'lan,opt1,opt2', protocol: 'UDP', destination_port: 123 })
      + mvc('Allow archive SMB egress', 250, { interface: 'wan', direction: 'out', protocol: 'TCP', destination_net: '192.0.2.9', destination_port: 445 }),
  });

  it('orders the rules as the expected output does', () => {
    expect(policies(result).map((item) => item.name)).toEqual(['Block SMB egress', 'Block telnet from inside',
      'Reject partner range', 'Block outbound SMTP', 'Floating NTP', 'default-deny']);
    expect(policy(result, 'Block telnet from inside').src_zones).toEqual(['lan', 'opt1']);
    expect(policy(result, 'Floating NTP').src_zones).toEqual(['lan', 'opt1']);
    expect(policy(result, 'Reject partner range')).toMatchObject({ dst_addresses: ['198.51.100.0/24'], disabled: false });
    expect(policy(result, 'Block SMB egress')).toMatchObject({ dst_zones: ['wan'], disabled: true });
  });
});

describe('sample config', () => {
  it('parses and converts to set and XML with every active rule defined', () => {
    expect(detectVendor(SAMPLE_CONFIGS.opnsense_basic.xml).vendor).toBe('opnsense');
    const result = parseOpnsenseConfig(SAMPLE_CONFIGS.opnsense_basic.xml);
    expect(setOutput(result).join('\n')).not.toMatch(/CAVEAT|UNMAPPED|^deactivate/m);
    expect(xmlOutput(result)).not.toContain('inactive="inactive"');
  });
});

describe('hostile input', () => {
  it('detects the root in linear time behind many comments', () => {
    const started = Date.now();
    expect(detectVendor(`${'<!--c-->'.repeat(5000)}<config/>`).vendor).not.toBe('opnsense');
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it('does not expand entities or take prototype names as actions', () => {
    const result = parseOpnsenseConfig(`<!DOCTYPE opnsense [<!ENTITY a "EXPANDED">]>${xml({
      mvc: rule('&a;', { action: 'constructor' }),
    }).replace('<?xml version="1.0"?>', '')}`);
    expect(JSON.stringify(result.intermediateConfig)).not.toContain('EXPANDED');
    expect(policies(result)[0]).toMatchObject({ action: 'deny', disabled: true });
  });
});

const FIRST_NOTICE = /later allow (may|could) now pass/;
const objectOf = (result, name) => result.intermediateConfig.address_objects.find((object) => object.name === name);
const warningsFor = (result, name) => result.warnings.map((warning) => warning.message).filter((message) => message.includes(`"${name}"`)).join('\n');

describe('review: never broader than the source', () => {
  it.each([['first', true], ['last', false]])('keeps generated alias members apart from a user alias of that name (%s)', (_, userFirst) => {
    const user = alias('web_1', 'network', '0.0.0.0/0');
    const group = alias('web', 'host', '192.0.2.10\n192.0.2.11');
    const result = parse({ aliases: userFirst ? user + group : group + user, mvc: rule('r', { destination_net: 'web' }) });
    const members = result.intermediateConfig.address_groups.find((item) => item.name === 'web').members;
    expect(members.map((name) => objectOf(result, name).value)).toEqual(['192.0.2.10/32', '192.0.2.11/32']);
    expect(objectOf(result, 'web_1').value).toBe('0.0.0.0/0');
  });

  it('keeps an interface macro apart from an alias of the same object name', () => {
    const result = parse({ aliases: alias('__lan_network', 'network', '0.0.0.0/0'), mvc: rule('r', { source_net: 'lan' }) });
    const [source] = policy(result, 'r').src_addresses;
    expect(objectOf(result, source).value).toBe('192.168.10.0/24');
  });

  it('never reuses a generated name for another definition', () => {
    const result = parse({
      aliases: alias('web', 'host', '192.0.2.10\n192.0.2.11') + alias('web_1', 'host', '192.0.2.20\n192.0.2.21'),
      mvc: rule('r', { destination_net: 'web_1' }),
    });
    const groupOf = (name) => result.intermediateConfig.address_groups.find((item) => item.name === name)
      .members.map((member) => objectOf(result, member).value);
    expect(groupOf('web')).toEqual(['192.0.2.10/32', '192.0.2.11/32']);
    expect(groupOf('web_1')).toEqual(['192.0.2.20/32', '192.0.2.21/32']);
  });

  it('keeps a runtime interface macro from replacing an alias of that name', () => {
    const interfaces = '<interfaces><lan><enable>1</enable><if>vtnet1</if><ipaddr>dhcp</ipaddr></lan></interfaces>';
    const result = parse({ interfaces, aliases: alias('__lan_network', 'network', '198.51.100.0/24'), mvc: rule('r', { source_net: 'lan' }) });
    expect(objectOf(result, '__lan_network').value).toBe('198.51.100.0/24');
  });

  it.each([['disabled', alias('mail', 'port', '25', 0)], ['empty', alias('mail', 'port', '')], ['missing', '']])(
    'does not convert an outbound NAT rule whose port alias is %s', (_, aliases) => {
      const nat = '<outbound><mode>hybrid</mode><rule><interface>wan</interface><nonat>1</nonat><protocol>tcp</protocol><source><network>lan</network></source><destination><any/></destination><dstport>mail</dstport><descr>exempt</descr></rule></outbound>';
      const result = parse({ aliases, nat });
      expect(result.intermediateConfig.nat_rules).toEqual([]);
      expect(warningsFor(result, 'exempt')).toMatch(/not converted.*port/);
      expect(messages(result)).toMatch(/Automatic outbound NAT was not converted/);
    });

  it('matches ICMPv6 for inet6 and both ICMP families for inet46', () => {
    const result = parse({
      mvc: rule('v6', { action: 'block', protocol: 'ICMP', ipprotocol: 'inet6' })
        + rule('both', { sequence: 2, action: 'block', protocol: 'icmp', ipprotocol: 'inet46' }),
    });
    expect(policy(result, 'v6').services).toEqual(['icmpv6']);
    expect(policy(result, 'both').services).toEqual(['icmp', 'icmpv6']);
    expect(setOutput(result).join('\n')).toContain('protocol icmp6');
  });

  it.each(['max', 'max-src-conn', 'max-src-nodes', 'max-src-states', 'max-src-conn-rate', 'max-src-conn-rates', 'overload'])(
    'deactivates a pass rule limited by %s, but not a block rule', (key) => {
      const result = parse({ mvc: rule('p', { [key]: 5 }) + rule('b', { sequence: 2, action: 'block', [key]: 5 }) });
      expect(policy(result, 'p').disabled).toBe(true);
      expect(policy(result, 'b').disabled).toBe(false);
    });

  it('says so when a deny matches less because an alias member is not converted', () => {
    const result = parse({ aliases: alias('bad', 'host', '192.0.2.66\nserver1'), mvc: rule('blk', { action: 'block', source_net: 'bad' }) });
    expect(policy(result, 'blk').disabled).toBe(false);
    expect(warningsFor(result, 'blk')).toMatch(FIRST_NOTICE);
  });

  const tracked = INTERFACES.replace('<subnet>24</subnet></lan>', '<subnet>24</subnet><ipaddrv6>track6</ipaddrv6></lan>');
  const vip = '<virtualip><vip><mode>ipalias</mode><interface>lan</interface><subnet>192.168.11.1</subnet><subnet_bits>24</subnet_bits></vip></virtualip>';
  it.each([
    ['a tracked IPv6 address', { interfaces: tracked }, 'inet46', 'lanip'],
    ['an IP alias', { extra: vip }, 'inet', 'lanip'],
    ['an IP alias network', { extra: vip }, 'inet', 'lan'],
  ])('says so when a deny on an interface macro misses %s', (_, parts, ipprotocol, macro) => {
    const result = parse({ ...parts, mvc: rule('blk', { action: 'block', ipprotocol, destination_net: macro }) });
    expect(warningsFor(result, 'blk')).toMatch(FIRST_NOTICE);
  });

  it('does not convert a NAT exemption for an interface network with an IP alias', () => {
    const nat = '<outbound><mode>hybrid</mode><rule><interface>wan</interface><nonat>1</nonat><source><network>lan</network></source><destination><any/></destination><descr>exempt</descr></rule></outbound>';
    const result = parse({ nat, extra: vip });
    expect(result.intermediateConfig.nat_rules).toEqual([]);
  });

  it('splits interface group members the way pf does', () => {
    const result = parse({
      extra: '<ifgroups><ifgroupentry><ifname>inside</ifname><members>lan opt1</members></ifgroupentry></ifgroups>',
      mvc: rule('r', { interface: 'inside' }),
    });
    expect(policy(result, 'r').src_zones).toEqual(['lan', 'opt1']);
  });
});

describe('review: safeguards', () => {
  it('writes a deactivated rule as deactivate in set and inactive in XML', () => {
    const result = parse({ mvc: rule('off', { tagged: 'x' }) });
    expect(setOutput(result).join('\n')).toMatch(/deactivate security policies .*policy off/);
    expect(xmlOutput(result)).toMatch(/<policy inactive="inactive">\s*<name>off<\/name>/);
  });

  it('deactivates an inverted interface list', () => {
    const result = parse({ mvc: rule('r', { interfacenot: 1 }) });
    expect(policy(result, 'r').disabled).toBe(true);
    expect(warningsFor(result, 'r')).toMatch(/inverted interface list/);
  });

  it('deactivates a rule with both sides inverted', () => {
    const result = parse({
      aliases: alias('one', 'host', '192.0.2.1') + alias('two', 'host', '192.0.2.2'),
      mvc: rule('r', { source_net: 'one', source_not: 1, destination_net: 'two', destination_not: 1 }),
    });
    expect(warningsFor(result, 'r')).toMatch(/both inverted/);
  });

  it('says that policy routing through a gateway is not converted', () => {
    expect(warningsFor(parse({ mvc: rule('r', { gateway: 'WAN_GW' }) }), 'r')).toMatch(/routing is not converted/);
  });

  it('does not exempt an address list too large for one SRX rule', () => {
    const hosts = Array.from({ length: 9 }, (_, index) => `192.0.2.${index + 1}`).join('\n');
    const nat = '<outbound><mode>hybrid</mode><rule><interface>wan</interface><nonat>1</nonat><source><address>many</address></source><destination><any/></destination><descr>exempt</descr></rule></outbound>';
    const result = parse({ aliases: alias('many', 'host', hosts), nat });
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(warningsFor(result, 'exempt')).toMatch(/too large/);
  });

  it('writes well-formed XML for geography, dynamic and wildcard objects', () => {
    const result = parse({
      aliases: alias('geo', 'geoip', 'NL') + alias('feed', 'urltable', 'https://example.com/list'),
      mvc: rule('g', { source_net: 'geo', destination_net: 'feed' }),
    });
    result.intermediateConfig.address_objects.push({ name: 'wild', type: 'wildcard', value: '192.0.2.1/0.0.0.255', ip_version: 'v4' });
    expect(XMLValidator.validate(xmlOutput(result))).toBe(true);
  });
});

describe('review: NAT order and silent drops', () => {
  const groups = '<ifgroups><ifgroupentry><ifname>inside</ifname><members>lan opt1</members></ifgroupentry></ifgroups>';
  const forward = (descr, fields = {}) => {
    const { interfaces = 'wan', source = '<any/>', destination = '203.0.113.9', port = 80, target = '192.0.2.5', extra = '' } = fields;
    return `<rule><interface>${interfaces}</interface><protocol>tcp</protocol><source>${source}</source><destination><address>${destination}</address><port>${port}</port></destination>`
      + `${target ? `<target>${target}</target><local-port>${port}</local-port>` : ''}${extra}<descr>${descr}</descr></rule>`;
  };
  const from = '<address>198.51.100.77</address>';

  it('deactivates a pass permit that would also admit traffic of another forward to the same server', () => {
    const result = parse({ nat: forward('open', { destination: '203.0.113.10' }) + forward('limited', { destination: '203.0.113.11', source: from, extra: '<pass>pass</pass>' }) });
    expect(policy(result, 'limited').disabled).toBe(true);
    expect(warningsFor(result, 'limited')).toMatch(/"open"/);
  });

  it.each([
    ['another server', { target: '192.0.2.6' }],
    ['another port', { port: 443 }],
    ['a zone the permit does not cover', { interfaces: 'lan' }],
    ['a pass forward that already admits the same source', { extra: '<pass>pass</pass>' }],
  ])('keeps a pass permit beside a forward to %s', (_, other) => {
    const result = parse({ nat: forward('other', { destination: '203.0.113.10', ...other }) + forward('limited', { source: from, extra: '<pass>pass</pass>' }) });
    expect(policy(result, 'limited').disabled).toBe(false);
  });

  it('deactivates a pass permit whose server also has one-to-one NAT', () => {
    const result = parse({
      nat: forward('limited', { source: from, extra: '<pass>pass</pass>' }),
      mvcNat: '<onetoone><rule><interface>wan</interface><external>203.0.113.50</external><source_net>192.0.2.5</source_net><destination_net>any</destination_net><description>pair</description></rule></onetoone>',
    });
    expect(policy(result, 'limited').disabled).toBe(true);
  });

  it('applies an exemption on an interface group to later forwards on its members', () => {
    const result = parse({
      extra: groups,
      nat: forward('exempt', { interfaces: 'inside', target: '', extra: '<nordr>1</nordr>' }) + forward('redirect', { interfaces: 'lan', destination: '203.0.113.8' }),
    });
    const [exempt, redirect] = result.intermediateConfig.nat_rules;
    expect(exempt).toMatchObject({ no_rdr: true, src_zones: ['lan', 'opt1'] });
    expect(redirect.name).toBe('redirect');
  });

  it('drops later forwards on every member when a group exemption cannot be converted', () => {
    const result = parse({
      extra: groups,
      nat: forward('exempt', { interfaces: 'inside', target: '', source: '<any/>', extra: '<nordr>1</nordr><tagged>x</tagged>' })
        + forward('redirect', { interfaces: 'opt1', destination: '203.0.113.8' }),
    });
    expect(result.intermediateConfig.nat_rules.filter((item) => item.type === 'destination')).toEqual([]);
    expect(warningsFor(result, 'redirect')).toMatch(/exemption/);
  });

  it('converts a forward on a group and an interface for all of them, naming what it cannot', () => {
    const result = parse({ extra: groups, nat: forward('both', { interfaces: 'inside,wan' }) + forward('vpn', { interfaces: 'wan,openvpn', destination: '203.0.113.8' }) });
    expect(result.intermediateConfig.nat_rules[0].src_zones).toEqual(['lan', 'opt1', 'wan']);
    expect(warningsFor(result, 'vpn')).toMatch(/openvpn/);
  });

  it('says that a disabled outbound pass rule is left out', () => {
    const result = parse({ mvc: rule('out-off', { direction: 'out', enabled: 0 }) });
    expect(warningsFor(result, 'out-off')).toMatch(/disabled/);
  });

  it('says when automatic outbound NAT finds no static inside network', () => {
    const interfaces = '<interfaces><wan><enable>1</enable><if>vtnet0</if><ipaddr>dhcp</ipaddr></wan></interfaces>';
    expect(messages(parse({ interfaces }))).toMatch(/Automatic outbound NAT was not converted/);
  });

  it('says that an IPv6 default gateway is not converted', () => {
    const extra = '<OPNsense><Gateways><gateway_item><name>V6GW</name><gateway>2001:db8::1</gateway><interface>wan</interface><defaultgw>1</defaultgw></gateway_item></Gateways></OPNsense>';
    const text = xml().replace('<OPNsense>', extra.replace('</OPNsense>', ''));
    expect(messages(parseOpnsenseConfig(text))).toMatch(/V6GW.*not converted/);
  });

  it('keeps one-to-one rules in sequence order, on wan by default', () => {
    const one = (description, sequence, external, inside) => `<rule><sequence>${sequence}</sequence><external>${external}</external><type>nat</type><source_net>${inside}</source_net><destination_net>any</destination_net><description>${description}</description></rule>`;
    const result = parse({ mvcNat: `<onetoone>${one('second', 20, '203.0.113.21', '192.0.2.6')}${one('first', 10, '203.0.113.20', '192.0.2.5')}</onetoone>` });
    const rules = result.intermediateConfig.nat_rules.filter((item) => item.translated_src?.type === 'static');
    expect(rules.map((item) => [item.name, item.dst_zones])).toEqual([['first', ['wan']], ['second', ['wan']]]);
  });
});

describe('review: secrets', () => {
  const pem = '-----BEGIN OpenVPN Static key V1-----\nSEKRET123\n-----END OpenVPN Static key V1-----';
  it.each([
    ['an OpenVPN static key', `<StaticKeys><StaticKey><mode>auth</mode><key>${pem}</key></StaticKey></StaticKeys>`],
    ['a key that starts on a new line', '<prv>\nSEKRET123</prv>'],
    ['a password that starts with a space', '<password> SEKRET123</password>'],
    ['a CDATA password', '<password><![CDATA[SEKRET123]]></password>'],
    ['an ACME Cloudflare token', '<dns_cf_token>SEKRET123</dns_cf_token>'],
    ['an ACME AWS secret', '<dns_aws_secret>SEKRET123</dns_aws_secret>'],
    ['an ACME Cloudflare key', '<dns_cf_key>SEKRET123</dns_cf_key>'],
    ['a plugin password', '<smtppassword>SEKRET123</smtppassword>'],
  ])('redacts %s', (_, snippet) => {
    const { text } = redactConfigSecrets(snippet);
    expect(text).not.toContain('SEKRET123');
    expect(XMLValidator.validate(`<a>${text}</a>`)).toBe(true);
  });

  it('leaves containers and public fields alone', () => {
    const snippet = '<StaticKeys>\n  <StaticKey>\n    <mode>auth</mode>\n  </StaticKey>\n</StaticKeys><dns_cf_email>a@example.com</dns_cf_email><pubkey>abc</pubkey>';
    expect(redactConfigSecrets(snippet).text).toBe(snippet);
  });

  it('never echoes URL credentials or query strings', () => {
    const url = 'https://user:SEKRET123@example.com/list?token=SEKRET456';
    const result = parse({
      aliases: alias('h', 'host', url) + alias('p', 'port', url) + alias('g', 'geoip', url),
      mvc: rule(`see ${url}`, { source_net: 'h', protocol: 'tcp', destination_port: url, gateway: url })
        + rule('direct', { sequence: 2, source_net: url, os: url }),
      nat: `<rule><interface>wan</interface><descr>${url}</descr><protocol>${url}</protocol><destination><address>${url}</address></destination></rule>`,
      extra: `<staticroutes><route><network>${url}</network><gateway>${url}</gateway><descr>${url}</descr></route></staticroutes>`,
    });
    const everything = JSON.stringify(result) + setOutput(result).join('\n') + xmlOutput(result);
    expect(everything).not.toMatch(/SEKRET/);
  });
});

describe('review: the page sanitizer leaves OPNsense rule names readable', () => {
  const page = async (parts) => {
    const sanitized = sanitizeConfig(xml(parts));
    const { intermediateConfig } = await parseConfig(sanitized.sanitizedText);
    const set = convertToSrxSetCommands(structuredClone(intermediateConfig), {}, null, {}).commands.join('\n');
    // What the page exports: the output with the restorable values put back.
    const restore = (text) => sanitized.replacements.filter((entry) => entry.restore)
      .reduce((output, entry) => output.replaceAll(entry.placeholder, entry.original), text);
    return { intermediateConfig, set: restore(set), output: restore(buildSrxXml(structuredClone(intermediateConfig), {}).xml) };
  };
  const distinct = (values) => new Set(values).size;

  it.each([
    ['direction any beside "x in"', { mvc: rule('x', { direction: 'any', action: 'block' }) + rule('x in', { sequence: 2, protocol: 'tcp', destination_port: 80 }) }],
    ['"default deny"', { mvc: rule('default deny') }],
    ['"mvc 3" beside an unnamed rule', { mvc: rule('mvc 3') + rule('', { sequence: 3, action: 'block' }) }],
  ])('keeps similar names two policies in set and XML: %s', async (_, parts) => {
    const { intermediateConfig, set, output } = await page(parts);
    const count = intermediateConfig.security_policies.length;
    expect(distinct([...set.matchAll(/^set security policies global policy (\S+) then (?:permit|deny|reject)/gm)].map((found) => found[1]))).toBe(count);
    expect(distinct([...output.matchAll(/<policy[^>]*>\s*<name>([^<]+)<\/name>/g)].map((found) => found[1]))).toBe(count);
  });

  it('keeps rule names, removes what is in them, and blanks every other description', () => {
    const name = (tag, value) => `<${tag}>${value}</${tag}>`;
    const forward = `<rule>${name('descr', '<![CDATA[Forward name]]>')}</rule>`;
    const { sanitizedText } = sanitizeConfig(xml({
      aliases: `<alias><name>a</name>${name('description', 'Private alias text')}</alias>`,
      mvc: rule('Rule for 8.8.8.8 admin@corp.com https://corp.com/x'),
      legacy: `<rule>${name('descr', 'Legacy name')}</rule>`,
      nat: `${forward}<outbound><rule>${name('descr', 'Outbound name')}</rule></outbound>`,
      mvcNat: `<snatrules><rule>${name('description', 'Source NAT name')}</rule></snatrules><onetoone><rule>${name('description', 'Pair name')}</rule></onetoone>`,
      extra: `<system><user>${name('descr', 'Jane Private')}</user></system><cert>${name('descr', '<![CDATA[Private cert]]>')}</cert>`
        + `<OPNsense><IDS><rules><rule>${name('description', 'Private IDS')}</rule></rules></IDS></OPNsense>`,
    }));
    for (const kept of ['Rule for', 'Legacy name', 'Forward name', 'Outbound name', 'Source NAT name', 'Pair name']) expect(sanitizedText).toContain(kept);
    for (const gone of ['8.8.8.8', 'admin@corp.com', 'corp.com/x', 'Private', 'Jane']) expect(sanitizedText).not.toContain(gone);
  });

  it('sanitizes a large run of unclosed CDATA sections quickly', () => {
    const started = Date.now();
    sanitizeConfig(`<opnsense>${'<descr><![CDATA['.repeat(100000)}</opnsense>`);
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('leaves PAN-OS descriptions as they were', () => {
    expect(sanitizeConfig('<config><description>Quarterly</description></config>').sanitizedText).toContain('<description>(sanitized)</description>');
  });
});

describe('review: second pass', () => {
  const interfaces = (names) => `<interfaces>${names.map((device, index) => `<opt${index}><enable>1</enable><if>${device}</if><ipaddr>192.0.2.${index * 4 + 1}</ipaddr><subnet>30</subnet></opt${index}>`).join('')}</interfaces>`;
  const ports = (text) => [...new Set(text.match(/(?:ge|xe)-0\/0\/\d+|vtnet\d/g))].sort();

  it.each([
    ['by default', {}, ['ge-0/0/0', 'ge-0/0/1']],
    ['with a user mapping onto a default port', { vtnet0: 'ge-0/0/1' }, ['ge-0/0/0', 'ge-0/0/1']],
    ['with a user mapping of one device', { vtnet0: 'ge-0/0/7' }, ['ge-0/0/1', 'ge-0/0/7']],
  ])('gives set and XML the same ports %s', (_, mappings, expected) => {
    const { intermediateConfig } = parse({ interfaces: interfaces(['vtnet0', 'vtnet1']) });
    const set = convertToSrxSetCommands(structuredClone(intermediateConfig), mappings, null, {}).commands.join('\n');
    const output = buildSrxXml(structuredClone(intermediateConfig), mappings).xml;
    expect(ports(set)).toEqual(expected);
    expect(ports(output)).toEqual(expected);
  });

  it('does not convert a later manual NAT rule after a lost exemption', () => {
    const outbound = (descr, extra) => `<rule><interface>wan</interface><source><network>lan</network></source><destination><any/></destination>${extra}<descr>${descr}</descr></rule>`;
    const result = parse({ nat: `<outbound><mode>advanced</mode>${outbound('exempt', '<nonat>1</nonat><tagged>x</tagged>')}${outbound('translate', '')}</outbound>` });
    expect(result.intermediateConfig.nat_rules).toEqual([]);
    expect(warningsFor(result, 'translate')).toMatch(/exemption/);
  });

  it.each([[':'], ['?'], ['@']])('handles a 100 KB run of "%s" quickly', (character) => {
    const started = Date.now();
    parse({ aliases: alias('big', 'host', character.repeat(100000)) });
    expect(Date.now() - started).toBeLessThan(3000);
  });

  it.each([['<password><![CDATA['], ['<password><![CDATA[x]]>'], ['<Key><![CDATA['], ['<dns_cf_token> ']])('redacts a long run of %s quickly', (piece) => {
    const started = Date.now();
    redactConfigSecrets(piece.repeat(200000));
    expect(Date.now() - started).toBeLessThan(5000);
  });
});
