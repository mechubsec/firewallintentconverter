import { describe, it, expect } from 'vitest';
import { parseCheckPointConfig } from '../src/parsers/checkpoint-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const base = [
  { uid: 'any', type: 'CpmiAnyObject', name: 'Any' },
  { uid: 'acc', type: 'RulebaseAction', name: 'Accept' },
  { uid: 'drp', type: 'RulebaseAction', name: 'Drop' },
  { uid: 'inn', type: 'RulebaseAction', name: 'Inner Layer' },
  { uid: 'orig', type: 'Global', name: 'Original' },
  { uid: 'web', type: 'host', name: 'web', 'ipv4-address': '192.0.2.10' },
  { uid: 'net', type: 'network', name: 'inside', subnet4: '198.51.100.0', 'mask-length4': 24 },
  { uid: 'https', type: 'service-tcp', name: 'https', port: '443' },
];
const rule = (overrides = {}) => ({
  type: 'access-rule', name: 'r', source: ['any'], destination: ['web'], service: ['https'], action: 'acc', ...overrides,
});
const parse = (config, extra = []) => parseCheckPointConfig(JSON.stringify({ 'objects-dictionary': [...base, ...extra], ...config }));
/** Parses and renders both outputs. */
const convert = (config, extra) => {
  const parsed = parse(config, extra);
  const { commands, warnings } = convertToSrxSetCommands(structuredClone(parsed.intermediateConfig));
  const { xml } = buildSrxXml(structuredClone(parsed.intermediateConfig), {});
  return {
    ...parsed, commands, xml,
    policies: parsed.intermediateConfig.security_policies,
    text: [...parsed.warnings, ...warnings].map((warning) => warning.message).join('\n'),
  };
};
const one = (overrides, extra, top = {}) => convert({ rulebase: [rule(overrides)], ...top }, extra);
const layer = (uid, rules, extra = {}) => ({ uid, type: 'access-layer', name: uid, rulebase: rules, ...extra });
const parent = (overrides) => rule({ destination: ['any'], service: ['any'], action: 'inn', ...overrides });

describe('unique rule names', () => {
  const child = layer('A', [rule({ name: 'c' })]);
  it.each([
    ['same-named parents', [parent({ name: 'Users', 'inline-layer': 'A' }), parent({ name: 'Users', source: ['net'], 'inline-layer': 'A' })]],
    ['unnamed parents', [parent({ name: undefined, 'inline-layer': 'A' }), parent({ name: undefined, source: ['net'], 'inline-layer': 'A' })]],
    ['a rule named like a cleanup', [parent({ name: 'p', 'inline-layer': 'A' }), rule({ name: 'p cleanup', action: 'drp' })]],
    ['two ordinary rules', [rule(), rule({ source: ['net'] })]],
  ])('converts %s', (label, rulebase) => {
    const { policies } = convert({ rulebase }, [child]);
    expect(new Set(policies.map((policy) => policy.name)).size).toBe(policies.length);
  });

  it('keeps NAT rule names unique', () => {
    const row = { type: 'nat-rule', name: 'n', method: 'hide', 'original-source': 'net', 'translated-source': 'web' };
    const { intermediateConfig } = convert({ 'nat-rulebase': { rulebase: [row, { ...row, 'original-source': 'web' }] } });
    expect(intermediateConfig.nat_rules.map((each) => each.name)).toEqual(['n', 'n-2']);
  });
});

describe('cells that are not arrays or are empty', () => {
  it('reads a bare string or object cell as that one entry', () => {
    for (const source of ['net', { uid: 'net' }]) {
      const { policies, commands } = one({ source });
      expect(policies[0].src_addresses).toEqual(['inside']);
      expect(commands.join('\n')).toContain('match source-address inside');
    }
    expect(one({ service: 'https' }).policies[0].services).toEqual(['https']);
  });

  it('deactivates a rule with an empty cell', () => {
    expect(one({ source: [] }).policies[0].disabled).toBe(true);
  });
});

describe('service exactness', () => {
  const service = (fields) => [{ uid: 's', type: 'service-tcp', name: 'svc', ...fields }];

  it.each([
    ['HTTPS', '8443', 'junos-https'],
    ['ssh', '2222', 'junos-ssh'],
  ])('a defined object named %s on port %s is not the predefined application', (name, port, predefined) => {
    const { policies, commands, xml } = one({ service: ['s'] }, service({ name, port }));
    expect(policies[0].disabled).toBe(false);
    expect(commands).not.toContain(`set security policies global policy r match application ${predefined}`);
    expect(commands.join('\n')).toContain(`destination-port ${port}`);
    expect(xml).not.toContain(`<application>${predefined}</application>`);
    expect(xml).toContain(`<destination-port>${port}</destination-port>`);
  });

  it.each(['443', '8443'])('keeps a source port on port %s', (port) => {
    const { commands, policies } = one({ service: ['s'] }, service({ port, 'source-port': '5000' }));
    expect(policies[0].disabled).toBe(false);
    expect(commands.join('\n')).toContain('source-port 5000');
    expect(commands.join('\n')).toContain(`destination-port ${port}`);
  });

  it.each([
    ['>1024', '1025-65535'],
    ['<1024', '1-1023'],
  ])('converts port %s to a range', (port, range) => {
    const { policies, commands } = one({ service: ['s'] }, service({ port }));
    expect(policies[0].disabled).toBe(false);
    expect(commands.join('\n')).toContain(`destination-port ${range}`);
  });

  it('expresses ICMP type and code', () => {
    const { commands, policies } = one({ service: ['s'] }, [{ uid: 's', type: 'service-icmp', name: 'echo', 'icmp-type': 8, 'icmp-code': 0 }]);
    expect(policies[0].disabled).toBe(false);
    expect(commands.join('\n')).toMatch(/icmp-type 8\n.*icmp-code 0/);
  });

  it('expresses another IP protocol by number', () => {
    const { commands, policies } = one({ service: ['s'] }, [{ uid: 's', type: 'service-other', name: 'proto99', 'ip-protocol': 99 }]);
    expect(policies[0].disabled).toBe(false);
    expect(commands.join('\n')).toContain('application proto99 protocol 99');
  });

  it.each([
    ['no port', service({})],
    ['a bad port', service({ port: '70000' })],
    ['a protocol signature', service({ port: '8080', 'match-by-protocol-signature': true })],
    ['a match expression', [{ uid: 's', type: 'service-other', name: 'ike', 'ip-protocol': 17, match: 'uh_dport=500' }]],
    ['an ICMPv6 type', [{ uid: 's', type: 'service-icmp6', name: 'echo6', 'icmp-type': 128 }]],
    ['an unsupported type', [{ uid: 's', type: 'service-dce-rpc', name: 'ssh' }]],
    ['an empty group', [{ uid: 's', type: 'service-group', name: 'none', members: [] }]],
  ])('deactivates a service with %s', (label, extra) => {
    const result = one({ service: ['s'], action: 'drp' }, extra);
    expect(result.policies[0].disabled).toBe(true);
    expect(result.commands).toContain('deactivate security policies global policy r');
    expect(result.xml).toContain('<policy inactive="inactive">');
    expect(result.text).toMatch(/later allow rule could now pass/);
  });
});

describe('address cells with nothing to match', () => {
  it.each([
    ['a host without an IP', [{ uid: 'x', type: 'host', name: 'noip' }]],
    ['a network without a mask', [{ uid: 'x', type: 'network', name: 'nomask', subnet4: '198.51.100.0' }]],
    ['an empty group', [{ uid: 'x', type: 'group', name: 'empty', members: [] }]],
  ])('deactivates a deny with %s and says so', (label, extra) => {
    const result = one({ action: 'drp', source: ['x'] }, extra);
    expect(result.policies[0].disabled).toBe(true);
    expect(result.text).toMatch(/later allow rule could now pass/);
  });

  it('warns when a negated cell is Any', () => {
    const result = one({ action: 'drp', 'source-negate': true });
    expect(result.policies[0].disabled).toBe(true);
    expect(result.text).toMatch(/later allow rule could now pass/);
  });
});

describe('inline layer with an accept cleanup', () => {
  it('warns instead of falling through silently', () => {
    const { text } = convert({ rulebase: [parent({ name: 'p', source: ['net'], 'inline-layer': 'E' })] },
      [layer('E', [], { 'implicit-cleanup-action': 'accept' })]);
    expect(text).toMatch(/Rule "p".*accepts unmatched traffic/);
  });
});

describe('crashes', () => {
  it.each(['constructor', 'toString', '__proto__'])('takes a gateway topology named %s', (topology) => {
    const gateways = [{ name: 'g', interfaces: [{ name: 'eth0', topology }] }];
    expect(() => one({}, [{ uid: 'gw', type: 'simple-gateway', name: 'gw', interfaces: [{ name: 'eth0', topology }] }], { gateways })).not.toThrow();
  });

  it('ignores null access layers and gateways', () => {
    expect(() => parse({ gateways: [null] })).not.toThrow();
    expect(() => parse({ 'access-layers': [null] })).not.toThrow();
  });

  it('refuses a very deep chain of inline layers with its own error', () => {
    const layers = Array.from({ length: 8000 }, (_, depth) => layer(`l${depth}`, [parent({ 'inline-layer': `l${depth + 1}` })]));
    expect(() => parse({ rulebase: [parent({ 'inline-layer': 'l0' })] }, layers)).toThrow(/inline layers/);
  });
});

describe('automatic hide rows that show the object itself as translated source', () => {
  it('takes the hide address from nat-settings', () => {
    const lan = {
      uid: 'lan', type: 'network', name: 'lan', subnet4: '198.51.100.0', 'mask-length4': 24,
      'nat-settings': { 'auto-rule': true, method: 'hide', 'hide-behind': 'ip-address', 'ipv4-address': '203.0.113.30' },
    };
    const row = { type: 'nat-rule', method: 'hide', 'auto-generated': true, 'original-source': 'lan', 'translated-source': 'lan' };
    const { intermediateConfig } = parse({ 'nat-rulebase': { rulebase: [row] } }, [lan]);
    expect(intermediateConfig.nat_rules).toHaveLength(1);
    expect(intermediateConfig.nat_rules[0].translated_src).toEqual({ type: 'dynamic-ip-pool', addresses: ['lan-nat'] });
  });
});

describe('multi-line comments', () => {
  it('flattens them instead of aborting the conversion', () => {
    const extra = [{ uid: 'h', type: 'host', name: 'h', 'ipv4-address': '192.0.2.9', comments: 'first\r\nsecond' }];
    const { commands } = one({ source: ['h'], comments: 'line1\nset system services telnet' }, extra);
    expect(commands.join('\n')).toContain('description "first second"');
    expect(commands.filter((line) => line.startsWith('set system'))).toEqual([]);
  });
});

describe('an exemption row without the auto-generated flag', () => {
  it('does not hide the automatic NAT of its object', () => {
    const srv = {
      uid: 'srv', type: 'host', name: 'srv', 'ipv4-address': '192.0.2.30',
      'nat-settings': { 'auto-rule': true, method: 'static', 'ipv4-address': '203.0.113.30' },
    };
    const row = { type: 'nat-rule', method: 'hide', 'original-source': 'srv', 'original-destination': 'web', 'translated-source': 'orig' };
    const { intermediateConfig } = parse({ 'nat-rulebase': { rulebase: [row] } }, [srv]);
    expect(intermediateConfig.nat_rules.map((each) => each.name)).toContain('auto-srv');
  });
});

describe('a translation row without the auto-generated flag', () => {
  const srv = {
    uid: 'srv', type: 'host', name: 'srv', 'ipv4-address': '192.0.2.30',
    'nat-settings': { 'auto-rule': true, method: 'hide', 'hide-behind': 'ip-address', 'ipv4-address': '203.0.113.30' },
  };
  const pub = { uid: 'pub', type: 'host', name: 'pub', 'ipv4-address': '203.0.113.31' };
  const names = (overrides) => {
    const row = { type: 'nat-rule', name: 'listed', method: 'hide', 'original-source': 'srv', 'original-destination': 'any', 'original-service': 'any', 'translated-source': 'pub', 'translated-destination': 'orig', 'translated-service': 'orig', ...overrides };
    return parse({ 'nat-rulebase': { rulebase: [row] } }, [srv, pub]).intermediateConfig.nat_rules.map((each) => each.name);
  };

  it.each([
    ['one destination', { 'original-destination': 'web' }],
    ['one service', { 'original-service': 'https' }],
    ['another method', { method: 'static' }],
    ['the same traffic', {}],
  ])('keeps the automatic NAT of its object when it is for %s', (_, overrides) => {
    expect(names(overrides).at(-1)).toBe('auto-srv');
  });

  it('is the automatic one only when the export says so', () => {
    expect(names({ 'auto-generated': true })).toEqual(['listed']);
  });
});

describe('NAT that cannot be expressed exactly', () => {
  const internet = { uid: 'inet', type: 'Internet', name: 'All_Internet' };
  const most = { uid: 'most', type: 'group-with-exclusion', name: 'most', include: 'net', except: 'web' };
  const gwip = { uid: 'gwip', type: 'host', name: 'gwip', 'ipv4-address': '203.0.113.1' };
  const row = (overrides) => ({
    type: 'nat-rule', name: 'n', method: 'hide', 'original-source': 'net', 'original-destination': 'any', 'original-service': 'any',
    'translated-source': 'gwip', 'translated-destination': 'orig', 'translated-service': 'orig', 'auto-generated': false, ...overrides,
  });
  const zones = [{ name: 'trust', interfaces: [] }, { name: 'untrust', interfaces: [] }];
  const nat = (rows, extra = []) => {
    const parsed = parse({ 'nat-rulebase': { rulebase: rows } }, [internet, most, gwip, ...extra]);
    const config = { ...parsed.intermediateConfig, zones };
    const { commands } = convertToSrxSetCommands(structuredClone(config));
    return {
      rules: config.nat_rules, commands: commands.join('\n'), xml: buildSrxXml(structuredClone(config), {}).xml,
      text: parsed.warnings.map((warning) => warning.message).join('\n'),
    };
  };

  it.each([
    ['All_Internet destination', { 'original-destination': 'inet' }],
    ['All_Internet source on destination NAT', { method: 'static', 'original-source': 'inet', 'original-destination': 'gwip', 'translated-source': 'orig', 'translated-destination': 'web' }],
    ['a service on hide NAT', { 'original-service': 'https' }],
    ['a group with exclusion', { 'original-source': 'most' }],
    ['a negated source', { 'source-negate': true }],
    ['a source on destination NAT', { method: '', 'original-destination': 'gwip', 'translated-source': 'orig', 'translated-destination': 'web' }],
  ])('leaves out %s and warns', (label, overrides) => {
    const result = nat([row(overrides)]);
    expect(result.rules).toHaveLength(0);
    expect(result.text).toMatch(/NAT rule "n".*not converted.*later NAT rule may translate/);
  });

  it('turns a no-NAT rule into source-nat off ahead of the hide rule', () => {
    const exempt = row({ name: 'exempt', 'original-destination': 'web', 'translated-source': 'orig' });
    const { commands, xml } = nat([exempt, row({ name: 'hide' })]);
    expect(commands).toMatch(/rule exempt then source-nat off/);
    expect(commands).not.toMatch(/rule exempt then source-nat (interface|pool)/);
    expect(xml).toContain('<off/>');
  });

  it.each(['network', 'address-range'])('exempts traffic inside an automatically hidden %s', (type) => {
    const fields = type === 'network' ? { subnet4: '198.51.100.0', 'mask-length4': 24 }
      : { 'ipv4-address-first': '198.51.100.10', 'ipv4-address-last': '198.51.100.20' };
    const object = { uid: 'lan', type, name: 'lan', ...fields, 'nat-settings': { 'auto-rule': true, method: 'hide', 'hide-behind': 'gateway' } };
    const { rules } = nat([], [object]);
    expect(rules.map((each) => [each.src_addresses[0], each.dst_addresses[0], each.translated_src.type]))
      .toEqual([['lan', 'lan', 'no-nat'], ['lan', 'any', 'interface']]);
  });
});

describe('warnings name the rule as it appears in the output', () => {
  it('for duplicate access rule names', () => {
    const { warnings } = parse({ rulebase: [rule(), rule({ action: 'drp', 'service-negate': true })] });
    const deactivated = warnings.filter((warning) => warning.message.includes('deactivated'));
    expect(deactivated.map((warning) => warning.message.match(/Rule "([^"]+)"/)[1])).toEqual(['r-2']);
  });

  it('for duplicate and unnamed NAT rule names', () => {
    const row = { type: 'nat-rule', method: 'hide', 'original-source': 'net', 'translated-source': 'web' };
    const bad = { ...row, 'original-service': 'https' };
    for (const [rows, kept, dropped] of [
      [[{ ...row, name: 'n' }, { ...bad, name: 'n' }], 'n', 'n-2'],
      [[bad, row], 'NAT-2', 'NAT-1'],
    ]) {
      const { intermediateConfig, warnings } = parse({ 'nat-rulebase': { rulebase: rows } });
      expect(intermediateConfig.nat_rules.map((each) => each.name)).toEqual([kept]);
      expect(warnings.map((warning) => warning.message).join('\n')).toContain(`NAT rule "${dropped}"`);
    }
  });
});

describe('identity translation', () => {
  const identity = { type: 'nat-rule', name: 'same', method: 'hide', 'original-source': 'net', 'translated-source': 'net' };
  const zones = [{ name: 'trust', interfaces: [] }, { name: 'untrust', interfaces: [] }];

  it('turns a manual row into source-nat off', () => {
    const { intermediateConfig } = parse({ 'nat-rulebase': { rulebase: [identity] } });
    const { commands } = convertToSrxSetCommands({ ...intermediateConfig, zones });
    expect(commands.join('\n')).toContain('rule same then source-nat off');
    expect(commands.join('\n')).not.toContain('source-nat interface');
  });

  it('leaves out an automatic row whose hide address is unknown', () => {
    const { intermediateConfig, warnings } = parse({ 'nat-rulebase': { rulebase: [{ ...identity, 'auto-generated': true }] } });
    expect(intermediateConfig.nat_rules).toHaveLength(0);
    expect(warnings.map((warning) => warning.message).join('\n')).toMatch(/NAT rule "same".*hide address.*not converted/);
  });
});

describe('NAT with an FQDN object', () => {
  const fqdn = { uid: 'fq', type: 'dns-domain', name: '.example.com' };
  it.each(['original-source', 'original-destination', 'translated-destination'])('leaves the rule out for %s', (cell) => {
    const row = { type: 'nat-rule', name: 'n', method: 'hide', 'original-source': 'net', 'translated-source': 'web', [cell]: 'fq' };
    const { intermediateConfig, warnings } = parse({ 'nat-rulebase': { rulebase: [row] } }, [fqdn]);
    expect(intermediateConfig.nat_rules).toHaveLength(0);
    expect(warnings.map((warning) => warning.message).join('\n')).toMatch(/NAT rule "n".*FQDN.*not converted/);
  });
});

describe('an exemption that cannot be expressed', () => {
  it('is named as an exemption in the warning', () => {
    const row = { type: 'nat-rule', name: 'keep', method: 'hide', 'original-source': 'net', 'original-service': 'https', 'translated-source': 'orig' };
    const { warnings } = parse({ 'nat-rulebase': { rulebase: [row] } });
    expect(warnings.map((warning) => warning.message).join('\n')).toMatch(/NAT exemption "keep".*not converted.*was exempt.*translate/);
  });
});
