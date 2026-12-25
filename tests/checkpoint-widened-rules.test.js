import { describe, it, expect } from 'vitest';
import { parseCheckPointConfig } from '../src/parsers/checkpoint-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const dictionary = (extra = []) => [
  { uid: 'any', type: 'CpmiAnyObject', name: 'Any' },
  { uid: 'acc', type: 'RulebaseAction', name: 'Accept' },
  { uid: 'drp', type: 'RulebaseAction', name: 'Drop' },
  { uid: 'inn', type: 'RulebaseAction', name: 'Inner Layer' },
  { uid: 'web', type: 'host', name: 'web', 'ipv4-address': '192.0.2.10' },
  { uid: 'net', type: 'network', name: 'inside', subnet4: '198.51.100.0', 'mask-length4': 24 },
  { uid: 'https', type: 'service-tcp', name: 'https', port: '443' },
  ...extra,
];
const rule = (overrides = {}) => ({
  type: 'access-rule', name: 'r', source: ['any'], destination: ['web'], service: ['any'], action: 'acc', ...overrides,
});
const parse = (config, extra) => parseCheckPointConfig(JSON.stringify({ 'objects-dictionary': dictionary(extra), ...config }));
const one = (overrides, extra, top = {}) => parse({ rulebase: [rule(overrides)], ...top }, extra);
const messages = (warnings) => warnings.map((warning) => warning.message).join('\n');
const byName = (result, name) => result.intermediateConfig.security_policies.find((policy) => policy.name === name);

/** Asserts that rule `name` is deactivated in the intermediate config, set output and XML output. */
const expectDeactivated = (result, name = 'r') => {
  expect(byName(result, name).disabled).toBe(true);
  const { commands } = convertToSrxSetCommands(structuredClone(result.intermediateConfig));
  expect(commands).toContain(`deactivate security policies global policy ${name}`);
  const { xml } = buildSrxXml(structuredClone(result.intermediateConfig), {});
  expect(xml).toMatch(new RegExp(`<policy inactive="inactive">\\s*<name>${name}</name>`));
};

describe('Check Point rule cells that narrow a match', () => {
  const community = { uid: 'vpn', type: 'vpn-community-star', name: 'Branches' };

  it('deactivates an accept rule limited to a VPN community', () => {
    const result = one({ vpn: ['vpn'] }, [community]);
    expectDeactivated(result);
    expect(messages(result.warnings)).toMatch(/Rule "r" deactivated.*VPN.*Branches/);
  });

  it('deactivates a negated service instead of matching only that service', () => {
    const result = one({ service: ['https'], 'service-negate': true });
    expectDeactivated(result);
    expect(messages(result.warnings)).toMatch(/Rule "r" deactivated.*negated service/);
  });

  it('says a later allow could pass when a deny is deactivated', () => {
    const result = one({ action: 'drp', service: ['https'], 'service-negate': true });
    expectDeactivated(result);
    expect(messages(result.warnings)).toMatch(/later allow rule could now pass/);
  });

  it('leaves Any and Policy Targets cells active', () => {
    const result = one({ vpn: ['any'], content: ['any'], time: ['any'], 'install-on': ['pt'] },
      [{ uid: 'pt', type: 'Global', name: 'Policy Targets' }]);
    expect(byName(result, 'r').disabled).toBe(false);
    expect(one({ vpn: 'Any' }).intermediateConfig.security_policies[0].disabled).toBe(false);
  });

  it.each([
    ['content', { content: ['x'] }, { type: 'data-type-group', name: 'cards' }],
    ['time object', { time: ['x'] }, { type: 'time', name: 'nights' }],
    ['install-on', { 'install-on': ['x'] }, { type: 'simple-gateway', name: 'gw-branch' }],
    ['access role', { source: ['x', 'net'] }, { type: 'access-role', name: 'admins' }],
    ['Internet', { destination: ['x'] }, { type: 'Internet', name: 'All_Internet' }],
    ['group with exclusion', { source: ['x'] }, { type: 'group-with-exclusion', name: 'most', include: 'net', except: 'web' }],
    ['not converted', { destination: ['x'] }, { type: 'dynamic-object', name: 'dyn' }],
  ])('deactivates a rule with a %s condition', (label, overrides, object) => {
    const result = one(overrides, [{ uid: 'x', ...object }]);
    expectDeactivated(result);
    expect(messages(result.warnings)).toContain('Rule "r" deactivated');
  });

  it('finds an exclusion or unconverted member inside a group', () => {
    const result = one({ action: 'drp', source: ['outer'] }, [
      { uid: 'ex', type: 'group-with-exclusion', name: 'most', include: 'net', except: 'web' },
      { uid: 'outer', type: 'group', name: 'outer', members: ['ex', 'outer'] },
    ]);
    expectDeactivated(result);
  });

  it.each(['source', 'destination', 'service'])('deactivates an unresolved %s UID', (cell) => {
    const result = one({ action: 'drp', [cell]: ['missing-uid'] });
    expect(byName(result, 'r').disabled).toBe(true);
    expect(messages(result.warnings)).toMatch(/later allow rule could now pass/);
  });

  it('deactivates an Inner Layer rule whose layer is not in the export', () => {
    expectDeactivated(one({ action: 'inn', 'inline-layer': 'nolayer' }));
  });
});

describe('Check Point layers', () => {
  const layer = (rules, extra = {}) => ({ uid: 'lay', type: 'access-layer', name: 'sub', rulebase: rules, ...extra });
  const parent = rule({ name: 'p', source: ['net'], destination: ['any'], action: 'inn', 'inline-layer': 'lay' });
  const later = rule({ name: 'later', destination: ['any'] });
  const child = rule({ name: 'child' });
  const names = (result) => result.intermediateConfig.security_policies.map((policy) => policy.name);

  it('keeps the inline layer implicit cleanup ahead of later rules', () => {
    const result = parse({ rulebase: [parent, later] }, [layer([child])]);
    expect(names(result)).toEqual(['child', 'p cleanup', 'later']);
    const cleanup = byName(result, 'p cleanup');
    expect(cleanup).toMatchObject({ action: 'deny', disabled: false, src_addresses: ['inside'], dst_addresses: ['any'] });
  });

  it('adds no cleanup after an explicit catch-all or an accept cleanup action', () => {
    const catchAll = rule({ name: 'stop', destination: ['any'], action: 'drp' });
    expect(names(parse({ rulebase: [parent] }, [layer([child, catchAll])]))).toEqual(['child', 'stop']);
    expect(names(parse({ rulebase: [parent] }, [layer([child], { 'implicit-cleanup-action': 'accept' })]))).toEqual(['child']);
  });

  it('applies parent conditions to the children', () => {
    const result = parse({ rulebase: [{ ...parent, time: ['t'] }] }, [layer([child]), { uid: 't', type: 'time', name: 'nights' }]);
    expectDeactivated(result, 'child');
  });

  it('restricts an inline layer listed under access-layers to its parent', () => {
    const result = parse({ 'access-layers': [{ uid: 'main', name: 'Network', rulebase: [parent] }, layer([rule({ name: 'child', destination: ['any'] })])] });
    expect(names(result)).toEqual(['child']);
    expect(byName(result, 'child').src_addresses).toEqual(['inside']);
  });

  it('survives a layer that references itself and deactivates the looping rule', () => {
    const result = parse({ rulebase: [parent] }, [layer([rule({ name: 'loop', action: 'inn', 'inline-layer': 'lay' })])]);
    expect(byName(result, 'loop').disabled).toBe(true);
  });

  it('refuses inline layers that expand without bound', () => {
    const layers = Array.from({ length: 20 }, (_, depth) => ({
      uid: `l${depth}`, type: 'access-layer', name: `l${depth}`,
      rulebase: [0, 1, 2].map(() => rule({ action: 'inn', 'inline-layer': `l${depth + 1}` })),
    }));
    expect(() => parse({ rulebase: [rule({ action: 'inn', 'inline-layer': 'l0' })] }, layers)).toThrow(/inline layers/);
  });

  it('deactivates allows when several ordered layers must all accept', () => {
    const result = parse({ 'access-layers': [
      { uid: 'a', name: 'Network', rulebase: [rule({ name: 'allow-web' })] },
      { uid: 'b', name: 'App', rulebase: [rule({ name: 'block', action: 'drp' })] },
    ] });
    expectDeactivated(result, 'allow-web');
    expect(byName(result, 'block').disabled).toBe(false);
  });

  it('deactivates allows when a partial export misses earlier rules', () => {
    expectDeactivated(one({}, [], { from: 5, to: 5, total: 9 }));
  });

  it('warns when a partial export misses later rules', () => {
    const result = one({}, [], { from: 1, to: 1, total: 9 });
    expect(byName(result, 'r').disabled).toBe(false);
    expect(messages(result.warnings)).toMatch(/partial export/i);
  });
});

describe('Check Point automatic NAT without nat-rulebase rows', () => {
  const host = (settings) => ({ uid: 'srv', type: 'host', name: 'srv', 'ipv4-address': '192.0.2.20', 'nat-settings': { 'auto-rule': true, ...settings } });
  const lan = (settings) => ({ uid: 'lan', type: 'network', name: 'lan', subnet4: '198.51.100.0', 'mask-length4': 24, 'nat-settings': { 'auto-rule': true, ...settings } });
  const convert = (extra, rows) => {
    const result = parse({ rulebase: [], ...(rows ? { 'nat-rulebase': { rulebase: rows } } : {}) }, extra);
    const zones = [{ name: 'trust', interfaces: [] }, { name: 'untrust', interfaces: [] }];
    const { commands } = convertToSrxSetCommands({ ...structuredClone(result.intermediateConfig), zones });
    const { xml } = buildSrxXml({ ...structuredClone(result.intermediateConfig), zones }, {});
    return { ...result, commands: commands.join('\n'), xml };
  };

  it('builds a bidirectional static rule', () => {
    const { intermediateConfig, commands, xml } = convert([host({ method: 'static', 'ipv4-address': '203.0.113.20', 'install-on': 'All' })]);
    expect(intermediateConfig.nat_rules).toHaveLength(1);
    expect(commands).toMatch(/match destination-address 203\.0\.113\.20\/32/);
    expect(commands).toMatch(/static-nat prefix 192\.0\.2\.20\/32/);
    expect(xml).toContain('<static-nat>');
  });

  it('builds interface NAT for hide behind the gateway', () => {
    const { commands } = convert([lan({ method: 'hide', 'hide-behind': 'gateway' })]);
    expect(commands).toMatch(/match source-address 198\.51\.100\.0\/24/);
    expect(commands).toMatch(/then source-nat interface/);
  });

  it('builds pool NAT for hide behind an address', () => {
    const { commands } = convert([lan({ method: 'hide', 'hide-behind': 'ip-address', 'ipv4-address': '203.0.113.30' })]);
    expect(commands).toMatch(/source pool \S+ address 203\.0\.113\.30\/32/);
  });

  it('does not duplicate NAT the rulebase already lists', () => {
    const row = { type: 'nat-rule', name: 'auto', method: 'hide', 'auto-generated': true, 'original-source': 'lan', 'translated-source': 'web' };
    const { intermediateConfig } = convert([lan({ method: 'hide', 'hide-behind': 'gateway' })], [row]);
    expect(intermediateConfig.nat_rules).toHaveLength(1);
  });

  it('warns instead of converting NAT limited to one gateway', () => {
    const { intermediateConfig, warnings } = convert([host({ method: 'static', 'ipv4-address': '203.0.113.20', 'install-on': 'gw-branch' })]);
    expect(intermediateConfig.nat_rules).toHaveLength(0);
    expect(messages(warnings)).toMatch(/srv.*gw-branch/);
  });
});

describe('Check Point zones', () => {
  it('invents no zone when nothing needs one', () => {
    const result = one();
    expect(result.intermediateConfig.zones).toEqual([]);
    expect(byName(result, 'r').src_zones).toEqual([]);
    expect(messages(result.warnings)).toMatch(/zone unknown.*assign/i);
  });

  it('keeps an explicit placeholder zone for NAT, with a warning', () => {
    const result = one({}, [], { 'nat-rulebase': { rulebase: [{ type: 'nat-rule', method: 'hide', 'original-source': 'net', 'translated-source': 'web' }] } });
    expect(result.intermediateConfig.zones.map((zone) => zone.name)).toEqual(['checkpoint']);
    expect(result.warnings.find((warning) => /zone unknown/i.test(warning.message)).severity).toBe('warning');
  });
});

describe('Check Point gateway-scoped NAT rows and hostile shapes', () => {
  it('does not convert a NAT rule installed only on one gateway', () => {
    const row = { type: 'nat-rule', method: 'hide', 'original-source': 'net', 'translated-source': 'web', 'install-on': ['gw'] };
    const result = one({}, [{ uid: 'gw', type: 'simple-gateway', name: 'gw-branch' }], { 'nat-rulebase': { rulebase: [row] } });
    expect(result.intermediateConfig.nat_rules).toHaveLength(0);
    expect(messages(result.warnings)).toMatch(/NAT rule.*gw-branch.*not converted/);
  });

  it('walks a very long group chain without overflowing the stack', () => {
    const chain = Array.from({ length: 30000 }, (_, index) => ({
      uid: `g${index}`, type: 'group', name: `g${index}`, members: [index < 29999 ? `g${index + 1}` : 'web'],
    }));
    expect(() => one({ source: ['g0'] }, chain)).not.toThrow();
  });

  it('does not crash on a cell that is not an array', () => {
    expect(() => one({ source: 'net' })).not.toThrow();
  });
});
