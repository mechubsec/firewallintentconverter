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
