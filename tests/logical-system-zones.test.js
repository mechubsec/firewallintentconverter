/** Two logical systems that each have a zone called `trust` must not share it. */
import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';
import { separateLogicalSystemZones } from '../src/converters/logical-system-zones.js';
import { autoSplitRoutingContexts, detectCrossLsLinks } from '../public/utils/auto-split.js';
import { mergeConvert } from '../public/utils/engine.js';

const logicalSystem = (name, unit, otherZone) => {
  const root = `set logical-systems ${name}`;
  const policy = `${root} security policies from-zone trust to-zone ${otherZone} policy ${name}-out`;
  return [
    `${root} security zones security-zone trust interfaces ge-0/0/${unit}.0`,
    `${root} security zones security-zone ${otherZone} interfaces ge-0/0/${unit + 1}.0`,
    `${policy} match source-address any`,
    `${policy} match destination-address any`,
    `${policy} match application junos-https`,
    `${policy} then permit`,
    `${root} security nat source rule-set ${name}-rs from zone trust`,
    `${root} security nat source rule-set ${name}-rs to zone ${otherZone}`,
    `${root} security nat source rule-set ${name}-rs rule ${name}-nat match source-address 192.0.2.0/24`,
    `${root} security nat source rule-set ${name}-rs rule ${name}-nat then source-nat interface`,
    `${root} security screen ids-option ${name}-screen icmp ping-death`,
    `${root} security zones security-zone trust screen ${name}-screen`,
  ];
};
const parse = () => parseSrxConfig(
  [...logicalSystem('LS-A', 0, 'untrust'), ...logicalSystem('LS-B', 2, 'servers')].join('\n'),
).intermediateConfig;

describe('single-config conversion of clashing logical-system zones', () => {
  it('keeps each zone, policy, NAT rule-set and screen in its own logical system', () => {
    const source = parse();
    const before = structuredClone(source);
    const output = convertToSrxSetCommands(source);
    const text = output.commands.join('\n');

    expect(source).toEqual(before);
    expect(text).toContain('security-zone LS-A-trust interfaces ge-0/0/0.0');
    expect(text).toContain('security-zone LS-B-trust interfaces ge-0/0/2.0');
    expect(text).not.toMatch(/security-zone trust |from-zone trust$|zone trust$/m);
    expect(text).toMatch(/policy LS-A-out match from-zone LS-A-trust$/m);
    expect(text).toMatch(/policy LS-B-out match from-zone LS-B-trust$/m);
    expect(text).not.toMatch(/policy LS-A-out match from-zone LS-B-trust$/m);
    expect(text).toMatch(/from zone LS-A-trust$/m);
    expect(text).toMatch(/from zone LS-B-trust$/m);
    expect(text).toContain('security-zone LS-A-trust screen LS-A-screen');
    expect(text).toContain('security-zone LS-B-trust screen LS-B-screen');
    expect(output.warnings.map(warning => warning.message).join('\n')).toContain('"LS-B-trust"');
  });

  it('gives XML the same names', () => {
    const { xml } = buildSrxXml(parse());
    expect(xml).toContain('<name>LS-A-trust</name>');
    expect(xml).toContain('<name>LS-B-trust</name>');
    expect(xml).not.toContain('<name>trust</name>');
    expect(xml).not.toContain('>trust</');
  });

  it('does not reuse the name of an existing zone', () => {
    const config = {
      zones: [
        { name: 'trust', _logical_system: 'A' },
        { name: 'trust', _logical_system: 'B' },
        { name: 'A-trust', _logical_system: 'B' },
      ],
      security_policies: [{ name: 'p', _logical_system: 'A', src_zones: ['trust'], dst_zones: ['any'] }],
    };
    const result = separateLogicalSystemZones(config).config;
    expect(result.zones.map(zone => zone.name)).toEqual(['A-trust-2', 'B-trust', 'A-trust']);
    expect(result.security_policies[0].src_zones).toEqual(['A-trust-2']);
    expect(result.security_policies[0].dst_zones).toEqual(['A-trust-2']);
  });

  it.each([[['any']], [[]]])('limits a policy for zones %j to the zones of its own logical system', (zones) => {
    const { config } = separateLogicalSystemZones({
      zones: [
        { name: 'lan', _logical_system: 'A' }, { name: 'wan', _logical_system: 'A' },
        { name: 'servers', _logical_system: 'B' },
      ],
      security_policies: [{ name: 'p', _logical_system: 'A', src_zones: ['lan'], dst_zones: zones }],
    });
    expect(config.security_policies[0].dst_zones).toEqual(['lan', 'wan']);
  });

  it('leaves a config without clashes alone', () => {
    const config = { zones: [{ name: 'trust' }] };
    expect(separateLogicalSystemZones(config)).toEqual({ config, warnings: [] });
  });
});

describe('split into logical systems', () => {
  it('gives each slot only its own trust zone and keeps the source name', () => {
    const slots = autoSplitRoutingContexts(parse());
    for (const [index, unit] of [[0, 0], [1, 2]]) {
      const { zones, screen_config: screens } = slots[index].intermediateConfig;
      const trust = zones.filter(zone => zone.name === 'trust');
      expect(trust).toHaveLength(1);
      expect(trust[0].interfaces).toEqual([`ge-0/0/${unit}.0`]);
      expect(screens).toHaveLength(1);
    }
  });

  it.each(['set', 'xml'])('merge-converts to %s', async (format) => {
    const slots = autoSplitRoutingContexts(parse());
    const { output } = await mergeConvert(slots, detectCrossLsLinks(slots), format, {});
    const text = format === 'set' ? output.commands.join('\n') : output.xml;
    expect(text).toContain('trust');
    expect(text).not.toContain('LS-A-trust');
  });
});
