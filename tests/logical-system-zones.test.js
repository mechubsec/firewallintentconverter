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

  describe('rules never reach the zones of another logical system', () => {
    const zone = (name, system, port) => ({ name, interfaces: [`ge-0/0/${port}.0`], _logical_system: system });
    const zones = [zone('lan', 'A', 0), zone('wan', 'A', 1), zone('servers', 'B', 2), zone('dmz', 'B', 3)];
    const policy = (name, system, from, to) => ({
      name, _logical_system: system, action: 'allow', src_zones: from, dst_zones: to,
      src_addresses: ['any'], dst_addresses: ['any'], services: ['any'], applications: ['any'],
    });
    const nat = (name, system, type, rest) => ({
      name, _logical_system: system, type, src_addresses: ['any'], dst_addresses: ['198.51.100.10/32'], ...rest,
    });
    const outputs = (config) => {
      const full = { metadata: {}, address_objects: [], ...config };
      return { set: convertToSrxSetCommands(full).commands.join('\n'), xml: buildSrxXml(full).xml, warnings: convertToSrxSetCommands(full).warnings.map(item => item.message).join('\n') };
    };
    const natFromZones = text => [...new Set([...text.matchAll(/^set security nat \S+ rule-set \S+ from zone (\S+)$/gm)].map(match => match[1]))].sort();
    const natToZones = text => [...new Set([...text.matchAll(/^set security nat \S+ rule-set \S+ to zone (\S+)$/gm)].map(match => match[1]))].sort();

    it.each([['any', ['any']], ['no zones', undefined]])('source NAT for %s', (_label, wildcard) => {
      const rule = nat('hide', 'A', 'source', { src_zones: wildcard, dst_zones: wildcard, translated_src: { type: 'interface' } });
      const { set, xml } = outputs({ zones, security_policies: [], nat_rules: [rule] });
      expect(natFromZones(set)).toEqual(['lan', 'wan']);
      expect(natToZones(set)).toEqual(['lan', 'wan']);
      expect(xml.match(/<nat>[\s\S]*<\/nat>/)[0]).not.toMatch(/servers|dmz/);
    });

    it('destination NAT, once per zone it comes from', () => {
      const rule = nat('web', 'B', 'destination', { src_zones: ['any'], dst_zones: ['any'], translated_dst: '192.0.2.10' });
      const { set, xml } = outputs({ zones, security_policies: [], nat_rules: [rule] });
      expect(natFromZones(set)).toEqual(['dmz', 'servers']);
      expect(set.match(/^set security nat destination rule-set \S+ from zone /gm)).toHaveLength(2);
      expect(xml.match(/<nat>[\s\S]*<\/nat>/)[0]).not.toMatch(/lan|wan/);
    });

    it('static NAT is left out with a warning when the system has several zones', () => {
      const rule = nat('fixed', 'B', 'static', { src_zones: ['any'], dst_zones: ['any'], translated_dst: '192.0.2.10' });
      const { set, warnings } = outputs({ zones, security_policies: [], nat_rules: [rule] });
      expect(natFromZones(set)).not.toContain('lan');
      expect(set).not.toMatch(/static-nat prefix/);
      expect(warnings).toMatch(/Static NAT rule "fixed" skipped/);
    });

    it.each([
      ['two other systems with zones', zones],
      ['one other system with zones', zones.slice(0, 2)],
    ])('a system without zones gets an empty one (%s)', (_label, present) => {
      const config = {
        zones: present,
        security_policies: [policy('open', 'C', ['any'], ['any'])],
        nat_rules: [nat('hide', 'C', 'source', { src_zones: ['any'], dst_zones: ['any'], translated_src: { type: 'interface' } })],
      };
      const { set, xml, warnings } = outputs(config);
      expect(set).toMatch(/policy open match from-zone C-no-zones$/m);
      expect(set).not.toMatch(/(from|to)-zone (lan|wan|servers|dmz|any)\b/);
      expect(natFromZones(set)).toEqual(['C-no-zones']);
      expect(set).toMatch(/^set security zones security-zone C-no-zones$/m);
      expect(set).not.toMatch(/security-zone C-no-zones interfaces/);
      expect(xml.match(/<zones>[\s\S]*?<\/zones>/)[0]).toContain('<name>C-no-zones</name>');
      expect(warnings).toContain('"C"');
    });

    it('a rule that names a zone only another system has', () => {
      const { set, warnings } = outputs({ zones, security_policies: [policy('stray', 'B', ['lan'], ['servers'])] });
      expect(set).toMatch(/policy stray match from-zone B-lan$/m);
      expect(set).toMatch(/policy stray match to-zone servers$/m);
      expect(set).toMatch(/^set security zones security-zone A-lan interfaces ge-0\/0\/0\.0$/m);
      expect(set).not.toMatch(/security-zone B-lan interfaces/);
      expect(warnings).toContain('"lan"');
    });

    it('leaves rules without a logical system alone', () => {
      const added = policy('added', undefined, ['any'], ['any']);
      expect(separateLogicalSystemZones({ zones, security_policies: [added] }).config.security_policies[0].src_zones).toEqual(['any']);
    });
  });

  it('leaves a config without clashes alone', () => {
    const config = { zones: [{ name: 'trust' }] };
    expect(separateLogicalSystemZones(config)).toEqual({ config, warnings: [] });
  });
});

describe('merge of a config that was not split', () => {
  it.each(['set', 'xml'])('keeps the systems apart in %s', async (format) => {
    const source = parse();
    source.security_policies.push({ ...source.security_policies[0], name: 'stray', _logical_system: 'LS-C', src_zones: ['any'], dst_zones: ['any'] });
    const before = structuredClone(source);
    const slot = { id: 'one', label: 'ONE', lsName: 'ONE', intermediateConfig: source, interfaceMappings: {} };
    const { output } = await mergeConvert([slot], [], format, {});
    const text = format === 'set' ? output.commands.join('\n') : output.xml;
    expect(source).toEqual(before);
    expect(text).toContain('LS-A-trust');
    expect(text).toContain('LS-B-trust');
    expect(text).toContain('LS-C-no-zones');
    expect(output.warnings.filter(warning => warning.message.includes('"LS-C" has no zones'))).toHaveLength(1);
  });
});

describe('links from a config that was not split', () => {
  it.each(['set', 'xml'])('are left out with a warning in %s when their zone was renamed', async (format) => {
    const other = parseSrxConfig([
      'set security zones security-zone trust interfaces ge-0/0/8.0',
      'set security zones security-zone servers interfaces ge-0/0/9.0',
    ].join('\n')).intermediateConfig;
    const slots = [['ONE', parse()], ['TWO', other]].map(([lsName, intermediateConfig]) => ({ id: lsName, label: lsName, lsName, intermediateConfig, interfaceMappings: {} }));
    const { output } = await mergeConvert(slots, detectCrossLsLinks(slots), format, {});
    const text = format === 'set' ? output.commands.join('\n') : output.xml;
    expect(text).not.toMatch(/logical-systems ONE security zones security-zone trust\b/);
    expect(text.match(format === 'set' ? /security-zone servers interfaces lt-0\/0\/0/g : /<name>lt-0\/0\/0\.\d+<\/name>/g)).toHaveLength(2);
    expect(output.warnings.map(warning => warning.message).join('\n')).toContain('Link between "ONE" and "TWO" over zone "trust" left out');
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
