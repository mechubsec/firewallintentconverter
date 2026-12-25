/** SRX parser: a global policy limited to some zones stays limited to them. */
import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

const body = path => ['match source-address any', 'match destination-address any', 'match application any', 'then permit']
  .map(rest => `set security policies ${path} ${rest}`);
const GLOBAL = 'global policy g';
const policies = lines => parseSrxConfig(lines.join('\n')).intermediateConfig.security_policies.filter(policy => !policy._implicit);

describe('SRX parser: zones on a global policy', () => {
  it('keeps every from-zone and to-zone', () => {
    const [policy] = policies([
      ...['from-zone trust', 'from-zone guest', 'to-zone untrust'].map(zone => `set security policies ${GLOBAL} match ${zone}`),
      ...body(GLOBAL),
    ]);
    expect(policy).toMatchObject({ src_zones: ['trust', 'guest'], dst_zones: ['untrust'] });
  });

  it('uses any only when no zone is named', () => {
    expect(policies(body(GLOBAL))[0]).toMatchObject({ src_zones: ['any'], dst_zones: ['any'] });
  });

  it('ignores a deactivated zone', () => {
    const zones = ['trust', 'guest'].map(zone => `set security policies ${GLOBAL} match from-zone ${zone}`);
    const deactivate = rest => policies([...zones, ...body(GLOBAL), `deactivate security policies ${GLOBAL} match from-zone${rest}`])[0];
    expect(deactivate(' guest').src_zones).toEqual(['trust']);
    expect(deactivate('').src_zones).toEqual(['any']);
  });

  it('does not convert to a rule for all zones', () => {
    const { intermediateConfig } = parseSrxConfig([
      `set security policies ${GLOBAL} match from-zone trust to-zone untrust`, ...body(GLOBAL),
    ].join('\n'));
    const commands = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
    expect(commands).toMatch(/match from-zone trust\n.*match to-zone untrust/);
    expect(commands).not.toMatch(/global policy g match (from|to)-zone any/);
  });

  it('comes after the zone policies, as Junos looks them up', () => {
    const zonePolicy = 'from-zone trust to-zone untrust policy z';
    expect(policies([...body(GLOBAL), ...body(zonePolicy)]).map(policy => policy.name)).toEqual(['z', 'g']);
  });
});
