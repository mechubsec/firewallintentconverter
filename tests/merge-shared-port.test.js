import { describe, expect, it } from 'vitest';
import { convertMergedToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildMergedSrxXml } from '../src/converters/srx-xml-builder.js';

const firewall = (lsName, interfaces, interfaceMappings = {}, extra = {}) => ({
  lsName,
  interfaceMappings,
  intermediateConfig: {
    zones: [{ name: `${lsName}-zone`, interfaces }],
    interfaces: interfaces.map(name => ({ name })),
    security_policies: [],
    ...extra,
  },
});

const sharedPortWarnings = result => result.warnings.filter(w => /both use SRX port/.test(w.message));

describe.each([
  ['set', convertMergedToSrxSetCommands],
  ['xml', buildMergedSrxXml],
])('merge with a shared SRX port (%s)', (_format, convert) => {
  it('warns, names both firewalls and keeps the ports', () => {
    const result = convert([firewall('edge-a', ['ethernet1/1']), firewall('edge-b', ['port1'])]);
    expect(sharedPortWarnings(result).map(w => w.message)).toEqual([
      'Firewalls "edge-a" and "edge-b" both use SRX port ge-0/0/0',
    ]);
    const output = result.xml ?? result.commands.join('\n');
    expect(output).not.toContain('ge-0/0/1');
  });

  it('warns for different units on one port and for user mappings', () => {
    const result = convert([
      firewall('edge-a', ['ethernet1/1.100']),
      firewall('edge-b', ['inside'], { inside: 'ge-0/0/0.200' }),
    ]);
    expect(sharedPortWarnings(result)).toHaveLength(1);
  });

  it('warns when two firewalls have an aggregate of the same name', () => {
    const lag = port => ({ lag_interfaces: [{ name: 'ae0', members: [port] }] });
    const result = convert([
      firewall('edge-a', ['ae0'], {}, lag('ethernet1/3')),
      firewall('edge-b', ['ae0'], {}, lag('ethernet1/4')),
    ]);
    expect(sharedPortWarnings(result).map(w => w.message)).toEqual([
      'Firewalls "edge-a" and "edge-b" both use SRX port ae0',
    ]);
  });

  it('does not warn when the ports differ', () => {
    const result = convert([
      firewall('edge-a', ['ethernet1/1', 'loopback.1']),
      firewall('edge-b', ['ethernet1/1', 'loopback.2'], { 'ethernet1/1': 'ge-0/0/1' }),
    ]);
    expect(sharedPortWarnings(result)).toEqual([]);
  });
});
