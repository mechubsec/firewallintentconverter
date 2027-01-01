import { describe, it, expect } from 'vitest';
import { parseGcpFirewallRules } from '../src/parsers/gcp-fw-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const convert = (allowed) => {
  const { intermediateConfig } = parseGcpFirewallRules(JSON.stringify([
    { name: 'r', network: 'n/vpc', sourceRanges: ['10.0.0.0/8'], allowed: [allowed] },
  ]));
  return {
    set: convertToSrxSetCommands(intermediateConfig).commands.join('\n'),
    xml: buildSrxXml(intermediateConfig).xml,
  };
};

describe('GCP whole-protocol rules', () => {
  // [GCP IPProtocol, application name, Junos protocol]
  it.each([
    ['tcp', 'tcp', 'tcp'],
    ['udp', 'udp', 'udp'],
    ['sctp', 'sctp', 'sctp'],
    ['esp', 'esp', 'esp'],
    ['ah', 'ah', 'ah'],
    ['ipip', 'ipip', 'ipip'],
    ['47', 'n-47', '47'],
  ])('%s becomes a protocol-only application in set and XML', (gcp, name, protocol) => {
    const { set, xml } = convert({ IPProtocol: gcp });
    expect(set).toMatch(new RegExp(`^set applications application ${name} protocol ${protocol}$`, 'm'));
    expect(set).toMatch(new RegExp(`policy r match application ${name}$`, 'm'));
    expect(set).not.toMatch(/destination-port|^deactivate/m);
    expect(xml).toMatch(new RegExp(`<application>\\s*<name>${name}</name>\\s*<protocol>${protocol}</protocol>\\s*</application>`));
    expect(xml).not.toContain('destination-port');
  });

  it('does not widen a rule whose port restriction cannot be read', () => {
    const { set, xml } = convert({ IPProtocol: 'tcp', ports: '443' });
    expect(set).toMatch(/^deactivate applications application /m);
    expect(xml).not.toContain('<protocol>tcp</protocol>');
  });
});
