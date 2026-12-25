import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';

describe('built-in SonicWall sample (earlier accepted layout)', () => {
  const { intermediateConfig } = parseSonicWallConfig(SAMPLE_CONFIGS.sonicwall_basic.xml);
  const set = convertToSrxSetCommands(intermediateConfig).commands.join('\n');

  it('keeps both NAT policies with their real match', () => {
    expect(set).toContain('rule LAN-Outbound-NAT match source-address 10.1.1.0/24');
    expect(set).toContain('rule LAN-Outbound-NAT then source-nat interface');
    expect(set).toContain('rule WebServer-DNAT match destination-address 203.0.113.1/32');
  });

  it('keeps the default deny active, the default route and predefined services', () => {
    expect(set).not.toMatch(/^deactivate/m);
    expect(set).toContain('static route 0.0.0.0/0 next-hop 203.0.113.2');
    expect(set).not.toContain('-custom');
  });
});
