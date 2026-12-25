import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

describe('SRX custom application with protocol and port', () => {
  const { intermediateConfig } = parseSrxConfig([
    'set applications application web-alt protocol tcp',
    'set applications application web-alt destination-port 8081',
    'set security zones security-zone trust',
    'set security zones security-zone untrust',
    'set security policies from-zone trust to-zone untrust policy p match source-address any',
    'set security policies from-zone trust to-zone untrust policy p match destination-address any',
    'set security policies from-zone trust to-zone untrust policy p match application web-alt',
    'set security policies from-zone trust to-zone untrust policy p then permit',
  ].join('\n'));

  it('is defined once and stays matched by its policy', () => {
    const output = convertToSrxSetCommands(intermediateConfig).commands.join('\n');
    expect(output.match(/set applications application web-alt destination-port 8081/g)).toHaveLength(1);
    expect(output).toMatch(/policy p match application web-alt$/m);
    expect(output).not.toMatch(/^deactivate/m);
  });
});
