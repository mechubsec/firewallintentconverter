import { describe, it, expect } from 'vitest';
import { parsePanosConfig } from '../src/parsers/panos-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

const config = transport => `<config><devices><entry name="d"><deviceconfig><system><syslog><server-profile>
<entry name="p"><server><entry name="s1"><server>192.0.2.10</server><transport>${transport}</transport></entry></server></entry>
</server-profile></syslog></system></deviceconfig><vsys><entry name="vsys1"/></vsys></entry></devices></config>`;

describe('PAN-OS syslog transport', () => {
  it('accepts the upper-case value PAN-OS exports', () => {
    const { intermediateConfig } = parsePanosConfig(config('TCP'));
    expect(convertToSrxSetCommands(intermediateConfig).commands.join('\n'))
      .toContain('host 192.0.2.10 transport protocol tcp');
  });

  // SSL has no plain-TCP equivalent: it must not be downgraded without notice.
  it('still refuses SSL', () => {
    const { intermediateConfig } = parsePanosConfig(config('SSL'));
    expect(() => convertToSrxSetCommands(intermediateConfig)).toThrow(/transport/);
  });
});
