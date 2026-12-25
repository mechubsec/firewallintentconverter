import { describe, it, expect } from 'vitest';
import { parseSrxConfig } from '../src/parsers/srx-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

describe('EVPN vrf-target round trip', () => {
  it('emits vrf-target once, not as vrf-import/vrf-export statements', () => {
    const { intermediateConfig } = parseSrxConfig([
      'set protocols evpn extended-vni-list 5001',
      'set switch-options route-distinguisher 192.0.2.1:1',
      'set switch-options vrf-target target:64500:1',
      'set vlans v100 vlan-id 100',
      'set vlans v100 vxlan vni 5001',
    ].join('\n'));
    const { commands } = convertToSrxSetCommands(intermediateConfig);
    expect(commands).toContain('set switch-options vrf-target target:64500:1');
    expect(commands.join('\n')).not.toMatch(/vrf-(import|export)/);
  });
});
