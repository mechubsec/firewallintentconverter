import { describe, it, expect } from 'vitest';
import { parseFortigateConfig } from '../src/parsers/fortigate-parser.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';

const dosPolicy = (id, iface) => `
    edit ${id}
        set interface "${iface}"
        config anomaly
            edit "udp_flood"
                set status enable
                set threshold ${id}000
            next
        end
    next`;

const convert = (...interfaces) => {
  const { intermediateConfig, warnings } = parseFortigateConfig(`
config system interface
    edit "wan1"
        set ip 203.0.113.1 255.255.255.0
    next
    edit "wan2"
        set ip 198.51.100.1 255.255.255.0
    next
    edit "dmz"
        set ip 192.0.2.1 255.255.255.0
    next
end
config system zone
    edit "outside"
        set interface "wan1" "wan2"
    next
end
config firewall policy
    edit 1
        set srcintf "dmz"
        set dstintf "outside"
        set srcaddr "all"
        set dstaddr "all"
        set service "ALL"
        set action accept
    next
end
config firewall DoS-policy${interfaces.map((iface, index) => dosPolicy(index + 1, iface)).join('')}
end
`);
  const { commands } = convertToSrxSetCommands(intermediateConfig);
  return {
    screens: intermediateConfig.screen_config,
    bindings: commands.filter(command => /^set security zones security-zone \S+ screen /.test(command)),
    warnings,
  };
};

describe('FortiGate DoS policy screen zone', () => {
  it('attaches the screen to the zone that holds the interface', () => {
    expect(convert('wan1').bindings).toEqual(['set security zones security-zone outside screen dos-policy-1']);
  });

  it('keeps the interface-named zone for an interface used directly in policies', () => {
    expect(convert('dmz').bindings).toEqual(['set security zones security-zone dmz screen dos-policy-1']);
  });

  it('attaches only the first screen of a zone and warns about the next', () => {
    const { screens, bindings, warnings } = convert('wan1', 'wan2');
    expect(bindings).toEqual(['set security zones security-zone outside screen dos-policy-1']);
    expect(screens[1].zone).toBe('');
    expect(warnings.find(warning => warning.element === 'screen/dos-policy-2')?.message)
      .toContain('already has screen dos-policy-1');
  });

  it('does not invent a zone for an interface that is in none', () => {
    const { screens, bindings, warnings } = convert('port9');
    expect(bindings).toEqual([]);
    expect(screens[0].zone).toBe('');
    expect(warnings.find(warning => warning.element === 'screen/dos-policy-1')?.message)
      .toContain('port9 is in no zone');
  });
});
