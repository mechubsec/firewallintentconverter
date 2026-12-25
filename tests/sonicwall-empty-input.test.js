import { describe, it, expect } from 'vitest';
import { parseSonicWallConfig } from '../src/parsers/sonicwall-parser.js';

const messages = text => parseSonicWallConfig(text).warnings.map(item => item.message).join('\n');

describe('SonicWall input that yields no rules', () => {
  it.each([
    ['empty JSON object', '{}'],
    ['endpoint list', JSON.stringify([{ endpoint: 'access-rules', body: { access_rules: [] } }])],
    ['unrelated text', 'hostname fw'],
  ])('warns for %s', (_label, text) => {
    expect(messages(text)).toContain('No access rules were read');
  });

  const exported = Buffer.from('buildNum=1&policyAction_0=1&password=hunter2&iface_name_0=X0&'.repeat(3)).toString('base64');

  it.each([['base64', exported], ['URL-encoded', encodeURIComponent(exported)]])('explains a %s .exp export', (_label, text) => {
    const result = messages(text);
    expect(result).toContain('.exp');
    expect(result).not.toContain('hunter2');
  });
});

describe('SonicWall untrusted names and keywords', () => {
  it('does not treat an Object prototype name as a built-in NAT service', () => {
    const { intermediateConfig } = parseSonicWallConfig('nat-policy ipv4 source any destination name "a" translated-destination name "b" service name "constructor"\n');
    expect(intermediateConfig.nat_rules).toEqual([]);
  });

  it('deactivates a rule with an unknown users list', () => {
    const { intermediateConfig } = parseSonicWallConfig('access-rule ipv4 from LAN to WAN action allow users only group Admins\n');
    expect(intermediateConfig.security_policies[0].disabled).toBe(true);
  });
});
