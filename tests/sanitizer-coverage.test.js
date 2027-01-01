/** Domain names, hostnames and AS numbers are hidden in every vendor's syntax, and come back. */
import { describe, expect, it } from 'vitest';
import { convertConfig, parseConfig, sanitizeConfig } from '../public/utils/engine.js';
import { restoreSanitized } from '../public/utils/address-map.js';

const LINES = [
  // SRX
  'set security address-book global address a dns-name www.acme.test',
  '    dns-name www.acme.test;',
  'set system domain-search acme.test',
  'set security ike gateway g dynamic hostname vpn.acme.test',
  'set policy-options policy-statement p then as-path-prepend "65001 65002"',
  // FortiGate
  '    set domain "acme.test" "b.acme.test"',
  'set fqdn www.acme.test',
  'set wildcard-fqdn "*.acme.test"',
  'set server "mail.acme.test"',
  'set remote-gw-ddns "vpn.acme.test"',
  'set ddns-domain "fw.acme.test"',
  // Huawei
  'bgp 65001',
  ' peer 10.0.0.1 as-number 65002',
  ' confederation id 65001',
  ' apply as-path 65001 65002 additive',
  ' address 0 fqdn www.acme.test',
  'dns domain acme.test',
  ' add domain *.acme.test',
  'info-center loghost log.acme.test',
  'ntp-service unicast-server ntp.acme.test',
  'sysname ACME-FW',
  // Cisco ASA
  ' fqdn www.acme.test',
  ' default-domain value acme.test',
  ' split-dns value acme.test b.acme.test',
  'smtp-server mail.acme.test',
  'bgp confederation identifier 65001',
  ' set as-path prepend 65001 65001',
  // PAN-OS, SonicWall, Check Point
  '<domain>acme.test</domain>',
  '<domain-name>acme.test</domain-name>',
  '<dns-suffix><member>acme.test</member><member>b.acme.test</member></dns-suffix>',
  'address-object fqdn web domain www.acme.test',
  '{"domain": "www.acme.test"}',
  '{"name": ".acme.test", "type": "dns-domain", "members": [".acme.test"]}',
];

describe('hiding domain names, hostnames and AS numbers', () => {
  it.each(LINES)('hides and restores %s', (line) => {
    const { sanitizedText, replacements } = sanitizeConfig(line);
    expect(sanitizedText).not.toMatch(/acme|6500\d/i);
    expect(restoreSanitized(sanitizedText, replacements)).toEqual({ text: line, unresolved: [] });
  });

  it.each([
    'set server "10.1.1.1"',
    ' match as-path 10',
    'set system ntp server 10.1.1.1 source-address ge-0/0/0.0',
  ])('leaves %s readable', (line) => {
    const { replacements } = sanitizeConfig(line);
    expect(replacements.filter(entry => ['domain', 'bgp'].includes(entry.type))).toEqual([]);
  });

  it('restores a Huawei config in converter output', async () => {
    const hidden = sanitizeConfig(`sysname ACME-FW
#
ip address-set web type object
 address 0 fqdn www.acme.test
#
bgp 65001
 peer 10.0.0.2 as-number 65002
#
`);
    expect(hidden.sanitizedText).not.toMatch(/acme|6500\d/i);
    const { intermediateConfig } = await parseConfig(hidden.sanitizedText, 'huawei');
    const { output } = await convertConfig(intermediateConfig, 'set');
    const { text, unresolved } = restoreSanitized(output.commands.join('\n'), hidden.replacements);
    expect(text).toContain('www.acme.test');
    expect(text).toContain('65002');
    expect(text).not.toMatch(/example-\d|42000\d{5}|sanitized-fw/);
    expect(unresolved).toEqual([]);
  });

  it('reports the device name when two merged configs have different ones', () => {
    const one = sanitizeConfig('sysname ONE');
    const two = sanitizeConfig('hostname TWO', [one.replacements]);
    expect(restoreSanitized('host-name sanitized-fw', [...one.replacements, ...two.replacements]).unresolved)
      .toEqual(['sanitized-fw']);
  });
});
