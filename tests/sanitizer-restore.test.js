import { describe, expect, it } from 'vitest';
import { convertConfig, parseConfig, sanitizeConfig } from '../public/utils/engine.js';
import { hiddenTextRefusal, isLegacyTable, replaceAddresses, restoreSanitized } from '../public/utils/address-map.js';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';

const restore = (text, table) => restoreSanitized(text, table).text;
const roundtrip = (text, otherTables) => {
  const result = sanitizeConfig(text, otherTables);
  const { text: restored, unresolved } = restoreSanitized(result.sanitizedText, result.replacements);
  return { ...result, restored, unresolved };
};
const NAME_LOSSES = {
  medium: [
    'set security nat destination pool dnat-pool-inbound-nat-web address 192.168.100.10/32',
    'set security nat destination pool dnat-pool-inbound-nat-web address port 443',
    'set security nat destination rule-set untrust-to-untrust rule inbound-nat-web match destination-address 192.168.100.10/32',
    'set security nat destination rule-set untrust-to-untrust rule inbound-nat-web then destination-nat pool dnat-pool-inbound-nat-web',
  ],
  complex: [
    'set security address-book global address cdn-external dns-name cdn.acmecorp.example.com',
    'set security policies global policy block-threat-feeds match source-address any',
    'set security policies global policy dmz-outbound-updates then permit application-services security-intelligence-policy secIntel-policy',
    'set security policies global policy old-test-rule then permit application-services security-intelligence-policy secIntel-policy',
    'set security policies global policy outbound-web then permit application-services security-intelligence-policy secIntel-policy',
    'set security policies global policy trust-to-dns then permit application-services security-intelligence-policy secIntel-policy',
  ],
  edgeCases: [
    'set security address-book global address cdn-edge dns-name edge.cdn.example.com',
    'set security address-book global address cloud-api dns-name api.cloudservice.example.com',
  ],
  realworld: [
    'set firewall family inet filter PBF-FILTER term guest-wifi-isp2 from source-address 10.10.10.0/24',
    'set security address-book global address Cloud-Panorama dns-name panorama.mgmt.example.com',
    'set security address-book global address ldap-mfa.idp.example.com dns-name ldap-mfa.idp.example.com',
    'set security address-book global address ldap.idp.example.com dns-name ldap.idp.example.com',
    'set security nat destination pool dnat-pool-NAT-WebApp-Inbound address 192.168.0.8/32',
    'set security nat destination rule-set Internet-Side-to-Internet-Side rule NAT-WebApp-Inbound match destination-address 198.51.100.10/32',
    'set security nat destination rule-set Internet-Side-to-Internet-Side rule NAT-WebApp-Inbound then destination-nat pool dnat-pool-NAT-WebApp-Inbound',
    'set security policies global policy ALLOW-MGT-from-Local-LAN match application junos-http',
    'set security policies global policy ALLOW-MGT-from-Local-LAN match application junos-https',
    'set security policies global policy ALLOW-MGT-from-Local-LAN match application junos-icmp-all',
    'set security policies global policy ALLOW-MGT-from-Local-LAN match application junos-ping',
    'set security policies global policy ALLOW-MGT-from-Local-LAN match application junos-ssh',
    'set security policies global policy DROP-Inbound-Bulletproof-High-Risk match source-address any',
    'set security policies global policy DROP-Outbound-Bulletproof-High-Risk match destination-address any',
  ],
  gcp_fw_complex: [
    'set security policies global policy prod-allow-backend-to-cloudsql-sa match destination-address sa-cloudsql-sa',
    'set security policies global policy prod-allow-frontend-to-backend-sa match destination-address sa-backend-sa',
  ],
};
const addressPairs = ({ replacements }) => Object.fromEntries(replacements
  .filter(entry => entry.type === 'private_ip' || entry.type === 'public_ip' || entry.type === 'ipv6')
  .map(entry => [entry.original, entry.placeholder]));
const toNumber = address => address.split('.').reduce((sum, octet) => sum * 256 + Number(octet), 0);
const inBlock = (address, cidr) => {
  const [base, prefix] = cidr.split('/');
  const size = 2 ** (32 - Number(prefix));
  return Math.floor(toNumber(address) / size) === Math.floor(toNumber(base) / size);
};

describe('address mapping', () => {
  it('keeps containment, offsets and prefix length for nested and overlapping blocks', () => {
    const text = 'a 172.16.0.0/16\nb 172.16.5.0/24\nc 172.16.5.9\nd 172.0.0.0/8\ne 10.0.0.0/8\nf 10.100.0.1\ng 8.8.0.0/16';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    const lines = result.sanitizedText.split('\n').map(line => line.split(' ')[1]);
    const [wide, narrow, host, , supernet, member] = lines;
    expect(wide.endsWith('/16') && narrow.endsWith('/24') && supernet.endsWith('/8')).toBe(true);
    expect(inBlock(narrow.split('/')[0], wide)).toBe(true);
    expect(inBlock(host, narrow)).toBe(true);
    expect(host.endsWith('.9')).toBe(true);
    expect(inBlock(member, supernet)).toBe(true);
    // A host inside only a supernet must not keep its original offset.
    expect(member.split('.').slice(1).join('.')).not.toBe('100.0.1');
  });

  it('maps addresses that a converter derives from a block', () => {
    const text = 'set ip 172.20.7.33 255.255.255.0\nacl 192.168.9.64 0.0.0.63\nnet 10.99.3.1/31\nhost 10.99.4.7/32\nhw ip address 10.55.6.7 24';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    const derived = (match, size, offset) => {
      const value = Math.floor(toNumber(match) / size) * size + offset;
      return [24, 16, 8, 0].map(shift => Math.floor(value / 2 ** shift) % 256).join('.');
    };
    const pairs = addressPairs(result);
    const back = address => restore(address, result.replacements);
    expect(back(derived(pairs['172.20.7.33'], 256, 0))).toBe('172.20.7.0');
    expect(back(derived(pairs['172.20.7.33'], 256, 254))).toBe('172.20.7.254');
    expect(back(derived(pairs['192.168.9.64'], 64, 62))).toBe('192.168.9.126');
    expect(back(derived(pairs['10.55.6.7'], 256, 0))).toBe('10.55.6.0');
    expect(back(derived(pairs['10.99.3.1'], 2, 0))).toBe('10.99.3.0');
  });

  it.each([
    'range 10.4.0.250 10.4.1.5',
    'address-range 10.4.0.250-10.4.1.5',
    'set start-ip 10.4.0.250\n  set end-ip 10.4.1.5',
    'range-address 10.4.0.250 to 10.4.1.5',
  ])('keeps a range contiguous: %s', (text) => {
    const result = roundtrip(text);
    const pairs = addressPairs(result);
    expect(toNumber(pairs['10.4.1.5']) - toNumber(pairs['10.4.0.250'])).toBe(11);
    expect(result.restored).toBe(text);
  });

  it.each([
    'net 10.0.0.0/8 10.0.0.0/9 10.128.0.0/9 10.128.3.4',
    'net 10.0.0.0/15 10.0.0.0/16 10.1.0.0/16 10.1.2.3',
    'net 10.0.0.0/15 10.1.0.0/16 10.1.255.255',
  ])('handles supernets with no room to reposition their blocks: %s', (text) => {
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText).not.toBe(text);
  });

  it('keeps one placeholder per address around a supernet written with host bits', () => {
    const lines = ['if 10.0.1.1/8'];
    for (let i = 0; i < 700; i += 1) lines.push(`h 10.${1 + (i >> 8)}.${i % 256}.7`);
    const result = roundtrip(lines.join('\n'));
    expect(result.restored).toBe(lines.join('\n'));
  });

  it('moves the ends of a summary range with its block, and a wide range as one piece', () => {
    const whole = roundtrip('range 10.0.0.0-10.255.255.255\nh 10.1.2.3');
    expect(whole.sanitizedText).toMatch(/ (\d+)\.0\.0\.0-\1\.255\.255\.255\n/);
    expect(whole.sanitizedText).not.toMatch(/\.1\.2\.3$/);
    expect(whole.restored).toBe('range 10.0.0.0-10.255.255.255\nh 10.1.2.3');
    for (const [from, to] of [['10.1.255.254', '10.2.0.1'], ['10.0.0.200', '10.3.0.9'], ['10.1.0.5', '10.200.0.9']]) {
      const result = roundtrip(`set start-ip ${from}\n set end-ip ${to}`);
      const pairs = addressPairs(result);
      expect(toNumber(pairs[to]) - toNumber(pairs[from])).toBe(toNumber(to) - toNumber(from));
      expect(result.restored).toBe(`set start-ip ${from}\n set end-ip ${to}`);
    }
  });

  it('uses only never-routed placeholders', () => {
    const result = roundtrip('a 10.1.1.1 8.8.8.8 172.16.0.0/12 2620:fe::9 fd00::1/48');
    for (const address of Object.values(addressPairs(result))) {
      expect(address).toMatch(/^(24[1-9]|25[0-3])\.|^fec0:/);
    }
  });

  it('keeps lone hosts of one /24 together', () => {
    const result = roundtrip('h 10.1.1.5\nh 10.1.1.200\nh 2620:fe::5\nh 2620:fe::9:9');
    const pairs = addressPairs(result);
    expect(pairs['10.1.1.200']).toBe(pairs['10.1.1.5'].replace(/5$/, '200'));
    const network = pairs['10.1.1.5'].replace(/5$/, '0');
    expect(restore(`${network}/24`, result.replacements)).toBe('10.1.1.0/24');
  });

  it.each([
    ['{"mask-length4": 16, "name": "n", "subnet4": "10.7.3.1"}'],
    ['{"subnet-mask": "255.255.0.0", "subnet4": "10.7.3.1"}'],
    ['{"subnet4": "10.7.3.1", "name": "n", "mask-length4": 16}'],
    ['<ipaddr>10.7.3.1</ipaddr><subnet>16</subnet>'],
    ['<subnet>16</subnet>\n  <ipaddr>10.7.3.1</ipaddr>'],
  ])('reads a mask written away from its address: %s', (text) => {
    const result = roundtrip(text);
    const [a, b] = addressPairs(result)['10.7.3.1'].split('.');
    expect(restoreSanitized(`${a}.${b}.0.0/16`, result.replacements)).toEqual({ text: '10.7.0.0/16', unresolved: [] });
    expect(result.restored).toBe(text);
  });

  it('restores names with dotted suffixes', () => {
    const text = 'policy allow-10.1.1.5.2 v1.10.1.1.5 host_10.1.1.5.example';
    expect(roundtrip(text).restored).toBe(text);
  });

  it('replaces the whole of an IPv6 address with an embedded IPv4 address', () => {
    const text = 'a 2620:1:2::10.1.1.1\nb ::ffff:192.168.1.1\nc 2001:db8::10.9.9.9';
    const result = roundtrip(text);
    expect(result.sanitizedText).not.toMatch(/2620|10\.1\.1|192\.168|10\.9\.9/);
    expect(result.restored).toBe(text);
  });

  it('keeps hosts apart from the offsets of a supernet written on a host', () => {
    const result = roundtrip('if 10.1.1.1/8\nh 10.200.2.3');
    expect(result.sanitizedText).not.toMatch(/\.200\.2\.3/);
    const [first] = addressPairs(result)['10.1.1.1'].split('.');
    expect(restoreSanitized(`${first}.0.0.0/8`, result.replacements)).toEqual({ text: '10.0.0.0/8', unresolved: [] });
  });

  it('reports, and leaves alone, everything it cannot restore exactly', () => {
    const { replacements } = sanitizeConfig('h 10.1.1.5\nn 10.0.0.0/8');
    const [a] = addressPairs({ replacements })['10.1.1.5'].split('.');
    const output = `${a}.0.0.0/4 ${a}.99.99.99 250.1.2.3/32 fec0::77 250_1_2_3`;
    const result = restoreSanitized(output, replacements);
    expect(result.text).toBe(output);
    expect(result.unresolved).toEqual([`${a}.0.0.0/4`, `${a}.99.99.99`, '250.1.2.3/32', 'fec0::77', '250_1_2_3']);
    expect(restoreSanitized(output, null).unresolved).toHaveLength(5);
    const masks = 'x 255.255.255.0 240.0.0.0/4 255.255.255.255/32 252.0.0.0 192.0.2.1';
    expect(restoreSanitized(masks, replacements)).toEqual({ text: masks, unresolved: [] });
  });

  it('reports a narrower prefix on a supernet: its contents were repositioned', () => {
    const result = roundtrip('n 10.0.0.0/8');
    const derived = addressPairs(result)['10.0.0.0'];
    expect(restoreSanitized(`${derived}/16`, result.replacements).unresolved).toEqual([`${derived}/16`]);
  });

  it.each([
    ['10.0.0.5-192.168.1.20'],
    ['9.255.255.250-10.0.0.5'],
    ['1.0.0.0-126.255.255.255'],
  ])('hides the ends of %s, keeps their order and leaves a guard between them', (range) => {
    const [from, to] = range.split('-');
    for (const text of [`r ${range}\nset start-ip ${from}\n set end-ip ${to}`, `# from ${from} to ${to}`]) {
      const result = roundtrip(text);
      for (const end of [from, to]) expect(result.sanitizedText).not.toMatch(new RegExp(`(?<![\\d.])${end}(?![\\d])`));
      expect(result.restored).toBe(text);
      const pairs = addressPairs(result);
      expect(toNumber(pairs[to]) - toNumber(pairs[from])).toBeGreaterThan(256);
      // What a converter would derive across the middle: the block right after the lower end.
      const middle = pairs[from].split('.').map(Number);
      const guard = toNumber(`${middle[0]}.${middle[1]}.${middle[2]}.0`) + 256;
      const address = [24, 16, 8, 0].map(shift => Math.floor(guard / 2 ** shift) % 256).join('.');
      for (const derived of [`${address}/24`, address, pairs[from].replace(/\d+\.\d+$/, '0.0/16')]) {
        expect(restoreSanitized(derived, result.replacements).unresolved, derived).toEqual([derived]);
      }
    }
  });

  it('keeps order and guards for ranges that share an end, whatever the order written', () => {
    const [a, b, c] = ['10.0.0.5', '45.1.1.1', '192.168.1.20'];
    const result = roundtrip(`r ${b}-${c}\nr ${a}-${b}\nsubnet 192.168.0.0/16\nnet 10.0.0.0/8`);
    const pairs = addressPairs(result);
    expect(toNumber(pairs[b]) - toNumber(pairs[a])).toBeGreaterThan(256);
    expect(toNumber(pairs[c]) - toNumber(pairs[b])).toBeGreaterThan(256);
    expect(result.unresolved).toEqual([]);
  });

  it('keeps the guard of another slot\'s table empty', () => {
    const first = sanitizeConfig('r 10.0.0.5-45.1.1.1');
    const second = sanitizeConfig('h 172.16.0.1', [first.replacements]);
    const low = toNumber(addressPairs(first)['10.0.0.5']);
    expect(toNumber(addressPairs(second)['172.16.0.1']) - low).toBeGreaterThan(256);
  });

  it.each(['backend', 'endpoint', 'extend', 'restart', 'arrange'])('does not read "%s" as a range word', (word) => {
    const result = roundtrip(`h 10.1.0.5 ${word} 10.2.0.9`);
    expect(result.replacements.filter(entry => entry.type === 'ip_block').map(entry => entry.placeholder.split('/')[1])).toEqual(['24', '24']);
  });

  it.each(['set end-ip', '"ipv4-address-last":', 'endip', '"endIpAddress":', 'to', '-'])('reads "%s" as a range word', (word) => {
    const result = roundtrip(`h 10.1.0.5 ${word} 10.2.0.9`);
    const pairs = addressPairs(result);
    expect(toNumber(pairs['10.2.0.9']) - toNumber(pairs['10.1.0.5'])).toBe(65536 + 4);
  });

  const eights = Array.from({ length: 30 }, (_, i) => `address d${i} ${i + 1}.0.0.0/8`);

  it('leaves empty /8s written when the slots run out, and gives those with contents the slots', () => {
    const text = [...eights, 'h 30.1.2.3', 'h 29.1.2.3', 'h 99.1.2.3'].join('\n');
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText).not.toContain(' 30.0.0.0/8');
    expect(result.sanitizedText).not.toContain(' 29.0.0.0/8');
    expect(result.sanitizedText).not.toContain('99.1.2.3');
    expect(result.sanitizedText).toContain(' 28.0.0.0/8');
  });

  it('names the block when those with contents do not fit', () => {
    const text = [...eights, ...Array.from({ length: 12 }, (_, i) => `h ${i + 1}.1.2.3`)].join('\n');
    expect(() => sanitizeConfig(text)).toThrow(/no free placeholder range for 1[12]\.0\.0\.0\/8/);
  });

  it('allocates around 30,000 taken intervals quickly', () => {
    const text = Array.from({ length: 30000 }, (_, i) => `h 241.${(i >> 8) % 256}.${i % 256}.1 10.9.${i % 256}.1 45.${(i >> 8) % 256}.${i % 256}.1`).join('\n');
    const started = Date.now();
    sanitizeConfig(text);
    expect(Date.now() - started).toBeLessThan(10000);
  }, 60000);

  it.each(['h 10.0.0.1/0', 'h 10.1.2.3/4', 'h 10.1.2.3 0.0.0.0 10.9.9.9/7', 'h 2001:470::5/8'])('restores a host written with a very short mask: %s', (text) => {
    const { text: hidden, replacements } = replaceAddresses(text);
    expect(hidden).not.toMatch(/10\.1\.2\.3|10\.0\.0\.1|10\.9\.9\.9|2001:470/);
    expect(restoreSanitized(hidden, replacements)).toEqual({ text, unresolved: [] });
  });

  it('keeps what lies inside a range across a /8 inside it, and the rest outside', () => {
    let seed = 7;
    const random = (limit) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % limit; };
    const host = first => `${first}.${random(3)}.${random(3)}.${1 + random(250)}`;
    const end = first => [`${first}.0.0.0`, `${first}.255.255.255`, `${first}.1.0.0`, `${first}.0.255.255`, host(first)][random(5)];
    const net = () => `${1 + random(14)}.${random(2)}.0.0/${16 + random(5)}`;
    const wide = () => `${1 + random(14)}.0.0.0/${8 + random(8)}`;
    /** First and last address of everything after the range, and which of them lie inside it. */
    const inside = (text) => {
      const [low, high, ...rest] = text.match(/\d+\.\d+\.\d+\.\d+(\/\d+)?/g).map((token) => {
        const [address, prefix = 32] = token.split('/');
        return [toNumber(address), toNumber(address) + 2 ** (32 - prefix) - 1];
      });
      return rest.map(edges => edges.map(value => value >= low[0] && value <= high[0]));
    };
    for (let run = 0; run < 600; run += 1) {
      const others = Array.from({ length: 2 + random(8) }, () => [() => host(1 + random(14)), net, wide][random(3)]());
      const text = `range ${end(1 + random(6))} ${end(7 + random(7))}\nset ${others.join('\nset ')}`;
      let result;
      try { result = replaceAddresses(text); } catch (error) { expect(error.message).toMatch(/no free placeholder range/); continue; }
      expect(restoreSanitized(result.text, result.replacements), text).toEqual({ text, unresolved: [] });
      expect(inside(result.text), `${text}\n${result.text}`).toEqual(inside(text));
    }
  });

  it('still hides a list of all public networks next to a range across a /8', () => {
    const text = 'range 1.0.0.0 9.255.255.255\nset 0.0.0.0/5\nset 8.0.0.0/7\nset 10.0.0.0/8\nset 11.0.0.0/8\nset 12.0.0.0/6\nset 172.0.0.0/12\nset 172.32.0.0/11\nset 172.64.0.0/10\nset 172.128.0.0/9\nset 173.0.0.0/8\nset 192.0.0.0/9\nset 192.128.0.0/11\nset 192.160.0.0/13\nset 192.169.0.0/16\nset 192.170.0.0/15\nset 192.172.0.0/14\nset 192.176.0.0/12\nset 192.192.0.0/10\nset 193.0.0.0/8\nset 10.1.1.1\nset 192.168.1.1';
    const { text: hidden, replacements } = replaceAddresses(text);
    // 192.0.0.0 is also a netmask, so it stays.
    expect(hidden).not.toMatch(/ (?:1|9|10|11|172|173|192(?!\.0\.0\.0)|193)\./);
    expect(restoreSanitized(hidden, replacements)).toEqual({ text, unresolved: [] });
  });

  it('restores interface names in converted output', async () => {
    const source = 'set interfaces uplink-core unit 0 family inet address 10.1.1.1/24\nset security zones security-zone branch-office interfaces uplink-core.0';
    const { sanitizedText, replacements } = sanitizeConfig(source);
    expect(replacements).toContainEqual({ type: 'interface', placeholder: 'intf-0', original: 'uplink-core', restore: true });
    const convert = async text => (await convertConfig((await parseConfig(text)).intermediateConfig, 'set')).output.commands.join('\n');
    const hidden = await convert(sanitizedText);
    expect(hidden).toContain('intf-0');
    const { text, unresolved } = restoreSanitized(hidden, replacements);
    expect(unresolved).toEqual([]);
    expect(text).toContain('uplink-core');
    expect(text).not.toMatch(/intf-\d/);
  });

  it('refuses a name placeholder only when the name it stands for is gone', () => {
    const state = { hiddenText: 'x', sanitizationTable: [{ type: 'zone', placeholder: 'zone-0', original: 'branch-office', restore: true }] };
    expect(hiddenTextRefusal('security-zone zone-0', state)).toMatch(/still holds placeholders/);
    expect(hiddenTextRefusal('security-zone zone-0\nsecurity-zone branch-office', state)).toBeNull();
    expect(hiddenTextRefusal('security-zone zone-01', state)).toBeNull();
  });

  it('knows a table saved by an earlier version by its missing blocks', () => {
    expect(isLegacyTable([{ type: 'private_ip', placeholder: '10.0.0.1', original: '192.168.7.7', restore: true }])).toBe(true);
    expect(isLegacyTable(replaceAddresses('h 192.168.7.7').replacements)).toBe(false);
    expect(isLegacyTable([{ type: 'zone', placeholder: 'zone-1', original: 'dmz', restore: true }])).toBe(false);
    expect(isLegacyTable(null)).toBe(false);
  });

  it('reports a prefix wider than the block its address belongs to', () => {
    const result = roundtrip('h 10.1.1.5');
    const network = addressPairs(result)['10.1.1.5'].replace(/\.\d+\.5$/, '.0.0');
    expect(restoreSanitized(`${network}/16`, result.replacements).unresolved).toEqual([`${network}/16`]);
  });

  it('never restores a 240/4 address that was in the source to something else', () => {
    const result = roundtrip('a 241.0.0.5 10.1.1.5');
    expect(addressPairs(result)['10.1.1.5']).not.toMatch(/^241\.0\.0\./);
    expect(result.restored).toBe('a 241.0.0.5 10.1.1.5');
    expect(result.unresolved).toEqual(['241.0.0.5']);
  });

  it('gives every merged slot its own placeholders and names', () => {
    const first = 'object network web\n host 10.1.1.5';
    const second = 'object network db\n host 192.168.1.5';
    const one = roundtrip(first);
    const two = roundtrip(second, [one.replacements]);
    const table = [...one.replacements, ...two.replacements];
    expect(restoreSanitized(`${one.sanitizedText}\n${two.sanitizedText}`, table))
      .toEqual({ text: `${first}\n${second}`, unresolved: [] });
  });

  it('reports a placeholder that two joined tables disagree on', () => {
    const table = ['10.1.1.1', '10.2.2.2'].map(original => (
      { type: 'private_ip', placeholder: '10.0.0.1', original, restore: true }));
    expect(restoreSanitized('h 10.0.0.1', table)).toEqual({ text: 'h 10.0.0.1', unresolved: ['10.0.0.1'] });
  });

  it('round-trips random mixtures of blocks, ranges and hosts without reusing a placeholder', () => {
    let seed = 1;
    const random = limit => (seed = (seed * 48271) % 2147483647) % limit;
    const host = () => `10.${random(3)}.${[0, 1, 255][random(3)]}.${[0, 1, 5, 255][random(4)]}`;
    const forms = [
      host,
      () => `${host()}/${[8, 9, 12, 15, 16, 17, 23, 24, 31, 32][random(10)]}`,
      () => `${host()}-${host()}`,
      () => `172.${16 + random(3)}.${random(2)}.1/${[12, 16, 24][random(3)]}`,
      () => `${1 + random(3) * 40}.${random(2)}.0.${random(3)}/${[8, 15, 24, 32][random(4)]}`,
      () => `2620:${random(3)}:${random(2)}::${random(3)}/${[32, 48, 64, 128][random(4)]}`,
    ];
    for (let round = 0; round < 2000; round += 1) {
      const text = Array.from({ length: 1 + random(8) }, () => `x ${forms[random(forms.length)]()}`).join('\n');
      const result = roundtrip(text);
      expect(result.restored).toBe(text);
      expect(result.unresolved).toEqual([]);
      const entries = result.replacements.filter(entry => entry.type !== 'ip_block');
      expect(new Set(entries.map(entry => entry.placeholder)).size)
        .toBe(new Set(entries.map(entry => `${entry.placeholder} ${entry.original}`)).size);
    }
  });

  it('handles more than 300 public and private hosts without collisions', () => {
    const lines = [];
    for (let i = 0; i < 1000; i += 1) lines.push(`h 10.0.${i >> 8}.${i % 256} 45.${i >> 8}.${i % 256}.9`);
    const text = lines.join('\n');
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    const placeholders = Object.values(addressPairs(result));
    expect(new Set(placeholders).size).toBe(placeholders.length);
  });

  it('keeps IPv6 subnets, including forms the converter rewrites', () => {
    const text = 'a 2620:fe:1::5/64\nb 2620:fe:1::/48\nc 2620:00FE:0001:0000:0000:0000:0000:0009\nd fd12:3456::1:2';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText).not.toMatch(/2620|fd12/i);
    const host = addressPairs(result)['2620:fe:1::5'];
    const network = host.replace(/::5$/, '::');
    expect(restore(`${network}/64`, result.replacements)).toBe('2620:fe:1::/64');
  });

  it('restores names and addresses in one pass, on token boundaries', () => {
    const table = [
      { type: 'object', placeholder: 'obj-1', original: 'web', restore: true },
      { type: 'object', placeholder: 'obj-10', original: 'obj-1', restore: true },
      { type: 'private_ip', placeholder: '10.0.0.1', original: '10.0.0.10', restore: true },
      { type: 'private_ip', placeholder: '10.0.0.10', original: '10.0.0.1', restore: true },
      { type: 'description', placeholder: '(sanitized)', original: 'secret text' },
    ];
    expect(restore('obj-1 obj-10 obj-1-obj-10 xobj-1 10.0.0.1 10.0.0.10 110.0.0.1 (sanitized)', table))
      .toBe('web obj-1 web-obj-1 xobj-1 10.0.0.10 10.0.0.1 110.0.0.1 (sanitized)');
  });

  it('restores addresses inside names, and cleans restored names for Junos', () => {
    const text = 'object network h-10.1.2.3\n host 10.1.2.3\nobject network My_Net';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText).not.toContain('10.1.2.3');
    const spaced = [{ type: 'object', placeholder: 'obj-0', original: 'Backup IP list', restore: true }];
    expect(restore('obj-0', spaced)).toBe('Backup-IP-list');
  });

  it('maps a supernet by its own block even when its first address is also a smaller one', () => {
    const text = 'range 10.0.0.0-10.255.255.255\nnet 10.0.0.0/24\nroute 10.0.0.0/8';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText.split('\n')[2]).toMatch(/\.0\.0\.0\/8$/);
  });

  it('keeps JSON intact and interface addresses literal', () => {
    const json = sanitizeConfig('{"description": "all application tiers", "a": 1}').sanitizedText;
    expect(() => JSON.parse(json)).not.toThrow();
    const xml = '<ipv6><address><entry name="2620:fe::1/64"/></address></ipv6>';
    expect(sanitizeConfig(xml).sanitizedText).toMatch(/name="fec0:[\da-f:]+\/64"/);
    expect(sanitizeConfig('config firewall address\n    edit "a b"').sanitizedText).toContain('edit');
  });

  it('restores a table saved by an earlier version', () => {
    const table = [
      { type: 'private_ip', placeholder: '10.0.0.1', original: '192.168.1.1', restore: true },
      { type: 'public_ip', placeholder: '192.0.2.1', original: '8.8.8.8', restore: true },
      { type: 'ipv6', placeholder: '2001:db8::1/64', original: '2620:fe::9/64', restore: true },
      { type: 'zone', placeholder: 'zone-0', original: 'inside', restore: true },
    ];
    expect(restore('10.0.0.1/24 192.0.2.1 2001:db8::1/64 zone-0-to-any 10.0.0.2', table))
      .toBe('192.168.1.1/24 8.8.8.8 2620:fe::9/64 inside-to-any 10.0.0.2');
  });

  it('leaves no original address in the text and avoids every address that stays', () => {
    const originals = ['10.0.0.1', '10.0.0.2', '10.0.1.0', '172.16.3.4', '192.168.0.1', '192.168.0.0', '45.1.2.3', '2620:fe::9'];
    const staying = ['192.0.2.1', '198.51.100.7', '127.0.0.1', '224.0.0.5', '169.254.1.1', '2001:db8::1'];
    const text = `${originals.join(' ')} 10.0.1.0/24 192.168.0.0/16 10.0.0.0/8\n${staying.join(' ')} 0.0.0.0/0`;
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    const tokens = result.sanitizedText.split(/\s+/).map(token => token.replace(/\/\d+$/, ''));
    for (const original of [...originals, '10.0.0.0']) expect(tokens).not.toContain(original);
    for (const address of Object.values(addressPairs(result))) expect(staying).not.toContain(address);
    expect(result.sanitizedText.split('\n')[1]).toBe(`${staying.join(' ')} 0.0.0.0/0`);
    for (const entry of result.replacements) expect(Object.keys(entry).sort()).toEqual(['original', 'placeholder', 'restore', 'type']);
  });

  it('leaves a summary shorter than /8 in place rather than guess', () => {
    const text = 'route 128.0.0.0/1 32.0.0.0/4 45.1.1.1';
    const result = roundtrip(text);
    expect(result.sanitizedText).toContain('32.0.0.0/4');
    expect(result.restored).toBe(text);
  });

  it('sanitizes a 5 MB config in a few seconds', () => {
    const lines = [];
    let size = 0;
    for (let i = 0; size < 5 * 1024 * 1024; i += 1) {
      const line = `set security address-book global address obj${i} 10.${(i >> 8) % 256}.${i % 256}.${i % 250}/32`;
      lines.push(line);
      size += line.length + 1;
    }
    const text = lines.join('\n');
    const started = performance.now();
    const result = sanitizeConfig(text);
    const restored = restore(result.sanitizedText, result.replacements);
    expect(performance.now() - started).toBeLessThan(40000); // guards against quadratic work, not speed
    expect(restored).toBe(text);
  }, 60000);
});

const convert = async (text, format = 'set') => {
  const { intermediateConfig } = await parseConfig(text);
  const { output } = await convertConfig(intermediateConfig, format);
  return format === 'set' ? output.commands.join('\n') : output.xml;
};
const sampleText = name => SAMPLE_CONFIGS[name].xml || SAMPLE_CONFIGS[name].config
  || SAMPLE_CONFIGS[name].text || SAMPLE_CONFIGS[name].content;
// These do not convert even unsanitized.
const THROWS_RAW = ['basic', 'srx_basic', 'fortigate_basic', 'cisco_basic', 'checkpoint_basic', 'huawei_basic', 'srx_logicalsystems'];
// The XML builder rejects these unsanitized too.
const THROWS_RAW_XML = ['gcp_fw_simple', 'gcp_fw_medium', 'gcp_fw_complex', 'aws_sg_medium', 'aws_sg_complex', 'azure_nsg_medium', 'azure_nsg_complex'];
const CONVERTIBLE = Object.keys(SAMPLE_CONFIGS).filter(name => !THROWS_RAW.includes(name));

it.each(THROWS_RAW)('sample %s still does not convert unsanitized', async (name) => {
  await expect(convert(sampleText(name))).rejects.toThrow();
});

it.each(THROWS_RAW_XML)('sample %s still does not build XML unsanitized', async (name) => {
  await expect(convert(sampleText(name), 'xml')).rejects.toThrow();
});

describe.each(['set', 'xml'])('bundled samples as %s: addresses alone convert back exactly', (format) => {
  it.each(CONVERTIBLE.filter(name => format === 'set' || !THROWS_RAW_XML.includes(name)))('%s', async (name) => {
    const { text, replacements } = replaceAddresses(sampleText(name));
    const result = restoreSanitized(await convert(text, format), replacements);
    const strip = output => output.replace(/\d{4}-\d\d-\d\dT[\d:.]+Z?/g, '');
    expect(result.unresolved).toEqual([]);
    expect(strip(result.text)).toBe(strip(await convert(sampleText(name), format)));
  });
});

describe('bundled samples: the whole sanitizer', () => {
  const comparable = output => output.split('\n')
    .filter(line => /^(set|deactivate) /.test(line) && !/description|host-name|domain-name/.test(line))
    .sort();

  it.each(CONVERTIBLE)('%s', async (name) => {
    const { sanitizedText, replacements } = sanitizeConfig(sampleText(name));
    const result = restoreSanitized(await convert(sanitizedText), replacements);
    const expected = comparable(await convert(sampleText(name)));
    const restored = comparable(result.text);
    expect(result.unresolved).toEqual([]);
    // Lines missing for reasons outside address mapping: object names that do not reach
    // every reference, and domains and e-mail addresses, which are not restored.
    expect(expected.filter(line => !restored.includes(line))).toEqual(NAME_LOSSES[name] || []);
    const addresses = lines => new Set(lines.join('\n').match(/\d+\.\d+\.\d+\.\d+(\/\d+)?/g));
    expect([...addresses(restored)].filter(address => !addresses(expected).has(address))).toEqual([]);
  });
});

describe('converted output, reported cases', () => {
  const same = async (source) => {
    const { text, replacements } = replaceAddresses(source);
    const result = restoreSanitized(await convert(text), replacements);
    expect(result.unresolved).toEqual([]);
    expect(result.text).toBe(await convert(source));
    return result.text;
  };

  it.each([['10.1.255.254', '10.2.0.1'], ['10.0.0.200', '10.3.0.9']])('NAT from the range %s-%s', async (from, to) => {
    const output = await same([
      'config system interface', 'edit "port1"', 'set ip 10.9.0.1 255.255.255.0', 'next',
      'edit "port2"', 'set ip 45.7.0.1 255.255.255.0', 'next', 'end',
      'config firewall address', 'edit "r"', 'set type iprange', `set start-ip ${from}`, `set end-ip ${to}`, 'next', 'end',
      'config firewall policy', 'edit 1', 'set name "p"', 'set srcintf "port1"', 'set dstintf "port2"',
      'set srcaddr "r"', 'set dstaddr "all"', 'set action accept', 'set schedule "always"',
      'set service "ALL"', 'set nat enable', 'next', 'end',
    ].join('\n'));
    if (from === '10.1.255.254') expect(output).toContain('10.1.255.254/31');
  });

  it('a Check Point network whose mask comes before its address', async () => {
    const output = await same(JSON.stringify({
      'objects-dictionary': [
        { uid: 'n1', type: 'network', name: 'n', 'mask-length4': 16, subnet4: '10.7.0.0' },
      ],
      rulebase: [{ type: 'access-rule', uid: 'r1', name: 'p', enabled: true, source: ['n1'], destination: ['n1'], service: [], action: 'Accept' }],
    }, null, 2));
    expect(output).toContain('10.7.0.0/16');
  });

  it('leaves the converter\'s own documentation addresses alone', () => {
    const { replacements } = replaceAddresses('h 8.8.8.8 9.9.9.9');
    expect(restore('probe 192.0.2.1 192.0.2.2', replacements)).toBe('probe 192.0.2.1 192.0.2.2');
  });
});

describe('random configs: restored output equals the raw conversion, or says it cannot', () => {
  let seed = 7;
  const random = limit => (seed = (seed * 48271) % 2147483647) % limit;
  const pick = list => list[random(list.length)];
  const address = () => `${pick(['10.1', '10.2', '172.16', '45.7'])}.${pick([0, 1, 2, 255])}.${pick([0, 1, 9, 200, 255])}`;
  const prefix = () => pick([8, 12, 14, 16, 17, 23, 24, 25, 30, 32]);
  const dotted = bits => [24, 16, 8, 0].map(shift => Math.floor((2 ** 32 - 2 ** (32 - bits)) / 2 ** shift) % 256).join('.');
  const range = () => [address(), address()].sort((a, b) => toNumber(a) - toNumber(b));
  const fortigate = () => [
    'config system interface',
    ...[1, 2].flatMap(i => [`edit "port${i}"`, `set ip ${address()} ${dotted(prefix())}`, 'next']),
    'end', 'config firewall address',
    ...[1, 2, 3].flatMap((i) => {
      const [from, to] = range();
      return [`edit "a${i}"`, ...(random(2) ? [`set subnet ${address()} ${dotted(prefix())}`]
        : ['set type iprange', `set start-ip ${from}`, `set end-ip ${to}`]), 'next'];
    }),
    'end', 'config firewall policy', 'edit 1', 'set name "p"', 'set srcintf "port1"', 'set dstintf "port2"',
    'set srcaddr "a1" "a2"', 'set dstaddr "a3"', 'set action accept', 'set schedule "always"',
    'set service "ALL"', 'set nat enable', 'next', 'end', 'config router static', 'edit 1',
    `set dst ${address()} ${dotted(prefix())}`, `set gateway ${address()}`, 'next', 'end',
  ].join('\n');
  const srx = () => {
    const [from, to] = range();
    return [
      `set interfaces ge-0/0/0 unit 0 family inet address ${address()}/${prefix()}`,
      `set security address-book global address a1 ${address()}/${prefix()}`,
      `set security address-book global address a2 range-address ${from} to ${to}`,
      `set routing-options static route ${address()}/${prefix()} next-hop ${address()}`,
      'set security zones security-zone trust interfaces ge-0/0/0.0',
      'set security policies from-zone trust to-zone trust policy p match source-address a1',
      'set security policies from-zone trust to-zone trust policy p match destination-address a2',
      'set security policies from-zone trust to-zone trust policy p match application any',
      'set security policies from-zone trust to-zone trust policy p then permit',
    ].join('\n');
  };

  it.each([['FortiGate', fortigate], ['SRX', srx]])('%s', async (vendor, generate) => {
    let exact = 0;
    for (let round = 0; round < 300; round += 1) {
      const source = generate();
      let expected;
      try { expected = await convert(source); } catch { continue; }
      const { text, replacements } = replaceAddresses(source);
      const result = restoreSanitized(await convert(text), replacements);
      if (result.unresolved.length === 0) {
        const uncounted = output => output.replace(/\d+ (source|destination) prefixes/g, 'N prefixes');
        expect(uncounted(result.text), source).toBe(uncounted(expected));
        exact += 1;
      }
    }
    expect(exact).toBeGreaterThan(200);
  }, 60000);
});
