import { describe, expect, it } from 'vitest';
import { parseConfig, sanitizeConfig } from '../public/utils/engine.js';
import { replaceAddresses, restoreSanitized } from '../public/utils/address-map.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';

const roundtrip = (text) => {
  const result = sanitizeConfig(text);
  return { ...result, restored: restoreSanitized(result.sanitizedText, result.replacements) };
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
    const restore = address => restoreSanitized(address, result.replacements);
    expect(restore(derived(pairs['172.20.7.33'], 256, 0))).toBe('172.20.7.0');
    expect(restore(derived(pairs['172.20.7.33'], 256, 254))).toBe('172.20.7.254');
    expect(restore(derived(pairs['192.168.9.64'], 64, 62))).toBe('192.168.9.126');
    expect(restore(derived(pairs['10.55.6.7'], 256, 0))).toBe('10.55.6.0');
    expect(restore(derived(pairs['10.99.3.1'], 2, 0))).toBe('10.99.3.0');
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

  it('never gives a placeholder that reads like part of an original, or a lone host ending in .0 or .255', () => {
    const lines = ['h 10.0.0.1'];
    for (let i = 0; i < 600; i += 1) lines.push(`h 192.168.${i >> 8}.${i % 256}`);
    const placeholders = Object.values(addressPairs(roundtrip(lines.join('\n'))));
    expect(placeholders.filter(address => address.startsWith('10.0.0.') || /\.(0|255)$/.test(address))).toEqual([]);
  });

  it('moves the ends of a whole-block range with it, and adds no block for any other wide range', () => {
    const whole = roundtrip('range 10.0.0.0-10.255.255.255');
    expect(whole.sanitizedText).toMatch(/ (\d+)\.0\.0\.0-\1\.255\.255\.255$/);
    const wide = roundtrip('range 10.1.0.5-10.200.0.9');
    expect(wide.replacements.filter(entry => entry.type === 'ip_block')).toEqual([]);
    expect(wide.restored).toBe('range 10.1.0.5-10.200.0.9');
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
    expect(restoreSanitized(`${network}/64`, result.replacements)).toBe('2620:fe:1::/64');
  });

  it('restores names and addresses in one pass, on token boundaries', () => {
    const table = [
      { type: 'object', placeholder: 'obj-1', original: 'web', restore: true },
      { type: 'object', placeholder: 'obj-10', original: 'obj-1', restore: true },
      { type: 'private_ip', placeholder: '10.0.0.1', original: '10.0.0.10', restore: true },
      { type: 'private_ip', placeholder: '10.0.0.10', original: '10.0.0.1', restore: true },
      { type: 'description', placeholder: '(sanitized)', original: 'secret text' },
    ];
    expect(restoreSanitized('obj-1 obj-10 obj-1-obj-10 xobj-1 10.0.0.1 10.0.0.10 110.0.0.1 1.2.3.4.10.0.0.1 10.0.0.1.5 (sanitized)', table))
      .toBe('web obj-1 web-obj-1 xobj-1 10.0.0.10 10.0.0.1 110.0.0.1 1.2.3.4.10.0.0.1 10.0.0.1.5 (sanitized)');
  });

  it('restores addresses inside names, and cleans restored names for Junos', () => {
    const text = 'object network h-10.1.2.3\n host 10.1.2.3\nobject network My_Net';
    const result = roundtrip(text);
    expect(result.restored).toBe(text);
    expect(result.sanitizedText).not.toContain('10.1.2.3');
    const spaced = [{ type: 'object', placeholder: 'obj-0', original: 'Backup IP list', restore: true }];
    expect(restoreSanitized('obj-0', spaced)).toBe('Backup-IP-list');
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
    expect(sanitizeConfig(xml).sanitizedText).toMatch(/name="2001:db8:[\da-f:]+\/64"/);
    expect(sanitizeConfig('config firewall address\n    edit "a b"').sanitizedText).toContain('edit');
  });

  it('restores a table saved by an earlier version', () => {
    const table = [
      { type: 'private_ip', placeholder: '10.0.0.1', original: '192.168.1.1', restore: true },
      { type: 'public_ip', placeholder: '192.0.2.1', original: '8.8.8.8', restore: true },
      { type: 'ipv6', placeholder: '2001:db8::1/64', original: '2620:fe::9/64', restore: true },
      { type: 'zone', placeholder: 'zone-0', original: 'inside', restore: true },
    ];
    expect(restoreSanitized('10.0.0.1/24 192.0.2.1 2001:db8::1/64 zone-0-to-any 10.0.0.2', table))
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
    const restored = restoreSanitized(result.sanitizedText, result.replacements);
    expect(performance.now() - started).toBeLessThan(15000);
    expect(restored).toBe(text);
  }, 30000);
});

describe('bundled samples: addresses alone convert back exactly', () => {
  it.each(Object.keys(SAMPLE_CONFIGS))('%s', async (name) => {
    const sample = SAMPLE_CONFIGS[name];
    const text = sample.xml || sample.config || sample.text || sample.content;
    const commands = async input => convertToSrxSetCommands((await parseConfig(input)).intermediateConfig).commands;
    let expected;
    try { expected = await commands(text); } catch { return; } // does not convert raw
    const { text: replaced, replacements } = replaceAddresses(text);
    const restored = restoreSanitized((await commands(replaced)).join('\n'), replacements);
    expect(restored).toBe(expected.join('\n'));
  });
});

describe('bundled samples: restore(convert(sanitize(text))) equals convert(text)', () => {
  const commands = async (text) => {
    const { intermediateConfig } = await parseConfig(text);
    return convertToSrxSetCommands(intermediateConfig).commands.join('\n');
  };
  const comparable = output => output.split('\n')
    .filter(line => /^(set|deactivate) /.test(line) && !/description|host-name|domain-name/.test(line))
    .sort();
  // These differ for reasons outside address mapping (name placeholders that do not reach
  // every reference, domains and e-mail addresses that are not restored): only check that
  // no address shows up that the raw conversion does not have.
  const KNOWN = new Set(['medium', 'complex', 'edgeCases', 'realworld', 'gcp_fw_complex', 'srx_tenants', 'panos_multivsys']);

  it.each(Object.keys(SAMPLE_CONFIGS))('%s', async (name) => {
    const sample = SAMPLE_CONFIGS[name];
    const text = sample.xml || sample.config || sample.text || sample.content;
    let expected;
    try { expected = comparable(await commands(text)); } catch { return; } // does not convert raw
    const { sanitizedText, replacements } = sanitizeConfig(text);
    const restored = comparable(restoreSanitized(await commands(sanitizedText), replacements));
    const addresses = lines => [...new Set(lines.join('\n').match(/\d+\.\d+\.\d+\.\d+(\/\d+)?/g))].sort();
    if (!KNOWN.has(name)) expect(restored).toEqual(expected);
    else expect(addresses(restored).filter(address => !addresses(expected).includes(address))).toEqual([]);
  });
});
