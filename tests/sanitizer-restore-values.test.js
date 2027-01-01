/** Hidden domain names, e-mail addresses and BGP AS numbers come back in converter output. */
import { describe, expect, it } from 'vitest';
import { convertConfig, parseConfig, sanitizeConfig } from '../public/utils/engine.js';
import { hiddenTextRefusal, restoreSanitized } from '../public/utils/address-map.js';

async function roundTrip(config, format = 'set') {
  const hidden = sanitizeConfig(config);
  const parsed = await parseConfig(hidden.sanitizedText);
  const { output } = await convertConfig(parsed.intermediateConfig, format);
  const text = format === 'xml' ? output.xml : output.commands.join('\n');
  return { hidden, ...restoreSanitized(text, hidden.replacements) };
}

const ASA = `hostname fw1
object network web
 fqdn v4 www.acme.com
router bgp 65030
 neighbor 10.1.1.2 remote-as 65100
 neighbor 10.1.1.3 remote-as 65030
access-list a extended permit ip any object web
access-group a in interface outside
`;

describe('restoring hidden domains, e-mail addresses and AS numbers', () => {
  it('keeps them out of the hidden text and puts them back in set output', async () => {
    const { hidden, text, unresolved } = await roundTrip(ASA);
    expect(hidden.sanitizedText).not.toMatch(/acme|65030|65100/);
    expect(text).toContain('dns-name www.acme.com');
    expect(text).toContain('autonomous-system 65030');
    expect(text).toContain('peer-as 65100');
    expect(text).not.toMatch(/example-\d|42000\d{5}/);
    expect(unresolved).toEqual([]);
  });

  it('puts them back in XML output', async () => {
    const { text } = await roundTrip(ASA, 'xml');
    expect(text).toContain('www.acme.com');
    expect(text).toContain('<as-number>65030</as-number>');
    expect(text).not.toMatch(/example-\d|42000\d{5}/);
  });

  it('gives one value one placeholder, so internal peers stay internal', () => {
    const { replacements } = sanitizeConfig(ASA);
    expect(replacements.filter(entry => entry.type === 'bgp').map(entry => entry.original)).toEqual(['65030', '65100']);
  });

  it('restores e-mail addresses, wildcard and quoted domains, and asdot AS numbers', () => {
    const { sanitizedText, replacements } = sanitizeConfig(`set snmp contact admin@acme.com
set system domain-name "corp.acme.com"
<fqdn>*.cdn.acme.com</fqdn>
set routing-options autonomous-system 65000.100
`);
    expect(sanitizedText).not.toMatch(/acme|65000/);
    expect(sanitizedText).toContain('<fqdn>*.example-');
    const { text } = restoreSanitized(sanitizedText, replacements);
    expect(text).toContain('contact admin@acme.com');
    expect(text).toContain('domain-name "corp.acme.com"');
    expect(text).toContain('<fqdn>*.cdn.acme.com</fqdn>');
    expect(text).toContain('autonomous-system 65000.100');
  });

  it('shares and reserves placeholders across merge slots', () => {
    const first = sanitizeConfig('contact a@one.com\ndomain-name one.com\nrouter bgp 65001\n');
    const second = sanitizeConfig('contact b@two.com\ndomain-name two.com\nrouter bgp 65002\n', [first.replacements]);
    const shared = sanitizeConfig('domain-name one.com\n', [first.replacements]);
    expect(shared.sanitizedText).toBe('domain-name example-0.net\n');
    const { text, unresolved } = restoreSanitized(
      first.sanitizedText + second.sanitizedText, [...first.replacements, ...second.replacements]);
    expect(text).toBe('contact a@one.com\ndomain-name one.com\nrouter bgp 65001\ncontact b@two.com\ndomain-name two.com\nrouter bgp 65002\n');
    expect(unresolved).toEqual([]);
  });

  it('does not reuse a placeholder the config already holds', () => {
    const source = 'contact user-0@example.net\nneighbor example-0.net\ndomain-name acme.com\ncontact a@acme.com\n';
    const { sanitizedText, replacements } = sanitizeConfig(source);
    expect(restoreSanitized(sanitizedText, replacements).text).toBe(source);
  });

  it('reports a value that cannot be written back safely', () => {
    const table = [{ type: 'domain', placeholder: 'example-0.net', original: 'a<b', restore: true }];
    expect(restoreSanitized('dns-name example-0.net', table))
      .toEqual({ text: 'dns-name example-0.net', unresolved: ['example-0.net'] });
  });

  it('restores names built from a hidden service account, unless two would merge', () => {
    const one = sanitizeConfig('"sa": "web@proj-a.iam.gserviceaccount.com"');
    expect(restoreSanitized('match source-address sa-user-0', one.replacements).text).toBe('match source-address sa-web');
    const two = sanitizeConfig('"sa": ["web@proj-a.iam.gserviceaccount.com", "web@proj-b.iam.gserviceaccount.com"]');
    expect(restoreSanitized('source-address sa-user-1', two.replacements).unresolved).toEqual(['sa-user-1']);
  });

  it('restores domains from tables saved without the restore flag', () => {
    const table = [{ type: 'domain', placeholder: 'example-0.net', original: 'acme.com' }];
    expect(restoreSanitized('dns-name example-0.net', table).text).toBe('dns-name acme.com');
  });

  it('refuses to hide edited text that still holds these placeholders', () => {
    const { sanitizedText, replacements } = sanitizeConfig(ASA);
    const state = { hiddenText: sanitizedText, sanitizationTable: replacements.filter(entry => ['bgp', 'domain'].includes(entry.type)) };
    expect(hiddenTextRefusal(`${sanitizedText}\n! edited`, state)).toMatch(/placeholders/);
  });
});
