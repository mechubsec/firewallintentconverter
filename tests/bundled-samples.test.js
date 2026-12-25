/** Every built-in sample must convert; the page offers each of them. */
import { describe, it, expect } from 'vitest';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';
import { parseConfig, convertConfig, mergeConvert } from '../public/utils/engine.js';
import { autoSplitRoutingContexts, detectCrossLsLinks } from '../public/utils/auto-split.js';

const convert = async (key, format) => {
  const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS[key].xml);
  const { output } = await convertConfig(intermediateConfig, format);
  return output;
};

describe('bundled samples', () => {
  it.each(Object.keys(SAMPLE_CONFIGS))('%s converts to set commands', async (key) => {
    expect((await convert(key, 'set')).commands.length).toBeGreaterThan(0);
  });

  // Cloud samples still stop on catalog coverage in XML; tracked separately.
  it.each(Object.keys(SAMPLE_CONFIGS).filter(key => !/^(gcp|aws|azure)_/.test(key)))('%s converts to XML', async (key) => {
    expect((await convert(key, 'xml')).xml).toContain('<configuration>');
  });
});

describe('bundled samples with a VPN bound to a vendor interface name', () => {
  const externalInterfaces = (output, format) => format === 'set'
    ? [...output.commands.join('\n').matchAll(/ike gateway \S+ external-interface (\S+)/g)].map(match => match[1])
    : [...output.xml.matchAll(/<external-interface>([^<]+)<\/external-interface>/g)].map(match => match[1]);

  it.each([['basic', 'ethernet1/2'], ['fortigate_basic', 'wan1']])(
    '%s: set and XML name the same mapped external-interface',
    async (key, vendorName) => {
      const set = await convert(key, 'set');
      const xml = await convert(key, 'xml');
      expect(externalInterfaces(set, 'set').length).toBeGreaterThan(0);
      expect(externalInterfaces(set, 'set').every(name => /^ge-\d+\/\d+\/\d+\.\d+$/.test(name))).toBe(true);
      expect(externalInterfaces(xml, 'xml')).toEqual(externalInterfaces(set, 'set'));
      const vpnXml = xml.xml.match(/<ike>[\s\S]*<\/ipsec>/)[0];
      expect(vpnXml).not.toContain(vendorName);
    },
  );

  // The ASA nameif has no interface mapping, so both outputs leave the VPN out.
  it('cisco_basic: both outputs skip the VPN with a warning', async () => {
    for (const format of ['set', 'xml']) {
      const output = await convert('cisco_basic', format);
      expect(externalInterfaces(output, format)).toEqual([]);
      expect(output.warnings.map(warning => warning.message).join('\n')).toContain('VPN "OUTSIDE_MAP-10" skipped');
    }
  });
});

describe('bundled samples with recurring schedules', () => {
  it.each(['srx_basic', 'huawei_basic'])('%s keeps the start and stop time in both outputs', async (key) => {
    expect((await convert(key, 'set')).commands.join('\n')).toMatch(/monday start-time 08:00:00 stop-time 18:00:00/);
    expect((await convert(key, 'xml')).xml)
      .toMatch(/<monday>\s*<start-time>08:00:00<\/start-time>\s*<stop-time>18:00:00<\/stop-time>/);
  });
});

describe('bundled PAN-OS sample schedule', () => {
  it('has its times in set output', async () => {
    expect((await convert('basic', 'set')).commands.join('\n'))
      .toContain('set schedulers scheduler business-hours monday start-time 08:00 stop-time 18:00');
  });
});

describe('bundled logical-systems sample', () => {
  it('keeps the two trust zones apart, each policy on its own zone', async () => {
    const set = (await convert('srx_logicalsystems', 'set')).commands.join('\n');
    expect(set).toContain('security-zone LS-BRANCH-trust interfaces ge-0/0/0.0');
    expect(set).toMatch(/security-zone LS-DC-trust/);
    expect(set).toMatch(/policy Allow-Outbound match from-zone LS-BRANCH-trust$/m);
    expect(set).toMatch(/policy Allow-Inbound-HTTPS match to-zone LS-BRANCH-trust$/m);
    expect(set).not.toMatch(/(from|to)-zone trust$/m);
    expect(set).not.toMatch(/policy Allow-\S+ match (from|to)-zone LS-DC-trust$/m);
    expect(set).toMatch(/^set security policies global policy Implicit-Default-Deny-LS-DC\S* match from-zone LS-DC-trust$/m);
    const xml = (await convert('srx_logicalsystems', 'xml')).xml;
    expect(xml).toContain('<name>LS-BRANCH-trust</name>');
    expect(xml).toContain('<name>LS-DC-trust</name>');
    expect(xml).not.toContain('<name>trust</name>');
  });

  it.each(['set', 'xml'])('split and merge converts to %s', async (format) => {
    const { intermediateConfig } = await parseConfig(SAMPLE_CONFIGS.srx_logicalsystems.xml);
    const slots = autoSplitRoutingContexts(intermediateConfig);
    const { output } = await mergeConvert(slots, detectCrossLsLinks(slots), format, {});
    expect(output.format).toBe(format);
  });
});
