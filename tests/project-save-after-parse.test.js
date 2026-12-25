import { describe, expect, it } from 'vitest';
import { SAMPLE_CONFIGS } from '../public/components/sample-configs.jsx';
import { assembleProjectStateBag } from '../public/hooks/useProject.js';
import { convertConfig, parseConfig } from '../public/utils/engine.js';
import { serializeProjectExport } from '../public/utils/project-security.js';

const EXPORT = { mode: 'unsanitized', confirmation: 'EXPORT UNSANITIZED' };
const save = async ({ intermediateConfig, parseStats, warnings }, srxOutput = null) => {
  const { serialized } = await serializeProjectExport(assembleProjectStateBag(
    { configText: 'text', intermediateConfig, parseStats, parseWarnings: warnings }, { srxOutput }, {}, { mergeMode: false, configSlots: [] }), 'p', EXPORT);
  return JSON.parse(serialized);
};

describe('a parsed config can be saved', () => {
  it.each(Object.entries(SAMPLE_CONFIGS))('sample %s', async (_, sample) => {
    const parsed = await parseConfig(sample.xml || sample.config || sample.text || sample.content);
    const output = await convertConfig(parsed.intermediateConfig, 'set').then(result => result.output, () => null);
    const { state } = await save(parsed, output);
    expect(state.intermediateConfig).toEqual(JSON.parse(JSON.stringify(parsed.intermediateConfig)));
    expect(state.parseStats).toEqual(state.intermediateConfig.metadata);
  });
});

it('reads SRX DHCP pools, syslog sources and class-of-service queues as text', async () => {
  const parsed = await parseConfig(`set security zones security-zone lan interfaces ge-0/0/1.0
set security policies from-zone lan to-zone lan policy p match source-address any
set security policies from-zone lan to-zone lan policy p match destination-address any
set security policies from-zone lan to-zone lan policy p match application any
set security policies from-zone lan to-zone lan policy p then permit
set system syslog host 10.1.1.9 any any
set system syslog host 10.1.1.9 source-address 10.1.1.1
set class-of-service forwarding-classes class voice queue-num 5
set access address-assignment pool lan-pool family inet network 10.10.10.0/24
set access address-assignment pool lan-pool family inet range r1 low 10.10.10.100
set access address-assignment pool lan-pool family inet range r1 high 10.10.10.200
set access address-assignment pool lan-pool family inet dhcp-attributes router 10.10.10.1`);
  expect(parsed.intermediateConfig.dhcp_config).toMatchObject([
    { name: 'lan-pool', network: '10.10.10.0/24', ranges: [{ name: 'r1', low: '10.10.10.100', high: '10.10.10.200' }], router: '10.10.10.1' }]);
  const { output } = await convertConfig(parsed.intermediateConfig, 'set');
  expect(output.commands).toEqual(expect.arrayContaining([
    'set access address-assignment pool lan-pool family inet network 10.10.10.0/24',
    'set system syslog host 10.1.1.9 source-address 10.1.1.1',
  ]));
  await expect(save(parsed)).resolves.toBeDefined();
});
