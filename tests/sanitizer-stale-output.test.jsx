import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The real reducers behind the context hooks, so that every render reads what was dispatched.
const store = vi.hoisted(() => ({ reducers: {}, state: {}, ui: [], fetch: null }));
vi.mock('../public/utils/bridge-client.js', async importOriginal => ({
  ...await importOriginal(), bridgeFetch: (...args) => store.fetch(...args),
}));
const context = name => () => ({
  get state() { return store.state[name]; },
  dispatch: (action) => { store.state[name] = store.reducers[name](store.state[name], action); },
});
vi.mock('../public/contexts/ConfigContext.jsx', async importOriginal => ({ ...await importOriginal(), useConfigContext: context('config') }));
vi.mock('../public/contexts/MergeContext.jsx', async importOriginal => ({ ...await importOriginal(), useMergeContext: context('merge') }));
vi.mock('../public/contexts/ConversionContext.jsx', async importOriginal => ({ ...await importOriginal(), useConversionContext: context('conv') }));
vi.mock('../public/contexts/UndoContext.jsx', async importOriginal => ({ ...await importOriginal(), useUndoContext: context('undo') }));
vi.mock('../public/contexts/UIContext.jsx', async importOriginal => ({
  ...await importOriginal(), useUIContext: () => ({ state: store.state.ui, dispatch: action => store.ui.push(action) }),
}));

const { hideConfig, sanitizeConfig } = await import('../public/utils/engine.js');
const { SAMPLE_CONFIGS } = await import('../public/components/sample-configs.jsx');
const config = await vi.importActual('../public/contexts/ConfigContext.jsx');
const merge = await vi.importActual('../public/contexts/MergeContext.jsx');
const conversion = await vi.importActual('../public/contexts/ConversionContext.jsx');
const ui = await vi.importActual('../public/contexts/UIContext.jsx');
const { default: useConfig } = await import('../public/hooks/useConfig.js');
const { default: useExportRestore } = await import('../public/hooks/useExportTable.js');
const { default: App } = await import('../public/app.jsx');
const { default: usePush } = await import('../public/hooks/usePush.js');
const { default: useProject, assembleProjectStateBag } = await import('../public/hooks/useProject.js');
const { serializeProjectExport } = await import('../public/utils/project-security.js');

beforeEach(() => {
  store.reducers = { config: config.configReducer, merge: merge.mergeReducer, conv: conversion.conversionReducer, undo: (state, action) => [...state, action.type] };
  store.state = { config: { ...config.initialState }, merge: { ...merge.initialState }, conv: { ...conversion.initialState }, undo: [], ui: { ...ui.initialState } };
  store.state.ui.llmRiskAcceptance = 'all';
  store.ui = [];
});

function render(hook) {
  let value;
  const Probe = () => { value = hook(); return null; };
  renderToStaticMarkup(<Probe />);
  return value;
}
const line = address => `set security address-book global address srv ${address}/32`;
const paste = text => render(useConfig).handleConfigChange(text);
const parse = () => render(useConfig).handleParse('srx');
/** Stand in for Convert: the output holds the placeholders of the hidden text. */
const convert = () => store.state.conv = conversion.conversionReducer(store.state.conv, {
  type: 'SET_CONVERSION_RESULT',
  output: { format: 'set', commands: (store.state.config.configText.startsWith('set ') ? store.state.config.configText : 'set system host-name a').split('\n').filter(Boolean), identifierMappings: { version: 1, entries: [] } },
});
const exported = () => render(useExportRestore)(store.state.conv.srxOutput.commands.join('\n'));

describe('an output is only restored with the table it was made from', () => {
  beforeEach(async () => {
    paste(line('10.1.1.5'));
    await parse();
    convert();
    expect(exported().text).toContain('10.1.1.5');
  });

  it.each([['Parse', parse], ['Sanitize', async () => render(useConfig).handleSanitize()]])('drops the old output on %s', async (_, step) => {
    paste(line('192.168.50.5'));
    await step();
    expect(store.state.conv.srxOutput).toBeNull();
  });

  it('drops the parsed config too when only sanitizing replaces the table', () => {
    paste(line('192.168.50.5'));
    render(useConfig).handleSanitize();
    expect(store.state.config.intermediateConfig).toBeNull();
  });

  it('keeps the table while the text is only edited', () => {
    paste(line('192.168.50.5'));
    expect(exported().text).toContain('10.1.1.5');
  });

  it('restores the originals after parsing three times', async () => {
    const hidden = store.state.config.configText;
    await parse();
    await parse();
    convert();
    expect(store.state.config.configText).toBe(hidden);
    expect(store.state.config.isSanitized).toBe(true);
    expect(exported()).toMatchObject({ problem: null, text: line('10.1.1.5') });
  });

  const otherHidden = sanitizeConfig(`${line('192.168.50.5')}\n${line('172.16.9.9')}`).sanitizedText;
  it.each([
    ['Parse', 'its edited hidden text', () => `${store.state.config.configText}\n${line('172.16.9.9')}`, parse],
    ['Sanitize', 'its edited hidden text', () => `${store.state.config.configText}\n${line('172.16.9.9')}`, async () => render(useConfig).handleSanitize()],
    ['Parse', 'the hidden text of another config', () => otherHidden, parse],
  ])('refuses to %s %s and changes nothing', async (_, __, text, step) => {
    const { intermediateConfig, sanitizationTable } = store.state.config;
    paste(text());
    await step();
    expect(store.ui.find(action => action.field === 'error').value).toMatch(/still holds placeholders.*original configuration/);
    expect(store.state.config.sanitizationTable).toBe(sanitizationTable);
    expect(store.state.config.intermediateConfig).toBe(intermediateConfig);
    expect(exported()).toMatchObject({ problem: null, text: line('10.1.1.5') });
  });

  it('refuses edited hidden text that holds only name placeholders', async () => {
    paste('set security zones security-zone branch-office host-inbound-traffic system-services ping');
    await parse();
    const { sanitizationTable, configText } = store.state.config;
    expect(configText).toMatch(/zone-\d/);
    paste(`${configText}\nset system services ssh`);
    await parse();
    expect(store.ui.find(action => action.field === 'error' && action.value).value).toMatch(/still holds placeholders/);
    expect(store.state.config.sanitizationTable).toBe(sanitizationTable);
  });

  it.each(Object.keys(SAMPLE_CONFIGS))('hides the original of sample %s again without a refusal', (name) => {
    const text = SAMPLE_CONFIGS[name].xml || SAMPLE_CONFIGS[name].config || SAMPLE_CONFIGS[name].text || SAMPLE_CONFIGS[name].content;
    const { sanitizedText, replacements } = sanitizeConfig(text);
    expect(hideConfig(text, { hiddenText: sanitizedText, sanitizationTable: replacements }).sanitizedText).toBe(sanitizedText);
  });

  it('warns and refuses push when hidden text is parsed without its table', async () => {
    store.state.config = { ...config.initialState };
    paste(otherHidden);
    await parse();
    convert();
    expect(exported().problem).toMatch(/could not be restored.*can be incomplete.*original configuration/);
    store.fetch = vi.fn();
    await render(usePush).loadConfig('lab');
    expect(store.fetch).not.toHaveBeenCalled();
  });
});

const FORTIGATE = [
  'config firewall address', 'edit "Backup Servers"', 'set subnet 10.1.1.0 255.255.255.0', 'next', 'end',
  'config firewall policy', 'edit 1', 'set name "p"', 'set srcintf "port1"', 'set dstintf "port2"',
  'set srcaddr "Backup Servers"', 'set dstaddr "all"', 'set action accept', 'set schedule "always"',
  'set service "ALL"', 'next', 'end',
].join('\n');

it('sanitizing after accepting a rule keeps the review, the output and the undo history', async () => {
  paste(FORTIGATE);
  await render(useConfig).handleParse('fortigate');
  const rule = store.state.config.intermediateConfig.security_policies[0];
  render(useConfig).handleUpdateRule(0, { ...rule, _review_status: 'accepted' });
  convert();
  store.state.undo = [];
  const { srxOutput } = store.state.conv;
  render(useConfig).handleSanitize();
  expect(store.ui.filter(action => action.field === 'error')).toEqual([]);
  expect(store.state.config.intermediateConfig.security_policies[0]._review_status).toBe('accepted');
  expect(store.state.conv.srxOutput).toBe(srxOutput);
  expect(store.state.undo).toEqual([]);
  expect(store.state.config.isSanitized).toBe(true);
});

/** Save the current workspace and load it into an empty one, through the real project hook. */
async function saveAndLoad() {
  const { config: cfg, conv, merge: slots } = store.state;
  // The JSON round trip splits parseStats from intermediateConfig.metadata, which saving rejects as shared.
  const { serialized } = await serializeProjectExport(
    JSON.parse(JSON.stringify(assembleProjectStateBag(cfg, conv, store.state.ui, slots))), 'p', { mode: 'unsanitized', confirmation: 'EXPORT UNSANITIZED' });
  store.state = { ...store.state, config: { ...config.initialState }, merge: { ...merge.initialState }, conv: { ...conversion.initialState } };
  vi.stubGlobal('FileReader', class { readAsText() { this.onload({ target: { result: serialized } }); } });
  const project = render(useProject);
  project.handleLoadProjectFile({ target: { files: [{ size: serialized.length }] } });
  await project.confirmPendingImport({ acknowledgement: true });
  const review = store.ui.findLast(action => action.name === 'loadConfirm' && action.value).value;
  project.applyLoadedProject(review.project, review.security);
  vi.unstubAllGlobals();
}

it('a loaded project parses its hidden text without hiding it again', async () => {
  paste(line('10.1.1.5'));
  await parse();
  const hidden = store.state.config.configText;
  await saveAndLoad();
  expect(store.state.config.configText).toBe(hidden);
  await parse();
  convert();
  expect(exported()).toMatchObject({ problem: null, text: line('10.1.1.5') });
});

it('a loaded merge project parses its hidden slot without hiding it again', async () => {
  await merging();
  await saveAndLoad();
  const before = store.state.merge.configSlots[0];
  await appProp('onParseSlot')(0);
  expect(store.state.merge.configSlots[0].configText).toBe(before.configText);
  expect(store.state.merge.configSlots[0].sanitizationTable).toEqual(before.sanitizationTable);
});

it('a project saved after a rule edit still parses its hidden text without hiding it again', async () => {
  paste(line('10.1.1.5'));
  await parse();
  const hidden = store.state.config.configText;
  const { intermediateConfig } = store.state.config;
  store.state.config = config.configReducer(store.state.config, { type: 'SET_FIELD', field: 'intermediateConfig', value: { ...intermediateConfig } });
  expect(store.state.config.isSanitized).toBe(false);
  await saveAndLoad();
  store.ui = [];
  await parse();
  convert();
  expect(store.ui.filter(action => action.field === 'error' && action.value)).toEqual([]);
  expect(store.state.config).toMatchObject({ configText: hidden, isSanitized: true });
  expect(exported()).toMatchObject({ problem: null, text: line('10.1.1.5') });
});

it('a loaded slot reuses its table only when its text is the hidden text', async () => {
  await merging();
  const update = (index, slot) => { store.state.merge = merge.mergeReducer(store.state.merge, { type: 'UPDATE_SLOT', index, slot }); };
  update(0, { interfaceMappings: {} });
  update(1, { configText: line('10.7.7.7') });
  const [first] = store.state.merge.configSlots;
  await saveAndLoad();
  expect(store.state.merge.configSlots.map(saved => saved.hiddenText)).toEqual([first.configText, null]);
});

describe('a project saved by an earlier version', () => {
  const LEGACY = [{ type: 'private_ip', placeholder: '10.0.0.1', original: '192.168.7.7', restore: true }];
  const hidden = line('10.0.0.1');
  beforeEach(() => {
    store.state.config = { ...config.initialState, configText: hidden, isSanitized: true, hiddenText: hidden, sanitizationTable: LEGACY, intermediateConfig: { security_policies: [] } };
    convert();
  });

  it.each([['Parse', parse], ['Sanitize', async () => render(useConfig).handleSanitize()]])('refuses %s of its edited hidden text and changes nothing', async (_, step) => {
    paste(`${hidden}\n`);
    const { intermediateConfig } = store.state.config;
    await step();
    expect(store.ui.find(action => action.field === 'error').value).toMatch(/earlier version.*original configuration/);
    expect(store.state.config.sanitizationTable).toBe(LEGACY);
    expect(store.state.config.intermediateConfig).toBe(intermediateConfig);
    expect(store.state.conv.srxOutput).not.toBeNull();
    expect(exported().problem).toMatch(/earlier version/);
  });

  // The second original holds an address that happens to look like one of the old placeholders.
  it.each([[line('192.168.7.7')], [`${line('192.168.7.7')}\n${line('10.0.0.1')}`]])('parses its pasted original normally: %s', async (original) => {
    paste(original);
    await parse();
    convert();
    expect(exported()).toMatchObject({ problem: null, text: original });
  });
});

/** Props and buttons of the elements App renders. */
function find(node, match) {
  if (Array.isArray(node)) return node.map(child => find(child, match)).find(Boolean);
  if (!node?.props) return undefined;
  return match(node) ? node.props : find(node.props.children, match);
}
const appProp = (name) => {
  let props;
  render(() => { props = find(App(), node => name in node.props); return null; });
  return props[name];
};
const slot = (text = '') => ({ id: text, lsName: 'LS', configText: text, isSanitized: false, sanitizationTable: null, interfaceMappings: {} });
const merging = async () => {
  store.state.merge = { ...merge.initialState, mergeMode: true, configSlots: [slot(line('10.1.1.5')), slot(line('10.2.2.5'))] };
  await appProp('onParseSlot')(0);
  await appProp('onParseSlot')(1);
  convert();
};

describe('merge mode', () => {
  it('parsing an already hidden slot again keeps its originals', async () => {
    await merging();
    const before = store.state.merge.configSlots[0];
    store.state.merge = merge.mergeReducer(store.state.merge, { type: 'UPDATE_SLOT', index: 0, slot: { interfaceMappings: {} } });
    expect(store.state.merge.configSlots[0].isSanitized).toBe(false);
    await appProp('onParseSlot')(0);
    const after = store.state.merge.configSlots[0];
    expect(after.configText).toBe(before.configText);
    expect(after.sanitizationTable).toEqual(before.sanitizationTable);
  });

  it.each([
    ['links the zone two slots share, wherever it stands', ['branch-a', 'dmz-shared'], ['dmz-shared', 'branch-b'], 1],
    ['does not link different zones', ['branch-a', 'core-a'], ['branch-b', 'core-b'], 0],
  ])('%s', async (_, first, second, count) => {
    const zones = names => names.map((name, unit) => `set security zones security-zone ${name} interfaces ge-0/0/${unit}.0`).join('\n');
    store.state.merge = { ...merge.initialState, mergeMode: true, crossLsLinks: null, configSlots: [{ ...slot(zones(first)), lsName: 'A' }, { ...slot(zones(second)), lsName: 'B' }] };
    await appProp('onParseSlot')(0);
    await vi.waitFor(() => expect(store.state.merge.crossLsLinks).toEqual([]));
    store.state.merge = { ...store.state.merge, crossLsLinks: null };
    await appProp('onParseSlot')(1);
    await vi.waitFor(() => expect(store.state.merge.crossLsLinks).not.toBeNull());
    expect(store.state.merge.crossLsLinks).toHaveLength(count);
    convert();
    for (const link of store.state.merge.crossLsLinks) expect(render(useExportRestore)(`zone ${link.sharedZone}`)).toMatchObject({ problem: null, text: 'zone dmz-shared' });
  });

  it('refuses to parse the edited hidden text of a slot and changes nothing', async () => {
    await merging();
    const { sanitizationTable, intermediateConfig, configText } = store.state.merge.configSlots[0];
    store.state.merge = merge.mergeReducer(store.state.merge, { type: 'UPDATE_SLOT', index: 0, slot: { configText: `${configText}\n${line('172.16.9.9')}` } });
    await appProp('onParseSlot')(0);
    expect(store.ui.find(action => action.field === 'error').value).toMatch(/still holds placeholders/);
    expect(store.state.merge.configSlots[0]).toMatchObject({ sanitizationTable, intermediateConfig });
    expect(store.state.conv.srxOutput).not.toBeNull();
  });

  it.each([
    ['parsing a slot', () => appProp('onParseSlot')(1)],
    ['removing a slot', () => appProp('onRemoveSlot')(0)],
    ['leaving merge mode', () => appProp('onModeSwitch')(false)],
  ])('drops the output on %s', async (_, step) => {
    await merging();
    await step();
    expect(store.state.conv.srxOutput).toBeNull();
  });

  it('drops the output when a config is split into slots', async () => {
    paste(SAMPLE_CONFIGS.srx_logicalsystems.xml);
    await parse();
    convert();
    const prompt = store.ui.find(action => action.name === 'autoSplitPrompt').value;
    store.state.ui = { ...store.state.ui, showAutoSplitPrompt: prompt };
    let button;
    render(() => { button = find(App(), node => node.type === 'button' && String(node.props.children).includes('Split into')); return null; });
    button.onClick();
    await vi.waitFor(() => expect(store.state.merge.mergeMode).toBe(true));
    expect(store.state.conv.srxOutput).toBeNull();
  });
});
