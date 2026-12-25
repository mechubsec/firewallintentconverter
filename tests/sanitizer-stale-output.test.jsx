import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The real reducers behind the context hooks, so that every render reads what was dispatched.
const store = vi.hoisted(() => ({ reducers: {}, state: {}, ui: [] }));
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

const { SAMPLE_CONFIGS } = await import('../public/components/sample-configs.jsx');
const config = await vi.importActual('../public/contexts/ConfigContext.jsx');
const merge = await vi.importActual('../public/contexts/MergeContext.jsx');
const conversion = await vi.importActual('../public/contexts/ConversionContext.jsx');
const ui = await vi.importActual('../public/contexts/UIContext.jsx');
const { default: useConfig } = await import('../public/hooks/useConfig.js');
const { default: useExportRestore } = await import('../public/hooks/useExportTable.js');
const { default: App } = await import('../public/app.jsx');

beforeEach(() => {
  store.reducers = { config: config.configReducer, merge: merge.mergeReducer, conv: conversion.conversionReducer, undo: state => state };
  store.state = { config: { ...config.initialState }, merge: { ...merge.initialState }, conv: { ...conversion.initialState }, undo: {}, ui: { ...ui.initialState } };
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
  output: { format: 'set', commands: (store.state.config.configText || 'set system host-name a').split('\n').filter(Boolean), identifierMappings: { version: 1, entries: [] } },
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

  it('keeps everything when sanitizing the same hidden text again', () => {
    paste(`${store.state.config.configText}\n`);
    render(useConfig).handleSanitize();
    expect(store.state.config.intermediateConfig).not.toBeNull();
    expect(exported().text).toContain('10.1.1.5');
  });

  it('restores the originals after parsing again and again', async () => {
    await parse();
    paste(`${store.state.config.configText}\n`);
    await parse();
    convert();
    expect(exported().text).toContain('10.1.1.5');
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
    await appProp('onParseSlot')(0);
    const after = store.state.merge.configSlots[0];
    expect(after.configText).toBe(before.configText);
    expect(after.sanitizationTable).toEqual(before.sanitizationTable);
    // Edited, so no longer marked as hidden: the originals survive all the same.
    store.state.merge = merge.mergeReducer(store.state.merge, { type: 'UPDATE_SLOT', index: 0, slot: { configText: `${after.configText}\n` } });
    await appProp('onParseSlot')(0);
    expect(store.state.merge.configSlots[0].sanitizationTable.map(entry => entry.original)).toContain('10.1.1.5');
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
