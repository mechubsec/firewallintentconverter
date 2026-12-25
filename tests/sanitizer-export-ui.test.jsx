import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ config: null, merge: null, conv: null, ui: null, fetch: null }));
vi.mock('../public/utils/bridge-client.js', async importOriginal => ({
  ...await importOriginal(), bridgeFetch: (...args) => mocks.fetch(...args),
}));
vi.mock('../public/contexts/UIContext.jsx', () => ({ useUIContext: () => mocks.ui }));
vi.mock('../public/contexts/ConfigContext.jsx', () => ({ useConfigContext: () => mocks.config }));
vi.mock('../public/contexts/MergeContext.jsx', () => ({ useMergeContext: () => mocks.merge }));
vi.mock('../public/contexts/ConversionContext.jsx', () => ({ useConversionContext: () => mocks.conv }));

const { default: SRXOutput } = await import('../public/components/SRXOutput.jsx');
const { default: usePush } = await import('../public/hooks/usePush.js');
const { RollbackTab } = await import('../public/components/ConversionReport.jsx');

const block = (placeholder, original) => ({ type: 'ip_block', placeholder: `${placeholder}/32`, original: `${original}/32`, restore: true });
const address = (placeholder, original) => ({ type: 'private_ip', placeholder, original, restore: true });
const TABLE = [address('241.0.9.1', '192.168.7.7'), block('241.0.9.1', '192.168.7.7')];
const LEGACY = [address('10.0.0.1', '192.168.7.7')];
const output = address => ({
  format: 'set',
  commands: [`set security address-book global address a ${address}/32`],
  identifierMappings: { version: 1, entries: [] },
});

function render(hook) {
  let value;
  const Probe = () => { value = hook(); return null; };
  renderToStaticMarkup(<Probe />);
  return value;
}

/** Find the onClick of the button whose text contains `label`. */
function button(node, label) {
  if (Array.isArray(node)) return node.map(child => button(child, label)).find(Boolean);
  if (!node?.props) return undefined;
  if (node.type === 'button' && JSON.stringify(node.props.children).includes(label)) return node.props.onClick;
  return button(node.props.children, label);
}

/** Press an export button and return the text that left the page. */
async function press(label, address, { table = TABLE, merge = { mergeMode: false, configSlots: [] } } = {}) {
  const dispatch = vi.fn();
  mocks.ui = { state: {}, dispatch };
  mocks.config = { state: { sanitizationTable: table } };
  mocks.merge = { state: merge };
  let exported = '';
  vi.stubGlobal('navigator', { clipboard: { writeText: async (text) => { exported = text; } } });
  vi.stubGlobal('Blob', class { constructor(parts) { exported = parts.join(''); } });
  vi.stubGlobal('URL', { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} });
  vi.stubGlobal('document', { createElement: () => ({ click: () => {} }) });
  const Component = label.startsWith('Rollback')
    ? () => RollbackTab({ srxOutput: output(address) })
    : () => SRXOutput({ output: output(address), isParsed: true });
  const tree = render(Component);
  await button(tree, label.replace('Rollback ', ''))();
  return { exported, errors: dispatch.mock.calls.map(([action]) => action).filter(action => action.field === 'error') };
}

afterEach(() => vi.unstubAllGlobals());

describe.each(['Copy to Clipboard', 'Download', 'Terraform', 'Ansible', 'Rollback Copy', 'Rollback Download'])('%s', (label) => {
  it('exports the original address without a warning', async () => {
    const { exported, errors } = await press(label, '241.0.9.1');
    expect(exported).toContain('192.168.7.7');
    expect(exported).not.toContain('241.0.9.1/32');
    expect(errors).toEqual([]);
  });

  it('still exports, and warns, when a placeholder cannot be restored', async () => {
    const { exported, errors } = await press(label, '241.9.9.9', { table: null });
    expect(exported).toContain('241.9.9.9');
    expect(errors[0].value).toContain('241.9.9.9');
  });

  it('warns about a table saved by an earlier version, in either mode', async () => {
    const merge = { mergeMode: true, configSlots: [{ sanitizationTable: TABLE }, { sanitizationTable: LEGACY }] };
    for (const options of [{ table: LEGACY }, { merge }]) {
      const { errors } = await press(label, '10.0.0.1', options);
      expect(errors[0].value).toContain('earlier version');
    }
  });

  it('uses every slot table in merge mode', async () => {
    const slot = (placeholder, original) => ({ sanitizationTable: [address(placeholder, original), block(placeholder, original)] });
    const merge = { mergeMode: true, configSlots: [slot('241.0.0.1', '10.1.1.1'), slot('241.0.1.1', '10.2.2.2')] };
    const { exported } = await press(label, '241.0.1.1', { table: TABLE, merge });
    expect(exported).toContain('10.2.2.2');
  });
});

describe('push to device', () => {
  const load = async (address, table = TABLE) => {
    mocks.ui = { state: {}, dispatch: vi.fn() };
    mocks.config = { state: { sanitizationTable: table } };
    mocks.merge = { state: { mergeMode: false, configSlots: [] } };
    mocks.conv = { state: { srxOutput: output(address) } };
    const fetch = vi.fn(async () => { throw new Error('offline'); });
    mocks.fetch = fetch;
    await render(() => usePush()).loadConfig('lab');
    return fetch;
  };

  it('refuses output with an unresolved placeholder', async () => {
    expect(await load('241.9.9.9')).not.toHaveBeenCalled();
  });

  it('refuses a table saved by an earlier version', async () => {
    expect(await load('10.0.0.1', LEGACY)).not.toHaveBeenCalled();
  });

  it('sends restored output', async () => {
    const fetch = await load('241.0.9.1');
    expect(String(fetch.mock.calls[0]?.[1]?.body)).toContain('192.168.7.7');
  });
});
