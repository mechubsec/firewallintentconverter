import { useCallback } from 'react';
import { useConfigContext } from '../contexts/ConfigContext.jsx';
import { useMergeContext } from '../contexts/MergeContext.jsx';
import { useUIContext } from '../contexts/UIContext.jsx';
import { isLegacyTable, restoreSanitized } from '../utils/address-map.js';

/**
 * Restore originals into generated text with the table that belongs to it: in merge
 * mode every slot's table, since the output holds placeholders from all of them.
 * @returns {(text: string) => {text: string, problem: string|null}} `problem` says
 *   why the restored text must not be trusted.
 */
export default function useExportRestore() {
  const { state: config } = useConfigContext();
  const { state: merge } = useMergeContext();
  return useCallback((text) => {
    const tables = merge.mergeMode
      ? merge.configSlots.map(slot => slot.sanitizationTable || [])
      : [config.sanitizationTable || []];
    const { text: restored, unresolved } = restoreSanitized(text, tables.flat());
    let problem = null;
    if (tables.some(isLegacyTable)) {
      problem = 'This project was saved by an earlier version, so addresses in this output can be wrong. Parse the original configuration again.';
    } else if (unresolved.length > 0) {
      const shown = unresolved.slice(0, 5).join(', ') + (unresolved.length > 5 ? ', …' : '');
      problem = `${unresolved.length} placeholder(s) could not be restored and are still in the output: ${shown}. `
        + 'Rules built from the listed values can be incomplete: parse the original configuration again.';
    }
    return { text: restored, problem };
  }, [config.sanitizationTable, merge.mergeMode, merge.configSlots]);
}

/** As useExportRestore, for copy and download: returns the text and shows the problem. */
export function useRestoreForExport() {
  const restore = useExportRestore();
  const { dispatch } = useUIContext();
  return useCallback((raw) => {
    const { text, problem } = restore(raw);
    if (problem) dispatch({ type: 'SET_FIELD', field: 'error', value: `Warning: ${problem} Check it before using this configuration.` });
    return text;
  }, [restore, dispatch]);
}
