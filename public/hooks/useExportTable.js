import { useConfigContext } from '../contexts/ConfigContext.jsx';
import { useMergeContext } from '../contexts/MergeContext.jsx';

/**
 * The sanitization table that belongs to the generated output: in merge mode,
 * every slot's table, since the output holds placeholders from all of them.
 * @returns {Array<object>|null}
 */
export default function useExportTable() {
  const { state: config } = useConfigContext();
  const { state: merge } = useMergeContext();
  if (!merge.mergeMode) return config.sanitizationTable;
  return merge.configSlots.flatMap(slot => slot.sanitizationTable || []);
}
