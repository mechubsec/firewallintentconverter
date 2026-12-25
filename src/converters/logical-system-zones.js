/**
 * A single (un-split) conversion of a logical-systems or tenants config puts all
 * zones into one namespace. Zones that only share a name are different zones:
 * merging them would apply one system's rules to the other's interfaces.
 */

import { createWarning } from '../parsers/parser-utils.js';

const ZONE_LIST_FIELDS = ['src_zones', 'dst_zones', 'source_zones', 'destination_zones'];

/**
 * Renames zones that several logical systems define, together with every
 * reference tagged with the same `_logical_system`. The input is not changed.
 *
 * @param {Object} config - Intermediate config
 * @returns {{ config: Object, warnings: Object[] }} The input itself when nothing clashes
 */
export function separateLogicalSystemZones(config) {
  const zones = config.zones || [];
  const owners = new Map();
  for (const zone of zones) {
    if (!zone._logical_system) continue;
    owners.set(zone.name, (owners.get(zone.name) || new Set()).add(zone._logical_system));
  }
  const clashing = zone => owners.get(zone.name)?.size > 1 && zone._logical_system;
  if (!zones.some(clashing)) return { config, warnings: [] };

  const taken = new Set(zones.map(zone => zone.name));
  const renames = new Map(); // logical system -> Map(source name -> new name)
  const warnings = [];
  for (const zone of zones.filter(clashing)) {
    const system = zone._logical_system;
    const ownRenames = renames.get(system) || new Map();
    renames.set(system, ownRenames);
    if (ownRenames.has(zone.name)) continue;
    const base = `${system}-${zone.name}`;
    let renamed = base;
    for (let suffix = 2; taken.has(renamed); suffix += 1) renamed = `${base}-${suffix}`;
    taken.add(renamed);
    ownRenames.set(zone.name, renamed);
    warnings.push(createWarning('warning', `zone/${renamed}`,
      `Zone "${zone.name}" of "${system}" is named "${renamed}": another logical system or tenant has its own "${zone.name}" zone`,
      'Use "Split into Logical-Systems" to keep the source zone names'));
  }

  const rename = (item, name) => renames.get(item._logical_system)?.get(name) ?? name;
  const renameZoneLists = (item) => {
    const copy = { ...item };
    for (const field of ZONE_LIST_FIELDS) {
      if (copy[field]) copy[field] = copy[field].map(name => rename(item, name));
    }
    return copy;
  };
  const renameField = field => item => (item[field] ? { ...item, [field]: rename(item, item[field]) } : item);

  return {
    config: {
      ...config,
      zones: zones.map(renameField('name')),
      security_policies: (config.security_policies || []).map(renameZoneLists),
      nat_rules: (config.nat_rules || []).map(renameZoneLists),
      screen_config: (config.screen_config || []).map(renameField('zone')),
      interfaces: (config.interfaces || []).map(renameField('zone')),
    },
    warnings,
  };
}
