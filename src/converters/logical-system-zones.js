/**
 * A single (un-split) conversion of a logical-systems or tenants config puts all
 * zones into one namespace. Zones that only share a name are different zones, and
 * "any" means the zones of the own system: mixing them would apply one system's
 * rules to the other's interfaces.
 */

import { createWarning } from '../parsers/parser-utils.js';

const ZONE_LIST_FIELDS = ['src_zones', 'dst_zones', 'source_zones', 'destination_zones'];

/**
 * Renames zones that several logical systems define, together with every
 * reference tagged with the same `_logical_system`, and lists the zones of the own
 * system where a policy says "any". The input is not changed.
 *
 * @param {Object} config - Intermediate config
 * @returns {{ config: Object, warnings: Object[] }} The input itself unless it has several logical systems
 */
export function separateLogicalSystemZones(config) {
  const zones = config.zones || [];
  const owners = new Map();
  for (const zone of zones) {
    if (!zone._logical_system) continue;
    owners.set(zone.name, (owners.get(zone.name) || new Set()).add(zone._logical_system));
  }
  if (new Set(zones.map(zone => zone._logical_system).filter(Boolean)).size < 2) return { config, warnings: [] };
  const clashing = zone => owners.get(zone.name)?.size > 1 && zone._logical_system;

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
  const ownZones = system => [...new Set(zones.filter(zone => zone._logical_system === system).map(zone => rename(zone, zone.name)))];
  const limitPolicy = (policy) => {
    const copy = renameZoneLists(policy);
    const own = policy._logical_system ? ownZones(policy._logical_system) : [];
    for (const field of ['src_zones', 'dst_zones']) {
      if (own.length > 0 && (!copy[field]?.length || copy[field].includes('any'))) copy[field] = own;
    }
    return copy;
  };
  const renameField = field => item => (item[field] ? { ...item, [field]: rename(item, item[field]) } : item);

  return {
    config: {
      ...config,
      zones: zones.map(renameField('name')),
      security_policies: (config.security_policies || []).map(limitPolicy),
      nat_rules: (config.nat_rules || []).map(renameZoneLists),
      screen_config: (config.screen_config || []).map(renameField('zone')),
      interfaces: (config.interfaces || []).map(renameField('zone')),
    },
    warnings,
  };
}
