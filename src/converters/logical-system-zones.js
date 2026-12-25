/**
 * A single (un-split) conversion of a logical-systems or tenants config puts all
 * zones into one namespace. Zones that only share a name are different zones, and
 * "any" means the zones of the own system: mixing them would apply one system's
 * rules to the other's interfaces.
 */

import { createWarning } from '../parsers/parser-utils.js';

const ZONE_LIST_FIELDS = ['src_zones', 'dst_zones', 'source_zones', 'destination_zones'];

/**
 * Keeps every policy and NAT rule tagged with a `_logical_system` inside the zones
 * of that system: renames zones that several systems define, lists the own zones
 * where a rule says "any", and gives a system an empty zone where a rule needs one
 * that it does not have. The input is not changed.
 *
 * @param {Object} config - Intermediate config
 * @returns {{ config: Object, warnings: Object[] }} The input itself unless it has several logical systems
 */
export function separateLogicalSystemZones(config) {
  const policies = config.security_policies || [];
  const natRules = config.nat_rules || [];
  const rules = [...policies, ...natRules];
  const systems = new Set([...(config.zones || []), ...rules].map(item => item._logical_system).filter(Boolean));
  if (systems.size < 2) return { config, warnings: [] };

  const warnings = [];
  const zones = [...(config.zones || []), ...emptyZones(config.zones || [], rules, systems, warnings)];
  const owners = new Map();
  for (const zone of zones) {
    if (!zone._logical_system) continue;
    owners.set(zone.name, (owners.get(zone.name) || new Set()).add(zone._logical_system));
  }

  const taken = new Set(zones.map(zone => zone.name));
  const renames = new Map(); // logical system -> Map(source name -> new name)
  for (const zone of zones.filter(item => item._logical_system && owners.get(item.name).size > 1)) {
    const system = zone._logical_system;
    const ownRenames = renames.get(system) || new Map();
    renames.set(system, ownRenames);
    if (ownRenames.has(zone.name)) continue;
    const renamed = freeName(`${system}-${zone.name}`, taken);
    ownRenames.set(zone.name, renamed);
    warnings.push(createWarning('warning', `zone/${renamed}`,
      `Zone "${zone.name}" of "${system}" is named "${renamed}": another logical system or tenant has its own "${zone.name}" zone`,
      'Use "Split into Logical-Systems" to keep the source zone names'));
  }

  const rename = (item, name) => renames.get(item._logical_system)?.get(name) ?? name;
  const ownZones = system => [...new Set(zones.filter(zone => zone._logical_system === system).map(zone => rename(zone, zone.name)))];
  const limitRule = (rule, sides) => {
    const copy = { ...rule };
    for (const field of ZONE_LIST_FIELDS) {
      if (copy[field]) copy[field] = copy[field].map(name => rename(rule, name));
    }
    if (!rule._logical_system) return copy;
    for (const [field, longField] of sides) {
      const used = copy[field] !== undefined ? field : longField;
      if (!copy[used]?.length || copy[used].includes('any')) copy[used] = ownZones(rule._logical_system);
    }
    return copy;
  };
  const source = ['src_zones', 'source_zones'];
  const destination = ['dst_zones', 'destination_zones'];
  // Junos destination and static NAT rule-sets only take the zone the traffic comes from.
  const natSides = rule => ((rule.type || 'source') === 'source' ? [source, destination] : [source]);
  const renameField = field => item => (item[field] ? { ...item, [field]: rename(item, item[field]) } : item);

  return {
    config: {
      ...config,
      zones: zones.map(renameField('name')),
      security_policies: policies.map(policy => limitRule(policy, [source, destination])),
      nat_rules: natRules.map(rule => limitRule(rule, natSides(rule))),
      screen_config: (config.screen_config || []).map(renameField('zone')),
      interfaces: (config.interfaces || []).map(renameField('zone')),
    },
    warnings,
  };
}

/**
 * The same for each config of a merge, before names are planned for all of them.
 * A link over a zone that was renamed has no single zone to attach to, so it is left out.
 *
 * @param {Object[]} configSlots - Merge slots with an `intermediateConfig`
 * @param {Object[]} crossLsLinks - Links between the slots
 * @returns {{ configSlots: Object[], crossLsLinks: Object[], warnings: Object[] }}
 */
export function separateSlotZones(configSlots, crossLsLinks) {
  const separated = configSlots.map(slot => separateLogicalSystemZones(slot.intermediateConfig));
  const warnings = separated.flatMap((result, index) => result.warnings.map(warning => ({ ...warning, _ls: configSlots[index].lsName })));
  const hasZone = (config, name) => (config.zones || []).some(zone => zone.name === name);
  const lostZone = ({ ls1, ls2, sharedZone }) => configSlots.some((slot, index) => [ls1, ls2].includes(slot.lsName)
    && hasZone(slot.intermediateConfig, sharedZone) && !hasZone(separated[index].config, sharedZone));
  for (const link of crossLsLinks.filter(lostZone)) {
    warnings.push(createWarning('warning', `links/${link.ls1}/${link.ls2}`,
      `Link between "${link.ls1}" and "${link.ls2}" over zone "${link.sharedZone}" left out: several logical systems of one config have that zone`,
      'Use "Split into Logical-Systems" on that config first'));
  }
  return {
    configSlots: configSlots.map((slot, index) => ({ ...slot, intermediateConfig: separated[index].config })),
    crossLsLinks: crossLsLinks.filter(link => !lostZone(link)),
    warnings,
  };
}

function freeName(base, taken) {
  let name = base;
  for (let suffix = 2; taken.has(name); suffix += 1) name = `${base}-${suffix}`;
  taken.add(name);
  return name;
}

/**
 * Zones without interfaces for rules that would otherwise match another system's
 * traffic: the rule names a zone that only another system has, or its own system
 * has no zones at all.
 */
function emptyZones(zones, rules, systems, warnings) {
  const added = [];
  const taken = new Set(zones.map(zone => zone.name));
  const add = (system, name, reason) => {
    added.push({ name, description: '', interfaces: [], _logical_system: system });
    warnings.push(createWarning('warning', `zone/${name}`,
      `${reason}, so its rules use an empty zone and match no traffic there`,
      'Add the zone and its interfaces to the source config, or assign the rules to the right zone'));
  };
  for (const system of systems) {
    const own = new Set(zones.filter(zone => zone._logical_system === system).map(zone => zone.name));
    const ownRules = rules.filter(rule => rule._logical_system === system);
    const named = new Set(ownRules.flatMap(rule => ZONE_LIST_FIELDS.flatMap(field => rule[field] || [])));
    const foreign = [...named].filter(name => !own.has(name)
      && zones.some(zone => zone.name === name && zone._logical_system && zone._logical_system !== system));
    for (const name of foreign) add(system, name, `"${system}" has no zone "${name}"`);
    if (own.size === 0 && foreign.length === 0 && ownRules.length > 0) {
      add(system, freeName(`${system}-no-zones`, taken), `"${system}" has no zones`);
    }
  }
  return added;
}
