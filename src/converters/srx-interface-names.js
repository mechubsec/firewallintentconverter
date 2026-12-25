/** Shared vendor-name -> SRX interface derivation, used by the set converter and the LAG member resolver. */

import { createWarning } from '../parsers/parser-utils.js';

/**
 * User mappings plus the default SRX ports a parser supplied for its source names
 * (`metadata.default_interface_mappings`). The user's mappings win, and a default
 * whose port a user mapping takes moves to the next free one.
 *
 * @param {Object} config - intermediate config
 * @param {Object} [userMappings] - user-defined source -> SRX interface mappings
 * @returns {Object} effective mappings
 */
export function withDefaultInterfaceMappings(config, userMappings = {}) {
  const defaults = Object.entries(config.metadata?.default_interface_mappings || {})
    .filter(([source]) => !Object.hasOwn(userMappings, source));
  const users = Object.entries(userMappings).map(([source, target]) => [source, String(target)]);
  const taken = new Set(users.map(([, target]) => target.split('.')[0]));
  const effective = { ...userMappings };
  const displaced = defaults.filter(([source, port]) => {
    // Mapping vtnet0.100 to the unit it would get by default does not push vtnet0 away.
    const isOwnUnit = ([user, target]) => user.startsWith(`${source}.`) && target === port + user.slice(source.length);
    if (users.some((user) => user[1].split('.')[0] === port && !isOwnUnit(user))) return true;
    effective[source] = port;
    taken.add(port);
    return false;
  });
  for (const [source, port] of displaced) {
    const prefix = String(port).replace(/\d+$/, '');
    let next = 0;
    while (taken.has(`${prefix}${next}`)) next += 1;
    effective[source] = `${prefix}${next}`;
    taken.add(effective[source]);
  }
  return effective;
}

/**
 * Moves an interface to a free SRX port when mapInterfaceName guesses a port that
 * another interface has (FortiGate `wan1` and `lan`). On a shared port one zone
 * loses its interface, or gets the address of the other one.
 *
 * @param {Object} config - intermediate config
 * @param {Object} interfaceMappings - mappings already set, which stay as they are
 * @returns {{ interfaceMappings: Object, warnings: Object[] }} mappings with the moved interfaces added
 */
export function separateInterfacePorts(config, interfaceMappings) {
  const names = [...(config.interfaces || []).map(iface => iface.name), ...(config.zones || []).flatMap(zone => zone.interfaces || [])];
  const devices = [...new Set(names.filter(name => name && typeof name === 'string').map(name => name.split('.')[0]))];
  const portOf = device => mapInterfaceName(device, interfaceMappings).split('.')[0];
  const isMapped = device => Object.hasOwn(interfaceMappings, device);
  // A mapping of one unit (`lan.100`) gives the whole port to that device.
  const owners = new Map();
  for (const [source, target] of Object.entries(interfaceMappings)) {
    const port = String(target).split('.')[0];
    owners.set(port, (owners.get(port) || []).concat(source.split('.')[0]));
  }
  const taken = new Set([...devices.map(portOf), ...owners.keys()]);
  const result = { ...interfaceMappings };
  const warnings = [];

  for (const device of devices.filter(name => !isMapped(name))) {
    const port = portOf(device);
    if (!/^(ge|xe)-\d+\/\d+\/\d+$/.test(port)) continue;
    const portOwners = owners.get(port);
    if (!portOwners) owners.set(port, [device]);
    if (!portOwners || portOwners.some(owner => owner.toLowerCase() === device.toLowerCase())) continue;

    let number = 0;
    while (taken.has(`ge-0/0/${number}`)) number += 1;
    result[device] = `ge-0/0/${number}`;
    taken.add(result[device]);
    warnings.push(createWarning('warning', `interfaces/${device}`,
      `Interface "${device}" maps to ${result[device]}, because "${portOwners[0]}" already uses ${port}`,
      'Check the SRX ports in the interface mapper'));
  }
  return { interfaceMappings: result, warnings };
}

/**
 * The SRX port without a unit, for statements that take a physical interface.
 *
 * @param {string} name - Source interface name
 * @param {Object} [interfaceMappings] - Source -> SRX interface names
 * @returns {string}
 */
export function mapPhysicalInterface(name, interfaceMappings = {}) {
  return mapInterfaceName(name, interfaceMappings).split('.')[0];
}

/**
 * Maps PAN-OS interface naming (ethernet1/1, ethernet1/1.100) to
 * SRX interface naming (ge-0/0/0, ge-0/0/0.100).
 *
 * This is a best-effort mapping — real deployments will need the user to
 * confirm interface assignments, which is handled in the interview phase.
 */
export function mapInterfaceName(panosIface, interfaceMappings = {}) {
  // Check user-defined mappings first
  if (interfaceMappings[panosIface]) {
    const srx = interfaceMappings[panosIface];
    // Append .0 unit if not already specified
    return srx.includes('.') ? srx : `${srx}.0`;
  }

  // Strip VLAN unit for lookup, then re-add
  const base = panosIface.split('.')[0];
  const unit = panosIface.includes('.') ? panosIface.split('.')[1] : null;
  if (interfaceMappings[base]) {
    const srx = interfaceMappings[base];
    const srxBase = srx.split('.')[0];
    return `${srxBase}.${unit || '0'}`;
  }

  // Fallback: auto-map vendor interface naming to SRX ge-/xe- naming

  // PAN-OS: ethernet1/2 → ge-0/0/1.0  (slot-1, port-1)
  const panos = panosIface.match(/^ethernet(\d+)\/(\d+)(\.(\d+))?$/i);
  if (panos) {
    const slot = parseInt(panos[1]) - 1;
    const port = parseInt(panos[2]) - 1;
    const u = panos[4] || '0';
    return `ge-0/${slot}/${port}.${u}`;
  }

  // FortiGate: port1 → ge-0/0/0.0  (N-1)
  const forti = panosIface.match(/^port(\d+)(\.(\d+))?$/i);
  if (forti) {
    const port = parseInt(forti[1]) - 1;
    const u = forti[3] || '0';
    return `ge-0/0/${port}.${u}`;
  }

  // Check Point Gaia: eth0 → ge-0/0/0.0, bond0 passes through
  const cpEth = panosIface.match(/^eth(\d+)(\.(\d+))?$/i);
  if (cpEth) {
    const port = parseInt(cpEth[1]);
    const u = cpEth[3] || '0';
    return `ge-0/0/${port}.${u}`;
  }

  // SonicWall: X0 → ge-0/0/0.0
  const swX = panosIface.match(/^X(\d+)(\.(\d+))?$/i);
  if (swX) {
    const port = parseInt(swX[1]);
    const u = swX[3] || '0';
    return `ge-0/0/${port}.${u}`;
  }

  // Huawei: GigabitEthernet0/0/1 → ge-0/0/1.0
  const hwGe = panosIface.match(/^GigabitEthernet(\d+)\/(\d+)\/(\d+)(\.(\d+))?$/i);
  if (hwGe) {
    const slot = parseInt(hwGe[2]);
    const port = parseInt(hwGe[3]);
    const u = hwGe[5] || '0';
    return `ge-0/${slot}/${port}.${u}`;
  }

  // Huawei: XGigabitEthernet0/0/0 → xe-0/0/0.0
  const hwXe = panosIface.match(/^XGigabitEthernet(\d+)\/(\d+)\/(\d+)(\.(\d+))?$/i);
  if (hwXe) {
    const slot = parseInt(hwXe[2]);
    const port = parseInt(hwXe[3]);
    const u = hwXe[5] || '0';
    return `xe-0/${slot}/${port}.${u}`;
  }

  // Cisco ASA/IOS: GigabitEthernet1/1 (2-segment) → ge-0/0/0.0
  const ciscoGe2 = panosIface.match(/^GigabitEthernet(\d+)\/(\d+)(\.(\d+))?$/i);
  if (ciscoGe2) {
    const slot = parseInt(ciscoGe2[1]);
    const port = parseInt(ciscoGe2[2]);
    const u = ciscoGe2[4] || '0';
    return `ge-0/${slot}/${port}.${u}`;
  }

  // Cisco: TenGigabitEthernet1/1 → xe-0/1/1.0
  const ciscoXe = panosIface.match(/^TenGigabitEthernet(\d+)\/(\d+)(\.(\d+))?$/i);
  if (ciscoXe) {
    const slot = parseInt(ciscoXe[1]);
    const port = parseInt(ciscoXe[2]);
    const u = ciscoXe[4] || '0';
    return `xe-0/${slot}/${port}.${u}`;
  }

  // FortiGate named interfaces: internal/dmz/wan → ge-0/0/N.0
  const fortiNamed = panosIface.match(/^(internal|dmz|wan|lan)(\d*)(\.(\d+))?$/i);
  if (fortiNamed) {
    const nameMap = { internal: 1, dmz: 2, wan: 3, lan: 4 };
    const basePort = nameMap[fortiNamed[1].toLowerCase()] || 0;
    const idx = fortiNamed[2] ? parseInt(fortiNamed[2]) : 0;
    const u = fortiNamed[4] || '0';
    return `ge-0/0/${basePort + idx}.${u}`;
  }

  // Cisco: Tunnel interfaces → st0.N
  const tunnelMatch = panosIface.match(/^tunnel(\d+)(\.(\d+))?$/i);
  if (tunnelMatch) {
    const u = tunnelMatch[1] || '0';
    return `st0.${u}`;
  }

  // Bug 1 fix: Map vendor "loopback" interfaces to SRX lo0 naming.
  // Vendor configs use "loopback.X" but SRX expects "lo0.X". Without this,
  // the zone references an undefined interface-range 'loopback.X'.
  const loMatch = panosIface.match(/^loopback(\.(\d+))?$/i);
  if (loMatch) {
    const u = loMatch[2] || '0';
    return `lo0.${u}`;
  }

  // If it doesn't match any known format, return as-is
  return panosIface;
}

