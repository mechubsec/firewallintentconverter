# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed
- The sanitizer covers more settings: more places that hold a domain name, a
  server's name or a BGP AS number, and the Huawei `sysname`. The device name is
  now put back into converter output with the other values. If merged
  configurations have different device names, it is reported and Push is refused.

### Fixed
- Domain names, e-mail addresses and BGP AS numbers that the page hides are put
  back into converter output. This resolves a known limitation of 1.5.0. A value
  that cannot be written back safely is reported, and Push is refused.
- GCP rules for a whole protocol without ports, such as `tcp` or `esp`, now define
  a custom application with that protocol in set commands and XML. This resolves a
  known limitation of 1.5.0. Parse the GCP rules again if a project came from an
  earlier version.
- BGP settings were lost when the page hid their AS numbers. Parse the original
  configuration again if a project or output came from an earlier version.
- Merging several firewalls now warns when two of them use the same SRX port, and
  names them. No port is changed: map the interfaces apart. This resolves a known
  limitation of 1.5.0.
- A FortiGate DoS policy screen is now attached to the zone that holds the
  interface, not to a zone named like the interface. This resolves a known
  limitation of 1.5.0. SRX takes one screen per zone: further screens for a zone,
  and screens for an interface in no zone, are left unattached with a warning.
  Parse the FortiGate configuration again if a project came from an earlier
  version.

## [1.5.0] - 2026-12-25

**Version 1.4.1 and earlier could export wrong addresses.** The page hides
addresses before it parses a config, on every parse and without asking, and puts
them back when you export. That could give wrong subnets, wrong masks or another
object's address, usually without a warning. For example, 1.4.1 exports
`172.16.0.0/16` and `172.20.0.0/16` both as `10.0.0.0/16`.

If you used output from the page:

- Do not rely on it. Load the original source config in 1.5.0, convert it again
  and compare the result with what you used or pushed to a device.
- Look first at address-book entries, interface addresses, routes, NAT, VPN
  endpoints and traffic selectors.
- Do not continue from a project saved by an earlier version: it still holds the
  wrong addresses.

**Earlier versions could also allow other traffic than the source.** Convert again if
the source has one of these; the details are under Security:

- a service that limits the source port, or one with a standard name and other ports
- FortiGate interfaces such as `wan1` and `lan`, or `dmz` and `internal1`
- several logical systems that you keep as a single config
- a schedule with different times per day, for XML output

**Some names stay readable in the hidden text.** Check it before you share it or
send it to an AI provider. These are not hidden:

- rule names, for every vendor
- all names in AWS, Azure, GCP, Check Point, SonicWall and OPNsense configs, and
  service names in Huawei configs
- usual zone names (`trust`, `untrust`, `inside`, `outside`, `internet`,
  `public`, `guest`, `lan`, `wan`, `dmz`, `mgmt`) and hardware interface names
- names that are also words of the config syntax, and predefined services
- names listed as "Readable Name" under Sanitized Objects

**The Check Point and SonicWall imports have never been tried on a real export.**
They are built from public documentation and made-up data. Compare every
converted rule and NAT entry with the source before you use the output. The
OPNsense import has not been checked against a real firewall either.

### Added
- OPNsense `config.xml` as a source (interfaces, aliases, services, filter
  rules, NAT, static routes). Built from OPNsense source and synthetic data;
  not checked against a real firewall.
- The sanitizer redacts OPNsense credential elements, including OpenVPN static
  keys and plugin tokens. It keeps OPNsense rule descriptions, which are the
  rule names, and removes all other descriptions.

### Fixed
- Saving a project after a parse failed for every vendor with "Project state
  contains an unsupported value." A sanitized export is still refused when an
  original value remains in the project; use the encrypted export then.
- All 25 built-in samples convert to set commands and XML. 13 of them stopped with an
  error in at least one format, as did other configs with:
  - a VPN whose IKE gateway names an interface (PAN-OS, FortiGate, ASA). If the
    interface has no SRX port, as with an ASA `nameif`, the VPN is left out with a
    warning
  - a schedule that gives seconds (SRX, Huawei)
  - logical systems that use the same zone name (SRX). As a single config, these zones
    get the name of the logical system in front, such as `LS-DC-trust`. This also
    works in merge mode
  - a custom application on a non-standard port (SRX)
  - a custom port, for XML output (AWS, Azure, GCP)
- XML output names interfaces like set commands do, in every section: the port you
  mapped, or the port the converter guesses. Without a mapping it kept source names such
  as `wan1`, and OSPF, HA, DHCP relay and class of service kept them always.
- XML output defines custom applications on standard ports. Rules used them, but they
  were missing.
- VPNs in XML output have the external interface, the tunnel interface, PFS and a
  pre-shared key, like in set commands. The key is the placeholder `CHANGE-ME`. Both
  formats now warn about it for each VPN: set your own key before you commit. VPNs that
  authenticate with certificates get no key, and a warning to add the certificate.
- Chassis cluster fabric members and class of service use the physical port, such as
  `ge-0/0/1`. Set commands wrote a unit (`ge-0/0/1.0`) for a mapped interface.
- Services added in the greenfield interview keep their port.
- PAN-OS schedules without `<member>` keep their times, and syslog transport `UDP` or
  `TCP` in capitals is read.
- SRX class-of-service rates in percent keep their number.
- EVPN output no longer repeats `vrf-target` as `vrf-import` and `vrf-export`.
- SRX configs with a DHCP pool or a syslog `source-address` could not be
  converted.
- XML output was malformed when the address book held a dynamic, geography or
  wildcard object.
- `any-ipv4` and `any-ipv6` policy addresses are no longer reported as
  undefined references.
- SonicWall: reads the SonicOS API's `ipv4`/`ipv6`-wrapped JSON and the CLI
  guide's grammar, including block-form objects.
- SonicWall: route object references, interface-address NAT, prototype-like
  service names, unreadable entries and duplicate rule names no longer abort
  conversion.
- SonicWall: the built-in sample's NAT policies now match its LAN subnet and
  WAN interface address instead of `0.0.0.0/0`.
- SonicWall: input with no rules warns, including a `.exp` export; CLI and IPv6
  route policies that are not converted are reported.
- Check Point automatic NAT defined only on objects was lost, and automatic hide
  rows naming the object itself ignored its hide address.
- Automatic hide NAT on a network or range now exempts traffic inside it.
- Check Point no-NAT rules became interface NAT.
- Duplicate Check Point rule names aborted the conversion.
- Port ranges written as `>1024` or `<1024` and ICMP type/code services aborted
  the conversion.
- Self-referencing or very deep inline layers, a null access layer, a network
  without a mask and a gateway topology named `constructor` crashed the parser.
- Check Point imports no longer invent a `checkpoint` zone unless NAT needs a
  placeholder.

### Security
- Bump fast-xml-parser from 5.12.0 to 5.12.1 (CVE-2026-141469, moderate).
  The new OPNsense import runs the affected check on the file you load, so a
  crafted file could freeze the browser tab.
- Custom services no longer change into a predefined application with other ports:
  - a service that limits the source port became, for example, `junos-https` and
    allowed any source port (PAN-OS, FortiGate, ASA, Check Point, Huawei, SRX)
  - an Azure rule from source port 5000 to port 8080 opened ports 5000-8080
  - `ssh` on TCP 2222 became port 22, and `http` on TCP 80 and 8080 became port 80
    only, also in deny rules
- Two interfaces of one firewall no longer get the same SRX port, unless you map them
  so. FortiGate `wan1` and `lan`, or `dmz` and `internal1`, shared one in set commands,
  and a zone lost its interface or got the address of the other one. A warning names
  each interface that moves to a free port.
- SRX logical systems that you keep as a single config: a policy or NAT rule for zone
  `any` now covers only the zones of its own logical system, not those of all. If a
  system lacks the zone that a rule needs, the rule gets an empty zone and a warning.
- XML schedules keep different times per day. Each day got the first start time and the
  last end time.
- SonicWall access rules are deactivated, with a warning, when they use
  included or excluded users, Geo-IP, country, Botnet, SaaS or IOC filters, a
  source port, a schedule, a missing or incomplete address or service (MAC and
  wildcard FQDN objects among them), an unrecognised or unreadable setting, or
  an address family Junos would not keep apart.
- `enable: false` (boolean or string) rules are no longer emitted as active.
- A SonicWall allow with a manual priority is deactivated when its zone pair also
  has an automatic-priority deny, because the export does not give their order. A
  deny of everything does not count: SonicOS places it last.
- A custom service or group named like a Junos predefined application is
  renamed `<name>-custom` so its own ports are kept, unless its protocol and
  port are that application's.
- Malformed subnet masks and port definitions are rejected instead of becoming
  `/0` or "any port"; bare route destinations are `/32` or `/128`.
- NAT: source, destination and service matches are read; inbound and outbound
  interfaces become their zones; no-translation policies become
  `source-nat off`. A policy that is disabled, names one interface of a zone
  that holds several, or whose zone, addresses, service or egress interface
  cannot be established, is omitted with a warning.
  A later NAT policy may then translate the traffic it covered.
- Check Point access rules are deactivated with a warning, instead of converted
  wider, when they use: a VPN community, content, time object, install-on,
  access role, negated service or negated Any, Internet, group-with-exclusion,
  an unsupported, unresolved or unnamed object, an address object without an
  address, an empty group or cell, a missing or self-referencing inline layer,
  or a service that cannot be matched exactly (no or invalid port, protocol
  signature, match expression, ICMPv6 type or code, unsupported service type).
- Allows that depend on other ordered layers, or on rules missing from a partial
  export, are deactivated.
- The implicit drop of a Check Point inline layer is now emitted. A layer whose
  implicit action is accept emits no rule and gets a warning.
- A Check Point service object is no longer replaced by a predefined application
  because of its name alone, and a bare (non-list) cell is no longer read as any.
- Check Point NAT is left out with a warning when it is installed only on
  specific gateways, is negated, restricts the service (outside static rows),
  restricts the source of destination NAT, uses an FQDN object, hides behind an
  unknown address, or matches objects that cannot be converted. A later NAT
  rule may then translate that traffic.
- A Check Point NAT rule translating an object to itself is an exemption
  (`source-nat off`), not interface NAT.
- A rule with both an application and the FortiGate service `ALL` converted to
  an active permit for application any. The application is now kept, and the
  rule is deactivated when the application has no Junos equivalent. Re-export
  FortiGate policies that set an `application-list` (#191).
- SRX `set` lines with several statements, such as `match source-address any
  destination-address web application x`, lost all but the first, so the
  converted policy allowed more than the source. A global policy lost its
  `from-zone` and `to-zone` and applied to every zone. Convert SRX sources that
  use either form again. Global policies now come after zone policies, the order
  Junos uses (#192).
- **Earlier versions could export wrong subnets and addresses from the page.**
  The page replaced each address with an unrelated placeholder before parsing
  and restored them with plain text substitution. Subnets came out wrong
  (`172.16.0.0/16` exported as `10.0.0.0/16`, several networks collapsing into
  one), `10.0.0.1` was restored inside `10.0.0.10`, and restored values could be
  replaced a second time (`10.0.0.0/8 next-hop 10.100.0.1` exported as
  `172.16.10.101/8 next-hop 172.16.10.102`).
  **Check again every output you downloaded, copied, pushed, merged or
  exported as Terraform or Ansible from the page:** set commands and XML, above
  all address-book entries, interface addresses, routes, NAT rules and pools,
  VPN endpoints and traffic selectors, and IPv6 addresses. Load the original
  source configuration again, parse and convert it: a project saved earlier
  still holds the old, wrong placeholders. Merged (logical system) output could
  carry one configuration's addresses in another's place, and Terraform and
  Ansible exports were never restored at all.
- Placeholders now come only from never-routed space (`240.0.0.0/4`,
  `fec0::/10`). Each address moves with at least its /24 (IPv6 /64) and each
  declared network or range as one block, so containment and host bits survive
  conversion. A supernet's contents are repositioned inside it.
- Output generated before the config was changed could be restored with the
  new config's addresses. The output is now dropped when a config is parsed,
  changed text is sanitized, a merge slot is parsed or removed, or merge mode
  changes. Parsing or sanitizing unchanged hidden text keeps its originals, also
  after a rule edit, a save and a reload.
- Merge mode could link two logical systems over zones that have nothing in
  common, because each config's first zone was hidden as `zone-0`, and miss a
  zone they do share. Check the `lt-` interfaces of merged output exported
  from the page.
  Edited hidden text is refused, because the names and addresses behind its
  placeholders would be lost: change the original configuration instead.
- A project saved by an earlier version is recognised: exports warn that its
  addresses can be wrong and Push to device refuses. Parse the original
  configuration again; its edited hidden text is refused.
- The Rollback Plan tab's Copy and Download restore addresses too.
- **New warning.** When a placeholder cannot be restored exactly (a mask the
  sanitizer did not see, a project loaded without its restore table, a
  240.0.0.0/4 address in the source), Copy, Download, Terraform and Ansible
  still work but say which values are left, and Push to device refuses.
- A summary shorter than /8 (IPv6 /16) written as its network address, such as
  `0.0.0.0/1` or `10.0.0.0/7`, stays readable in the sanitized text: there is no
  room to move it. Hidden addresses inside it no longer look as if they were. An
  empty /8 also stays when there are more /8 networks than placeholder space. A config that cannot be
  sanitized safely is now refused with a message naming the block.
- The ends of a range that crosses a /8 are hidden as two hosts with unused space
  around them. What lies inside the range stays inside it; a prefix a converter
  derives across it is reported as unrestored.
- IPv6 addresses such as `2001:470::1:2` were not sanitized at all, and only
  the IPv4 tail of `2620:1:2::10.1.1.1` was.
- The sanitizer no longer renames PAN-OS interface addresses as objects,
  breaks JSON strings that mention "application" or "address", or renames the
  FortiGate keyword `edit`. These dropped addresses or whole rule sets.
- Hiding names no longer changes what a config does. A zone, interface or object
  name is now replaced at every place it is used, or left readable everywhere, so
  rules are no longer deactivated and NAT rules, VIP pools, address-set entries,
  Huawei address objects and ASA `remote-as` lines no longer lost. A zone and an
  object of the same name share a placeholder, and a name of your own such as
  `zone-0` is never used for something else.

### Changed
- More names are hidden than before, but some stay readable that used to be
  hidden in places. The top of this section lists them. A name kept because one of
  its uses could not be replaced is listed as "Readable Name" under Sanitized
  Objects.
- Cloud rules for a standard port use the predefined application, such as
  `junos-https` instead of `tcp-443`.
- Services with several ports or a port range, such as `RTSP` or `H323` in FortiGate,
  become custom applications with exactly those ports. These set no
  `application-protocol`: add it if the traffic needs a Junos ALG.

### Known limitations
- The changes in this version were tested with synthetic configs. The output was not
  loaded on an SRX: run a commit check before you use it.
- Domain names, e-mail addresses and BGP AS numbers are hidden but not restored
  in the output, so check `dns-name` and AS number lines.
  *Resolved, see Unreleased.*
- FortiGate DoS policies: the screen goes to a zone named like the interface, such as
  `wan1`. Attach it to the zone that holds the interface. *Resolved, see
  Unreleased.*
- GCP rules for a whole protocol without ports, such as `tcp` or `esp`: the rule uses an
  application that is a deactivated placeholder in set commands and missing in XML.
  Define it before you commit. *Resolved, see Unreleased.*
- Merging several firewalls does not check whether two of them use the same SRX port.
  Map the interfaces first. *Resolved, see Unreleased.*

## [1.4.1] - 2026-11-12

### Security
- Bump fast-xml-parser from 5.8.0 to 5.12.0, clearing the low-severity
  stop-node advisory (quadratic CPU on unterminated stop-node tags). The app
  sets no `stopNodes`, so it was not reachable (#186).

## [1.4.0] - 2026-11-11

Correctness release from a full review of the parsers, converters, analysis,
bridge and UI. Many fixes change generated policy and NAT, and several rules
that used to convert wider than the source now convert deactivated with a
warning. Review the **Security** section before re-exporting configurations
made with 1.3.x.

### Security
- Converted rules no longer match more than the source rule:
  - ASA `permit object-group SVC any host X` widened the destination to any;
    `neq`/`gt`/`lt` ports matched a single port (#178).
  - Azure `VirtualNetwork` and other service tags mapped to `0.0.0.0/0`, so
    the default `AllowVnetInBound` permitted all inbound; those rules are now
    disabled until the CIDRs are filled in. Tcp/Udp port `*` and protocol `*`
    became application any; outbound rules dropped their source (#179).
  - PAN-OS `intrazone`/`interzone` rule types were ignored (#182).
  - FortiGate policies without `set action` (default deny) converted to
    permit; `service-negate`, `internet-service` and v6-only policies widened
    to any and are now deactivated with a warning (#181).
  - Check Point inline-layer parents became an unconditional allow and their
    children lost the parent's match; unknown actions converted to allow
    (#183).
  - SRX policies and NAT rules with numeric names were reordered; deactivated
    NAT rules converted active (#183).
  - Huawei inline addresses in unrecognised forms fell back to any (#180).
  - Policies with one `any` zone lost the other zone in XML and set
    `zone-pair` output (#184).
  - Destination NAT dropped its source match; subnet objects with host bits
    shrank to `/32` in set output (#185).
  - PAN-OS destination NAT with a predefined service matched all ports, and
    no-NAT exemptions were dropped (#182).
- Analysis no longer reports rules as shadowed, redundant or mergeable across
  different users, when `application any` has a specific service, or when
  `application-default` differs (#175).
- pyez-bridge: quoted keywords (`set system "root-authentication"`) passed the
  forbidden-hierarchy check; `/commit` reported a confirm timer it had not set
  (#174).
- `__proto__` names in FortiGate and SRX configs polluted `Object.prototype`
  (#181, #183).
- The convert gate counted accepted source rules in the PAN-OS view while
  exporting the translated rules (#177).

### Added
- SRX parser: destination NAT pools, named and zone-attached address-books
  (#183).
- PAN-OS weekly schedules with per-day times (#182).
- XML sub-interface VLAN tagging (#184).
- Service source ports in set and XML output; FortiGate and Azure source ports
  parsed (#179, #181, #185).
- ICMP type and code from AWS security groups and Huawei service-sets (#179,
  #180).

### Fixed
- Conversion no longer throws on AWS and ASA duplicate rule names, AWS ICMP
  ports, multiple Azure NSGs, PAN-OS multi-vsys or Check Point `/0` networks
  (#178, #179, #182, #183).
- GCP priority 0 sorted as 1000 (#179); ASA `access-group global` produced a
  `global` zone (#178); SonicWall rules with quoted names were dropped and
  nested groups split (#180); Huawei service-sets with source ports were
  dropped and wildcard masks read as netmasks (#180); PAN-OS numeric member
  names were mangled (#182).
- XML address-book entries for `ip-netmask`, `ip-prefix` and `network` objects
  were empty (#185); policies referenced schedules that were not emitted
  (#184); NAT warnings carry the owning rule (#141).
- UI: Inspector edits were lost in source view and after a rename; select-all
  included filtered-out rows; bulk actions in merge mode changed the wrong
  config; undo crossed project loads; section acceptance was not saved; Day 2
  hit counts were shared across zone pairs; Check Point JSON was detected as
  PAN-OS; blocked localStorage blanked the page (#176, #177).

### Changed
- `permit` and `accept` actions convert to permit in set and XML output (set
  previously emitted deny, XML reject) (#184).
- PAN-OS intrazone and interzone rules are expanded per zone and named
  `<rule>-<zone>` (#182).
- Multi-VDOM FortiGate backups raise an error: per-VDOM parsing is not
  implemented (#181).
- CI: the SAST job runs on Python 3.12 (#173).

## [1.3.0] - 2026-10-26

Conversion-fidelity release. Several fixes change generated policy and NAT
behaviour; review the **Security** section before re-exporting configurations
made with 1.2.x.

### Security
- Policies with `application any` next to specific services (PAN-OS
  `application any` + `service-https`, AWS SG, Azure NSG, GCP) converted to
  `match application any`, permitting every port. The services now define the
  match (#163).
- GCP, AWS SG and Azure NSG allow rules converted to `then deny` (the parsers
  emitted a non-schema action value) (#154).
- Output ends in `security policies default-policy deny-all` in set and XML
  (#139).
- Zones no longer get a blanket `host-inbound-traffic system-services ping`.
  Host-inbound access is converted per zone and interface from the source:
  FortiGate `allowaccess`/`ip6-allowaccess`, PAN-OS interface management
  profiles, ASA `ssh`/`http`/`telnet`/`icmp`, Huawei `service-manage`, SRX
  passthrough. Source-restricted management access (ASA source lines, PAN-OS
  `permitted-ip`, Huawei ACLs, ASA control-plane ACLs, FortiGate local-in deny
  policies) fails closed with a warning, since host-inbound cannot restrict
  sources (#138, #156).
- Undefined services whose name matches another vendor's built-in (e.g. a
  FortiGate `web-browsing`) no longer become that built-in; built-in detection
  is scoped to the source vendor (#152).
- Analysis: shadow, redundancy, merge and consolidation checks respect
  negated addresses, so "everything except X" is no longer reported as
  equal to X (#124).

### Added
- SRX `system services` (ssh, web-management https/http, netconf, custom
  ports) generated from converted management access (#156).
- One-way static NAT (PAN-OS `bi-directional no`, ASA `unidirectional`) as a
  `port no-translation` source pool with `host-address-base` for subnets
  (#149).
- Check Point static NAT: automatic pairs collapse into Junos static NAT;
  lone rows convert one-way (#148).
- FortiGate policy NAT in config order with `source-nat off` exemptions,
  protocol/port matches, and ippool modes (`port no-translation`,
  `block-allocation`, `deterministic`) (#115).
- Interface-scoped destination NAT rule-sets (`from interface`) for
  FortiGate VIPs (#106).
- Terraform export emits the global address book as
  `junos_security_address_book` (#129).
- GCP implied allow-egress and deny-ingress rules (#154).
- PAN-OS and ASA static NAT with `from zone` and proxy ARP (#136, #146, #147);
  proxy ARP for NAT addresses on connected subnets (#135).

### Fixed
- FortiGate interfaces: aggregates map to `aeN` everywhere (and the XML
  creates the LAG), DHCP interfaces get `family inet dhcp`, IPv6 addresses
  are kept (#132).
- FortiGate: policies and NAT in config order (#126), source NAT for
  `nat enable` (#120), VIP/vipgrp destinations resolved (#119), multi-range
  services (#118), every L3 interface zoned when a rule uses `any` (#133),
  sctp/icmp port-forward VIPs skipped instead of aborting (#113), masks kept
  and VIP NAT scoped to its ingress zone (#102).
- One NAT plan shared by set and XML output (#134); NAT warnings carry a real
  severity (#140); range match addresses expand to covering prefixes (#112).
- Negated source/destination addresses honoured (#117); SRX parser reads
  address-excluded and deactivated policies (#130); XML deactivates disabled,
  unmapped-application and undefined-reference policies (#128).
- Huawei `action no-nat` kept as source NAT off (#137); ASA twice NAT and NAT
  exemptions (#147).
- GRE maps to the predefined `junos-gre` application (#153).
- Terraform export: policies per zone pair, negation kept (#131).
- Zone editor host-inbound checkboxes bound to the zone's access data (#157).

### Changed
- pyez-bridge: all-or-nothing load and same-session commit; the candidate is
  locked before `/confirm` and `/rollback` commit it (#81, #83, #84).
- Local-only LLM mode enforced at the network boundary, with CSP and consent
  fixes (#79).
- Dependencies: vite 8.3.5, vitest 4.1.12, source-map-js 1.2.2.

## [1.2.2] - 2026-08-26

Supply-chain and CI only. No behaviour change in the converter itself; the
version stamp in generated set/XML output and the PDF report moves to 1.2.2.

### Security
- Bumped nanoid to 3.3.18 for [GHSA-2v37-7h3g-55p8](https://github.com/advisories/GHSA-2v37-7h3g-55p8)
  (CWE-835, CVSS 5.9). It reaches the tree transitively through vite -> postcss.
  The 1.2.1-era postcss bump did **not** clear it: postcss 8.5.25 declares
  `nanoid: ^3.3.16` and the lockfile resolved to 3.3.16, still inside the
  vulnerable range. Lockfile-only change; postcss stays at 8.5.25. Not
  reachable in practice — the loop needs a custom generator called with size 0,
  and postcss mints fixed-length identifiers — but cleared so the audit report
  stays trustworthy. `npm audit` now reports 0 vulnerabilities.
- Bumped postcss 8.5.15 -> 8.5.25.

### Changed
- njsscan is a hard CI gate instead of report-only. It structurally
  false-positives on a repo that *generates* firewall config full of the words
  "secret" and "api key", so the 13 known sites carry individual
  `// njsscan-ignore: <rule>` suppressions with written justifications rather
  than the scanner being disabled repo-wide. Every rule stays live everywhere
  else, and a genuinely new finding now blocks the build.
- Moved `actions/checkout`, `setup-node`, and `setup-python` off deprecated
  Node 20 runners.

## [1.2.1] - 2026-07-19

### Added
- Version and assisting-LLM provenance stamps: `src/version.js` sources `APP_VERSION` from `package.json` and stamps it into the UI footer, the top line of every generated output file (set + XML), and the PDF report, alongside the assisting model label when one was used.
- Rulebase analysis suite: exposure and dangerous-service checks, policy correctness and coverage checks, device-plane and VPN hardening checks, operational cleanup checks, NAT shadow detection, and redundant-rule parity with shadowed rules (order, bulk action, explainer).
- Bulk actions for NAT-shadow, undefined-reference, and zone findings, plus an Ignore action for advisory findings.
- Target architecture as an explicit conversion input, driving skill-correct MNHA output.
- Reference-integrity gate and a conversion fidelity manifest.
- `security policies global` output mode, now the default.
- SSL-VPN / remote-access interface target, and PAN-OS sub-interfaces mapped to tagged units on the parent SRX port.
- CI: security-review SAST caller (gitleaks + semgrep + njsscan).

### Changed
- Source NAT is pinned to the provider interface's address; source match address-groups and service protocol/port are preserved.
- Backup static routes use `qualified-next-hop` instead of ECMP.
- Policies referencing unmapped App-IDs are deactivated rather than emitted as active `tcp/1`.
- Licensing consolidated to MIT-only; mechub branding applied across the web application.

### Fixed
- Zone-pair and deployment-mode selectors take effect immediately.
- Non-literal interface IPv6/IPv4 no longer blocks conversion.
- NAT pools emit literal addresses, never object names.
- Set-output gate rejects malformed IPv4, failing closed.
- Screens preserve PAN alarm-rate and attach to the zone.
- UI-only `_analysisFindings` no longer blocks conversion.
- Remote Access VPN report section is grouped after Security Policies.

## [1.2.0] - 2026-04-16

### Added
- Expanded `src/data/app-mappings.json` from 236 to 280+ canonical apps covering cloud SaaS (Adobe Creative Cloud, Apple APNs, Google FCM, Salesforce, ServiceNow, Dropbox, Box, GitHub, Bitbucket, Okta, Azure AD, AWS API, Google Workspace, Jira, Zendesk, HubSpot, Workday, Concur, Twilio, PagerDuty, Splunk Cloud, Datadog), collaboration (WeChat, Line, GoToMeeting), management/infrastructure (TACACS+, sFlow, DNS-over-TLS, DNS-over-HTTPS, syslog-TLS, LDAP-TLS, RADIUS Accounting), remote access/VPN (Cisco AnyConnect, GlobalProtect, Pulse Secure, FortiClient VPN, SSTP, IKEv2), database/middleware (ActiveMQ, NATS, ZooKeeper, ScyllaDB, Couchbase, Hazelcast, Pulsar, Hive), and industrial/ICS protocols (Modbus, DNP3, IEC-104, S7comm, BACnet, Niagara Fox).
- Multi-vendor support broadened to include Check Point, SonicWall, and Huawei USG aliases on 40 core protocols (HTTP, HTTPS, SSH, DNS, LDAP, NTP, etc.) — previously these vendors had null fatcat keys and could not resolve anything against the mapping table.
- New `getJunosEmission(appName, sourceVendor)` helper returning a discriminated union (`predefined` / `custom` / `null`) that powers concrete custom-application emission when a canonical entry has known ports but no Junos predefined equivalent.

### Changed
- Placeholder unmapped-application output now funnels into a single `INTERVIEW REQUIRED` block with `<name>-UNMAPPED` placeholders, instead of emitting a per-app `destination-port 1` definition line with a `Customfwic` suffix. Each unmapped app appears once with clearly-labeled sentinel values and a TODO comment naming the original vendor app.
- `mapAppToJunos()` now passes through input names that are already valid Junos predefined applications (e.g. `junos-ldap` stays `junos-ldap` instead of being corrupted into `junos-ldapCustomfwic`).
- Multi-port canonical apps (e.g. Apple APNs on 5223/2195/2196) emit an `application-set` with one sub-application per port, wrapped under a single canonical name the policy can reference.

### Fixed
- `_buildIndex()` in `src/utils/app-mappings.js` now tolerates vendor entries with `name: null`, required by the expanded schema that declares which vendors have no published signature for an app.
- `autoGenerateMissingAppDefinitions()` check ordering: standard predefined Junos applications (`junos-https`, `junos-ldap`, etc.) are no longer incorrectly aliased as `custom-*` definitions.

## [1.1.0.0] - 2026-03-28

### Added
- **DESIGN.md** — Design system documentation with color conventions, typography, spacing, and component patterns
- **LAG/aggregate interface support** — All 7 vendor parsers (PAN-OS, FortiGate, Cisco ASA, SRX, Huawei, SonicWall, Check Point) now parse LAG/LACP/port-channel/bond interfaces, with SRX ae converter output and Interface Mapper visual grouping
- **Conversion Report** — 8-section tabbed report under Output: rule count comparison, unused objects, shadowed rules, AI-disabled rules, migration delta dashboard, exportable summary, per-command decision tracking, rollback plan generation
- **Light/dark theme toggle** — User-selectable themes with OS preference detection, TopBar toggle, and localStorage persistence
- **3-node and 4-node MNHA support** — Extended chassis cluster / MNHA generation beyond 2-node configurations
- **Hardware capacity validation** — Post-conversion validation against SRX model limits (policies, sessions, zones, NAT rules, address objects)
- **Pre/post migration checklist** — Auto-generated task checklist based on parsed config features (certificates, JIMS, IDP, SecIntel, RADIUS, VPN, NAT, HA, syslog)
- **Interface mapping templates** — Save/load mapping profiles per source→target model pair for repeated migrations
- **Config version diff** — Side-by-side diff comparison of SRX outputs with LCS-based line diff and green/red highlighting
- **Policy dependency graph** — Interactive SVG showing address/service object relationships to policies with force-directed layout
- **Terraform/Ansible export** — Generate Junos Terraform provider resources or Ansible junos_config playbooks from SRX output
- **vSRX integration test harness** — PyEZ-based test script that pushes all 11 sample configs to a live vSRX and verifies commit

### Fixed
- **~45 SRX converter bugs** found during live vSRX testing (11/11 sample configs now commit clean):
  - UTM profile names avoid Junos reserved identifiers (`junos-av-*` → `custom-av-*`)
  - UTM web-filtering uses correct `juniper-enhanced profile` hierarchy
  - IKE proposals use `sha-256` (not `hmac-sha-256-128`)
  - IPsec proposals use `hmac-sha-256-128` correctly
  - NAT match addresses resolved from names to IPs
  - NAT pool addresses resolved for all vendor address field variants
  - Global policies use `security policies global policy` syntax when zone is `any`
  - Default-policy `permit-all` emitted when global policies exist
  - OSPF/OSPF3 interface names mapped through `mapInterfaceName` (loopback→lo0)
  - OSPF areas with no mapped interfaces skipped to prevent commit errors
  - Application-sets avoid name conflicts with member applications
  - `any` deduplicated in policy match (Junos constraint)
  - Interface deduplication prevents same interface in multiple zones
  - Address-book entries with host IP + non-host mask corrected to /32
  - Platform-dependent `junos-*` apps (mysql, mssql, oracle, postgres, quic, ocsp) auto-defined as `custom-*` aliases
  - Uppercase app names mapped for Huawei (HTTP→junos-http)
  - Firewall filter addresses resolved from names to IPs
  - Static route `metric` corrected to `preference`
  - Screen/IDP values clamped to Junos-valid ranges
  - SSL proxy and JIMS/user-ID generation skipped (requires manual PKI/server setup)
  - Custom application names sanitized (no leading digits, no dots)
  - Service objects with comma-separated ports converted to application-sets

### Changed
- **CSS transitions** — All 22 `transition: all` instances replaced with specific property transitions
- **Touch targets** — Toolbar buttons increased to 36px min, sidebar toggle to 32px min
- **Font sizes** — Status labels 9→10px, btn-sm 11→12px, nav items 12→13px, sidebar headers 11→12px
- **Empty states** — Added SVG icons and headings to WarningsPanel, SRXOutput, ContentRouter empty states
- **Accessibility** — Added `prefers-reduced-motion` media query
