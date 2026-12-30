firewallintentconverter · a mechub project — Standalone Edition
===============================================================

A self-contained, offline web application that converts multi-vendor
firewall configurations to Juniper SRX format. It runs entirely in your
browser, with nothing to install and no internet connection required.

QUICK START
-----------
1. Unzip this archive
2. Serve the folder on your own machine:
     python3 -m http.server 8000 --bind 127.0.0.1
3. Open http://localhost:8000

  Opening index.html as a file shows a blank page, because browsers
  block the app's script on file://. Chrome can open it directly when
  launched with the --allow-file-access-from-files flag.

SUPPORTED VENDORS
-----------------
  - Palo Alto Networks (PAN-OS XML)
  - Fortinet FortiGate (FortiOS config blocks)
  - Cisco ASA / FTD (show running-config)
  - Check Point R80+ (JSON + Gaia CLI)
  - SonicWall SonicOS 7 (JSON / TSR)
  - Huawei USG / VRP (CLI format)
  - OPNsense (config.xml backup)
  - Juniper SRX (set commands / hierarchical)

FEATURES
--------
  - Parse any supported vendor config and view policies, objects,
    zones, NAT, routing, and more in a structured editor
  - Convert to SRX set commands or XML format
  - Validation, shadow-rule detection, and optimization analysis
  - Hardware model selection with port/spec database
  - Interface mapping between source and target platforms
  - Multi-config merge mode (logical systems)
  - Configuration sanitization (redact IPs, secrets, keys)
  - Save/load projects (.fpic.json files)
  - Compliance report generation

NOT INCLUDED (STANDALONE)
-------------------------
  - LLM/AI translation (requires cloud API access)
  - Push-to-device via PyEZ (requires Python sidecar)

These features are available in the full version.
