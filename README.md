<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">firewallintentconverter</h1>

<p align="center">
  <a href="https://github.com/mechubsec/firewallintentconverter/releases"><img alt="firewallintentconverter version" src="https://img.shields.io/github/v/release/mechubsec/firewallintentconverter?label=firewallintentconverter&color=BA3909"></a>
  <a href="https://github.com/mechubsec/firewallintentconverter/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/firewallintentconverter/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

firewallintentconverter converts PAN-OS, FortiGate, Cisco ASA/FTD, Check Point, SonicWall, Huawei USG, OPNsense, AWS, Azure and Google Cloud firewall configs to Juniper SRX, in your browser. It also audits an existing SRX config or builds a new one from a template. It works without AI, and every output is a draft for you to review, not a production-ready config.

<p align="center">
  <img src="docs/images/policy-review.png" alt="firewallintentconverter reviewing a sample PAN-OS config: workflow steps, policy table and rule inspector" width="900">
</p>

## How to install

### Manual

You need Git, npm and [Node.js](https://nodejs.org/) 20.19 or later in the 20 series, or 22.12 or later.

```bash
git clone https://github.com/mechubsec/firewallintentconverter.git
cd firewallintentconverter
npm ci
npm run dev
```

Open <http://localhost:5173>. `npm run dev` also makes the app reachable from other machines on your network. To keep it on your own machine, run `npx vite --host 127.0.0.1` instead.

### With an AI agent

Paste this into your AI coding agent:

```text
Install firewallintentconverter from https://github.com/mechubsec/firewallintentconverter on this machine.

1. Check that git, npm and Node.js (20.19 or later in the 20 series, or 22.12 or later) are installed. If one is missing, tell me and ask before you install it.
2. Ask me which folder to install into, and whether other machines on my network should reach the app.
3. In that folder, run:
   git clone https://github.com/mechubsec/firewallintentconverter.git
   cd firewallintentconverter
   npm ci
4. Start the app in the background. Use "npx vite --host 127.0.0.1" if only this machine should reach it, or "npm run dev" if other machines should too.
5. Check that http://localhost:5173 returns a page titled "firewallintentconverter", then give me the address to open.

Never ask me for a password, API key or firewall config in this chat. I enter those in the app myself. Do not set up the PyEZ Bridge, connect to a firewall, push a config or change a running system without showing me the exact step and waiting for my approval.
```

## How to use

1. Choose how much AI to allow. **No AI Mode** keeps all data in the browser, **Local LLM** allows only a model on your own machine, and **Accept this Risk** also allows cloud providers.
2. Pick the source vendor, paste or upload the config, or load a built-in sample, and click **Parse Configuration**.
3. Choose the source and SRX models, then map the interfaces.
4. Review and edit the rules. **Translate with LLM** is optional, and you accept each translated rule yourself.
5. Click **Convert to SRX**, work through the warnings, and export `set` commands or XML.

| Command | What it does |
| --- | --- |
| `npm run dev` | Start the app on port 5173 |
| `npm run build` | Write a static site to `dist/` for any web server |
| `npm run preview` | Serve `dist/` on port 4173 |
| `npm run build:standalone` | Write an offline build without LLM or device push to `dist-standalone/` |

A production build blocks cloud LLM providers unless you build it with `FIC_ALLOW_CLOUD_LLM=1 npm run build`.

Screenshots, supported sources and their limits, what is not converted, and all settings are in [docs/reference.md](docs/reference.md). To push to or pull from an SRX, set up the [PyEZ Bridge](tools/pyez-bridge/README.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise, Juniper Networks, Palo Alto Networks, Fortinet, Cisco, Check Point, SonicWall, Huawei, Deciso, Amazon Web Services, Microsoft, Google, Anthropic or OpenAI. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
