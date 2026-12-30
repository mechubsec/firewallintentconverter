# firewallintentconverter · a mechub project — Design System

This is the implementation reference for the firewallintentconverter interface, generated reports, and supporting documentation. The upstream identity authority is [mechub Signal Orange · 2027 brand standard](https://github.com/fastrevmd-lab/mechubsite/blob/79a480844ea6a6b02074f37fa5d4a5bf15aeb321/new/assets/brand.css).

## Identity

- The product name is always lowercase: `firewallintentconverter`, in the primary text color. `intent` is not highlighted.
- The endorsed accessible name is `firewallintentconverter · a mechub project`.
- The mark is the flat orange (`#ff6429`) mechub M, `static/brand/mechub-mark.svg`, viewBox `0 0 360 276`, on both themes. Scale it proportionally; it is not square.
- `mechub-favicon.svg` (square) is used for browser metadata.
- The endorsement may hide where horizontal space is constrained, but the mark and product name remain visible.

The canonical browser implementation is `public/components/brand/BrandLockup.jsx`. Report lockups use the same geometry and accessible name through `public/utils/brand.js`.

## Typography

Geist is the interface face and Geist Mono is used for controls, badges, status values, and configuration text. Both variable fonts are self-hosted; runtime font requests are not permitted.

```css
--font-sans: 'Geist Variable', 'Geist', 'Inter', system-ui, sans-serif;
--font-mono: 'Geist Mono Variable', 'Geist Mono', 'JetBrains Mono', ui-monospace, monospace;
```

## Color system

The mechub Signal Orange (2027) palette.

### Dark theme

| Token | Value | Purpose |
|---|---:|---|
| `--ink-0` / `--bg-primary` | `#111110` | Application canvas; ink on orange fills |
| `--ink-1` / `--bg-secondary` | `#1b1b19` | Navigation and panels |
| `--ink-2` / `--bg-tertiary` | `#282724` | Elevated surfaces |
| `--border-color` | `#393834` | Dividers and outlines |
| `--text-primary` | `#f6f3eb` | Primary content |
| `--text-secondary` | `#bcbab2` | Supporting content |
| `--text-muted` | `#a3a199` | Metadata and disabled content |
| `--orange` | `#ff6429` | Mark and primary button fill |
| `--accent` | `#ff803f` | Accent text, links, and focus |
| `--ai` / `--model-text` | `#79adff` | Model (AI) activity only |
| `--model-surface` | `#1d2d47` | Model chip and button background |
| `--juniper-green` | `#90C641` | Juniper target identity only |

### Light theme

| Token | Value | Purpose |
|---|---:|---|
| `--bg-primary` | `#f6f3eb` | Application canvas |
| `--bg-secondary` | `#fffefa` | Navigation and panels |
| `--bg-tertiary` | `#ebe7df` | Subtle surfaces |
| `--bg-elevated` | `#ebe7df` | Elevated surfaces |
| `--border-color` | `#d4d0c6` | Dividers and outlines |
| `--text-primary` | `#111110` | Primary content |
| `--text-secondary` | `#52514d` | Supporting content |
| `--text-muted` | `#5f5e59` | Metadata and disabled content |
| `--orange` | `#ff6429` | Mark and primary button fill |
| `--accent` | `#ba3909` | Accent text, links, and focus |
| `--ai` / `--model-text` | `#2355d9` | Model (AI) activity only |
| `--model-surface` | `#e7eeff` | Model chip and button background |
| `--juniper-green` | `#3F6212` | Juniper target identity only |

Primary buttons are `--orange` with `--ink-0` (`#111110`) text in both themes.

### Semantic colors

`--success`, `--warning`, `--error`, and `--info` communicate status. Warning stays amber (`#FBBF24` dark, `#855c00` light), away from the orange accent; info is cyan (`#22d3ee` dark, `#0b6680` light), away from cobalt. They must not substitute for vendor or model identity. Conversely, Juniper green must not communicate generic success, and cobalt must not decorate ordinary application features.

Both cloud and local model actions map to `--ai`. Provider choice is communicated with text and labels, not competing colors.

The words AI, LLM and LLMs in visible UI text are painted `--ai` by the CSS Custom Highlight API (`public/utils/ai-terms.js`, styled in `brand.css`). Config data (`td`, `pre`, `code`) is skipped, and so are buttons, which set their own readable text color.

## Controls and layout

- Standard controls are `34px` high; compact icon controls are at least `28px`.
- Buttons, compact controls, badges, and chips use the pill radius `999px`.
- The application remains a dense four-panel workspace with a `52px` top bar and `28px` status bar.
- Use the 4px spacing grid and existing `6px`/`10px` surface radii for cards, menus, and modals.
- Preserve the mark and product name at constrained widths; hide the endorsement first.
- Scrollbars use theme tokens so native controls do not introduce a bright track in dark mode.

## Interaction and accessibility

- Every keyboard-focusable button, link, input, select, and textarea receives a visible 2px accent outline with a 2px offset.
- The decorative mark is hidden from assistive technology; the lockup exposes the exact endorsed accessible name once.
- Text and controls must remain legible in explicit dark and light themes and in OS-level automatic theme selection.
- Respect `prefers-reduced-motion` by minimizing animation and transition duration.
- Do not encode state or provider identity by color alone; retain labels, icons, or status text.

## Reports and exports

HTML and PDF reports use the orange M, the endorsed accessible name, Geist-compatible stacks, the Signal Orange tokens, and the footer `Generated by firewallintentconverter · a mechub project`. Standalone guides, Terraform exports, Ansible exports, and device commit comments use the same exact product identity.

## Source of truth

The runtime tokens live in `public/styles/main.css`; the final component overrides live in `public/styles/brand.css`; identity strings and report geometry live in `public/utils/brand.js`. Update those sources and their branding contract tests together whenever the system changes.
