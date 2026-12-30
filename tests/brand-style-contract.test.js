import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = path => readFileSync(join(root, path), 'utf8');

describe('Mechub style contract', () => {
  it('defines the exact dark identity tokens and semantic aliases', () => {
    const css = read('public/styles/main.css');
    for (const declaration of [
      '--ink-0: #111110', '--ink-1: #1b1b19', '--ink-2: #282724',
      '--border-color: #393834', '--text-primary: #f6f3eb',
      '--text-secondary: #bcbab2', '--text-muted: #a3a199',
      '--orange: #ff6429', '--accent: #ff803f',
      '--ai: #79adff', '--model-text: #79adff', '--model-surface: #1d2d47',
      '--juniper-green: #90C641',
    ]) expect(css).toContain(declaration);
    expect(css).toContain('--llm-cloud: var(--ai)');
    expect(css).toContain('--llm-local: var(--ai)');
  });

  it('defines light-mode accessible brand roles', () => {
    const css = read('public/styles/main.css');
    expect(css).toContain('--bg-primary: #f6f3eb');
    expect(css).toContain('--accent: #ba3909');
    expect(css).toContain('--accent-text: #ba3909');
    expect(css).toContain('--model-text: #2355d9');
    expect(css).toContain('--model-surface: #e7eeff');
  });

  it('themes native form controls in dark, light and automatic mode', () => {
    const css = read('public/styles/main.css');
    expect(css).toMatch(/:root \{\s*color-scheme: dark;/);
    expect(css).toMatch(/:root\[data-theme="light"\] \{\s*color-scheme: light;/);
    expect(css).toMatch(/:not\(\[data-theme="light"\]\) \{\s*color-scheme: light;/);
  });

  it('loads the final shared control layer in both application entries', () => {
    const brandCss = read('public/styles/brand.css');
    expect(brandCss).toContain('font-family: var(--font-mono)');
    expect(brandCss).toContain('min-height: var(--control-height)');
    expect(brandCss).toContain('border-radius: var(--control-radius)');
    for (const path of ['public/main.jsx', 'standalone/main.jsx']) {
      expect(read(path)).toContain('styles/brand.css');
    }
    expect(brandCss).toMatch(/\.btn-primary \{\s*background: var\(--orange\);\s*color: var\(--ink-0\);/);
    // Ink text needs a light fill on hover, and a page-coloured label on the darker status fills.
    expect(brandCss).toMatch(/\.btn-primary:hover \{\s*background: color-mix\(in srgb, var\(--orange\) 85%, white\);/);
    expect(read('public/components/WarningsPanel.jsx')).toContain("{ background: color, color: 'var(--bg-primary)' }");
  });

  it('gives every native and ARIA control the Mechub keyboard focus ring', () => {
    const brandCss = read('public/styles/brand.css');
    expect(brandCss).toContain(':focus-visible');
    expect(brandCss).toContain('outline: 2px solid var(--accent) !important');
    for (const selector of ['button', '[role="button"]', 'a', 'input', 'select', 'textarea']) {
      expect(brandCss).toContain(selector);
    }
  });

  it('uses branded scrollbars in Firefox as well as WebKit browsers', () => {
    const css = read('public/styles/main.css');
    expect(css).toContain('scrollbar-width: thin');
    expect(css).toContain('scrollbar-color: var(--bg-elevated) var(--bg-secondary)');
  });
});
