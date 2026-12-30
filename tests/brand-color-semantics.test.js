import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, extname, join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
function sourceFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = join(dir, entry.name);
    return entry.isDirectory() ? sourceFiles(path) : ['.css', '.jsx'].includes(extname(path)) ? [path] : [];
  });
}

describe('Mechub color semantics', () => {
  const componentAndStyleSource = sourceFiles(join(root, 'public'))
    .filter(path => !path.includes('/utils/'))
    .map(path => readFileSync(path, 'utf8'))
    .join('\n');

  it.each(['#1a1d23', '#22262e', '#2a2f38', '#31363f', '#383e48', '#3a3f48', '#2a333d'])('removes legacy core surface %s', color => {
    expect(componentAndStyleSource.toLowerCase()).not.toContain(color);
  });

  it.each(['#84b135', '#a78bfa', '#db2777', '#be185d', '#c084fc', '#d8b4fe', '#a5b4fc', '#4c1d95', '#3b0764', '#312e81', '#4a1d6a', '#a855f7', '#6366f1', '#ec4899', '#f472b6', '#4dd0c8', '#0d9488', '#7c3aed', '#c4b5fd', '#64748b', '#94a3b8', '#3b82f6', '#8b5cf6', '#1a1a2e'])('removes noncanonical decorative/model color %s', color => {
    expect(componentAndStyleSource.toLowerCase()).not.toContain(color);
  });

  it('uses only defined colour tokens', () => {
    const defined = new Set(Array.from(componentAndStyleSource.matchAll(/(--[a-z0-9-]+)['"]?\s*:/g), match => match[1]));
    const used = Array.from(componentAndStyleSource.matchAll(/var\((--[a-z0-9-]+)\s*\)/g), match => match[1]);
    expect(used.filter(token => !defined.has(token))).toEqual([]);
  });

  it('keeps model identity tokenized and provider-neutral', () => {
    const css = readFileSync(join(root, 'public/styles/main.css'), 'utf8');
    expect(css).toContain('--ai: #79adff');
    expect(css).toContain('--model-text: #79adff');
    expect(css).toContain('--llm-cloud: var(--ai)');
    expect(css).toContain('--llm-local: var(--ai)');
  });

  it('uses semantic tokens for target identity and current-model status', () => {
    const selector = readFileSync(join(root, 'public/components/ModelSelector.jsx'), 'utf8');
    expect(selector).toContain("color: 'var(--juniper-green)'");
    expect(selector).toContain("color: vendor === 'srx' ? 'var(--juniper-green)' : 'var(--success)'");
  });
});
