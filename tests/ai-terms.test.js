import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { findAiTerms } from '../public/utils/ai-terms.js';

const read = path => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const matched = text => findAiTerms(text).map(([start, end]) => text.slice(start, end));

describe('AI term highlighting', () => {
  it('matches whole words, including plurals and the term inside compounds', () => {
    expect(matched('AI and LLM, two LLMs')).toEqual(['AI', 'LLM', 'LLMs']);
    expect(findAiTerms('NO-AI MODE w/LLM')).toEqual([[3, 5], [13, 16]]);
  });

  it('ignores substrings and other cases', () => {
    expect(findAiTerms('available MAIL llm-settings ai Ai')).toEqual([]);
  });

  it('is styled and started by both entry points', () => {
    expect(read('public/styles/brand.css')).toContain('::highlight(ai-term) {\n  color: var(--ai);\n}');
    for (const entry of ['public/main.jsx', 'standalone/main.jsx']) {
      expect(read(entry)).toContain('startAiTermHighlighter();');
    }
  });
});
