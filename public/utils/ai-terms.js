/**
 * Paints the brand AI terms cobalt with the CSS Custom Highlight API, so React's DOM is never mutated.
 */

// "agent", "skill" and "MCP" are brand terms too, but the only "agent" here is "SSH Agent", not an AI agent.
const AI_TERM = /\b(?:AI|LLMs?)\b/g;

// td/pre/code hold the user's config data. Buttons set their own readable text colour, except workflow steps.
const SKIP = 'td, pre, code, textarea, script, style, button:not(.wf-seg)';

/**
 * Finds whole-word, case-sensitive AI terms.
 * @param {string} text
 * @returns {Array<[number, number]>} [start, end] offsets
 */
export function findAiTerms(text) {
  return Array.from(text.matchAll(AI_TERM), match => [match.index, match.index + match[0].length]);
}

/**
 * Highlights AI terms under root and keeps them current as the DOM changes.
 * Does nothing in browsers without the CSS Custom Highlight API.
 * @param {Element} [root]
 */
export function startAiTermHighlighter(root = document.body) {
  if (!globalThis.CSS?.highlights || !globalThis.Highlight) return;

  const scan = () => {
    const highlight = new Highlight();
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: node => {
        if (node.nodeType === Node.TEXT_NODE) return NodeFilter.FILTER_ACCEPT;
        return node.matches(SKIP) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_SKIP;
      },
    });
    while (walker.nextNode()) {
      for (const [start, end] of findAiTerms(walker.currentNode.data)) {
        const range = new Range();
        range.setStart(walker.currentNode, start);
        range.setEnd(walker.currentNode, end);
        highlight.add(range);
      }
    }
    CSS.highlights.set('ai-term', highlight);
  };

  let frame = 0;
  const scheduleScan = () => {
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      scan();
    });
  };
  new MutationObserver(scheduleScan).observe(root, { childList: true, characterData: true, subtree: true });
  scan();
}
