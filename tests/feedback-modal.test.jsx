import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import FeedbackModal from '../public/components/FeedbackModal.jsx';

describe('FeedbackModal', () => {
  it('links to private security reporting in a new tab', () => {
    const html = renderToStaticMarkup(<FeedbackModal onClose={() => {}} />);
    const link = html.match(/<a [^>]*>/)?.[0];
    expect(link).toContain('href="https://github.com/mechubsec/firewallintentconverter/security/advisories/new"');
    expect(link).toContain('target="_blank"');
    expect(link).toContain('rel="noopener noreferrer"');
  });
});
