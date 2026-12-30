/**
 * AnalysisPanel — Pre-conversion analysis results and actions.
 *
 * Displays 7 finding categories from the analysis engine.
 * Each finding is a collapsible card with count badge, bulk action selector,
 * per-item override toggles, and an "Apply Analysis" button.
 *
 * Analysis engine logic adapted from fatcat/converter.
 */
import React, { useState, useEffect, useCallback } from 'react';

const FINDING_LABELS = {
  unused_objects: 'Unused Objects',
  shadowed: 'Shadowed Policies',
  nat_shadowed: 'Shadowed NAT Rules',
  duplicates: 'Duplicate Objects',
  disabled: 'Disabled Policies',
  logging_off: 'Logging Disabled',
  permissive: 'Overly Permissive',
  empty_groups: 'Empty Groups',
  'never-hit': 'Never-Hit Policies',
  inbound_any: 'Inbound Any (External)',
  exposed_services: 'Exposed Mgmt/Risky Services',
  broad_address: 'Broad Source/Destination',
  orphan_ref: 'Undefined References',
  no_deny_all: 'No Logged Deny-All',
  redundant_rule: 'Redundant Rules',
  empty_policyset: 'Empty Policy Set',
  zones_no_policy: 'Zones Without Policy',
  log_completeness: 'No Remote Logging',
  large_group: 'Oversized Groups',
  nested_group: 'Deeply Nested Groups',
  undescribed_object: 'Objects Without Description',
  undescribed_policy: 'Policies Without Description',
  weak_ike: 'Weak IKE Crypto',
  weak_ipsec: 'Weak IPsec Crypto',
  no_screen: 'Zones Without Screen',
};

const FINDING_SEVERITY = {
  unused_objects: 'info',
  shadowed: 'warning',
  nat_shadowed: 'warning',
  duplicates: 'info',
  disabled: 'info',
  logging_off: 'warning',
  permissive: 'warning',
  empty_groups: 'info',
  'never-hit': 'warning',
  inbound_any: 'warning',
  exposed_services: 'warning',
  broad_address: 'warning',
  orphan_ref: 'warning',
  no_deny_all: 'info',
  redundant_rule: 'warning',
  empty_policyset: 'warning',
  zones_no_policy: 'info',
  log_completeness: 'info',
  large_group: 'info',
  nested_group: 'info',
  undescribed_object: 'info',
  undescribed_policy: 'info',
  weak_ike: 'warning',
  weak_ipsec: 'warning',
  no_screen: 'warning',
};

const FINDING_ACTIONS = {
  unused_objects: [
    { value: 'include', label: 'Keep All' },
    { value: 'exclude', label: 'Remove Unused' },
  ],
  shadowed: [
    { value: 'include', label: 'Keep All' },
    { value: 'exclude', label: 'Remove Shadowed' },
  ],
  duplicates: [
    { value: 'keep_all', label: 'Keep All (Annotate)' },
    { value: 'consolidate', label: 'Consolidate' },
  ],
  disabled: [
    { value: 'include_disabled', label: 'Keep Disabled' },
    { value: 'include_enabled', label: 'Re-enable' },
    { value: 'exclude', label: 'Remove' },
  ],
  logging_off: [
    { value: 'report_only', label: 'Report Only' },
    { value: 'enable_all', label: 'Enable Logging' },
  ],
  permissive: [
    { value: 'include', label: 'Keep (Report Only)' },
    { value: 'remove_all', label: 'Remove All' },
  ],
  empty_groups: [
    { value: 'include', label: 'Keep' },
    { value: 'exclude', label: 'Remove Empty' },
  ],
  'never-hit': [
    { value: 'include', label: 'Keep All' },
    { value: 'exclude', label: 'Remove Never-Hit' },
  ],
  redundant_rule: [
    { value: 'include', label: 'Keep All' },
    { value: 'exclude', label: 'Remove All Redundant' },
  ],
  nat_shadowed: [
    { value: 'include', label: 'Keep All' },
    { value: 'exclude', label: 'Remove All' },
  ],
  orphan_ref: [
    { value: 'include', label: 'Keep All (Report Only)' },
    { value: 'exclude', label: 'Remove All' },
  ],
  zones_no_policy: [
    { value: 'include', label: 'Keep All (Report Only)' },
    { value: 'exclude', label: 'Remove All' },
  ],
};

// Advisory findings that can't be auto-remediated. They get a Warning Flag /
// Ignore pull-down: Ignore acknowledges the finding and suppresses it from the
// summary badges and the PDF report (no config change either way).
const ADVISORY_FINDINGS = [
  'inbound_any', 'exposed_services', 'broad_address', 'no_deny_all',
  'empty_policyset', 'log_completeness', 'large_group', 'nested_group',
  'undescribed_object', 'undescribed_policy', 'weak_ike', 'weak_ipsec', 'no_screen',
];
for (const id of ADVISORY_FINDINGS) {
  FINDING_ACTIONS[id] = [
    { value: 'flag', label: 'Warning Flag' },
    { value: 'ignore', label: 'Ignore' },
  ];
}

/** True when the user chose to Ignore (suppress) this advisory finding. */
function isIgnored(finding) {
  return finding.selected === 'ignore';
}

// Short clarifying notes shown under a card's description. Used mainly to
// distinguish findings that sound alike (shadowed vs redundant).
const FINDING_HINTS = {
  shadowed:
    'Shadowed ≠ Redundant: a broader earlier rule already matches all of this rule’s traffic, so this rule never evaluates — often a real misconfiguration (e.g. an allow-any hiding a specific deny). The masked rule may have a different, narrower match or a different action.',
  redundant_rule:
    'Redundant ≠ Shadowed: this rule is an exact duplicate — same match criteria AND same action as an earlier rule. Harmless but clutter; safe to remove. (Shadowed, by contrast, is a broader rule masking a different/narrower one.)',
};

export default function AnalysisPanel({ findings, onApply, onRunAnalysis, isLoading, progressLabel, hasConfig, onNavigate }) {
  const [localFindings, setLocalFindings] = useState(findings || []);
  const [expanded, setExpanded] = useState(new Set());

  useEffect(() => { setLocalFindings(findings || []); }, [findings]);

  const toggleExpand = useCallback((id) => {
    setExpanded(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  }, []);

  const handleBulkAction = useCallback((findingId, value) => {
    setLocalFindings(prev => prev.map(f =>
      f.id === findingId ? { ...f, selected: value } : f
    ));
  }, []);

  const handleItemOverride = useCallback((findingId, itemKey, value) => {
    setLocalFindings(prev => prev.map(f => {
      if (f.id !== findingId) return f;
      const overrides = { ...(f.itemOverrides || {}) };
      if (value === null) {
        delete overrides[itemKey];
      } else {
        overrides[itemKey] = value;
      }
      return { ...f, itemOverrides: overrides };
    }));
  }, []);

  // Ignored advisory findings are suppressed from the summary count/badges.
  const totalFindings = localFindings.reduce((sum, f) => sum + (isIgnored(f) ? 0 : f.count), 0);
  const rawTotal = localFindings.reduce((sum, f) => sum + f.count, 0);
  const ignoredCount = rawTotal - totalFindings;
  const hasFindings = localFindings.length > 0 && rawTotal > 0;

  return (
    <div style={{ padding: '16px', maxWidth: 900 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
        <div>
          <h3 style={{ margin: 0 }}>Configuration Analysis</h3>
          {hasFindings && (
            <span style={{ color: 'var(--text-muted)', fontSize: 13 }}>
              {totalFindings} finding{totalFindings !== 1 ? 's' : ''} across {localFindings.filter(f => f.count > 0 && !isIgnored(f)).length} categories
              {ignoredCount > 0 && ` · ${ignoredCount} ignored`}
            </span>
          )}
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {hasConfig && (
            <button
              className="btn btn-sm"
              onClick={onRunAnalysis}
              disabled={isLoading}
              style={{ fontSize: 13 }}
            >
              {isLoading ? progressLabel || 'Analyzing...' : (hasFindings ? 'Re-run Analysis' : 'Run Analysis')}
            </button>
          )}
          {hasFindings && (
            <button
              className="btn btn-sm btn-primary"
              onClick={() => onApply(localFindings)}
              style={{ fontSize: 13 }}
            >
              Apply Analysis
            </button>
          )}
        </div>
      </div>

      {!hasFindings && !isLoading && (
        <div style={{
          textAlign: 'center', padding: '40px 20px',
          color: 'var(--text-muted)', border: '1px dashed var(--border-color)',
          borderRadius: 8,
        }}>
          {hasConfig
            ? 'Click "Run Analysis" to check for unused objects, shadowed policies, duplicates, and more.'
            : 'Parse a firewall configuration first, then run analysis.'
          }
        </div>
      )}

      {isLoading && (
        <div style={{
          textAlign: 'center', padding: '40px 20px',
          color: 'var(--text-muted)',
        }}>
          <div style={{ marginBottom: 8, fontSize: 14 }}>{progressLabel || 'Analyzing...'}</div>
          <div style={{
            width: 200, height: 4, background: 'var(--border-color)',
            borderRadius: 2, margin: '0 auto', overflow: 'hidden',
          }}>
            <div style={{
              width: '60%', height: '100%', background: 'var(--accent)',
              borderRadius: 2, animation: 'pulse 1.5s ease-in-out infinite',
            }} />
          </div>
        </div>
      )}

      {/* Summary badges */}
      {hasFindings && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginBottom: 16 }}>
          {localFindings.filter(f => f.count > 0 && !isIgnored(f)).map(f => {
            const sev = FINDING_SEVERITY[f.id] || 'info';
            return (
              <span
                key={f.id}
                onClick={() => toggleExpand(f.id)}
                style={{
                  display: 'inline-flex', alignItems: 'center', gap: 6,
                  padding: '4px 10px', borderRadius: 6, fontSize: 12, fontWeight: 600,
                  cursor: 'pointer',
                  background: sev === 'warning' ? 'rgba(245,158,11,0.12)' : 'var(--bg-tertiary)',
                  color: sev === 'warning' ? 'var(--caution)' : 'var(--text-secondary)',
                  border: `1px solid ${sev === 'warning' ? 'rgba(245,158,11,0.3)' : 'var(--border-color)'}`,
                }}
              >
                {FINDING_LABELS[f.id] || f.id}
                <span style={{
                  display: 'inline-block', minWidth: 18, padding: '0 5px',
                  borderRadius: 8, fontSize: 11, textAlign: 'center',
                  background: sev === 'warning' ? 'var(--caution)' : 'var(--text-muted)', color: 'var(--bg-primary)',
                }}>
                  {f.count}
                </span>
              </span>
            );
          })}
        </div>
      )}

      {hasFindings && localFindings.map(finding => {
        if (finding.count === 0) return null;
        const isExpanded = expanded.has(finding.id);
        const severity = FINDING_SEVERITY[finding.id] || 'info';
        const actions = FINDING_ACTIONS[finding.id] || [];
        const badgeColor = severity === 'warning' ? 'var(--caution)' : 'var(--text-muted)';

        const ignored = isIgnored(finding);
        return (
          <div key={finding.id} style={{
            border: '1px solid var(--border-color)',
            borderRadius: 8,
            marginBottom: 12,
            background: 'var(--bg-primary)',
            opacity: ignored ? 0.55 : 1,
          }}>
            {/* Header */}
            <div
              onClick={() => toggleExpand(finding.id)}
              style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                padding: '12px 16px', cursor: 'pointer', userSelect: 'none',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 12, transform: isExpanded ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s' }}>
                  &#9654;
                </span>
                <span style={{ fontWeight: 600, fontSize: 14 }}>
                  {FINDING_LABELS[finding.id] || finding.id}
                </span>
                <span style={{
                  display: 'inline-block', minWidth: 22, padding: '2px 8px',
                  borderRadius: 10, fontSize: 12, fontWeight: 600,
                  background: badgeColor, color: 'var(--bg-primary)', textAlign: 'center',
                }}>
                  {finding.count}
                </span>
              </div>
              {actions.length > 0 && (
                <select
                  value={finding.selected || actions[0].value}
                  onChange={(e) => { e.stopPropagation(); handleBulkAction(finding.id, e.target.value); }}
                  onClick={(e) => e.stopPropagation()}
                  style={{ fontSize: 12, padding: '4px 8px', borderRadius: 4, border: '1px solid var(--border-color)', background: 'var(--bg-secondary)', color: 'var(--caution)' }}
                >
                  {actions.map(a => (
                    <option key={a.value} value={a.value}>{a.label}</option>
                  ))}
                </select>
              )}
            </div>

            {/* Description */}
            <div style={{ padding: '0 16px 8px 42px', fontSize: 13, color: 'var(--text-muted)', lineHeight: 1.4 }}>
              {finding.description}
            </div>

            {/* Clarifying hint (e.g. shadowed vs redundant) */}
            {FINDING_HINTS[finding.id] && (
              <div style={{
                margin: '0 16px 8px 42px', padding: '6px 10px',
                fontSize: 12, lineHeight: 1.45, color: 'var(--text-secondary)',
                background: 'var(--bg-tertiary)',
                borderLeft: '3px solid var(--border-color)', borderRadius: 4,
              }}>
                {FINDING_HINTS[finding.id]}
              </div>
            )}

            {/* Expanded items */}
            {isExpanded && finding.items.length > 0 && (
              <div style={{ padding: '0 16px 12px 42px', maxHeight: 300, overflowY: 'auto' }}>
                {finding.items.map((item, idx) => {
                  const override = finding.itemOverrides?.[item.key];
                  return (
                    <div key={item.key || idx} style={{
                      display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                      padding: '4px 0', fontSize: 13,
                      borderTop: idx === 0 ? '1px solid var(--border-color)' : 'none',
                      borderBottom: '1px solid var(--border-color)',
                    }}>
                      <span style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {item.label}
                        {item.kind && <span style={{ color: 'var(--text-muted)', marginLeft: 6, fontSize: 11 }}>({item.kind})</span>}
                      </span>
                      <div style={{ display: 'flex', gap: 4, flexShrink: 0 }}>
                        <button
                          className={`btn btn-xs ${override === 'include' ? 'btn-active' : ''}`}
                          onClick={() => handleItemOverride(finding.id, item.key, override === 'include' ? null : 'include')}
                          style={{ fontSize: 11, padding: '2px 6px', opacity: override === 'include' ? 1 : 0.5 }}
                          title="Keep this item"
                        >
                          Keep
                        </button>
                        <button
                          className={`btn btn-xs ${override === 'exclude' ? 'btn-active' : ''}`}
                          onClick={() => handleItemOverride(finding.id, item.key, override === 'exclude' ? null : 'exclude')}
                          style={{ fontSize: 11, padding: '2px 6px', opacity: override === 'exclude' ? 1 : 0.5 }}
                          title="Remove this item"
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        );
      })}

      {/* Next Steps guide */}
      {hasFindings && !isLoading && (
        <div style={{
          marginTop: 20, padding: '16px 20px', borderRadius: 8,
          background: 'var(--bg-tertiary)',
          border: '1px solid var(--border-color)',
        }}>
          <h4 style={{ margin: '0 0 10px', fontSize: 14 }}>Next Steps</h4>
          <ol style={{ margin: 0, paddingLeft: 20, lineHeight: 1.8, fontSize: 13, color: 'var(--text-secondary)' }}>
            <li><strong>Review findings above</strong> — expand each category and choose a bulk action (Keep, Remove, Consolidate, etc.)</li>
            <li><strong>Override individual items</strong> if needed — click Keep/Remove per item within a category</li>
            <li>Click <strong>"Apply Analysis"</strong> above to clean up the config based on your selections</li>
            <li>
              Switch to the <strong>SRX view</strong> and click{' '}
              <strong
                style={{ cursor: 'pointer', color: 'var(--accent)' }}
                onClick={() => onNavigate?.('rules')}
              >
                "Convert to SRX"
              </strong>
              {' '}to generate the final output
            </li>
          </ol>
        </div>
      )}
    </div>
  );
}
