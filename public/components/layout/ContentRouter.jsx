import React, { Suspense, useMemo, useCallback } from 'react';
import { useConfigContext } from '../../contexts/ConfigContext.jsx';
import { useConversionContext } from '../../contexts/ConversionContext.jsx';
import { useUIContext, isDeterministicMode } from '../../contexts/UIContext.jsx';
import { useMergeContext } from '../../contexts/MergeContext.jsx';

// Editor components — lazy-loaded per tab (only one visible at a time)
const ConfigInput = React.lazy(() => import('../ConfigInput.jsx'));
const PolicyTable = React.lazy(() => import('../PolicyTable.jsx'));
const BulkActionBar = React.lazy(() => import('../BulkActionBar.jsx'));
const ZoneEditor = React.lazy(() => import('../ZoneEditor.jsx'));
const ObjectEditor = React.lazy(() => import('../ObjectEditor.jsx'));
const NATEditor = React.lazy(() => import('../NATEditor.jsx'));
const RoutingEditor = React.lazy(() => import('../RoutingEditor.jsx'));
const VPNEditor = React.lazy(() => import('../VPNEditor.jsx'));
const HAEditor = React.lazy(() => import('../HAEditor.jsx'));
const ScreenEditor = React.lazy(() => import('../ScreenEditor.jsx'));
const SyslogEditor = React.lazy(() => import('../SyslogEditor.jsx'));
const SNMPEditor = React.lazy(() => import('../SNMPEditor.jsx'));
const AAAEditor = React.lazy(() => import('../AAAEditor.jsx'));
const BatchMigrationPanel = React.lazy(() => import('../BatchMigrationPanel.jsx'));
const DHCPEditor = React.lazy(() => import('../DHCPEditor.jsx'));
const QoSEditor = React.lazy(() => import('../QoSEditor.jsx'));
const FlowMonitoringEditor = React.lazy(() => import('../FlowMonitoringEditor.jsx'));
const AnalysisPanel = React.lazy(() => import('../AnalysisPanel.jsx'));
const ReviewLanding = React.lazy(() => import('../ReviewLanding.jsx'));
const GreenfieldChat = React.lazy(() => import('../GreenfieldChat.jsx'));
const SRXOutput = React.lazy(() => import('../SRXOutput.jsx'));
const WarningsPanel = React.lazy(() => import('../WarningsPanel.jsx'));
const DiffPanel = React.lazy(() => import('../DiffPanel.jsx'));
const ConfigDiff = React.lazy(() => import('../ConfigDiff.jsx'));
const MigrationChecklist = React.lazy(() => import('../MigrationChecklist.jsx'));
const ConversionReport = React.lazy(() => import('../ConversionReport.jsx'));
const Day2OpsPanel = React.lazy(() => import('../Day2OpsPanel.jsx'));
import SectionAcceptBar from '../shared/SectionAcceptBar.jsx';

const LoadingTab = () => (
  <div className="center-content" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', flex: 1, color: 'var(--text-muted)' }}>
    <span className="spinner" style={{ marginRight: 8 }} />Loading...
  </div>
);

// Hooks
import useConfig from '../../hooks/useConfig.js';
import useConversion from '../../hooks/useConversion.js';
import useLLM from '../../hooks/useLLM.js';

/* ── Sanitization helpers ──────────────────────────────────────── */
const SANITIZE_TYPE_LABELS = {
  hash: 'Hash', key: 'Key', community: 'SNMP', username: 'User', public_ip: 'Public IP',
  certificate: 'Certificate', hostname: 'Hostname', bgp: 'BGP AS',
  device_hostname: 'Device Name', domain: 'Domain', zone: 'Zone', object: 'Object',
  private_ip: 'Private IP', ipv6: 'IPv6', email: 'Email', url: 'URL',
  description: 'Description', interface: 'Interface', shown_name: 'Readable Name',
};

const SHOW_FULL_TYPES = new Set([
  'public_ip', 'private_ip', 'ipv6', 'ip_block', 'ip_supernet', 'zone', 'object', 'interface',
  'domain', 'device_hostname', 'email', 'url', 'description', 'shown_name',
]);

function maskSensitiveValue(entry) {
  if (SHOW_FULL_TYPES.has(entry.type)) return entry.original;
  const val = entry.original || '';
  if (val.length <= 4) return '****';
  return val.substring(0, 3) + '****';
}

/**
 * ContentRouter — Maps editTab to the appropriate editor, bridging
 * context data to existing prop-based components.
 */
export default function ContentRouter({
  onStartGreenfield,
  onStartGreenfieldWithTemplate,
  onGreenfieldAction,
  onModeSwitch,
  onAddSlot,
  onRemoveSlot,
  onUpdateSlotLsName,
  onParseSlot,
}) {
  const { state: cfg, dispatch: cfgDispatch } = useConfigContext();
  const { state: conv, dispatch: convDispatch } = useConversionContext();
  const { state: ui, dispatch: uiDispatch } = useUIContext();
  const { state: merge, dispatch: mergeDispatch } = useMergeContext();

  const config = useConfig();
  const conversion = useConversion();
  const llm = useLLM();

  const {
    intermediateConfig, sourceVendor, sourceModel, targetModel,
    srxLicense, greenfieldMode, greenfieldTemplate,
    isSanitized, sanitizationTable, parseWarnings,
    interfaceMappings, warningStatuses,
    srxTranslatedPolicies, ruleGroups,
  } = cfg;
  const { srxOutput, convertWarnings, conversionSummary, outputFormat, targetContext } = conv;
  const { editTab, platformView, selectedRule, isLoading, isTranslating, translationProgress } = ui;
  const { mergeMode, configSlots, activeSlotIndex, crossLsLinks } = merge;

  const isHealthCheckMode = sourceVendor === 'srx_healthcheck';
  const activeConfig = mergeMode
    ? configSlots[activeSlotIndex]?.intermediateConfig
    : intermediateConfig;

  // Compute effective view mode
  const effectiveViewMode = platformView === 'srx' ? 'srx'
    : sourceVendor === 'srx' || isHealthCheckMode ? 'srx'
    : sourceVendor === 'fortigate' ? 'fortigate'
    : sourceVendor === 'cisco_asa' ? 'cisco'
    : sourceVendor === 'checkpoint' ? 'checkpoint'
    : sourceVendor === 'sonicwall' ? 'sonicwall'
    : sourceVendor === 'huawei_usg' ? 'huawei'
    : 'panos';

  const allWarnings = useMemo(() => [...(parseWarnings || []), ...(convertWarnings || [])], [parseWarnings, convertWarnings]);

  const suggestionsData = useMemo(() => {
    if (!activeConfig) return null;
    return {
      src_zones: (activeConfig.zones || []).map(z => z.name),
      dst_zones: (activeConfig.zones || []).map(z => z.name),
      src_addresses: [
        ...(activeConfig.address_objects || []).map(a => a.name),
        ...(activeConfig.address_groups || []).map(g => g.name),
      ],
      dst_addresses: [
        ...(activeConfig.address_objects || []).map(a => a.name),
        ...(activeConfig.address_groups || []).map(g => g.name),
      ],
      services: (activeConfig.service_objects || []).map(s => s.name),
      applications: [
        ...(activeConfig.applications || []).map(a => a.name),
        ...(activeConfig.application_groups || []).map(g => g.name),
      ],
    };
  }, [activeConfig]);

  const handleWarningAction = useCallback((index, action) => {
    cfgDispatch({
      type: 'SET_FIELD', field: 'warningStatuses',
      value: { ...warningStatuses, ...(action ? { [index]: action } : (() => { const v = { ...warningStatuses }; delete v[index]; return v; })()) },
    });
  }, [warningStatuses, cfgDispatch]);

  // --- Platform mode helpers (used by tab branches below) ---
  const detMode = isDeterministicMode(ui.llmRiskAcceptance);
  const localOnly = ui.llmRiskAcceptance === 'local-only';

  // --- Import / Config Input ---
  if (editTab === 'import') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <ConfigInput
          configText={mergeMode ? (configSlots[activeSlotIndex]?.configText || '') : cfg.configText}
          onConfigChange={mergeMode
            ? (text) => mergeDispatch({ type: 'UPDATE_SLOT', index: activeSlotIndex, slot: { configText: text } })
            : config.handleConfigChange
          }
          onParse={mergeMode ? (() => onParseSlot(activeSlotIndex)) : config.handleParse}
          onFileLoaded={mergeMode ? undefined : (text, vendor) => config.handleParse(vendor, text)}
          onStartGreenfield={onStartGreenfield}
          onStartGreenfieldWithTemplate={onStartGreenfieldWithTemplate}
          greenfieldMode={greenfieldMode}
          isLoading={isLoading}
          isParsed={mergeMode ? !!configSlots[activeSlotIndex]?.intermediateConfig : !!intermediateConfig}
          isSanitized={mergeMode ? (configSlots[activeSlotIndex]?.isSanitized || false) : isSanitized}
          sanitizationTable={mergeMode ? (configSlots[activeSlotIndex]?.sanitizationTable || null) : sanitizationTable}
          sourceModel={sourceModel}
          targetModel={targetModel}
          onOpenModels={() => uiDispatch({ type: 'SHOW_MODAL', name: 'modelSelector' })}
          deterministicMode={isDeterministicMode(ui.llmRiskAcceptance)}
          llmLocalOnly={ui.llmRiskAcceptance === 'local-only'}
          mergeMode={mergeMode}
          configSlots={configSlots}
          activeSlotIndex={activeSlotIndex}
          onActivateSlot={(i) => mergeDispatch({ type: 'SET_FIELD', field: 'activeSlotIndex', value: i })}
          onAddSlot={onAddSlot}
          onRemoveSlot={onRemoveSlot}
          onUpdateSlotLsName={onUpdateSlotLsName}
        />
      </div>
    );
  }

  // --- Sanitized Objects ---
  if (editTab === 'sanitized') {
    const table = mergeMode
      ? (configSlots[activeSlotIndex]?.sanitizationTable || [])
      : (sanitizationTable || []);

    if (!table.length) {
      return (
        <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
          <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <div className="empty-state">
              <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.3">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              </svg>
              <h3>No sanitized objects</h3>
              <p>Parse a configuration to see sanitized items here.</p>
            </div>
          </div>
        </div>
      );
    }

    const typeCounts = {};
    for (const entry of table) {
      const label = SANITIZE_TYPE_LABELS[entry.type] || entry.type;
      typeCounts[label] = (typeCounts[label] || 0) + 1;
    }

    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div style={{ flex: 1, overflow: 'auto', padding: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16 }}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--success)" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
            <h2 style={{ margin: 0, fontSize: 16 }}>Sanitized Objects</h2>
            <span className="nav-badge">{table.filter(entry => entry.type !== 'shown_name').length}</span>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 16 }}>
            {Object.entries(typeCounts).map(([label, count]) => (
              <span key={label} className="stat-badge">{count} {label}{count > 1 ? 's' : ''}</span>
            ))}
          </div>

          <div className="sanitize-table-container" style={{ maxHeight: 'none' }}>
            <table className="sanitize-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Original</th>
                  <th>Placeholder</th>
                  <th>Restore</th>
                </tr>
              </thead>
              <tbody>
                {table.map((entry, i) => (
                  <tr key={i}>
                    <td>
                      <span className={`sanitize-type-badge ${entry.type}`}>
                        {SANITIZE_TYPE_LABELS[entry.type] || entry.type}
                      </span>
                    </td>
                    <td className="sanitize-original">{maskSensitiveValue(entry)}</td>
                    <td className="sanitize-placeholder"><code>{entry.placeholder}</code></td>
                    <td>
                      {entry.restore
                        ? <span className="sanitize-restore-yes">Yes</span>
                        : <span className="sanitize-restore-no">No</span>
                      }
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  }

  // If no config loaded, show empty state
  if (!activeConfig && editTab !== 'output' && editTab !== 'warnings' && editTab !== 'diff' && editTab !== 'checklist' && editTab !== 'report') {
    return (
      <div className="center-content" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', flex: 1 }}>
        <div className="empty-state">
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.3">
            <rect x="3" y="3" width="18" height="18" rx="2" />
            <line x1="3" y1="9" x2="21" y2="9" />
            <line x1="9" y1="21" x2="9" y2="9" />
          </svg>
          <h3>No configuration loaded</h3>
          <p>Navigate to Import to paste a config or start a Greenfield interview.</p>
        </div>
      </div>
    );
  }

  // --- Security Policies ---
  if (editTab === 'rules') {
    if (greenfieldMode && platformView === 'panos') {
      if (isDeterministicMode(ui.llmRiskAcceptance)) {
        return (
          <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1 }}>
            <div className="panel-body">
              <div className="empty-state">
                <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.3">
                  <circle cx="12" cy="12" r="10" />
                  <line x1="4.93" y1="4.93" x2="19.07" y2="19.07" />
                </svg>
                <h3>Greenfield mode requires AI</h3>
                <p>In deterministic mode, use Import to paste an existing config, then run Analysis and Convert to SRX.</p>
              </div>
            </div>
          </div>
        );
      }
      return (
        <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, overflow: 'hidden' }}>
          <GreenfieldChat
            intermediateConfig={intermediateConfig}
            targetModel={targetModel}
            srxLicense={srxLicense}
            greenfieldTemplate={greenfieldTemplate}
            onApplyAction={onGreenfieldAction}
          />
        </div>
      );
    }

    if (platformView === 'srx' && !srxTranslatedPolicies && !isDeterministicMode(ui.llmRiskAcceptance)) {
      return (
        <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1 }}>
          <div className="panel-body">
            <div className="empty-state">
              <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" opacity="0.3">
                <path d="M12 2L2 7l10 5 10-5-10-5z" />
                <path d="M2 17l10 5 10-5" />
                <path d="M2 12l10 5 10-5" />
              </svg>
              <h3>No translated policies yet</h3>
              <p>Click "{greenfieldMode ? 'Import LLM Config' : 'Translate with LLM'}" to send the source ruleset to the LLM for translation to SRX format.</p>
              <button className={`btn btn-translate${localOnly ? ' llm-local' : ''}`} onClick={llm.handleTranslateWithLLM} disabled={isTranslating || !intermediateConfig?.security_policies?.length} style={{ marginTop: 12 }} title={localOnly ? 'Note: sending info to Local LLM' : 'Warning: sending info to a Public LLM'}>
                {isTranslating ? (greenfieldMode ? 'Importing...' : 'Translating...') : (greenfieldMode ? 'Import LLM Config' : 'Translate with LLM')}
              </button>
            </div>
          </div>
        </div>
      );
    }

    const policies = platformView === 'srx'
      ? (srxTranslatedPolicies || (detMode ? (activeConfig?.security_policies || []) : []))
      : (activeConfig?.security_policies || []);
    const isTranslated = platformView === 'srx' && !!srxTranslatedPolicies;

    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, overflow: 'hidden' }}>
        <PolicyTable
          policies={policies}
          warnings={allWarnings}
          intermediateConfig={intermediateConfig}
          selectedRule={selectedRule}
          onSelectRule={(r) => uiDispatch({ type: 'SET_FIELD', field: 'selectedRule', value: r })}
          onUpdateRule={isTranslated ? llm.handleUpdateTranslatedRule : config.handleUpdateRule}
          onDeleteRule={isTranslated ? llm.handleDeleteTranslatedRule : config.handleDeleteRule}
          onAddRule={isTranslated ? llm.handleAddTranslatedRule : config.handleAddRule}
          viewMode={effectiveViewMode}
          platformView={platformView}
          selectedRuleKeys={cfg.selectedRuleKeys}
          onToggleRuleSelect={llm.handleToggleRuleSelect}
          onSelectAllRules={llm.handleSelectAllRules}
          ruleGroups={ruleGroups}
          onUpdateGroups={(groups) => cfgDispatch({ type: 'SET_RULE_GROUPS', groups })}
          onGroupWithAI={detMode ? null : llm.handleGroupWithAI}
          groupingInProgress={ui.groupingInProgress}
          llmColor={localOnly ? 'var(--llm-local)' : 'var(--llm-cloud)'}
          suggestionsData={suggestionsData}
        />
        <BulkActionBar
          selectedCount={cfg.selectedRuleKeys.size}
          onAcceptAll={llm.handleBulkAccept}
          onDeleteSelected={llm.handleBulkDelete}
          onToggleDisable={llm.handleBulkToggleDisable}
          onMoveUp={() => llm.handleBulkMove('up')}
          onMoveDown={() => llm.handleBulkMove('down')}
          onClearSelection={() => cfgDispatch({ type: 'SET_SELECTED_KEYS', keys: [] })}
        />
      </div>
    );
  }

  // --- Inline table views ---
  if (editTab === 'decryption') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="decryption" label="SSL B&I" />
        <div className="panel-body" style={{ overflow: 'auto', flex: 1 }}>
          <table className="policy-table">
            <thead><tr><th>#</th><th>Name</th><th>Src Zone</th><th>Dst Zone</th><th>Source</th><th>Destination</th><th>Service</th><th>URL Category</th><th>Type</th><th>Action</th><th>Profile</th><th>Description</th></tr></thead>
            <tbody>
              {(intermediateConfig?.decryption_rules || []).map((rule, i) => (
                <tr key={i} className={rule.disabled ? 'disabled-row' : ''}>
                  <td>{rule._rule_index}</td>
                  <td className="rule-name">{rule.name}</td>
                  <td>{rule.src_zones?.join(', ') || 'any'}</td>
                  <td>{rule.dst_zones?.join(', ') || 'any'}</td>
                  <td>{rule.src_addresses?.join(', ') || 'any'}</td>
                  <td>{rule.dst_addresses?.join(', ') || 'any'}</td>
                  <td>{rule.services?.join(', ') || 'any'}</td>
                  <td>{rule.url_categories?.join(', ') || 'any'}</td>
                  <td><span className="badge">{rule.decryption_type || '\u2014'}</span></td>
                  <td><span className={`action-badge ${rule.action === 'decrypt' ? 'allow' : 'deny'}`}>{rule.action}</span></td>
                  <td>{rule.decryption_profile || '\u2014'}</td>
                  <td className="desc-cell">{rule.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  if (editTab === 'pbf') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="pbf" label="PBF" />
        <div className="panel-body" style={{ overflow: 'auto', flex: 1 }}>
          <table className="policy-table">
            <thead><tr><th>#</th><th>Name</th><th>From (type)</th><th>Source</th><th>Destination</th><th>Application</th><th>Service</th><th>Action</th><th>Egress Intf</th><th>Next Hop</th><th>Monitor</th><th>Description</th></tr></thead>
            <tbody>
              {(intermediateConfig?.pbf_rules || []).map((rule, i) => (
                <tr key={i} className={rule.disabled ? 'disabled-row' : ''}>
                  <td>{rule._rule_index}</td>
                  <td className="rule-name">{rule.name}</td>
                  <td>{rule.from_value?.join(', ') || '\u2014'} <span className="badge">{rule.from_type}</span></td>
                  <td>{rule.src_addresses?.join(', ') || 'any'}</td>
                  <td>{rule.dst_addresses?.join(', ') || 'any'}</td>
                  <td>{rule.applications?.join(', ') || 'any'}</td>
                  <td>{rule.services?.join(', ') || 'any'}</td>
                  <td><span className={`action-badge ${rule.action === 'forward' ? 'allow' : rule.action === 'discard' ? 'deny' : ''}`}>{rule.action}</span></td>
                  <td>{rule.egress_interface || '\u2014'}</td>
                  <td>{rule.next_hop_value ? `${rule.next_hop_type}: ${rule.next_hop_value}` : '\u2014'}</td>
                  <td>{rule.monitor_ip ? `${rule.monitor_ip}${rule.monitor_disable_if_unreachable ? ' (failover)' : ''}` : '\u2014'}</td>
                  <td className="desc-cell">{rule.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    );
  }

  if (editTab === 'analysis') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div style={{ flex: 1, overflow: 'auto' }}>
          <AnalysisPanel
            findings={activeConfig?._analysisFindings || []}
            onApply={(findings) => {
              import('../../../src/analysis/config-analyzer.js').then(({ AnalysisApplicator }) => {
                const cloned = structuredClone(activeConfig);
                AnalysisApplicator.apply(cloned, findings);
                // Persist the user's per-finding selections (Keep/Remove/Ignore)
                // so the PDF report reflects the chosen actions, not stale defaults.
                cloned._analysisFindings = structuredClone(findings);
                config.updateConfig(() => cloned);
                // Copy cleaned policies into SRX view for review
                if (cloned.security_policies?.length) {
                  cfgDispatch({ type: 'SET_TRANSLATED_POLICIES', policies: structuredClone(cloned.security_policies) });
                }
                // Land on Step 3 review decision panel
                uiDispatch({ type: 'SET_FIELD', field: 'editTab', value: 'review' });
              });
            }}
            onRunAnalysis={config.handleRunAnalysis}
            isLoading={ui.isLoading}
            progressLabel={ui.loadingMessage}
            hasConfig={!!activeConfig}
            onNavigate={(tab) => uiDispatch({ type: 'SET_FIELD', field: 'editTab', value: tab })}
          />
        </div>
      </div>
    );
  }

  if (editTab === 'review') {
    const reviewFindingsCount = activeConfig?._analysisFindings?.reduce((s, f) => s + f.count, 0) || 0;
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <Suspense fallback={<LoadingTab />}>
          <ReviewLanding
            findingsCount={reviewFindingsCount}
            deterministic={detMode}
            localOnly={localOnly}
            onReview={llm.handleTranslateWithLLM}
            onSkip={() => {
              uiDispatch({ type: 'SET_FIELD', field: 'platformView', value: 'srx' });
              uiDispatch({ type: 'SET_FIELD', field: 'editTab', value: 'rules' });
            }}
            onEnableAI={() => uiDispatch({ type: 'SET_LLM_RISK_ACCEPTANCE', value: null })}
          />
        </Suspense>
      </div>
    );
  }

  if (editTab === 'day2ops') {
    return (
      <div className="editor-content">
        <div style={{ flex: 1, overflow: 'auto' }}>
          <React.Suspense fallback={<LoadingTab />}>
            <Day2OpsPanel />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (editTab === 'dependency-graph') {
    const PolicyDependencyGraph = React.lazy(() => import('../PolicyDependencyGraph.jsx'));
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <Suspense fallback={<LoadingTab />}>
          <PolicyDependencyGraph intermediateConfig={activeConfig} />
        </Suspense>
      </div>
    );
  }

  // --- Editor components (all wrapped with platform bar) ---
  if (editTab === 'zones') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="zones" label="Zones" />
        <div style={{ flex: 1, overflow: 'auto' }}><ZoneEditor zones={activeConfig?.zones || []} onZonesUpdate={config.handleZonesUpdate} viewMode={effectiveViewMode} interfaceMappings={interfaceMappings} /></div>
      </div>
    );
  }

  if (editTab === 'objects') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div style={{ flex: 1, overflow: 'auto' }}><ObjectEditor intermediateConfig={activeConfig} onConfigUpdate={config.handleConfigUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'nat') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="nat" label="NAT Rules" />
        <div style={{ flex: 1, overflow: 'auto' }}><NATEditor natRules={activeConfig?.nat_rules || []} onNATUpdate={config.handleNATUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'routing') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="routing" label="Routing" />
        <div style={{ flex: 1, overflow: 'auto' }}>
          <RoutingEditor
            routingContexts={activeConfig?.routing_contexts || []}
            staticRoutes={activeConfig?.static_routes || []}
            interfaces={activeConfig?.interfaces || []}
            bridgeDomains={activeConfig?.bridge_domains || []}
            l2Interfaces={activeConfig?.l2_interfaces || []}
            vwirePairs={activeConfig?.vwire_pairs || []}
            onRoutesUpdate={(routes) => { config.updateConfig(prev => ({ ...prev, static_routes: routes })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            onInterfacesUpdate={(ifs) => { config.updateConfig(prev => ({ ...prev, interfaces: ifs })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            onBridgeDomainsUpdate={(bd) => { config.updateConfig(prev => ({ ...prev, bridge_domains: bd })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            onL2InterfacesUpdate={(l2) => { config.updateConfig(prev => ({ ...prev, l2_interfaces: l2 })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            onVwirePairsUpdate={(vw) => { config.updateConfig(prev => ({ ...prev, vwire_pairs: vw })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            bgpConfig={activeConfig?.bgp_config || []}
            ospfConfig={activeConfig?.ospf_config || []}
            ospf3Config={activeConfig?.ospf3_config || []}
            evpnConfig={activeConfig?.evpn_config || []}
            vxlanConfig={activeConfig?.vxlan_config || []}
            onBgpConfigUpdate={(bgp) => { config.updateConfig(prev => ({ ...prev, bgp_config: bgp })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
            onOspfConfigUpdate={(ospf) => { config.updateConfig(prev => ({ ...prev, ospf_config: ospf })); cfgDispatch({ type: 'REVOKE_SECTION', sectionId: 'routing' }); }}
          />
        </div>
      </div>
    );
  }

  if (editTab === 'vpn') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="vpn" label="VPN" />
        <div style={{ flex: 1, overflow: 'auto' }}><VPNEditor vpnTunnels={activeConfig?.vpn_tunnels || []} onVPNUpdate={config.handleVPNUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'ha') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="ha" label="HA" />
        <div style={{ flex: 1, overflow: 'auto' }}><HAEditor haConfig={activeConfig?.ha_config} onHAUpdate={config.handleHAUpdate} viewMode={effectiveViewMode} targetModel={targetModel} /></div>
      </div>
    );
  }

  if (editTab === 'screen') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        {/* Screen acceptance is handled per-zone inside ScreenEditor */}
        <div style={{ flex: 1, overflow: 'auto' }}><ScreenEditor screenConfig={activeConfig?.screen_config || []} onScreenUpdate={config.handleScreenUpdate} viewMode={effectiveViewMode} zones={activeConfig?.zones || []} staticRoutes={activeConfig?.static_routes || []} interfaces={activeConfig?.interfaces || []} targetModel={targetModel} interfaceMappings={interfaceMappings} /></div>
      </div>
    );
  }

  if (editTab === 'syslog') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="syslog" label="Syslog" />
        <div style={{ flex: 1, overflow: 'auto' }}><SyslogEditor syslogConfig={activeConfig?.syslog_config || []} onSyslogUpdate={config.handleSyslogUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'snmp') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="snmp" label="SNMP" />
        <div style={{ flex: 1, overflow: 'auto' }}><SNMPEditor snmpConfig={activeConfig?.snmp_config || []} onSNMPUpdate={config.handleSNMPUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'aaa') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="aaa" label="AAA" />
        <div style={{ flex: 1, overflow: 'auto' }}><AAAEditor aaaConfig={activeConfig?.aaa_config || []} onAAAUpdate={config.handleAAAUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'dhcp') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="dhcp" label="DHCP" />
        <div style={{ flex: 1, overflow: 'auto' }}><DHCPEditor dhcpConfig={activeConfig?.dhcp_config || []} onDHCPUpdate={config.handleDHCPUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'qos') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="qos" label="QoS" />
        <div style={{ flex: 1, overflow: 'auto' }}><QoSEditor qosConfig={activeConfig?.qos_config || []} onQoSUpdate={config.handleQoSUpdate} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  if (editTab === 'flow-monitoring') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <SectionAcceptBar sectionId="flow-monitoring" label="Flow Monitoring" />
        <div style={{ flex: 1, overflow: 'auto' }}><FlowMonitoringEditor flowConfig={activeConfig?.flow_monitoring_config} onFlowUpdate={(flowConfig) => config.handleConfigUpdate('flow_monitoring_config', flowConfig)} viewMode={effectiveViewMode} /></div>
      </div>
    );
  }

  // --- Output / Warnings / Diff ---
  if (editTab === 'output') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        {srxOutput && (
          <div style={{ display: 'flex', gap: 4, padding: '8px 12px', borderBottom: '1px solid var(--border-color)', flexShrink: 0 }}>
            <button className={`format-btn ${outputFormat === 'set' ? 'active' : ''}`} onClick={() => conversion.handleConvert('set')}>Set Commands</button>
            <button className={`format-btn ${outputFormat === 'xml' ? 'active' : ''}`} onClick={() => conversion.handleConvert('xml')}>XML</button>
          </div>
        )}
        <SRXOutput output={srxOutput} summary={conversionSummary} isParsed={!!intermediateConfig} onReconvert={(overrides) => conversion.handleConvert('set', overrides)} />
      </div>
    );
  }

  if (editTab === 'warnings') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div style={{ flex: 1, overflow: 'auto' }}>
          <WarningsPanel warnings={allWarnings} warningStatuses={warningStatuses} onWarningAction={handleWarningAction} />
        </div>
      </div>
    );
  }

  if (editTab === 'diff') {
    const [diffSubTab, setDiffSubTab] = [
      ui.diffSubTab || 'policy',
      (val) => uiDispatch({ type: 'SET_FIELD', field: 'diffSubTab', value: val }),
    ];
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <div style={{ display: 'flex', gap: 4, padding: '8px 12px', borderBottom: '1px solid var(--border-color)', flexShrink: 0 }}>
          <button className={`format-btn ${diffSubTab === 'policy' ? 'active' : ''}`} onClick={() => setDiffSubTab('policy')}>Policy Diff</button>
          <button className={`format-btn ${diffSubTab === 'config' ? 'active' : ''}`} onClick={() => setDiffSubTab('config')}>Config Diff</button>
        </div>
        <div style={{ flex: 1, overflow: 'auto' }}>
          <Suspense fallback={<LoadingTab />}>
            {diffSubTab === 'config'
              ? <ConfigDiff currentOutput={srxOutput} />
              : <DiffPanel sourcePolicies={intermediateConfig?.security_policies || []} translatedPolicies={srxTranslatedPolicies} />
            }
          </Suspense>
        </div>
      </div>
    );
  }

  if (editTab === 'checklist') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <Suspense fallback={<LoadingTab />}>
          <MigrationChecklist intermediateConfig={intermediateConfig} siteName={cfg.siteName} />
        </Suspense>
      </div>
    );
  }

  if (editTab === 'report') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <Suspense fallback={<LoadingTab />}>
          <ConversionReport
            intermediateConfig={intermediateConfig}
            srxTranslatedPolicies={srxTranslatedPolicies}
            srxOutput={srxOutput}
            warnings={allWarnings}
            conversionSummary={conversionSummary}
            isParsed={!!intermediateConfig}
          />
        </Suspense>
      </div>
    );
  }

  if (editTab === 'batch') {
    return (
      <div className="center-content" style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0, overflow: 'hidden' }}>
        <Suspense fallback={<LoadingTab />}>
          <BatchMigrationPanel />
        </Suspense>
      </div>
    );
  }

  // Fallback
  return (
    <div className="center-content" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', flex: 1, color: 'var(--text-muted)' }}>
      <div style={{ textAlign: 'center' }}>
        <div style={{ fontSize: 24, marginBottom: 8 }}>{editTab}</div>
        <div style={{ fontSize: 13 }}>Editor not yet wired for this tab</div>
      </div>
    </div>
  );
}
