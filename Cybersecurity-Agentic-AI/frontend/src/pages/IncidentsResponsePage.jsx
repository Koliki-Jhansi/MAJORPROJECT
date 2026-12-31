import { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { extractApiError } from '../services/apiClient';
import { fetchProcessedAgentEvents } from '../services/agentsService';
import { analyzeIncidentText, fetchResponseGuide } from '../services/detectionService';
import {
  approveIncident,
  fetchIncidentByEvent,
  rejectIncident,
} from '../services/incidentsService';

const EVENT_PAGE_SIZE = 25;

function severityBadgeClass(severity) {
  const s = (severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'badge-danger';
  if (s === 'medium') return 'badge-warning';
  if (s === 'low') return 'badge-success';
  return 'badge-muted';
}

function formatEndpoint(ip, port) {
  const cleanIp = (ip || '').trim();
  const isMissing =
    !cleanIp ||
    cleanIp === '0.0.0.0' ||
    cleanIp === '::' ||
    cleanIp.toLowerCase() === 'not available';
  const hasPort = port !== null && port !== undefined && port !== '';
  if (isMissing) {
    return hasPort ? `Not Available (Port ${port})` : 'Not Available';
  }
  return hasPort ? `${cleanIp}:${port}` : cleanIp;
}

function formatPercent(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return 'Not Available';
  return `${(Number(value) * 100).toFixed(1)}%`;
}

export default function IncidentsResponsePage() {
  const { user: currentUser } = useAuth();
  const isAdmin = (currentUser?.role || '').toLowerCase() === 'admin';
  const [searchParams, setSearchParams] = useSearchParams();
  const urlEventId = searchParams.get('eventId') || '';

  const [activeTab, setActiveTab] = useState('existing'); // 'existing' | 'manual'

  // Existing Event state (paginated server-side)
  const [classifiedEvents, setClassifiedEvents] = useState([]);
  const [eventsTotal, setEventsTotal] = useState(0);
  const [eventsOffset, setEventsOffset] = useState(0);
  const [eventsClassification, setEventsClassification] = useState('all');
  const [eventsSearch, setEventsSearch] = useState('');
  const [eventsLoading, setEventsLoading] = useState(true);
  const [eventsError, setEventsError] = useState('');

  const [selectedEventId, setSelectedEventId] = useState(urlEventId);
  const [guide, setGuide] = useState(null);
  const [incidentDetail, setIncidentDetail] = useState(null);
  const [decisionBusy, setDecisionBusy] = useState(false);
  const [decisionNotice, setDecisionNotice] = useState('');
  const [decisionError, setDecisionError] = useState('');
  const [rejectReason, setRejectReason] = useState('');
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  // Manual Testing state (single text description input + Run Test button via separate NLP API)
  const [testText, setTestText] = useState('');
  const [manualResult, setManualResult] = useState(null);
  const [manualLoading, setManualLoading] = useState(false);

  const loadClassifiedEvents = useCallback(
    async (targetOffset = eventsOffset) => {
      setEventsLoading(true);
      setEventsError('');
      try {
        const res = await fetchProcessedAgentEvents({
          classification: eventsClassification,
          search: eventsSearch,
          limit: EVENT_PAGE_SIZE,
          offset: targetOffset,
        });
        setClassifiedEvents(res.items || []);
        setEventsTotal(res.total ?? 0);
      } catch (err) {
        setEventsError(extractApiError(err));
        setClassifiedEvents([]);
      } finally {
        setEventsLoading(false);
      }
    },
    [eventsOffset, eventsClassification, eventsSearch]
  );

  useEffect(() => {
    loadClassifiedEvents(eventsOffset);
  }, [eventsOffset, loadClassifiedEvents]);

  useEffect(() => {
    if (!urlEventId) return;
    setActiveTab('existing');
    setSelectedEventId(urlEventId);
    loadExistingGuide(urlEventId);
  }, [urlEventId]);

  async function loadExistingGuide(idValue) {
    const parsedId = Number(idValue);
    if (!Number.isInteger(parsedId) || parsedId <= 0) {
      setErrorMsg('Please select a valid Event ID.');
      setGuide(null);
      setIncidentDetail(null);
      return;
    }
    setLoading(true);
    setErrorMsg('');
    setDecisionNotice('');
    setDecisionError('');
    try {
      const [data, incRes] = await Promise.all([
        fetchResponseGuide(parsedId),
        fetchIncidentByEvent(parsedId).catch(() => ({ found: false, incident: null })),
      ]);
      setGuide(data);
      setIncidentDetail(incRes?.found ? incRes.incident : null);
    } catch (err) {
      setErrorMsg(extractApiError(err));
      setGuide(null);
      setIncidentDetail(null);
    } finally {
      setLoading(false);
    }
  }

  async function handleAdminApprove() {
    if (!incidentDetail?.id) return;
    setDecisionBusy(true);
    setDecisionError('');
    setDecisionNotice('');
    try {
      const res = await approveIncident(incidentDetail.id, 'Approved via Incident Response console');
      setDecisionNotice(
        res.simulation_notice ||
          'Approved and executed in simulation mode only (no live firewall or OS changes).'
      );
      const incRes = await fetchIncidentByEvent(Number(selectedEventId));
      setIncidentDetail(incRes?.found ? incRes.incident : null);
    } catch (err) {
      setDecisionError(extractApiError(err));
    } finally {
      setDecisionBusy(false);
    }
  }

  async function handleAdminReject(e) {
    e.preventDefault();
    if (!incidentDetail?.id) return;
    if (!rejectReason.trim()) {
      setDecisionError('Please provide a reason before rejecting the recommendation.');
      return;
    }
    setDecisionBusy(true);
    setDecisionError('');
    setDecisionNotice('');
    try {
      await rejectIncident(incidentDetail.id, rejectReason.trim());
      setDecisionNotice('Response recommendation rejected and recorded in audit history.');
      setRejectReason('');
      const incRes = await fetchIncidentByEvent(Number(selectedEventId));
      setIncidentDetail(incRes?.found ? incRes.incident : null);
    } catch (err) {
      setDecisionError(extractApiError(err));
    } finally {
      setDecisionBusy(false);
    }
  }

  function handleSelectExistingEvent(nextId) {
    setSelectedEventId(nextId);
    if (!nextId) {
      setGuide(null);
      setErrorMsg('');
      setSearchParams({});
      return;
    }
    setSearchParams({ eventId: String(nextId) });
  }

  async function handleRunManualTest(e) {
    e.preventDefault();
    setManualLoading(true);
    setErrorMsg('');
    try {
      const res = await analyzeIncidentText(testText);
      setManualResult({
        detectedAttackType: res.detected_attack_type,
        classificationResult: res.classification_result,
        nlpProbability: res.nlp_probability,
        uncertainReason: res.uncertain_reason,
        modelInfo: res.model_info,
        observations: res.supporting_observations || [],
        steps: res.recommended_steps || [],
      });
    } catch (err) {
      setErrorMsg(extractApiError(err));
      setManualResult(null);
    } finally {
      setManualLoading(false);
    }
  }

  const info = guide?.attack_information || {};

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Incident Response</h1>
          <p className="dashboard-subheading">
            View response guidance for existing classified events or run a simple manual text test.
          </p>
        </div>
      </div>

      {/* Mode Tabs: Existing Event | Manual Testing */}
      <section className="panel" aria-label="Incident Response Input">
        <div className="panel-header-row" style={{ marginBottom: 14 }}>
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={18} />
            <span>{activeTab === 'existing' ? 'Existing Event' : 'Manual Testing'}</span>
          </h2>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className={`btn btn-sm ${activeTab === 'existing' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setActiveTab('existing');
                setErrorMsg('');
              }}
            >
              Existing Event
            </button>
            <button
              type="button"
              className={`btn btn-sm ${activeTab === 'manual' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setActiveTab('manual');
                setErrorMsg('');
              }}
            >
              Manual Testing
            </button>
          </div>
        </div>

        {activeTab === 'existing' ? (
          <div style={{ display: 'grid', gap: 10 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <div style={{ position: 'relative', flex: '1 1 220px', minWidth: 200 }}>
                <Search
                  size={15}
                  style={{
                    position: 'absolute',
                    left: 10,
                    top: '50%',
                    transform: 'translateY(-50%)',
                    color: 'var(--text-muted)',
                    pointerEvents: 'none',
                  }}
                />
                <input
                  type="text"
                  className="form-input"
                  style={{ paddingLeft: 32 }}
                  placeholder="Filter by Event ID, attack type, or IP..."
                  aria-label="Filter classified events"
                  value={eventsSearch}
                  onChange={(e) => {
                    setEventsOffset(0);
                    setEventsSearch(e.target.value);
                  }}
                />
              </div>

              <select
                className="form-select"
                style={{ width: 'auto', minWidth: 160 }}
                aria-label="Filter by classification"
                value={eventsClassification}
                onChange={(e) => {
                  setEventsOffset(0);
                  setEventsClassification(e.target.value);
                }}
              >
                <option value="all">All Classifications</option>
                <option value="malicious">Malicious Only</option>
                <option value="benign">Benign Only</option>
              </select>

              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => loadClassifiedEvents(eventsOffset)}
                disabled={eventsLoading}
              >
                <RefreshCw size={14} className={eventsLoading ? 'spin' : ''} />
                <span>Refresh</span>
              </button>
            </div>

            {eventsError ? (
              <div className="alert alert-error" role="alert">
                <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                <span>Failed to load classified events: {eventsError}</span>
              </div>
            ) : null}

            <select
              className="form-select"
              aria-label="Select an existing classified event"
              value={selectedEventId}
              disabled={loading || eventsLoading}
              onChange={(e) => handleSelectExistingEvent(e.target.value)}
            >
              <option value="">
                {eventsLoading
                  ? 'Loading classified events...'
                  : classifiedEvents.length === 0
                  ? 'No matching classified events found'
                  : 'Select an existing classified event...'}
              </option>
              {classifiedEvents.map((evt) => (
                <option key={evt.event_id} value={String(evt.event_id)}>
                  #{evt.event_id} — {evt.predicted_attack_type} | {evt.source_ip || 'Not Available'}{' '}
                  → {evt.destination_ip || 'Not Available'} ({evt.severity})
                </option>
              ))}
            </select>

            <div
              className="pagination-bar"
              style={{ marginTop: 0, paddingTop: 4, borderTop: 'none' }}
            >
              <span className="text-muted" style={{ fontSize: '0.84rem' }}>
                {eventsTotal > 0
                  ? `Showing ${eventsOffset + 1}–${Math.min(
                      eventsOffset + classifiedEvents.length,
                      eventsTotal
                    )} of ${eventsTotal} events`
                  : 'Showing 0 events'}
              </span>
              <div className="pagination-actions">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={eventsOffset === 0 || eventsLoading}
                  onClick={() => setEventsOffset(Math.max(0, eventsOffset - EVENT_PAGE_SIZE))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={eventsOffset + EVENT_PAGE_SIZE >= eventsTotal || eventsLoading}
                  onClick={() => setEventsOffset(eventsOffset + EVENT_PAGE_SIZE)}
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        ) : (
          <form onSubmit={handleRunManualTest} style={{ display: 'grid', gap: 12 }}>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label" htmlFor="manual_test_text">
                Text-Based Incident Analysis (Separate NLP Model — Not 77-Feature XGBoost)
              </label>
              <textarea
                id="manual_test_text"
                rows={3}
                className="form-input"
                placeholder="Enter a short description to test (e.g. 'Repeated failed SSH login attempts', 'Massive HTTP traffic flood overwhelming server', 'SQL injection attempt on login page', or 'Normal browsing traffic')"
                value={testText}
                onChange={(e) => setTestText(e.target.value)}
              />
            </div>
            <div>
              <button type="submit" className="btn btn-primary btn-sm" disabled={manualLoading}>
                <span>{manualLoading ? 'Analyzing...' : 'Analyze Attack'}</span>
              </button>
            </div>
          </form>
        )}
      </section>

      {errorMsg ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{errorMsg}</span>
        </div>
      ) : null}

      {/* Existing Event Output */}
      {activeTab === 'existing' && loading ? (
        <section className="panel">
          <p className="panel-desc">Loading event details and response guidance...</p>
        </section>
      ) : null}

      {activeTab === 'existing' && !guide && !loading && !errorMsg ? (
        <section className="panel">
          <div className="empty-state">
            Select an existing classified event above to view its classification and recommended
            solution.
          </div>
        </section>
      ) : null}

      {activeTab === 'existing' && guide && !loading ? (
        <section className="panel" aria-label="Existing Event Response Guidance">
          <div className="panel-header-row" style={{ marginBottom: 14 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {guide.is_benign ? (
                <ShieldCheck size={20} style={{ color: '#22c55e' }} />
              ) : (
                <ShieldAlert size={20} style={{ color: '#f97316' }} />
              )}
              <h2 className="panel-title" style={{ margin: 0 }}>
                {info.attack_name}
              </h2>
              <span className={`badge ${guide.is_benign ? 'badge-success' : 'badge-danger'}`}>
                {guide.is_benign ? 'Benign' : 'Malicious'}
              </span>
              <span className={`badge ${severityBadgeClass(info.severity)}`}>
                {info.severity || 'Unassessed'}
              </span>
            </div>
          </div>

          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">A. Event Overview</div>
            <div className="info-grid" style={{ marginTop: 10 }}>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Event ID
                </div>
                <div className="mono">#{info.event_id}</div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Predicted Attack Category
                </div>
                <div style={{ fontWeight: 600 }}>{info.predicted_category}</div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Classification & Confidence
                </div>
                <div>
                  <span className={`badge ${guide.is_benign ? 'badge-success' : 'badge-danger'}`}>
                    {guide.is_benign ? 'Benign' : 'Malicious'}
                  </span>
                  <span className="mono" style={{ marginLeft: 8 }}>
                    {formatPercent(info.ml_confidence)}
                  </span>
                </div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Severity & Risk Score
                </div>
                <div>
                  <span className={`badge ${severityBadgeClass(info.severity)}`}>
                    {info.severity || 'Unassessed'}
                  </span>
                  {info.risk_score !== null && info.risk_score !== undefined ? (
                    <span className="mono" style={{ marginLeft: 8 }}>
                      {Number(info.risk_score).toFixed(1)} / 100
                    </span>
                  ) : null}
                </div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Source IP
                </div>
                <div className="mono">{formatEndpoint(info.source_ip, info.source_port)}</div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Destination IP & Port
                </div>
                <div className="mono">
                  {formatEndpoint(info.destination_ip, info.destination_port)} ({info.protocol || '—'})
                </div>
              </div>
            </div>
          </div>

          <div className="detail-grid" style={{ marginBottom: 14 }}>
            <div className="info-item">
              <div className="info-label">B. What Happened?</div>
              <p style={{ marginTop: 8, marginBottom: 0, lineHeight: 1.6 }}>
                {guide.what_happened}
              </p>
            </div>
            <div className="info-item">
              <div className="info-label">C. Why Is It Dangerous?</div>
              <p style={{ marginTop: 8, marginBottom: 0, lineHeight: 1.6 }}>
                {guide.why_is_it_dangerous}
              </p>
            </div>
          </div>

          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">D. Recommended Solution</div>
            <ol style={{ marginTop: 8, marginBottom: 0, paddingLeft: 20, lineHeight: 1.65 }}>
              {(guide.what_should_we_do || []).map((step, idx) => (
                <li key={idx} style={{ marginBottom: 6 }}>
                  {step}
                </li>
              ))}
            </ol>
          </div>

          <div className="detail-grid">
            <div className="info-item">
              <div className="info-label">E. How Will This Help?</div>
              <p style={{ marginTop: 8, marginBottom: 0, lineHeight: 1.6 }}>
                {guide.how_will_this_help}
              </p>
            </div>
            <div className="info-item">
              <div className="info-label">F. Important Observations</div>
              <ul style={{ marginTop: 8, marginBottom: 0, paddingLeft: 18, lineHeight: 1.55 }}>
                {(guide.important_observations || []).map((obs, idx) => (
                  <li key={idx} style={{ marginBottom: 4 }}>
                    <CheckCircle2
                      size={13}
                      style={{ display: 'inline', marginRight: 6, verticalAlign: 'middle' }}
                    />
                    {obs}
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {incidentDetail ? (
            <div style={{ display: 'grid', gap: 14, marginTop: 14 }}>
              {/* Evidence Status, Uncertainty, ML vs IDS Evidence, Investigation & Risk */}
              {(() => {
                const evAssess = incidentDetail.evidence_assessment || {};
                const evStatus = evAssess.evidence_status || 'sufficient';
                const uncReason = evAssess.uncertainty_reason;
                const mlEv = evAssess.ml_evidence || {};
                const idsEv = evAssess.ids_evidence || {};
                const conflict = Boolean(evAssess.evidence_conflict?.ml_ids_conflict);
                const reviewReq = Boolean(evAssess.evidence_conflict?.human_review_required);
                const risk = incidentDetail.risk_assessment;
                const inv = incidentDetail.investigation;
                return (
                  <div className="info-item">
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        flexWrap: 'wrap',
                        marginBottom: 8,
                      }}
                    >
                      <div className="info-label">
                        Evidence, Uncertainty &amp; Risk Assessment
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        <span
                          className={`badge ${
                            evStatus === 'insufficient_or_conflicting' || conflict
                              ? 'badge-warning'
                              : 'badge-success'
                          }`}
                        >
                          Evidence: {evStatus}
                        </span>
                        {reviewReq ? (
                          <span className="badge badge-warning">Human Review Required</span>
                        ) : null}
                      </div>
                    </div>

                    {uncReason || conflict ? (
                      <div className="alert alert-warning" role="status" style={{ marginBottom: 10 }}>
                        <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                        <span>
                          {uncReason ||
                            'ML and trusted IDS evidence conflict (ml_ids_conflict=True); administrator review is required.'}
                        </span>
                      </div>
                    ) : null}

                    <div className="detail-grid" style={{ marginBottom: 10 }}>
                      <div>
                        <div style={{ fontWeight: 600, marginBottom: 4 }}>ML Flow Evidence</div>
                        <div style={{ fontSize: '0.88rem', lineHeight: 1.5 }}>
                          <div>
                            Prediction:{' '}
                            <strong>{incidentDetail.detection?.predicted_label || 'N/A'}</strong>
                          </div>
                          <div>
                            Confidence:{' '}
                            {incidentDetail.detection?.confidence != null
                              ? `${(Number(incidentDetail.detection.confidence) * 100).toFixed(1)}%`
                              : 'N/A'}
                            {mlEv.ml_confidence_reliable === false ? ' (low feature coverage)' : ''}
                          </div>
                        </div>
                      </div>
                      <div>
                        <div style={{ fontWeight: 600, marginBottom: 4 }}>Trusted IDS Evidence</div>
                        <div style={{ fontSize: '0.88rem', lineHeight: 1.5 }}>
                          {idsEv.ids_alert_present ? (
                            <>
                              <div>
                                Source: <strong>{idsEv.source_type || 'IDS'}</strong> (
                                {idsEv.label_provenance || 'ids_alert'})
                              </div>
                              {idsEv.alert_signature ? (
                                <div>Signature: {idsEv.alert_signature}</div>
                              ) : null}
                            </>
                          ) : (
                            <div className="text-muted">No upstream Suricata/Wazuh IDS alert attached.</div>
                          )}
                        </div>
                      </div>
                    </div>

                    {inv?.summary || risk ? (
                      <div
                        style={{
                          borderTop: '1px solid var(--border-subtle)',
                          paddingTop: 8,
                          fontSize: '0.88rem',
                          display: 'grid',
                          gap: 4,
                        }}
                      >
                        {inv?.summary ? (
                          <div>
                            <span className="text-muted">Investigation Findings:</span> {inv.summary}
                          </div>
                        ) : null}
                        {risk ? (
                          <div>
                            <span className="text-muted">Risk Assessment:</span>{' '}
                            <strong>{risk.risk_level}</strong> ({risk.risk_score}/100) —{' '}
                            {risk.explanation}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })()}

              {/* Structured Response Playbook */}
              {incidentDetail.playbook ? (
                <div className="info-item">
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 8,
                      flexWrap: 'wrap',
                    }}
                  >
                    <div className="info-label">
                      G. Response Playbook ({incidentDetail.playbook.playbook_id})
                    </div>
                    <span className={`badge ${severityBadgeClass(incidentDetail.playbook.priority)}`}>
                      Priority: {incidentDetail.playbook.priority}
                    </span>
                  </div>
                  <p style={{ marginTop: 8, marginBottom: 8, fontWeight: 600 }}>
                    {incidentDetail.playbook.title}
                  </p>
                  <p className="text-muted" style={{ marginTop: 0, marginBottom: 10 }}>
                    {incidentDetail.playbook.rationale}
                  </p>
                  <div className="detail-grid">
                    <div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>Evidence Basis</div>
                      <ul style={{ margin: 0, paddingLeft: 18, lineHeight: 1.5 }}>
                        {(incidentDetail.playbook.evidence_basis || []).map((ev, i) => (
                          <li key={i}>{ev}</li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <div style={{ fontWeight: 600, marginBottom: 4 }}>Playbook Investigation Steps</div>
                      <ol style={{ margin: 0, paddingLeft: 18, lineHeight: 1.5 }}>
                        {(incidentDetail.playbook.investigation_steps || []).map((st, i) => (
                          <li key={i}>{st}</li>
                        ))}
                      </ol>
                    </div>
                  </div>
                </div>
              ) : null}

              {/* Recommended Actions, Admin Approval & Verification */}
              <div className="info-item">
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 8,
                    flexWrap: 'wrap',
                    marginBottom: 8,
                  }}
                >
                  <div className="info-label">
                    H. Incident Lifecycle, Approval &amp; Simulated Verification (
                    {incidentDetail.incident_uid})
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    <span className="badge badge-cyan">Status: {incidentDetail.status}</span>
                    <span className="badge badge-muted">Simulation Only (No Real Containment)</span>
                  </div>
                </div>

                {decisionError ? (
                  <div className="alert alert-error" role="alert" style={{ marginBottom: 10 }}>
                    <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{decisionError}</span>
                  </div>
                ) : null}
                {decisionNotice ? (
                  <div className="alert alert-success" role="status" style={{ marginBottom: 10 }}>
                    <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{decisionNotice}</span>
                  </div>
                ) : null}

                {(incidentDetail.response_actions || []).map((act) => {
                  const ver = act.details?.verification;
                  const lifecycle = act.details?.lifecycle_state || act.execution_status;
                  return (
                    <div
                      key={act.id}
                      style={{
                        borderTop: '1px solid var(--border-subtle)',
                        paddingTop: 10,
                        marginTop: 8,
                        display: 'grid',
                        gap: 8,
                      }}
                    >
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        <strong className="mono">{act.action_type}</strong>
                        <span className="badge badge-muted">Target: {act.target_ip || 'N/A'}</span>
                        <span className="badge badge-cyan">Approval: {act.approval_status}</span>
                        <span className="badge badge-success">Execution: {lifecycle}</span>
                      </div>
                      {act.recommendation_rationale ? (
                        <div style={{ fontSize: '0.9rem' }}>
                          <span className="text-muted">Rationale:</span> {act.recommendation_rationale}
                        </div>
                      ) : null}
                      {act.approved_by_username ? (
                        <div className="text-muted" style={{ fontSize: '0.85rem' }}>
                          Decision by <strong>{act.approved_by_username}</strong> ({act.approved_by_role})
                          {act.approved_at ? ` at ${new Date(act.approved_at).toLocaleString()}` : ''}
                        </div>
                      ) : null}
                      {ver ? (
                        <div style={{ fontSize: '0.88rem' }}>
                          <span className="text-muted">Verification ({ver.verification_outcome}):</span>{' '}
                          {ver.verification_summary}
                        </div>
                      ) : null}

                      {act.approval_status === 'pending' ? (
                        isAdmin ? (
                          <div style={{ display: 'grid', gap: 8, marginTop: 4 }}>
                            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                              <button
                                type="button"
                                className="btn btn-primary btn-sm"
                                disabled={decisionBusy}
                                onClick={handleAdminApprove}
                              >
                                {decisionBusy ? 'Processing...' : 'Approve & Simulate'}
                              </button>
                            </div>
                            <form
                              onSubmit={handleAdminReject}
                              style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}
                            >
                              <input
                                type="text"
                                className="form-input"
                                style={{ flex: '1 1 220px' }}
                                placeholder="Reason for rejecting recommendation..."
                                value={rejectReason}
                                onChange={(e) => setRejectReason(e.target.value)}
                              />
                              <button
                                type="submit"
                                className="btn btn-ghost btn-sm"
                                disabled={decisionBusy}
                              >
                                Reject
                              </button>
                            </form>
                          </div>
                        ) : (
                          <div className="text-muted" style={{ fontSize: '0.86rem' }}>
                            Administrator approval is required before this action can be simulated.
                          </div>
                        )
                      ) : null}
                    </div>
                  );
                })}
              </div>

              {/* Chronological Audit & Response Timeline */}
              {(incidentDetail.timeline || []).length > 0 ? (
                <div className="info-item">
                  <div className="info-label" style={{ marginBottom: 8 }}>
                    I. Chronological Response &amp; Audit Timeline
                  </div>
                  <ol style={{ margin: 0, paddingLeft: 18, lineHeight: 1.55, fontSize: '0.9rem' }}>
                    {incidentDetail.timeline.map((item, idx) => (
                      <li key={idx} style={{ marginBottom: 6 }}>
                        <strong>{item.title}</strong>{' '}
                        <span className="badge badge-muted">{item.status}</span>{' '}
                        <span className="mono text-muted" style={{ fontSize: '0.8rem' }}>
                          {item.timestamp ? new Date(item.timestamp).toLocaleString() : ''}
                        </span>
                        {item.actor ? (
                          <span className="text-muted"> — {item.actor}</span>
                        ) : null}
                        <div className="text-muted">{item.detail}</div>
                      </li>
                    ))}
                  </ol>
                </div>
              ) : null}
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Manual Testing Output */}
      {activeTab === 'manual' && manualResult ? (
        <section className="panel" aria-label="Manual Test Result">
          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">Detection Result</div>
            <div className="info-grid" style={{ marginTop: 10 }}>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Detected Attack Type
                </div>
                <div style={{ fontWeight: 600 }}>{manualResult.detectedAttackType}</div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Classification Result
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span
                    className={`badge ${
                      manualResult.classificationResult === 'Likely Malicious'
                        ? 'badge-danger'
                        : manualResult.classificationResult === 'BENIGN' ||
                          manualResult.classificationResult === 'Benign'
                        ? 'badge-success'
                        : 'badge-warning'
                    }`}
                  >
                    {manualResult.classificationResult}
                  </span>
                  {manualResult.nlpProbability !== null &&
                  manualResult.nlpProbability !== undefined ? (
                    <span className="mono" style={{ fontSize: '0.84rem' }}>
                      NLP Prob: {formatPercent(manualResult.nlpProbability)}
                    </span>
                  ) : null}
                </div>
              </div>
              {manualResult.modelInfo?.model_type ? (
                <div>
                  <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                    Classifier Used
                  </div>
                  <div style={{ fontSize: '0.88rem' }}>{manualResult.modelInfo.model_type}</div>
                </div>
              ) : null}
            </div>
            {manualResult.uncertainReason ? (
              <p className="text-muted" style={{ marginTop: 10, marginBottom: 0, fontSize: '0.88rem' }}>
                <strong>Uncertainty reason:</strong> {manualResult.uncertainReason}
              </p>
            ) : null}
          </div>

          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">Recommended Solution</div>
            <ol style={{ marginTop: 8, marginBottom: 0, paddingLeft: 20, lineHeight: 1.65 }}>
              {manualResult.steps.map((step, idx) => (
                <li key={idx} style={{ marginBottom: 6 }}>
                  {step}
                </li>
              ))}
            </ol>
          </div>

          <div className="info-item">
            <div className="info-label">Important Observations</div>
            <ul style={{ marginTop: 8, marginBottom: 0, paddingLeft: 18, lineHeight: 1.55 }}>
              {manualResult.observations.map((obs, idx) => (
                <li key={idx} style={{ marginBottom: 4 }}>
                  <CheckCircle2
                    size={13}
                    style={{ display: 'inline', marginRight: 6, verticalAlign: 'middle' }}
                  />
                  {obs}
                </li>
              ))}
            </ul>
          </div>
        </section>
      ) : null}
    </div>
  );
}
