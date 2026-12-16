import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Eye,
  FileText,
  MessageSquarePlus,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import {
  fetchActiveModelEvaluation,
  fetchReportDetail,
  fetchReports,
  submitIncidentFeedback,
} from '../services/reportsService';

const VERDICT_OPTIONS = [
  { value: 'true_positive', label: 'True Positive (Confirmed Attack)' },
  { value: 'false_positive', label: 'False Positive (Benign Traffic)' },
  { value: 'needs_review', label: 'Needs Further Review' },
];

function severityBadgeClass(severity) {
  const s = (severity || '').toLowerCase();
  if (s === 'critical') return 'badge-danger';
  if (s === 'high') return 'badge-warning';
  if (s === 'medium') return 'badge-cyan';
  return 'badge-success';
}

function statusBadgeClass(status) {
  const s = (status || '').toLowerCase();
  if (s === 'simulated_response' || s === 'contained' || s === 'true_positive') return 'badge-success';
  if (s === 'resolved') return 'badge-cyan';
  if (s === 'rejected' || s === 'false_positive') return 'badge-danger';
  if (s === 'pending_approval' || s === 'needs_review') return 'badge-warning';
  return 'badge-muted';
}

function formatPercent(val, digits = 2) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '—';
  return `${(Number(val) * 100).toFixed(digits)}%`;
}

function formatIp(ip, port) {
  const clean = (ip || '').trim();
  const missing = !clean || clean === '0.0.0.0';
  const hasPort = port !== null && port !== undefined;
  if (missing) return hasPort ? `Unavailable:${port}` : 'Unavailable';
  return hasPort ? `${clean}:${port}` : clean;
}

function formatJson(obj) {
  if (!obj || (typeof obj === 'object' && Object.keys(obj).length === 0)) return '—';
  try {
    return JSON.stringify(obj, null, 2);
  } catch {
    return String(obj);
  }
}

export default function ReportsFeedbackPage() {
  const [reports, setReports] = useState([]);
  const [evaluation, setEvaluation] = useState(null);
  const [evalNotice, setEvalNotice] = useState('');

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [pageErrors, setPageErrors] = useState([]);

  // Client-side filters (on loaded reports)
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');

  // Report detail & feedback state
  const [selectedReport, setSelectedReport] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState('');

  const [verdict, setVerdict] = useState('true_positive');
  const [correctedLabel, setCorrectedLabel] = useState('');
  const [notes, setNotes] = useState('');
  const [submittingFeedback, setSubmittingFeedback] = useState(false);
  const [feedbackSuccess, setFeedbackSuccess] = useState('');
  const [feedbackError, setFeedbackError] = useState('');

  const loadReportsAndModel = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }

    const nextErrors = [];
    setEvalNotice('');

    const [reportsRes, evalRes] = await Promise.allSettled([
      fetchReports({ limit: 100 }),
      fetchActiveModelEvaluation(),
    ]);

    if (reportsRes.status === 'fulfilled') {
      setReports(reportsRes.value?.items || []);
    } else {
      nextErrors.push(`Reports: ${extractApiError(reportsRes.reason)}`);
    }

    if (evalRes.status === 'fulfilled') {
      setEvaluation(evalRes.value);
    } else if (evalRes.reason?.response?.status === 404) {
      setEvaluation(null);
      setEvalNotice('No active ML model evaluation found yet.');
    } else {
      nextErrors.push(`ML Evaluation: ${extractApiError(evalRes.reason)}`);
    }

    setPageErrors(nextErrors);
    setLoading(false);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    loadReportsAndModel(false);
  }, [loadReportsAndModel]);

  async function handleSelectReport(reportId) {
    setLoadingDetail(true);
    setDetailError('');
    setFeedbackSuccess('');
    setFeedbackError('');
    try {
      const detail = await fetchReportDetail(reportId);
      setSelectedReport(detail);
    } catch (err) {
      setDetailError(extractApiError(err));
    } finally {
      setLoadingDetail(false);
    }
  }

  function handleExportJson() {
    if (!selectedReport) return;
    const blob = new Blob([JSON.stringify(selectedReport, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const baseName = selectedReport.incident_uid || `incident_${selectedReport.id}`;
    link.href = url;
    link.download = `${baseName}_report.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }

  async function handleSubmitFeedback(e) {
    e.preventDefault();
    if (!selectedReport || !verdict || submittingFeedback) return;
    setSubmittingFeedback(true);
    setFeedbackError('');
    setFeedbackSuccess('');
    try {
      const res = await submitIncidentFeedback({
        incident_id: selectedReport.id,
        verdict,
        corrected_label: correctedLabel,
        notes,
      });
      setFeedbackSuccess(
        `Feedback #${res.id} (${res.verdict}) recorded by ${res.submitted_by}.`
      );
      setCorrectedLabel('');
      setNotes('');
      await handleSelectReport(selectedReport.id);
    } catch (err) {
      setFeedbackError(extractApiError(err));
    } finally {
      setSubmittingFeedback(false);
    }
  }

  // Section A overview counts from actual loaded reports
  const overviewStats = useMemo(() => {
    const total = reports.length;
    const highCount = reports.filter(
      (r) => (r.severity || '').toLowerCase() === 'high'
    ).length;
    const criticalCount = reports.filter(
      (r) => (r.severity || '').toLowerCase() === 'critical'
    ).length;
    const selectedFeedbackCount = selectedReport?.feedback?.length ?? 0;
    return { total, highCount, criticalCount, selectedFeedbackCount };
  }, [reports, selectedReport]);

  const filteredReports = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return reports.filter((r) => {
      if (severityFilter !== 'all' && (r.severity || '').toLowerCase() !== severityFilter.toLowerCase()) {
        return false;
      }
      if (statusFilter !== 'all' && (r.status || '').toLowerCase() !== statusFilter.toLowerCase()) {
        return false;
      }
      if (!q) return true;
      return (
        String(r.id).includes(q) ||
        (r.incident_uid || '').toLowerCase().includes(q) ||
        (r.title || '').toLowerCase().includes(q)
      );
    });
  }, [reports, searchQuery, severityFilter, statusFilter]);

  const activeModel = evaluation?.active_model;

  const perClassEntries = useMemo(() => {
    const raw = activeModel?.per_class_report;
    if (!raw || typeof raw !== 'object') return [];
    return Object.entries(raw)
      .filter(
        ([label, metrics]) =>
          !['accuracy', 'macro avg', 'weighted avg'].includes(label) &&
          metrics &&
          typeof metrics === 'object' &&
          'precision' in metrics
      )
      .map(([label, metrics]) => ({
        label,
        precision: metrics.precision,
        recall: metrics.recall,
        f1: metrics['f1-score'] ?? metrics.f1_score,
        support: metrics.support,
      }));
  }, [activeModel]);

  if (loading && reports.length === 0 && !activeModel) {
    return (
      <div className="panel">
        <p className="panel-desc">Loading incident reports and active ML model evaluation...</p>
      </div>
    );
  }

  const rpt = selectedReport?.report || {};
  const evtCtx = rpt.event_context || {};
  const detCtx = rpt.detection || {};
  const invCtx = rpt.investigation || {};
  const riskCtx = rpt.risk_assessment || {};
  const respCtx = rpt.response || {};

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Reports &amp; Feedback</h1>
          <p className="dashboard-subheading">
            Explainable incident reports, analyst verdict feedback, and active XGBoost model evaluation metrics.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => loadReportsAndModel(true)}
          disabled={refreshing}
        >
          <RefreshCw size={15} className={refreshing ? 'spin' : ''} />
          <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
        </button>
      </div>

      {pageErrors.length > 0 ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            {pageErrors.map((msg) => (
              <div key={msg}>{msg}</div>
            ))}
          </div>
        </div>
      ) : null}

      {/* Section A: Reports Overview */}
      <section className="kpi-grid" aria-label="Reports Overview">
        <article className="kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Total Reports Loaded</span>
            <span className="kpi-icon kpi-icon-cyan">
              <FileText size={18} />
            </span>
          </div>
          <div className="kpi-value">{overviewStats.total}</div>
          <div className="kpi-sub">Up to 100 latest incident reports</div>
        </article>

        <article className="kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">High Severity Reports</span>
            <span className="kpi-icon kpi-icon-warning">
              <AlertTriangle size={18} />
            </span>
          </div>
          <div className="kpi-value">{overviewStats.highCount}</div>
          <div className="kpi-sub">Loaded reports rated High</div>
        </article>

        <article className="kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Critical Severity Reports</span>
            <span className="kpi-icon kpi-icon-danger">
              <ShieldAlert size={18} />
            </span>
          </div>
          <div className="kpi-value">{overviewStats.criticalCount}</div>
          <div className="kpi-sub">Loaded reports rated Critical</div>
        </article>

        <article className="kpi-card">
          <div className="kpi-header">
            <span className="kpi-label">Selected Report Feedback</span>
            <span className="kpi-icon kpi-icon-success">
              <MessageSquarePlus size={18} />
            </span>
          </div>
          <div className="kpi-value">
            {selectedReport ? overviewStats.selectedFeedbackCount : '—'}
          </div>
          <div className="kpi-sub">
            {selectedReport ? `For ${selectedReport.incident_uid}` : 'Select a report below'}
          </div>
        </article>
      </section>

      {/* Section B: Incident Reports Table */}
      <section className="panel" aria-label="Incident Reports Table">
        <div className="panel-header-row">
          <h2 className="panel-title">Incident Reports</h2>
          <span className="badge badge-muted">
            {filteredReports.length} of {reports.length} loaded record(s)
          </span>
        </div>

        <div className="filter-bar">
          <div className="search-box">
            <Search size={15} className="search-icon" />
            <input
              type="text"
              className="form-input search-input"
              placeholder="Search loaded reports by title or incident UID..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <select
            aria-label="Filter by severity"
            className="form-select filter-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
          >
            <option value="all">All Severities (loaded)</option>
            <option value="Low">Low</option>
            <option value="Medium">Medium</option>
            <option value="High">High</option>
            <option value="Critical">Critical</option>
          </select>

          <select
            aria-label="Filter by status"
            className="form-select filter-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="all">All Statuses (loaded)</option>
            <option value="open">Open</option>
            <option value="pending_approval">Pending Approval</option>
            <option value="simulated_response">Simulated Response</option>
            <option value="rejected">Rejected</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>

        <p className="text-muted" style={{ fontSize: '0.78rem', marginTop: -6, marginBottom: 12 }}>
          Search, severity, and status filters apply only to the currently loaded {reports.length} report record(s) from GET /api/reports.
        </p>

        {loading ? (
          <div className="empty-state">Loading incident reports...</div>
        ) : filteredReports.length === 0 ? (
          <div className="empty-state">
            No incident reports found. Reports are generated automatically when malicious incidents are processed.
          </div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Report ID</th>
                  <th>Incident UID</th>
                  <th>Title</th>
                  <th>Attack Category</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Created Date</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredReports.map((rep) => (
                  <tr
                    key={rep.id}
                    className={selectedReport?.id === rep.id ? 'row-selected' : ''}
                  >
                    <td className="mono">#{rep.id}</td>
                    <td className="mono">{rep.incident_uid}</td>
                    <td>{rep.title}</td>
                    <td>{rep.attack_category}</td>
                    <td>
                      <span className={`badge ${severityBadgeClass(rep.severity)}`}>
                        {rep.severity}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${statusBadgeClass(rep.status)}`}>
                        {rep.status}
                      </span>
                    </td>
                    <td className="text-muted">{new Date(rep.created_at).toLocaleString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => handleSelectReport(rep.id)}
                      >
                        <Eye size={14} />
                        <span>View Report</span>
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Section C, D & E: Report Detail Inspector, Export & Feedback */}
      {loadingDetail || selectedReport || detailError ? (
        <section className="panel" aria-label="Report Detail Inspector">
          <div className="panel-header-row">
            <h2 className="panel-title">
              {selectedReport
                ? `Report Detail — ${selectedReport.incident_uid} (#${selectedReport.id})`
                : 'Report Detail Inspector'}
            </h2>
            {selectedReport ? (
              <div className="row-actions">
                <span className={`badge ${severityBadgeClass(selectedReport.severity)}`}>
                  {selectedReport.severity}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleExportJson}
                >
                  <Download size={14} />
                  <span>Export JSON</span>
                </button>
              </div>
            ) : null}
          </div>

          {detailError ? (
            <div className="alert alert-error" role="alert">
              <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{detailError}</span>
            </div>
          ) : null}

          {loadingDetail ? (
            <div className="empty-state">Loading report details and feedback history...</div>
          ) : selectedReport ? (
            <div className="dashboard-stack">
              {/* Report Summary */}
              <div className="exec-box">
                <h3 className="subsection-title">Executive Report Summary</h3>
                <p style={{ margin: 0, fontSize: '0.9rem', lineHeight: 1.55 }}>
                  {selectedReport.summary || 'No narrative summary recorded.'}
                </p>
              </div>

              {/* Event Context & Detection */}
              <div className="info-grid">
                <div className="info-item">
                  <div className="info-label">Source / Destination</div>
                  <div className="info-value mono">
                    {formatIp(evtCtx.source_ip, evtCtx.source_port)} →{' '}
                    {formatIp(evtCtx.destination_ip, evtCtx.destination_port)}
                  </div>
                </div>
                <div className="info-item">
                  <div className="info-label">Protocol / Source Type</div>
                  <div className="info-value mono">
                    {evtCtx.protocol || '—'} · {evtCtx.source_type || '—'}
                  </div>
                </div>
                <div className="info-item">
                  <div className="info-label">Detection Model</div>
                  <div className="info-value mono">{detCtx.model_name || '—'}</div>
                </div>
                <div className="info-item">
                  <div className="info-label">Predicted Label / Category</div>
                  <div className="info-value">
                    {detCtx.predicted_label || '—'} ({detCtx.attack_category || '—'})
                  </div>
                </div>
                <div className="info-item">
                  <div className="info-label">ML Confidence</div>
                  <div className="info-value mono">{formatPercent(detCtx.confidence, 2)}</div>
                </div>
                <div className="info-item">
                  <div className="info-label">Inference Time</div>
                  <div className="info-value mono">
                    {detCtx.inference_time_ms !== undefined && detCtx.inference_time_ms !== null
                      ? `${Number(detCtx.inference_time_ms).toFixed(2)} ms`
                      : '—'}
                  </div>
                </div>
              </div>

              {/* Investigation, Evidence & Suggested MITRE */}
              <div className="exec-box">
                <h3 className="subsection-title">Investigation &amp; Suggested MITRE ATT&amp;CK (Unconfirmed)</h3>
                <p style={{ margin: '0 0 10px', fontSize: '0.86rem', lineHeight: 1.5 }}>
                  {invCtx.summary || 'No investigation summary recorded in report_json.'}
                </p>
                <div className="row-actions" style={{ marginBottom: 6 }}>
                  {(invCtx.mitre_tactics || []).map((tactic) => (
                    <span key={tactic} className="badge badge-cyan">
                      Suggested Tactic: {tactic}
                    </span>
                  ))}
                  {(invCtx.mitre_techniques || []).map((tech) => (
                    <span key={tech.id || tech.name} className="badge badge-warning">
                      Suggested: {tech.id}: {tech.name}
                    </span>
                  ))}
                </div>
                <p className="text-muted" style={{ fontSize: '0.76rem', margin: '0 0 10px' }}>
                  {invCtx.suggested_mitre_mappings?.disclaimer ||
                    'Suggested category-based MITRE ATT&CK mappings require analyst verification and add 0 risk points.'}
                </p>
                <h4 className="subsection-title">Separated Investigation Evidence &amp; Unavailable Data</h4>
                <pre className="json-summary-box">
                  {formatJson(
                    invCtx.observed_network_evidence
                      ? {
                          observed_network_evidence: invCtx.observed_network_evidence,
                          historical_event_patterns: invCtx.historical_event_patterns,
                          inferred_findings: invCtx.inferred_findings,
                          unavailable_data: invCtx.unavailable_data || [],
                        }
                      : {
                          repeated_pattern_count: invCtx.repeated_pattern_count ?? null,
                          unavailable_data: invCtx.unavailable_data || [],
                        }
                  )}
                </pre>
              </div>

              {/* Risk Assessment & Response */}
              <div className="orchestrator-exec-grid">
                <div className="exec-box">
                  <h3 className="subsection-title">
                    Risk Assessment ({riskCtx.risk_score ?? '—'}/100 · {riskCtx.risk_level || '—'})
                  </h3>
                  <p style={{ margin: '0 0 8px', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                    {riskCtx.explanation || 'No risk explanation available.'}
                  </p>
                  <pre className="json-summary-box">{formatJson(riskCtx.score_breakdown)}</pre>
                </div>

                <div className="exec-box">
                  <h3 className="subsection-title">Response Action Record</h3>
                  <pre className="json-summary-box">{formatJson(respCtx)}</pre>
                </div>
              </div>

              {selectedReport.approval_history?.length > 0 ? (
                <div className="exec-box">
                  <h3 className="subsection-title">
                    Auditable Approval &amp; Lifecycle History ({selectedReport.approval_history.length})
                  </h3>
                  <div className="table-wrap">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Actor</th>
                          <th>Decision</th>
                          <th>Transition</th>
                          <th>Rationale</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedReport.approval_history.map((entry) => (
                          <tr key={entry.id}>
                            <td className="text-muted">{new Date(entry.created_at).toLocaleString()}</td>
                            <td className="mono">
                              {entry.actor_username} ({entry.actor_role})
                            </td>
                            <td>
                              <span className={`badge ${statusBadgeClass(entry.decision)}`}>
                                {entry.decision}
                              </span>
                            </td>
                            <td className="mono">
                              {entry.previous_incident_status || 'new'} → {entry.new_incident_status || '—'}
                            </td>
                            <td className="text-muted">{entry.reason || entry.policy_reason || '—'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : null}

              {/* Section E: Feedback Submission & History */}
              <div className="exec-box">
                <h3 className="subsection-title">Analyst Verdict Feedback (POST /api/feedback)</h3>
                <p className="text-muted" style={{ fontSize: '0.8rem', marginTop: 0, marginBottom: 12 }}>
                  Feedback is stored for future evaluation only and never triggers automatic model retraining.
                </p>

                {feedbackError ? (
                  <div className="alert alert-error" role="alert">
                    <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{feedbackError}</span>
                  </div>
                ) : null}

                {feedbackSuccess ? (
                  <div className="alert alert-success" role="status">
                    <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{feedbackSuccess}</span>
                  </div>
                ) : null}

                <form onSubmit={handleSubmitFeedback} className="upload-form-grid" style={{ marginBottom: 16 }}>
                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="feedback_verdict">
                      Verdict *
                    </label>
                    <select
                      id="feedback_verdict"
                      className="form-select"
                      value={verdict}
                      disabled={submittingFeedback}
                      onChange={(e) => setVerdict(e.target.value)}
                      required
                    >
                      {VERDICT_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="form-group" style={{ marginBottom: 0 }}>
                    <label className="form-label" htmlFor="feedback_corrected_label">
                      Corrected Label (optional)
                    </label>
                    <input
                      id="feedback_corrected_label"
                      type="text"
                      maxLength={64}
                      className="form-input"
                      placeholder="e.g. BENIGN or PortScan"
                      value={correctedLabel}
                      disabled={submittingFeedback}
                      onChange={(e) => setCorrectedLabel(e.target.value)}
                    />
                  </div>

                  <div className="form-group" style={{ marginBottom: 0, gridColumn: '1 / -1' }}>
                    <label className="form-label" htmlFor="feedback_notes">
                      Analyst Notes (optional)
                    </label>
                    <textarea
                      id="feedback_notes"
                      rows={2}
                      maxLength={2000}
                      className="form-input"
                      placeholder="Document verification findings or rationale..."
                      value={notes}
                      disabled={submittingFeedback}
                      onChange={(e) => setNotes(e.target.value)}
                    />
                  </div>

                  <div style={{ gridColumn: '1 / -1' }}>
                    <button
                      type="submit"
                      className="btn btn-primary"
                      style={{ width: 'auto' }}
                      disabled={submittingFeedback || !verdict}
                    >
                      <MessageSquarePlus size={15} />
                      <span>{submittingFeedback ? 'Submitting...' : 'Submit Feedback'}</span>
                    </button>
                  </div>
                </form>

                <h4 className="subsection-title">
                  Recorded Feedback History ({selectedReport.feedback?.length || 0})
                </h4>
                {selectedReport.feedback?.length > 0 ? (
                  <div className="table-wrap">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>ID</th>
                          <th>Submitted By</th>
                          <th>Verdict</th>
                          <th>Corrected Label</th>
                          <th>Notes</th>
                          <th>Submitted At</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedReport.feedback.map((fb) => (
                          <tr key={fb.id}>
                            <td className="mono">#{fb.id}</td>
                            <td className="mono">
                              {fb.submitted_by ? `${fb.submitted_by} (${fb.submitted_by_role || 'user'})` : '—'}
                            </td>
                            <td>
                              <span className={`badge ${statusBadgeClass(fb.verdict)}`}>
                                {fb.verdict}
                              </span>
                            </td>
                            <td className="mono">{fb.corrected_label || '—'}</td>
                            <td>{fb.notes || '—'}</td>
                            <td className="text-muted">
                              {new Date(fb.created_at).toLocaleString()}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="empty-state">No feedback recorded for this report yet.</div>
                )}
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Section F: Active ML Model Evaluation */}
      <section className="panel" aria-label="Active ML Model Evaluation">
        <div className="panel-header-row">
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Cpu size={18} />
            <span>Active ML Model Evaluation (Active Model Only)</span>
          </h2>
          {evaluation?.source ? (
            <span className="badge badge-cyan">Source: {evaluation.source}</span>
          ) : null}
        </div>

        <p className="panel-desc" style={{ marginBottom: 14 }}>
          Displays evaluation metrics for the currently active model from GET /api/ml/evaluation (not a side-by-side comparison of all historical training runs).
        </p>

        {!activeModel ? (
          <div className="empty-state">
            {evalNotice || 'Active ML model evaluation data is unavailable.'}
          </div>
        ) : (
          <div className="dashboard-stack">
            <div className="info-grid">
              <div className="info-item">
                <div className="info-label">Active Model Name</div>
                <div className="info-value mono">{activeModel.model_name}</div>
              </div>
              <div className="info-item">
                <div className="info-label">Algorithm</div>
                <div className="info-value" style={{ textTransform: 'uppercase' }}>
                  {activeModel.algorithm || '—'}
                </div>
              </div>
              <div className="info-item">
                <div className="info-label">Dataset Name</div>
                <div className="info-value mono">{activeModel.dataset_name || '—'}</div>
              </div>
              <div className="info-item">
                <div className="info-label">Dataset Rows / Features</div>
                <div className="info-value mono">
                  {activeModel.dataset_rows?.toLocaleString() ?? '—'} rows ·{' '}
                  {activeModel.feature_count ?? '—'} features
                </div>
              </div>
              <div className="info-item">
                <div className="info-label">Accuracy</div>
                <div className="info-value">{formatPercent(activeModel.accuracy, 2)}</div>
              </div>
              <div className="info-item">
                <div className="info-label">Precision / Recall</div>
                <div className="info-value">
                  {formatPercent(activeModel.precision, 2)} / {formatPercent(activeModel.recall, 2)}
                </div>
              </div>
              <div className="info-item">
                <div className="info-label">Macro F1 / Weighted F1</div>
                <div className="info-value">
                  {formatPercent(activeModel.macro_f1, 2)} /{' '}
                  {formatPercent(activeModel.weighted_f1, 2)}
                </div>
              </div>
              <div className="info-item">
                <div className="info-label">False-Positive Rate</div>
                <div className="info-value">
                  {formatPercent(activeModel.false_positive_rate, 3)}
                </div>
              </div>
            </div>

            {/* Per-Class Metrics */}
            {perClassEntries.length > 0 ? (
              <div>
                <h3 className="subsection-title">
                  Per-Class Metrics ({perClassEntries.length} Classes)
                </h3>
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Class Label</th>
                        <th>Precision</th>
                        <th>Recall</th>
                        <th>F1 Score</th>
                        <th>Support</th>
                      </tr>
                    </thead>
                    <tbody>
                      {perClassEntries.map((row) => (
                        <tr key={row.label}>
                          <td className="mono">{row.label}</td>
                          <td className="mono">{formatPercent(row.precision, 2)}</td>
                          <td className="mono">{formatPercent(row.recall, 2)}</td>
                          <td className="mono">{formatPercent(row.f1, 2)}</td>
                          <td className="mono">{row.support ?? '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}

            {/* Confusion Matrix */}
            {Array.isArray(activeModel.confusion_matrix) &&
            activeModel.confusion_matrix.length > 0 ? (
              <div>
                <h3 className="subsection-title">
                  Confusion Matrix ({activeModel.confusion_matrix.length}×
                  {activeModel.confusion_matrix.length})
                </h3>
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Actual \ Predicted</th>
                        {(activeModel.class_labels || []).map((lbl) => (
                          <th key={lbl} className="mono" style={{ fontSize: '0.72rem' }}>
                            {lbl}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {activeModel.confusion_matrix.map((row, rIdx) => (
                        <tr key={activeModel.class_labels?.[rIdx] || rIdx}>
                          <td className="mono" style={{ fontWeight: 600 }}>
                            {activeModel.class_labels?.[rIdx] || `Class ${rIdx}`}
                          </td>
                          {row.map((cell, cIdx) => (
                            <td
                              key={cIdx}
                              className="mono"
                              style={{
                                fontWeight: rIdx === cIdx ? 700 : 400,
                                color:
                                  rIdx === cIdx
                                    ? '#6ee7b7'
                                    : cell > 0
                                      ? '#fca5a5'
                                      : 'var(--text-muted)',
                              }}
                            >
                              {cell}
                            </td>
                          ))}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}
          </div>
        )}
      </section>
    </div>
  );
}
