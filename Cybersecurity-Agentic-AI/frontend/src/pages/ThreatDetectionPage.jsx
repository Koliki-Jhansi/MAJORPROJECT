import { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertCircle,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Eye,
  Info,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import { fetchClassifiedThreats, fetchThreatDetail } from '../services/detectionService';

const PAGE_SIZE = 25;

function formatPercent(value, digits = 1) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return '—';
  return `${(Number(value) * 100).toFixed(digits)}%`;
}

function formatEndpoint(ip, port) {
  const cleanIp = (ip || '').trim();
  const missing = !cleanIp || cleanIp === '0.0.0.0';
  const hasPort = port !== null && port !== undefined;
  if (missing) return hasPort ? `Unavailable:${port}` : 'Unavailable';
  return hasPort ? `${cleanIp}:${port}` : cleanIp;
}

function severityBadgeClass(severity) {
  const s = (severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'badge-danger';
  if (s === 'medium') return 'badge-warning';
  if (s === 'low') return 'badge-cyan';
  return 'badge-muted';
}

function statusBadgeClass(statusLabel) {
  const s = (statusLabel || '').toLowerCase();
  if (s.includes('simulated') || s.includes('resolved')) return 'badge-success';
  if (s.includes('rejected')) return 'badge-danger';
  if (s.includes('pending')) return 'badge-warning';
  return 'badge-cyan';
}

export default function ThreatDetectionPage() {
  const navigate = useNavigate();
  const [summary, setSummary] = useState(null);
  const [threats, setThreats] = useState([]);
  const [availableCategories, setAvailableCategories] = useState([]);
  const [totalThreats, setTotalThreats] = useState(0);
  const [offset, setOffset] = useState(0);

  const [severityFilter, setSeverityFilter] = useState('all');
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const [selectedThreat, setSelectedThreat] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState('');

  const loadThreats = useCallback(
    async (targetOffset = offset, isRefresh = false) => {
      if (isRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError('');
      try {
        const data = await fetchClassifiedThreats({
          severity: severityFilter,
          attackCategory: categoryFilter,
          search: searchQuery,
          limit: PAGE_SIZE,
          offset: targetOffset,
        });
        setSummary(data.summary || null);
        setThreats(data.items || []);
        setAvailableCategories(data.available_categories || []);
        setTotalThreats(data.total ?? 0);
      } catch (err) {
        setError(extractApiError(err));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [offset, severityFilter, categoryFilter, searchQuery]
  );

  useEffect(() => {
    loadThreats(offset, false);
  }, [offset, loadThreats]);

  async function handleViewDetails(eventId) {
    setLoadingDetail(true);
    setDetailError('');
    try {
      const detail = await fetchThreatDetail(eventId);
      setSelectedThreat(detail);
    } catch (err) {
      setDetailError(extractApiError(err));
    } finally {
      setLoadingDetail(false);
    }
  }

  const summaryCards = [
    {
      label: 'Total Classified Events',
      value: summary?.total_classified_events ?? 0,
      sub: 'Distinct evaluated network events',
      icon: Activity,
      tone: 'blue',
    },
    {
      label: 'Malicious Events',
      value: summary?.malicious_events ?? 0,
      sub: 'ML-classified threat events',
      icon: ShieldAlert,
      tone: 'red',
    },
    {
      label: 'Critical Threats',
      value: summary?.critical_threats ?? 0,
      sub: 'Critical severity assessments',
      icon: AlertOctagon,
      tone: 'crimson',
    },
    {
      label: 'High Threats',
      value: summary?.high_threats ?? 0,
      sub: 'High severity assessments',
      icon: AlertTriangle,
      tone: 'orange',
    },
    {
      label: 'Medium Threats',
      value: summary?.medium_threats ?? 0,
      sub: 'Medium severity assessments',
      icon: Info,
      tone: 'cyan',
    },
    {
      label: 'Low Threats',
      value: summary?.low_threats ?? 0,
      sub: 'Low severity assessments',
      icon: ShieldCheck,
      tone: 'green',
    },
  ];

  const canPrev = offset > 0;
  const canNext = offset + PAGE_SIZE < totalThreats;

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Threat Detection</h1>
          <p className="dashboard-subheading">
            Plain-English explanations, severity, risk scores, evidence, and response guidance for
            already-classified malicious network events.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => loadThreats(offset, true)}
          disabled={refreshing || loading}
        >
          <RefreshCw size={15} className={refreshing ? 'spin' : ''} />
          <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
        </button>
      </div>

      {error ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{error}</span>
        </div>
      ) : null}

      {/* 6 Threat Summary Cards */}
      <section className="soc-kpi-grid" aria-label="Threat Summary">
        {summaryCards.map(({ label, value, sub, icon: Icon, tone }) => (
          <article key={label} className={`kpi-card kpi-${tone}`}>
            <div className="kpi-header">
              <span className="kpi-label">{label}</span>
              <span className={`kpi-icon kpi-icon-${tone}`}>
                <Icon size={17} />
              </span>
            </div>
            <div className="kpi-value">{Number(value).toLocaleString()}</div>
            <div className="kpi-sub">{sub}</div>
          </article>
        ))}
      </section>

      {/* Classified Threat Events Table */}
      <section className="panel" aria-label="Classified Threat Events">
        <div className="panel-header-row">
          <div>
            <h2 className="panel-title">Classified Threat Events ({totalThreats})</h2>
            <p className="panel-desc" style={{ marginBottom: 0 }}>
              Showing persisted malicious ML predictions only (benign and unevaluated events
              excluded). Predictions require log verification before taking action.
            </p>
          </div>
        </div>

        <div className="filter-bar" style={{ marginTop: 14 }}>
          <div className="search-input-wrap">
            <Search size={15} />
            <input
              type="text"
              className="form-input search-input"
              placeholder="Search Event ID, attack type, source or destination IP..."
              value={searchQuery}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setOffset(0);
              }}
            />
          </div>

          <select
            className="form-select filter-select"
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => {
              setSeverityFilter(e.target.value);
              setOffset(0);
            }}
          >
            <option value="all">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          <select
            className="form-select filter-select"
            aria-label="Filter by attack category"
            value={categoryFilter}
            onChange={(e) => {
              setCategoryFilter(e.target.value);
              setOffset(0);
            }}
          >
            <option value="all">All Attack Categories</option>
            {availableCategories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>

        {loading ? (
          <div className="empty-state">Loading classified threat events...</div>
        ) : threats.length === 0 ? (
          <div className="empty-state">
            No classified malicious threat events match your current filters.
          </div>
        ) : (
          <>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Event ID</th>
                    <th>Attack Type</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>ML Confidence</th>
                    <th>Severity</th>
                    <th>Risk Score</th>
                    <th>Current Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {threats.map((item) => (
                    <tr
                      key={item.event_id}
                      className={selectedThreat?.event_id === item.event_id ? 'row-selected' : ''}
                    >
                      <td className="mono">#{item.event_id}</td>
                      <td>
                        <span className="badge badge-danger">{item.attack_type}</span>
                      </td>
                      <td className="mono">
                        {formatEndpoint(item.source_ip, item.source_port)}
                      </td>
                      <td className="mono">
                        {formatEndpoint(item.destination_ip, item.destination_port)}
                      </td>
                      <td className="mono">{item.protocol || '—'}</td>
                      <td className="mono">{formatPercent(item.ml_confidence)}</td>
                      <td>
                        <span className={`badge ${severityBadgeClass(item.severity)}`}>
                          {item.severity}
                        </span>
                      </td>
                      <td className="mono">
                        {item.risk_score !== null && item.risk_score !== undefined
                          ? `${Number(item.risk_score).toFixed(1)}/100`
                          : '—'}
                      </td>
                      <td>
                        <span className={`badge ${statusBadgeClass(item.current_status)}`}>
                          {item.current_status}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => handleViewDetails(item.event_id)}
                          >
                            <Eye size={14} />
                            <span>View Details</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => navigate(`/incidents?eventId=${item.event_id}`)}
                          >
                            <Shield size={14} />
                            <span>Response</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-bar">
              <span className="text-muted">
                Showing {offset + 1}–{Math.min(offset + threats.length, totalThreats)} of{' '}
                {totalThreats}
              </span>
              <div className="pagination-actions">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={!canPrev}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={!canNext}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {/* Threat Details (11 Structured Sections) */}
      {loadingDetail ? (
        <section className="panel">
          <p className="panel-desc">Loading detailed threat explanation...</p>
        </section>
      ) : null}

      {detailError ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{detailError}</span>
        </div>
      ) : null}

      {selectedThreat && !loadingDetail ? (
        <section className="panel" aria-label="Threat Details">
          <div className="panel-header-row">
            <div>
              <h2 className="panel-title">
                Threat Details — Event #{selectedThreat.event_id}
              </h2>
              <p className="panel-desc" style={{ marginBottom: 0 }}>
                {selectedThreat.threat_overview?.attack_name}
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => navigate(`/incidents?eventId=${selectedThreat.event_id}`)}
              >
                <Shield size={14} />
                <span>Response</span>
              </button>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => setSelectedThreat(null)}
              >
                Close
              </button>
            </div>
          </div>

          {/* 1. Threat Overview & 2. What Happened? */}
          <div className="detail-grid" style={{ marginTop: 16 }}>
            <div className="info-item">
              <div className="info-label">1. Threat Overview</div>
              <div className="info-value" style={{ fontWeight: 600 }}>
                {selectedThreat.threat_overview?.attack_name}
              </div>
              <p className="text-muted" style={{ marginTop: 6, marginBottom: 0 }}>
                {selectedThreat.threat_overview?.short_explanation}
              </p>
            </div>

            <div className="info-item">
              <div className="info-label">2. What Happened?</div>
              <p style={{ marginTop: 4, marginBottom: 0, lineHeight: 1.5 }}>
                {selectedThreat.what_happened}
              </p>
            </div>
          </div>

          {/* 3. Source and Destination & 4. Severity */}
          <div className="detail-grid" style={{ marginTop: 14 }}>
            <div className="info-item">
              <div className="info-label">3. Source and Destination</div>
              <div className="info-value mono">
                {formatEndpoint(
                  selectedThreat.source_and_destination?.source_ip,
                  selectedThreat.source_and_destination?.source_port
                )}{' '}
                →{' '}
                {formatEndpoint(
                  selectedThreat.source_and_destination?.destination_ip,
                  selectedThreat.source_and_destination?.destination_port
                )}
              </div>
              <div className="text-muted" style={{ marginTop: 6, fontSize: '0.88rem' }}>
                Protocol: {selectedThreat.source_and_destination?.protocol || '—'} · Source:{' '}
                {selectedThreat.source_and_destination?.source_type || '—'} · Time:{' '}
                {selectedThreat.source_and_destination?.event_timestamp
                  ? new Date(selectedThreat.source_and_destination.event_timestamp).toLocaleString()
                  : '—'}
              </div>
            </div>

            <div className="info-item">
              <div className="info-label">4. Severity</div>
              <div style={{ marginTop: 6 }}>
                <span className={`badge ${severityBadgeClass(selectedThreat.severity)}`}>
                  {selectedThreat.severity}
                </span>
              </div>
              <div className="text-muted" style={{ marginTop: 6, fontSize: '0.88rem' }}>
                Assigned using the persisted Risk Assessment severity classification.
              </div>
            </div>
          </div>

          {/* 5. Risk Assessment & 6. ML Detection Result */}
          <div className="detail-grid" style={{ marginTop: 14 }}>
            <div className="info-item">
              <div className="info-label">5. Risk Assessment</div>
              <div className="info-value mono">
                Score:{' '}
                {selectedThreat.risk_assessment?.risk_score !== null &&
                selectedThreat.risk_assessment?.risk_score !== undefined
                  ? `${Number(selectedThreat.risk_assessment.risk_score).toFixed(1)} / 100`
                  : 'Not assessed'}
              </div>
              <p className="text-muted" style={{ marginTop: 6, marginBottom: 6 }}>
                {selectedThreat.risk_assessment?.explanation}
              </p>
              {selectedThreat.risk_assessment?.factors?.length > 0 ? (
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: '0.88rem' }}>
                  {selectedThreat.risk_assessment.factors.map((f) => (
                    <li key={f.label}>
                      <strong>{f.label}:</strong> {String(f.value)}
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>

            <div className="info-item">
              <div className="info-label">6. ML Detection Result</div>
              <div className="info-value">
                Predicted Class:{' '}
                <span className="badge badge-danger">
                  {selectedThreat.ml_detection_result?.predicted_class}
                </span>
              </div>
              <div className="text-muted" style={{ marginTop: 6, fontSize: '0.88rem' }}>
                Category: {selectedThreat.ml_detection_result?.attack_category || '—'} ·
                Confidence: {formatPercent(selectedThreat.ml_detection_result?.confidence)} · Model:{' '}
                <span className="mono">
                  {selectedThreat.ml_detection_result?.model_name || '—'} (v
                  {selectedThreat.ml_detection_result?.model_version || '1.0.0'})
                </span>
              </div>
            </div>
          </div>

          {/* 7. Detection Evidence */}
          <div className="info-item" style={{ marginTop: 14 }}>
            <div className="info-label">7. Detection Evidence</div>
            <div className="text-muted" style={{ marginTop: 4, fontSize: '0.9rem' }}>
              Telemetry Coverage:{' '}
              <strong>
                {selectedThreat.detection_evidence?.populated_feature_count ?? 0} /{' '}
                {selectedThreat.detection_evidence?.total_feature_count ?? 77}
              </strong>{' '}
              features ({selectedThreat.detection_evidence?.feature_coverage_percentage ?? 0}%)
              {selectedThreat.detection_evidence?.historical_evidence?.repeated_pattern_count !==
                null &&
              selectedThreat.detection_evidence?.historical_evidence?.repeated_pattern_count !==
                undefined
                ? ` · Historical Pattern Count: ${selectedThreat.detection_evidence.historical_evidence.repeated_pattern_count}`
                : ''}
            </div>
            {selectedThreat.detection_evidence?.investigation_summary ? (
              <p style={{ marginTop: 8, marginBottom: 6, lineHeight: 1.5 }}>
                <strong>Investigation Summary:</strong>{' '}
                {selectedThreat.detection_evidence.investigation_summary}
              </p>
            ) : null}
            {selectedThreat.detection_evidence?.missing_information?.length > 0 ||
            selectedThreat.detection_evidence?.missing_ml_features_count > 0 ? (
              <div className="text-muted" style={{ marginTop: 6, fontSize: '0.86rem' }}>
                <strong>Missing Information:</strong>{' '}
                {selectedThreat.detection_evidence.missing_information?.length > 0
                  ? selectedThreat.detection_evidence.missing_information.join('; ')
                  : `${selectedThreat.detection_evidence.missing_ml_features_count} ML features unavailable (${(
                      selectedThreat.detection_evidence.missing_ml_features_preview || []
                    ).join(', ')})`}
              </div>
            ) : null}
            {selectedThreat.detection_evidence?.available_features_preview?.length > 0 ? (
              <div className="features-grid" style={{ marginTop: 10 }}>
                {selectedThreat.detection_evidence.available_features_preview.map((feat) => (
                  <div key={feat.name} className="feature-kv">
                    <span className="feature-k">{feat.name}</span>
                    <span className="feature-v mono">{String(feat.value)}</span>
                  </div>
                ))}
              </div>
            ) : null}
          </div>

          {/* 8. Why Is It Dangerous? & 9. Recommended Response */}
          <div className="detail-grid" style={{ marginTop: 14 }}>
            <div className="info-item">
              <div className="info-label">8. Why Is It Dangerous?</div>
              <p style={{ marginTop: 6, marginBottom: 0, lineHeight: 1.5 }}>
                {selectedThreat.why_is_it_dangerous}
              </p>
            </div>

            <div className="info-item">
              <div className="info-label">9. Recommended Response</div>
              <ol style={{ marginTop: 6, marginBottom: 8, paddingLeft: 20, lineHeight: 1.55 }}>
                {(selectedThreat.recommended_response?.steps || []).map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
              <p className="text-muted" style={{ margin: 0, fontSize: '0.88rem' }}>
                <strong>Expected Benefit:</strong> {selectedThreat.recommended_response?.how_it_helps}
              </p>
            </div>
          </div>

          {/* 10. Response Status & 11. Important Observations */}
          <div className="detail-grid" style={{ marginTop: 14 }}>
            <div className="info-item">
              <div className="info-label">10. Response Status</div>
              <div style={{ marginTop: 6 }}>
                <span
                  className={`badge ${statusBadgeClass(selectedThreat.response_status?.status_label)}`}
                >
                  {selectedThreat.response_status?.status_label}
                </span>
              </div>
              <p className="text-muted" style={{ marginTop: 8, marginBottom: 0, lineHeight: 1.5 }}>
                {selectedThreat.response_status?.summary}
              </p>
            </div>

            <div className="info-item">
              <div className="info-label">11. Important Observations</div>
              <ul style={{ marginTop: 6, marginBottom: 0, paddingLeft: 18, lineHeight: 1.5 }}>
                {(selectedThreat.important_observations || []).map((obs, idx) => (
                  <li key={idx}>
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
        </section>
      ) : null}
    </div>
  );
}
