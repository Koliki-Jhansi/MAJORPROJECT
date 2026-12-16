import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import { fetchProcessedAgentEvents } from '../services/agentsService';
import {
  fetchModelFeatures,
  fetchResponseGuide,
  generateManualResponseGuide,
  uploadManualCsvForResponseGuide,
} from '../services/detectionService';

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

function formatValidationError(err) {
  const detail = err?.response?.data?.detail;
  if (detail && typeof detail === 'object') {
    const missing = Array.isArray(detail.missing_features) ? detail.missing_features : [];
    const msg = detail.message || 'Incomplete network-flow features.';
    return { message: msg, missingFeatures: missing };
  }
  return { message: extractApiError(err), missingFeatures: [] };
}

export default function IncidentsResponsePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const urlEventId = searchParams.get('eventId') || '';

  const [activeTab, setActiveTab] = useState('existing'); // 'existing' | 'manual'

  // Existing Event state
  const [eventSearch, setEventSearch] = useState('');
  const [classifiedEvents, setClassifiedEvents] = useState([]);
  const [selectedEventId, setSelectedEventId] = useState(urlEventId);

  // Manual Event state (77-feature XGBoost schema)
  const [modelFeatures, setModelFeatures] = useState([]);
  const [featureSearch, setFeatureSearch] = useState('');
  const [manualMeta, setManualMeta] = useState({
    source_ip: '',
    destination_ip: '',
    protocol: 'TCP',
    destination_port: '',
  });
  const [manualFeatureValues, setManualFeatureValues] = useState({});

  // Shared response guide & validation state
  const [guide, setGuide] = useState(null);
  const [loading, setLoading] = useState(false);
  const [errorInfo, setErrorInfo] = useState(null); // { message, missingFeatures }

  useEffect(() => {
    fetchProcessedAgentEvents({ limit: 2000, offset: 0 })
      .then((res) => setClassifiedEvents(res.items || []))
      .catch(() => {});

    fetchModelFeatures()
      .then((res) => setModelFeatures(res.feature_columns || []))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!urlEventId) return;
    setActiveTab('existing');
    setSelectedEventId(urlEventId);
    loadExistingGuide(urlEventId);
  }, [urlEventId]);

  const filteredExistingEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    const list = !q
      ? classifiedEvents
      : classifiedEvents.filter((evt) =>
          `${evt.event_id} ${evt.event_uid} ${evt.predicted_attack_type} ${evt.classification_label} ${evt.source_ip} ${evt.destination_ip} ${evt.severity}`
            .toLowerCase()
            .includes(q)
        );
    // Keep malicious events easy to reach at the top while preserving all classified events
    return [...list].sort((a, b) => {
      const aMal = a.is_malicious ? 1 : 0;
      const bMal = b.is_malicious ? 1 : 0;
      if (aMal !== bMal) return bMal - aMal;
      return b.event_id - a.event_id;
    });
  }, [classifiedEvents, eventSearch]);

  const filteredModelFeatures = useMemo(() => {
    const q = featureSearch.trim().toLowerCase();
    if (!q) return modelFeatures;
    return modelFeatures.filter((name) => name.toLowerCase().includes(q));
  }, [modelFeatures, featureSearch]);

  const populatedManualCount = useMemo(
    () =>
      modelFeatures.filter((col) => {
        const val = manualFeatureValues[col];
        return val !== undefined && val !== null && String(val).trim() !== '';
      }).length,
    [modelFeatures, manualFeatureValues]
  );

  async function loadExistingGuide(idValue) {
    const parsedId = Number(idValue);
    if (!Number.isInteger(parsedId) || parsedId <= 0) {
      setErrorInfo({ message: 'Please select a valid Event ID.', missingFeatures: [] });
      setGuide(null);
      return;
    }
    setLoading(true);
    setErrorInfo(null);
    try {
      const data = await fetchResponseGuide(parsedId);
      setGuide(data);
    } catch (err) {
      setErrorInfo(formatValidationError(err));
      setGuide(null);
    } finally {
      setLoading(false);
    }
  }

  function handleSelectExistingEvent(nextId) {
    setSelectedEventId(nextId);
    if (!nextId) {
      setGuide(null);
      setErrorInfo(null);
      setSearchParams({});
      return;
    }
    setSearchParams({ eventId: String(nextId) });
  }

  async function handleManualCsvChange(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    setErrorInfo(null);
    try {
      const data = await uploadManualCsvForResponseGuide(file);
      setGuide(data);
    } catch (err) {
      setErrorInfo(formatValidationError(err));
      setGuide(null);
    } finally {
      setLoading(false);
      e.target.value = '';
    }
  }

  async function handleManualFeatureSubmit(e) {
    e.preventDefault();
    setLoading(true);
    setErrorInfo(null);
    try {
      const cleanFeatures = {};
      Object.entries(manualFeatureValues).forEach(([k, v]) => {
        if (v !== undefined && v !== null && String(v).trim() !== '') {
          cleanFeatures[k] = Number(v);
        }
      });
      const payload = {
        features: cleanFeatures,
        source_ip: manualMeta.source_ip.trim() || null,
        destination_ip: manualMeta.destination_ip.trim() || null,
        protocol: manualMeta.protocol.trim() || null,
        destination_port:
          manualMeta.destination_port !== '' ? Number(manualMeta.destination_port) : null,
      };
      const data = await generateManualResponseGuide(payload);
      setGuide(data);
    } catch (err) {
      setErrorInfo(formatValidationError(err));
      setGuide(null);
    } finally {
      setLoading(false);
    }
  }

  const info = guide?.attack_information || {};

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Incident Response</h1>
          <p className="dashboard-subheading">
            Automatic plain-English response guidance for existing classified events or manual
            77-feature network-flow detection.
          </p>
        </div>
      </div>

      {/* Two Clear Tabs: Existing Event | Manual Event */}
      <section className="panel" aria-label="Incident Response Input">
        <div className="panel-header-row" style={{ marginBottom: 14 }}>
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Shield size={18} />
            <span>{activeTab === 'existing' ? 'Existing Event' : 'Manual Event Detection'}</span>
          </h2>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className={`btn btn-sm ${activeTab === 'existing' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setActiveTab('existing');
                setErrorInfo(null);
                if (selectedEventId) loadExistingGuide(selectedEventId);
                else setGuide(null);
              }}
            >
              Existing Event
            </button>
            <button
              type="button"
              className={`btn btn-sm ${activeTab === 'manual' ? 'btn-primary' : 'btn-ghost'}`}
              onClick={() => {
                setActiveTab('manual');
                setErrorInfo(null);
                setGuide(null);
              }}
            >
              Manual Event
            </button>
          </div>
        </div>

        {activeTab === 'existing' ? (
          <div className="filter-bar" style={{ marginBottom: 0 }}>
            <div className="search-input-wrap">
              <Search size={15} />
              <input
                type="text"
                className="form-input search-input"
                placeholder="Search by Event ID, Attack Type, or Benign/Malicious..."
                value={eventSearch}
                onChange={(e) => setEventSearch(e.target.value)}
              />
            </div>

            <select
              className="form-select filter-select"
              aria-label="Select an existing classified event"
              value={selectedEventId}
              disabled={loading}
              onChange={(e) => handleSelectExistingEvent(e.target.value)}
            >
              <option value="">Select an existing classified event...</option>
              {filteredExistingEvents.map((evt) => (
                <option key={evt.event_id} value={String(evt.event_id)}>
                  #{evt.event_id} — {evt.predicted_attack_type} | {evt.source_ip || 'Not Available'} →{' '}
                  {evt.destination_ip || 'Not Available'} ({evt.severity})
                </option>
              ))}
            </select>
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 16 }}>
            {/* Option A: Upload Network-Flow CSV (automatic on selection) */}
            <div className="info-item">
              <div className="info-label">
                Option 1: Upload Network-Flow CSV ({modelFeatures.length || 77} Required Model
                Features)
              </div>
              <p className="text-muted" style={{ marginTop: 4, marginBottom: 10, fontSize: '0.88rem' }}>
                Select a CSV file containing the 77 CICIDS2017 flow features. Classification and
                response guidance appear automatically.
              </p>
              <label
                htmlFor="manual_csv_upload"
                className="btn btn-ghost btn-sm"
                style={{ cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: 6 }}
              >
                <UploadCloud size={15} />
                <span>{loading ? 'Classifying CSV...' : 'Choose Network-Flow CSV'}</span>
              </label>
              <input
                id="manual_csv_upload"
                type="file"
                accept=".csv"
                style={{ display: 'none' }}
                disabled={loading}
                onChange={handleManualCsvChange}
              />
            </div>

            {/* Option B: Enter All 77 Network-Flow Features */}
            <form onSubmit={handleManualFeatureSubmit} className="info-item">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 10,
                  flexWrap: 'wrap',
                  marginBottom: 10,
                }}
              >
                <div className="info-label" style={{ margin: 0 }}>
                  Option 2: Enter Network-Flow Features ({populatedManualCount} /{' '}
                  {modelFeatures.length || 77} populated)
                </div>
                <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
                  <span>{loading ? 'Detecting...' : 'Detect'}</span>
                </button>
              </div>

              <div className="upload-form-grid" style={{ marginBottom: 12 }}>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" htmlFor="m_src_ip">
                    Source IP (optional)
                  </label>
                  <input
                    id="m_src_ip"
                    type="text"
                    className="form-input"
                    placeholder="e.g. 203.0.113.10"
                    value={manualMeta.source_ip}
                    onChange={(e) =>
                      setManualMeta((prev) => ({ ...prev, source_ip: e.target.value }))
                    }
                  />
                </div>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" htmlFor="m_dst_ip">
                    Destination IP (optional)
                  </label>
                  <input
                    id="m_dst_ip"
                    type="text"
                    className="form-input"
                    placeholder="e.g. 10.0.0.25"
                    value={manualMeta.destination_ip}
                    onChange={(e) =>
                      setManualMeta((prev) => ({ ...prev, destination_ip: e.target.value }))
                    }
                  />
                </div>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" htmlFor="m_proto">
                    Protocol
                  </label>
                  <input
                    id="m_proto"
                    type="text"
                    className="form-input"
                    value={manualMeta.protocol}
                    onChange={(e) =>
                      setManualMeta((prev) => ({ ...prev, protocol: e.target.value }))
                    }
                  />
                </div>
                <div className="form-group" style={{ marginBottom: 0 }}>
                  <label className="form-label" htmlFor="m_port">
                    Destination Port (optional)
                  </label>
                  <input
                    id="m_port"
                    type="number"
                    min={0}
                    max={65535}
                    className="form-input"
                    placeholder="e.g. 80"
                    value={manualMeta.destination_port}
                    onChange={(e) =>
                      setManualMeta((prev) => ({ ...prev, destination_port: e.target.value }))
                    }
                  />
                </div>
              </div>

              <div className="search-input-wrap" style={{ marginBottom: 10 }}>
                <Search size={15} />
                <input
                  type="text"
                  className="form-input search-input"
                  placeholder="Filter the 77 required ML features..."
                  value={featureSearch}
                  onChange={(e) => setFeatureSearch(e.target.value)}
                />
              </div>

              <div
                className="features-grid"
                style={{ maxHeight: 260, overflowY: 'auto', paddingRight: 4 }}
              >
                {filteredModelFeatures.map((col) => (
                  <div key={col} className="form-group" style={{ marginBottom: 0 }}>
                    <label
                      className="form-label"
                      htmlFor={`feat_${col}`}
                      style={{ fontSize: '0.78rem', marginBottom: 4 }}
                    >
                      {col}
                    </label>
                    <input
                      id={`feat_${col}`}
                      type="number"
                      step="any"
                      className="form-input"
                      placeholder="Required"
                      value={manualFeatureValues[col] ?? ''}
                      onChange={(e) =>
                        setManualFeatureValues((prev) => ({ ...prev, [col]: e.target.value }))
                      }
                    />
                  </div>
                ))}
              </div>
            </form>
          </div>
        )}
      </section>

      {errorInfo ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            <div>{errorInfo.message}</div>
            {errorInfo.missingFeatures?.length > 0 ? (
              <div style={{ marginTop: 6, fontSize: '0.85rem' }}>
                Missing ({errorInfo.missingFeatures.length}):{' '}
                {errorInfo.missingFeatures.slice(0, 15).join(', ')}
                {errorInfo.missingFeatures.length > 15
                  ? ` ... (+${errorInfo.missingFeatures.length - 15} more)`
                  : ''}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {loading ? (
        <section className="panel">
          <p className="panel-desc">Loading event details and response guidance...</p>
        </section>
      ) : null}

      {!guide && !loading && !errorInfo ? (
        <section className="panel">
          <div className="empty-state">
            {activeTab === 'existing'
              ? 'Select an existing classified event above to automatically view its details and response guidance.'
              : 'Upload a 77-feature network-flow CSV or enter all 77 features above to run XGBoost detection and view response guidance.'}
          </div>
        </section>
      ) : null}

      {/* 6-Section Automatic Response Guidance */}
      {guide && !loading ? (
        <section className="panel" aria-label="Response Guidance">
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
              <span
                className={`badge ${guide.is_benign ? 'badge-success' : 'badge-danger'}`}
              >
                {guide.is_benign ? 'Benign' : 'Malicious'}
              </span>
              <span className={`badge ${severityBadgeClass(info.severity)}`}>
                {info.severity || 'Unassessed'}
              </span>
            </div>
          </div>

          {/* Detection Result (Manual Event) vs Event Overview (Existing Event) */}
          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">
              {guide.record_source === 'manual_detection'
                ? 'Detection Result'
                : 'A. Event Overview'}
            </div>
            <div className="info-grid" style={{ marginTop: 10 }}>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Event Reference
                </div>
                <div className="mono">
                  {info.event_id !== null && info.event_id !== undefined
                    ? `Event #${info.event_id}`
                    : info.event_reference || 'Manual Detection Test (Not Persisted)'}
                </div>
              </div>
              <div>
                <div className="text-muted" style={{ fontSize: '0.82rem' }}>
                  Detected Attack Type
                </div>
                <div style={{ fontWeight: 600 }}>
                  {info.predicted_label || info.predicted_category}
                </div>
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

          {/* B. What Happened? & C. Why Is It Dangerous? */}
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

          {/* Recommended Solution (Manual Event) / D. What Should We Do? (Existing Event) */}
          <div className="info-item" style={{ marginBottom: 14 }}>
            <div className="info-label">
              {guide.record_source === 'manual_detection'
                ? 'Recommended Solution (Guidance Only)'
                : 'D. What Should We Do?'}
            </div>
            <ol style={{ marginTop: 8, marginBottom: 0, paddingLeft: 20, lineHeight: 1.65 }}>
              {(guide.what_should_we_do || []).map((step, idx) => (
                <li key={idx} style={{ marginBottom: 6 }}>
                  {step}
                </li>
              ))}
            </ol>
          </div>

          {/* E. How Will This Help? & F. Important Observations */}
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
        </section>
      ) : null}
    </div>
  );
}
