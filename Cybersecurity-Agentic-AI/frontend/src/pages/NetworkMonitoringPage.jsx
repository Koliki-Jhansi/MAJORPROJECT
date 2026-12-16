import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertOctagon,
  CheckCircle2,
  Clock,
  Eye,
  Play,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
} from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import {
  evaluateUnevaluatedEvents,
  fetchEventDetail,
  fetchEvents,
  fetchEventsSummary,
  uploadEventsFile,
} from '../services/eventsService';

const PAGE_SIZE = 25;

function statusBadgeClass(status) {
  const s = (status || '').toLowerCase();
  if (s === 'processed') return 'badge-success';
  if (s === 'failed') return 'badge-danger';
  return 'badge-cyan';
}

function formatEndpoint(ip, port) {
  const cleanIp = (ip || '').trim();
  const isMissing =
    !cleanIp ||
    cleanIp === '0.0.0.0' ||
    cleanIp === '::' ||
    cleanIp.toLowerCase() === 'not available' ||
    cleanIp.toLowerCase() === 'nan';
  const hasPort = port !== null && port !== undefined;
  if (isMissing) {
    return hasPort ? `Not Available (Port ${port})` : 'Not Available';
  }
  return hasPort ? `${cleanIp}:${port}` : cleanIp;
}

export default function NetworkMonitoringPage() {
  // Upload state (automatically runs 6-agent detection on upload by default)
  const [selectedFile, setSelectedFile] = useState(null);
  const [maxRows, setMaxRows] = useState(200);
  const [runWorkflowOnUpload, setRunWorkflowOnUpload] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadResult, setUploadResult] = useState(null);
  const [uploadError, setUploadError] = useState('');

  // Summary counts & events list state
  const [summary, setSummary] = useState(null);
  const [events, setEvents] = useState([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loadingEvents, setLoadingEvents] = useState(true);
  const [eventsError, setEventsError] = useState('');

  // Search & filters
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');

  // Detail state
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState('');

  // Batch evaluation state
  const [retryFailed, setRetryFailed] = useState(false);
  const [batchProcessing, setBatchProcessing] = useState(false);
  const [batchResult, setBatchResult] = useState(null);
  const [batchError, setBatchError] = useState('');

  const loadEvents = useCallback(
    async (targetOffset = offset) => {
      setLoadingEvents(true);
      setEventsError('');
      try {
        const [eventsData, summaryData] = await Promise.all([
          fetchEvents({ limit: PAGE_SIZE, offset: targetOffset }),
          fetchEventsSummary(),
        ]);
        setEvents(eventsData.items || []);
        setTotalEvents(eventsData.total ?? 0);
        setSummary(summaryData);
      } catch (err) {
        setEventsError(extractApiError(err));
      } finally {
        setLoadingEvents(false);
      }
    },
    [offset]
  );

  useEffect(() => {
    loadEvents(offset);
  }, [offset, loadEvents]);

  async function handleUpload(e) {
    e.preventDefault();
    if (!selectedFile) return;

    setUploading(true);
    setUploadProgress(0);
    setUploadError('');
    setUploadResult(null);

    try {
      const result = await uploadEventsFile(selectedFile, {
        maxRows: Number(maxRows) || 200,
        runWorkflow: runWorkflowOnUpload,
        onUploadProgress: setUploadProgress,
      });
      setUploadResult(result);
      setOffset(0);
      await loadEvents(0);
    } catch (err) {
      setUploadError(extractApiError(err));
    } finally {
      setUploading(false);
    }
  }

  async function handleSelectEvent(eventId) {
    setLoadingDetail(true);
    setDetailError('');
    try {
      const detail = await fetchEventDetail(eventId);
      setSelectedDetail(detail);
    } catch (err) {
      setDetailError(extractApiError(err));
    } finally {
      setLoadingDetail(false);
    }
  }

  async function handleEvaluateUnevaluated() {
    if (batchProcessing) return;
    setBatchProcessing(true);
    setBatchError('');
    setBatchResult(null);
    try {
      const res = await evaluateUnevaluatedEvents({ retryFailed, limit: 200 });
      setBatchResult(res);
      await loadEvents(offset);
    } catch (err) {
      setBatchError(extractApiError(err));
    } finally {
      setBatchProcessing(false);
    }
  }

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((evt) => {
      if (statusFilter !== 'all' && (evt.status || '').toLowerCase() !== statusFilter) {
        return false;
      }
      if (sourceFilter !== 'all' && (evt.source_type || '').toLowerCase() !== sourceFilter) {
        return false;
      }
      if (!q) return true;
      return (
        String(evt.id).includes(q) ||
        (evt.event_uid || '').toLowerCase().includes(q) ||
        (evt.source_ip || '').toLowerCase().includes(q) ||
        (evt.destination_ip || '').toLowerCase().includes(q) ||
        (evt.protocol || '').toLowerCase().includes(q) ||
        (evt.predicted_label || '').toLowerCase().includes(q)
      );
    });
  }, [events, searchQuery, statusFilter, sourceFilter]);

  const summaryCards = [
    {
      label: 'Total Ingested Events',
      value: summary?.total_ingested_events ?? totalEvents,
      icon: Activity,
      tone: 'cyan',
    },
    {
      label: 'Successfully Processed',
      value: summary?.successfully_processed_events ?? 0,
      icon: ShieldCheck,
      tone: 'success',
    },
    {
      label: 'Benign Classifications',
      value: summary?.benign_classifications ?? 0,
      icon: CheckCircle2,
      tone: 'success',
    },
    {
      label: 'Malicious Predictions',
      value: summary?.malicious_predictions ?? 0,
      icon: ShieldAlert,
      tone: 'danger',
    },
    {
      label: 'Unevaluated Events',
      value: summary?.unevaluated_events ?? 0,
      icon: Clock,
      tone: 'warning',
    },
    {
      label: 'Failed Processing',
      value: summary?.failed_processing_events ?? 0,
      icon: AlertOctagon,
      tone: 'critical',
    },
  ];

  const unevaluatedCount = summary?.unevaluated_events ?? 0;
  const canPrev = offset > 0;
  const canNext = offset + PAGE_SIZE < totalEvents;

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Network Monitoring &amp; Detection</h1>
          <p className="dashboard-subheading">
            Ingest CSV or Suricata EVE telemetry, automatically run batch ML detection, and inspect classification results.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => loadEvents(offset)}
          disabled={loadingEvents}
        >
          <RefreshCw size={15} className={loadingEvents ? 'spin' : ''} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Processing Summary Cards */}
      <section className="soc-kpi-grid" aria-label="Ingestion and Detection Summary">
        {summaryCards.map(({ label, value, icon: Icon, tone }) => (
          <div key={label} className={`kpi-card kpi-${tone}`}>
            <div className="kpi-header">
              <span className="kpi-label">{label}</span>
              <span className={`kpi-icon kpi-icon-${tone}`}>
                <Icon size={17} />
              </span>
            </div>
            <div className="kpi-value">{Number(value).toLocaleString()}</div>
          </div>
        ))}
      </section>

      {/* Upload & Auto-Detection Section */}
      <section className="panel">
        <div className="panel-header-row">
          <h2 className="panel-title">Ingest Network Events</h2>
          <span className="badge badge-muted">Automatic Batch Pipeline</span>
        </div>

        {uploadError ? (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{uploadError}</span>
          </div>
        ) : null}

        {uploadResult ? (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              Uploaded <strong>{uploadResult.filename}</strong> — Parsed:{' '}
              <strong>{uploadResult.parsed_records}</strong> · Inserted:{' '}
              <strong>{uploadResult.inserted}</strong> · Duplicates Skipped:{' '}
              <strong>{uploadResult.duplicates_skipped}</strong>
              {uploadResult.workflow_executed ? (
                <>
                  {' '}
                  · Processed: <strong>{uploadResult.processed ?? 0}</strong> · Benign:{' '}
                  <strong>{uploadResult.benign_count ?? 0}</strong> · Malicious:{' '}
                  <strong>{uploadResult.malicious_count ?? 0}</strong> · Failed:{' '}
                  <strong>{uploadResult.failed ?? 0}</strong>
                </>
              ) : null}
            </div>
          </div>
        ) : null}

        <form onSubmit={handleUpload} className="upload-form-grid">
          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" htmlFor="events_file">
              CSV or Suricata EVE JSON File
            </label>
            <input
              id="events_file"
              type="file"
              accept=".csv,.json"
              className="form-input"
              onChange={(e) => {
                setSelectedFile(e.target.files?.[0] || null);
                setUploadError('');
                setUploadResult(null);
              }}
              required
            />
          </div>

          <div className="form-group" style={{ marginBottom: 0 }}>
            <label className="form-label" htmlFor="max_rows">
              Max Rows (1 – 5000)
            </label>
            <input
              id="max_rows"
              type="number"
              min={1}
              max={5000}
              className="form-input"
              value={maxRows}
              onChange={(e) => setMaxRows(e.target.value)}
            />
          </div>

          <div className="upload-controls-right">
            <label className="toggle-label">
              <input
                type="checkbox"
                checked={runWorkflowOnUpload}
                onChange={(e) => setRunWorkflowOnUpload(e.target.checked)}
              />
              <span>Auto-run detection on upload</span>
            </label>

            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: 'auto', minWidth: 160 }}
              disabled={!selectedFile || uploading}
            >
              <UploadCloud size={16} />
              <span>{uploading ? `Uploading (${uploadProgress}%)` : 'Upload & Process'}</span>
            </button>
          </div>
        </form>

        {uploading ? (
          <div className="progress-track" aria-label="Upload Progress">
            <div className="progress-fill" style={{ width: `${uploadProgress}%` }} />
          </div>
        ) : null}
      </section>

      {/* Evaluate Unevaluated Events */}
      <section className="panel">
        <div className="panel-header-row">
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Play size={18} />
            <span>Evaluate Unevaluated Events</span>
          </h2>
          <span className="badge badge-cyan">{unevaluatedCount} Pending</span>
        </div>

        {batchError ? (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{batchError}</span>
          </div>
        ) : null}

        {batchResult ? (
          <div className="alert alert-success" role="status">
            <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <div>
              Total events checked: <strong>{batchResult.total_checked ?? 0}</strong> · Successfully
              evaluated: <strong>{batchResult.successfully_evaluated ?? 0}</strong> · Benign
              predictions: <strong>{batchResult.benign_predictions ?? 0}</strong> · Potentially
              malicious predictions: <strong>{batchResult.malicious_predictions ?? 0}</strong> · Still
              unevaluated: <strong>{batchResult.still_unevaluated ?? 0}</strong> · Failed
              evaluations: <strong>{batchResult.failed_evaluations ?? 0}</strong>
            </div>
          </div>
        ) : null}

        <div className="filter-bar" style={{ marginBottom: batchProcessing ? 12 : 0 }}>
          <label className="toggle-label">
            <input
              type="checkbox"
              checked={retryFailed}
              disabled={batchProcessing}
              onChange={(e) => setRetryFailed(e.target.checked)}
            />
            <span>Retry failed evaluations</span>
          </label>

          <button
            type="button"
            className="btn btn-primary"
            style={{ width: 'auto', minWidth: 230 }}
            disabled={batchProcessing || (unevaluatedCount === 0 && !retryFailed)}
            onClick={handleEvaluateUnevaluated}
          >
            <Play size={15} />
            <span>
              {batchProcessing ? 'Evaluating Events...' : 'Evaluate Unevaluated Events'}
            </span>
          </button>
        </div>

        {batchProcessing ? (
          <div className="progress-track" aria-label="Evaluation Progress">
            <div className="progress-fill" style={{ width: '65%' }} />
          </div>
        ) : null}
      </section>

      {/* Ingested Network Events Table */}
      <section className="panel">
        <div className="panel-header-row">
          <h2 className="panel-title">Ingested Network Events</h2>
          <span className="badge badge-muted">{totalEvents.toLocaleString()} Total in DB</span>
        </div>

        <div className="filter-bar">
          <div className="search-box">
            <Search size={15} className="search-icon" />
            <input
              type="text"
              className="form-input search-input"
              placeholder="Search ID, UID, source IP, destination IP, protocol, or label..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>

          <select
            aria-label="Filter by status"
            className="form-select filter-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="all">All Statuses</option>
            <option value="ingested">Ingested (Unevaluated)</option>
            <option value="processed">Processed</option>
            <option value="failed">Failed</option>
          </select>

          <select
            aria-label="Filter by source"
            className="form-select filter-select"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
          >
            <option value="all">All Sources</option>
            <option value="csv">CSV</option>
            <option value="api">API</option>
            <option value="suricata">Suricata</option>
            <option value="wazuh">Wazuh</option>
          </select>
        </div>

        {eventsError ? (
          <div className="alert alert-error" role="alert">
            <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{eventsError}</span>
          </div>
        ) : null}

        {loadingEvents ? (
          <div className="empty-state">Loading network events from PostgreSQL...</div>
        ) : filteredEvents.length === 0 ? (
          <div className="empty-state">
            No matching network events found. Upload a CSV or Suricata JSON file above to ingest network traffic.
          </div>
        ) : (
          <>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Source</th>
                    <th>Source IP</th>
                    <th>Destination IP</th>
                    <th>Protocol</th>
                    <th>Status</th>
                    <th>Classification</th>
                    <th>Timestamp</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredEvents.map((evt) => (
                    <tr
                      key={evt.id}
                      className={selectedDetail?.id === evt.id ? 'row-selected' : ''}
                    >
                      <td className="mono">#{evt.id}</td>
                      <td>
                        <span className="badge badge-muted">{evt.source_type}</span>
                      </td>
                      <td className="mono">{formatEndpoint(evt.source_ip, evt.source_port)}</td>
                      <td className="mono">{formatEndpoint(evt.destination_ip, evt.destination_port)}</td>
                      <td className="mono">{evt.protocol || '—'}</td>
                      <td>
                        <span className={`badge ${statusBadgeClass(evt.status)}`}>
                          {evt.status}
                        </span>
                      </td>
                      <td>
                        {evt.predicted_label ? (
                          <span
                            className={`badge ${
                              evt.is_malicious ? 'badge-danger' : 'badge-success'
                            }`}
                          >
                            {evt.predicted_label}
                          </span>
                        ) : (
                          <span className="text-muted">Unevaluated</span>
                        )}
                      </td>
                      <td className="text-muted">
                        {new Date(evt.event_timestamp).toLocaleString()}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => handleSelectEvent(evt.id)}
                        >
                          <Eye size={14} />
                          <span>Details</span>
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="pagination-bar">
              <span className="text-muted" style={{ fontSize: '0.82rem' }}>
                Showing {offset + 1}–{Math.min(offset + PAGE_SIZE, totalEvents)} of {totalEvents}
              </span>
              <div className="row-actions">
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

      {/* Event Details */}
      {detailError ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} />
          <span>{detailError}</span>
        </div>
      ) : null}

      {loadingDetail ? (
        <section className="panel">
          <div className="empty-state">Loading event details and classification result...</div>
        </section>
      ) : selectedDetail ? (
        <section className="panel">
          <div className="panel-header-row">
            <h2 className="panel-title">Event Details #{selectedDetail.id}</h2>
            <span className={`badge ${statusBadgeClass(selectedDetail.status)}`}>
              {selectedDetail.status}
            </span>
          </div>

          <div className="info-grid">
            <div className="info-item">
              <div className="info-label">Event UID</div>
              <div className="info-value mono">{selectedDetail.event_uid}</div>
            </div>
            <div className="info-item">
              <div className="info-label">Source IP / Port</div>
              <div className="info-value mono">
                {formatEndpoint(selectedDetail.source_ip, selectedDetail.source_port)}
              </div>
            </div>
            <div className="info-item">
              <div className="info-label">Destination IP / Port</div>
              <div className="info-value mono">
                {formatEndpoint(selectedDetail.destination_ip, selectedDetail.destination_port)}
              </div>
            </div>
            <div className="info-item">
              <div className="info-label">Protocol / Source Type</div>
              <div className="info-value">
                {selectedDetail.protocol || '—'} · {selectedDetail.source_type}
              </div>
            </div>
            <div className="info-item">
              <div className="info-label">Status</div>
              <div className="info-value">{selectedDetail.status}</div>
            </div>
            <div className="info-item">
              <div className="info-label">Timestamp</div>
              <div className="info-value">
                {new Date(selectedDetail.event_timestamp).toLocaleString()}
              </div>
            </div>
          </div>

          <div style={{ marginTop: 18 }}>
            <h3 className="subsection-title">
              Classification Result ({selectedDetail.detections?.length || 0})
            </h3>
            {!selectedDetail.detections?.length ? (
              <div className="empty-state" style={{ textAlign: 'left' }}>
                <div>
                  {selectedDetail.evaluation_eligibility?.explanation ||
                    'Not yet evaluated. Use "Evaluate Unevaluated Events" above to classify pending events.'}
                </div>
                {selectedDetail.evaluation_eligibility?.missing_features?.length > 0 ? (
                  <div className="text-muted" style={{ marginTop: 8, fontSize: '0.85rem' }}>
                    Missing ML features (
                    {selectedDetail.evaluation_eligibility.missing_features.length}):{' '}
                    {selectedDetail.evaluation_eligibility.missing_features.slice(0, 15).join(', ')}
                    {selectedDetail.evaluation_eligibility.missing_features.length > 15
                      ? ` ... (+${selectedDetail.evaluation_eligibility.missing_features.length - 15} more)`
                      : ''}
                  </div>
                ) : null}
              </div>
            ) : (
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Predicted Label</th>
                      <th>Category</th>
                      <th>Malicious</th>
                      <th>Confidence</th>
                      <th>Model</th>
                    </tr>
                  </thead>
                  <tbody>
                    {selectedDetail.detections.map((det) => (
                      <tr key={det.id}>
                        <td>
                          <span
                            className={`badge ${
                              det.is_malicious ? 'badge-danger' : 'badge-success'
                            }`}
                          >
                            {det.predicted_label}
                          </span>
                        </td>
                        <td>{det.attack_category}</td>
                        <td>{det.is_malicious ? 'Yes' : 'No'}</td>
                        <td className="mono">{(det.confidence * 100).toFixed(2)}%</td>
                        <td className="mono">{det.model_name}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      ) : null}
    </div>
  );
}
