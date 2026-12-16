import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Eye,
  MinusCircle,
  RefreshCw,
  Search,
  XCircle,
} from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import {
  fetchEventAgentExecution,
  fetchProcessedAgentEvents,
} from '../services/agentsService';

const PAGE_SIZE = 25;

function agentStatusBadgeClass(status) {
  const s = (status || '').toLowerCase();
  if (s === 'executed') return 'badge-success';
  if (s === 'failed') return 'badge-danger';
  return 'badge-muted';
}

function AgentStatusIcon({ status }) {
  const s = (status || '').toLowerCase();
  if (s === 'executed') return <CheckCircle2 size={16} style={{ color: '#22c55e' }} />;
  if (s === 'failed') return <XCircle size={16} style={{ color: '#ef4444' }} />;
  return <MinusCircle size={16} style={{ color: '#94a3b8' }} />;
}

function severityBadgeClass(severity) {
  const s = (severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'badge-danger';
  if (s === 'medium') return 'badge-warning';
  if (s === 'low') return 'badge-success';
  return 'badge-muted';
}

export default function AgentOrchestratorPage() {
  const [events, setEvents] = useState([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [offset, setOffset] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');
  const [classificationFilter, setClassificationFilter] = useState('all');

  const [loadingEvents, setLoadingEvents] = useState(true);
  const [eventsError, setEventsError] = useState('');

  const [selectedExecution, setSelectedExecution] = useState(null);
  const [loadingExecution, setLoadingExecution] = useState(false);
  const [executionError, setExecutionError] = useState('');

  const loadEvents = useCallback(
    async (targetOffset = offset) => {
      setLoadingEvents(true);
      setEventsError('');
      try {
        const data = await fetchProcessedAgentEvents({
          classification: classificationFilter,
          search: searchQuery,
          limit: PAGE_SIZE,
          offset: targetOffset,
        });
        setEvents(data.items || []);
        setTotalEvents(data.total ?? 0);
      } catch (err) {
        setEventsError(extractApiError(err));
      } finally {
        setLoadingEvents(false);
      }
    },
    [offset, classificationFilter, searchQuery]
  );

  useEffect(() => {
    loadEvents(offset);
  }, [offset, loadEvents]);

  async function handleViewExecution(eventId) {
    setLoadingExecution(true);
    setExecutionError('');
    try {
      const trace = await fetchEventAgentExecution(eventId);
      setSelectedExecution(trace);
    } catch (err) {
      setExecutionError(extractApiError(err));
      setSelectedExecution(null);
    } finally {
      setLoadingExecution(false);
    }
  }

  const canPrev = offset > 0;
  const canNext = offset + PAGE_SIZE < totalEvents;

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Six-Agent LangGraph Pipeline</h1>
          <p className="dashboard-subheading">
            Select a processed network event to inspect the exact agents executed for that event in
            plain English.
          </p>
        </div>

        {!selectedExecution ? (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => loadEvents(offset)}
            disabled={loadingEvents}
          >
            <RefreshCw size={15} className={loadingEvents ? 'spin' : ''} />
            <span>Refresh</span>
          </button>
        ) : (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => {
              setSelectedExecution(null);
              setExecutionError('');
            }}
          >
            <ArrowLeft size={15} />
            <span>Back to Events</span>
          </button>
        )}
      </div>

      {/* View 1: Processed / Classified Events Table */}
      {!selectedExecution && !loadingExecution ? (
        <section className="panel" aria-label="Processed Network Events">
          <div className="panel-header-row">
            <h2 className="panel-title">Processed Events ({totalEvents})</h2>
          </div>

          {eventsError ? (
            <div className="alert alert-error" role="alert" style={{ marginTop: 12 }}>
              <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{eventsError}</span>
            </div>
          ) : null}

          <div className="filter-bar" style={{ marginTop: 12 }}>
            <div className="search-input-wrap">
              <Search size={15} />
              <input
                type="text"
                className="form-input search-input"
                placeholder="Search Event ID, Event UID, or Attack Type..."
                value={searchQuery}
                onChange={(e) => {
                  setSearchQuery(e.target.value);
                  setOffset(0);
                }}
              />
            </div>

            <select
              className="form-select filter-select"
              aria-label="Filter by classification"
              value={classificationFilter}
              onChange={(e) => {
                setClassificationFilter(e.target.value);
                setOffset(0);
              }}
            >
              <option value="all">All Classifications</option>
              <option value="malicious">Malicious</option>
              <option value="benign">Benign</option>
            </select>
          </div>

          {loadingEvents ? (
            <div className="empty-state">Loading processed events...</div>
          ) : events.length === 0 ? (
            <div className="empty-state">No processed events match your current filters.</div>
          ) : (
            <>
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Event ID</th>
                      <th>Event UID</th>
                      <th>Predicted Attack Type</th>
                      <th>Malicious / Benign</th>
                      <th>Severity</th>
                      <th>Processing Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {events.map((evt) => (
                      <tr key={evt.event_id}>
                        <td className="mono">#{evt.event_id}</td>
                        <td className="mono">{evt.event_uid}</td>
                        <td>{evt.predicted_attack_type}</td>
                        <td>
                          <span
                            className={`badge ${
                              evt.is_malicious === true
                                ? 'badge-danger'
                                : evt.is_malicious === false
                                ? 'badge-success'
                                : 'badge-muted'
                            }`}
                          >
                            {evt.classification_label}
                          </span>
                        </td>
                        <td>
                          <span className={`badge ${severityBadgeClass(evt.severity)}`}>
                            {evt.severity}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              evt.processing_status === 'processed'
                                ? 'badge-success'
                                : evt.processing_status === 'failed'
                                ? 'badge-danger'
                                : 'badge-cyan'
                            }`}
                          >
                            {evt.processing_status}
                          </span>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => handleViewExecution(evt.event_id)}
                          >
                            <Eye size={14} />
                            <span>View Execution</span>
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="pagination-bar">
                <span className="text-muted">
                  Showing {offset + 1}–{Math.min(offset + events.length, totalEvents)} of{' '}
                  {totalEvents}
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
      ) : null}

      {loadingExecution ? (
        <section className="panel">
          <p className="panel-desc">Loading event-specific agent execution timeline...</p>
        </section>
      ) : null}

      {executionError ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <span>{executionError}</span>
        </div>
      ) : null}

      {/* View 2: Event-Specific 6-Agent Execution Timeline */}
      {selectedExecution && !loadingExecution ? (
        <section className="panel" aria-label="Event Agent Execution Timeline">
          <div className="panel-header-row" style={{ marginBottom: 14 }}>
            <div>
              <h2 className="panel-title">
                Agent Execution Flow — Event #{selectedExecution.event_id}
              </h2>
              <p className="panel-desc" style={{ marginBottom: 0 }}>
                {selectedExecution.execution_summary}
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
              <span
                className={`badge ${
                  selectedExecution.is_malicious === true
                    ? 'badge-danger'
                    : selectedExecution.is_malicious === false
                    ? 'badge-success'
                    : 'badge-muted'
                }`}
              >
                {selectedExecution.classification_label} ({selectedExecution.predicted_attack_type})
              </span>
              <span className="badge badge-cyan">
                {selectedExecution.executed_count} of {selectedExecution.total_agents} Agents
                Executed
              </span>
            </div>
          </div>

          {selectedExecution.is_malicious === false ? (
            <div className="alert alert-success" role="status" style={{ marginBottom: 16 }}>
              <CheckCircle2 size={18} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>
                This event was classified as normal traffic, so the downstream agents were not
                required.
              </span>
            </div>
          ) : null}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {(selectedExecution.agents || []).map((agent) => (
              <div
                key={agent.step}
                className="info-item"
                style={{
                  borderLeft: `3px solid ${
                    agent.execution_status === 'Executed'
                      ? '#22c55e'
                      : agent.execution_status === 'Failed'
                      ? '#ef4444'
                      : '#64748b'
                  }`,
                }}
              >
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    gap: 10,
                    flexWrap: 'wrap',
                    marginBottom: 8,
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span className="badge badge-muted">{agent.step}</span>
                    <AgentStatusIcon status={agent.execution_status} />
                    <strong style={{ fontSize: '1rem' }}>{agent.agent_name}</strong>
                  </div>
                  <span className={`badge ${agentStatusBadgeClass(agent.execution_status)}`}>
                    {agent.execution_status}
                  </span>
                </div>

                <div style={{ display: 'grid', gap: 6, fontSize: '0.92rem', lineHeight: 1.5 }}>
                  <div>
                    <span className="text-muted">What it did:</span> {agent.what_it_did}
                  </div>
                  <div>
                    <span className="text-muted">Finding:</span> {agent.finding}
                  </div>
                  <div>
                    <span className="text-muted">Result:</span> {agent.result}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : null}
    </div>
  );
}
