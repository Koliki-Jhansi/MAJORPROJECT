import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, History, RefreshCw } from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import { fetchModelHistory } from '../services/modelHistoryService';

export default function ModelHistoryComparisonPage() {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const loadHistory = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError('');
    try {
      const data = await fetchModelHistory({ limit: 50 });
      setItems(data.items || []);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadHistory(false);
  }, [loadHistory]);

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Model History</h1>
          <p className="dashboard-subheading">
            Available trained intrusion detection model versions and their active status.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => loadHistory(true)}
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

      <section className="panel" aria-label="Model Versions">
        <div className="panel-header-row" style={{ marginBottom: 12 }}>
          <h2 className="panel-title" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <History size={18} />
            <span>Model Versions ({items.length})</span>
          </h2>
        </div>

        {loading ? (
          <div className="empty-state">Loading model history...</div>
        ) : items.length === 0 ? (
          <div className="empty-state">No model training records found.</div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Model Name</th>
                  <th>Algorithm</th>
                  <th>Model Version</th>
                  <th>Training Date</th>
                  <th>Dataset Used</th>
                  <th>Features</th>
                  <th>Classes</th>
                  <th>Model Status</th>
                </tr>
              </thead>
              <tbody>
                {items.map((row) => (
                  <tr key={row.id}>
                    <td style={{ fontWeight: 600 }}>{row.model_name}</td>
                    <td>{row.algorithm}</td>
                    <td className="mono">{row.model_version || `v${row.id}`}</td>
                    <td className="text-muted">
                      {row.created_at ? new Date(row.created_at).toLocaleString() : '—'}
                    </td>
                    <td className="mono">{row.dataset_name || '—'}</td>
                    <td className="mono">{row.feature_count ?? '—'}</td>
                    <td className="mono">{row.class_count ?? '—'}</td>
                    <td>
                      <span className={`badge ${row.is_active ? 'badge-success' : 'badge-muted'}`}>
                        {row.is_active ? 'Active' : 'Inactive'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
