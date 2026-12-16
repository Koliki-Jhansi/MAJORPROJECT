import { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Calendar, RefreshCw } from 'lucide-react';
import AttackAnalyticsCharts from '../components/dashboard/AttackAnalyticsCharts';
import SummaryCards from '../components/dashboard/SummaryCards';
import { fetchSocOverviewData } from '../services/dashboardService';

const AUTO_REFRESH_MS = 30000;

export default function OverviewDashboardPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastUpdated, setLastUpdated] = useState(null);

  const loadDashboard = useCallback(async (isBackground = false) => {
    if (isBackground) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }

    try {
      const result = await fetchSocOverviewData();
      setData(result);
      setLastUpdated(new Date());
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadDashboard(false);
  }, [loadDashboard]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const timerId = setInterval(() => {
      loadDashboard(true);
    }, AUTO_REFRESH_MS);
    return () => clearInterval(timerId);
  }, [autoRefresh, loadDashboard]);

  const currentDateLabel = new Date().toLocaleDateString(undefined, {
    weekday: 'short',
    year: 'numeric',
    month: 'short',
    day: 'numeric',
  });

  if (loading && !data) {
    return (
      <div className="panel">
        <p className="panel-desc">Loading Security Overview from PostgreSQL...</p>
      </div>
    );
  }

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Security Overview</h1>
          <p className="dashboard-subheading">
            Monitor network activity and detected security threats.
            {lastUpdated ? ` · Updated ${lastUpdated.toLocaleTimeString()}` : ''}
          </p>
        </div>

        <div className="dashboard-actions">
          <span className="soc-date-pill">
            <Calendar size={14} />
            <span>{currentDateLabel}</span>
          </span>

          <label className="toggle-label">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            <span>Auto-refresh (30s)</span>
          </label>

          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => loadDashboard(true)}
            disabled={refreshing}
          >
            <RefreshCw size={15} className={refreshing ? 'spin' : ''} />
            <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {data?.errors?.length > 0 ? (
        <div className="alert alert-error" role="alert">
          <AlertCircle size={18} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            {data.errors.map((errMsg) => (
              <div key={errMsg}>{errMsg}</div>
            ))}
          </div>
        </div>
      ) : null}

      <SummaryCards stats={data?.stats} />

      <AttackAnalyticsCharts stats={data?.stats} />
    </div>
  );
}
