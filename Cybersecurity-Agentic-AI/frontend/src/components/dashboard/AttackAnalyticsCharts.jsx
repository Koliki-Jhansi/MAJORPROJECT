import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';

const TRAFFIC_COLORS = ['#22c55e', '#ef4444'];
const SEVERITY_COLORS = {
  Critical: '#dc2626',
  High: '#f97316',
  Medium: '#38bdf8',
  Low: '#22c55e',
};

const TOOLTIP_STYLE = {
  backgroundColor: '#0b1324',
  border: '1px solid #293852',
  borderRadius: '8px',
  color: '#e6eefc',
  fontSize: '0.82rem',
};

export default function AttackAnalyticsCharts({ stats }) {
  const timelineData = Array.isArray(stats?.traffic_timeline) ? stats.traffic_timeline : [];
  const granularityLabel = stats?.traffic_granularity === 'hour' ? 'Hourly' : 'Daily';

  const attackMap = stats?.attack_distribution || {};
  const attackData = Object.entries(attackMap).map(([category, count]) => ({
    category,
    count,
  }));

  const normalCount = stats?.normal_events ?? 0;
  const maliciousCount = stats?.malicious_events ?? 0;
  const trafficSplitData = [
    { name: 'Benign', value: normalCount },
    { name: 'Malicious', value: maliciousCount },
  ];
  const hasTrafficSplit = normalCount + maliciousCount > 0;

  const sevMap = stats?.incident_severity_distribution || {};
  const severityOrder = ['Critical', 'High', 'Medium', 'Low'];
  const severityData = severityOrder.map((level) => ({
    severity: level,
    count: sevMap[level] ?? 0,
  }));
  const hasSeverityData = severityData.some((item) => item.count > 0);

  return (
    <section className="dashboard-stack" aria-label="Security Analytics Graphs">
      {/* Row 1: Network Traffic Overview (Large Line Chart) + Attack Classification Distribution (Bar Chart) */}
      <div className="charts-grid-top">
        <div className="panel">
          <div className="panel-header-row">
            <h2 className="panel-title">Network Traffic Overview</h2>
            <span className="badge badge-cyan">{granularityLabel} Events</span>
          </div>
          {timelineData.length === 0 ? (
            <div className="empty-state">
              No network events recorded yet. Traffic over time will appear once events are stored.
            </div>
          ) : (
            <div className="chart-box" style={{ height: 280 }}>
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={timelineData} margin={{ top: 12, right: 20, left: 0, bottom: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="bucket"
                    stroke="#94a3b8"
                    fontSize={11}
                    tickMargin={8}
                    minTickGap={24}
                  />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: '#cbd5e1', fontSize: '12px' }} />
                  <Line
                    type="monotone"
                    dataKey="count"
                    name="Network Events"
                    stroke="#38bdf8"
                    strokeWidth={2.5}
                    dot={{ r: 3, fill: '#38bdf8' }}
                    activeDot={{ r: 5 }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header-row">
            <h2 className="panel-title">Attack Classification Distribution</h2>
            <span className="badge badge-muted">Detected Categories</span>
          </div>
          {attackData.length === 0 ? (
            <div className="empty-state">
              No malicious attack classifications recorded yet.
            </div>
          ) : (
            <div className="chart-box" style={{ height: 280 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={attackData} margin={{ top: 12, right: 16, left: 0, bottom: 24 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="category"
                    stroke="#94a3b8"
                    fontSize={11}
                    interval={0}
                    angle={attackData.length > 4 ? -18 : 0}
                    textAnchor={attackData.length > 4 ? 'end' : 'middle'}
                    height={attackData.length > 4 ? 48 : 30}
                  />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: '#cbd5e1', fontSize: '12px' }} />
                  <Bar dataKey="count" name="Detected Events" fill="#6366f1" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Row 2: Benign vs Malicious Events (Doughnut) + Attack Severity Distribution (Bar) */}
      <div className="charts-grid">
        <div className="panel">
          <div className="panel-header-row">
            <h2 className="panel-title">Benign vs Malicious Events</h2>
            <span className="badge badge-muted">Evaluated Traffic</span>
          </div>
          {!hasTrafficSplit ? (
            <div className="empty-state">
              No evaluated network events recorded yet. Unevaluated events are excluded.
            </div>
          ) : (
            <div className="chart-box" style={{ height: 280 }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={trafficSplitData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={62}
                    outerRadius={96}
                    paddingAngle={3}
                  >
                    {trafficSplitData.map((entry, idx) => (
                      <Cell key={entry.name} fill={TRAFFIC_COLORS[idx % TRAFFIC_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: '#cbd5e1', fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header-row">
            <h2 className="panel-title">Attack Severity Distribution</h2>
            <span className="badge badge-muted">Incident Risk Levels</span>
          </div>
          {!hasSeverityData ? (
            <div className="empty-state">
              No incident severity records available yet.
            </div>
          ) : (
            <div className="chart-box" style={{ height: 280 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={severityData} margin={{ top: 12, right: 16, left: 0, bottom: 20 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="severity" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={TOOLTIP_STYLE} />
                  <Legend wrapperStyle={{ color: '#cbd5e1', fontSize: '12px' }} />
                  <Bar dataKey="count" name="Incidents" radius={[6, 6, 0, 0]}>
                    {severityData.map((entry) => (
                      <Cell
                        key={entry.severity}
                        fill={SEVERITY_COLORS[entry.severity] || '#38bdf8'}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
