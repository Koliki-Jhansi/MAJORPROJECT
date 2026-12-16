import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Layers,
  ShieldAlert,
} from 'lucide-react';

export default function SummaryCards({ stats }) {
  const cards = [
    {
      label: 'Total Network Events',
      description: 'Total network events recorded in PostgreSQL',
      value: stats?.total_events ?? 0,
      icon: Activity,
      tone: 'cyan',
    },
    {
      label: 'Attacks Detected',
      description: 'Events classified as malicious traffic',
      value: stats?.malicious_events ?? 0,
      icon: ShieldAlert,
      tone: 'danger',
    },
    {
      label: 'Benign Events',
      description: 'Events classified as normal traffic',
      value: stats?.normal_events ?? 0,
      icon: CheckCircle2,
      tone: 'success',
    },
    {
      label: 'Attack Classifications',
      description: 'Total attack classifications recorded',
      value: stats?.total_attack_classifications ?? 0,
      icon: Layers,
      tone: 'indigo',
    },
    {
      label: 'Critical Attacks',
      description: 'Incidents classified as Critical severity',
      value: stats?.critical_incidents ?? 0,
      icon: AlertOctagon,
      tone: 'critical',
    },
    {
      label: 'High-Risk Attacks',
      description: 'Incidents classified as High severity',
      value: stats?.high_risk_incidents ?? 0,
      icon: AlertTriangle,
      tone: 'warning',
    },
  ];

  return (
    <section className="soc-kpi-grid" aria-label="Security Summary Cards">
      {cards.map(({ label, description, value, icon: Icon, tone }) => (
        <div key={label} className={`kpi-card kpi-${tone}`}>
          <div className="kpi-header">
            <span className="kpi-label">{label}</span>
            <span className={`kpi-icon kpi-icon-${tone}`}>
              <Icon size={17} />
            </span>
          </div>
          <div className="kpi-value">{Number(value).toLocaleString()}</div>
          <div className="kpi-sub">{description}</div>
        </div>
      ))}
    </section>
  );
}
