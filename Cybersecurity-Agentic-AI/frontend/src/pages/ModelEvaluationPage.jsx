import { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import { extractApiError } from '../services/apiClient';
import { fetchActiveModelEvaluation } from '../services/detectionService';

function formatPercent(val, digits = 2) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return '—';
  return `${(Number(val) * 100).toFixed(digits)}%`;
}

function sumSupport(supportMap) {
  if (!supportMap || typeof supportMap !== 'object') return null;
  return Object.values(supportMap).reduce((acc, v) => acc + (Number(v) || 0), 0);
}

export default function ModelEvaluationPage() {
  const [evaluation, setEvaluation] = useState(null);
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const loadEvaluation = useCallback(async (isRefresh = false) => {
    if (isRefresh) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError('');
    setNotice('');
    try {
      const data = await fetchActiveModelEvaluation();
      setEvaluation(data);
    } catch (err) {
      if (err?.response?.status === 404) {
        setEvaluation(null);
        setNotice('No active ML model evaluation found yet.');
      } else {
        setError(extractApiError(err));
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadEvaluation(false);
  }, [loadEvaluation]);

  const model = evaluation?.active_model;
  const testRecordCount = useMemo(() => sumSupport(model?.test_support), [model]);

  const perClassRows = useMemo(() => {
    const raw = model?.per_class_report;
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
  }, [model]);

  const classLabels = model?.class_labels || [];
  const confusionMatrix = model?.confusion_matrix || [];

  return (
    <div className="dashboard-stack">
      <div className="dashboard-toolbar">
        <div>
          <h1 className="dashboard-heading">Model Evaluation</h1>
          <p className="dashboard-subheading">
            Held-out evaluation metrics, classification report, and confusion matrix for the active
            model.
          </p>
        </div>

        <button
          type="button"
          className="btn btn-ghost"
          onClick={() => loadEvaluation(true)}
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

      {notice ? <div className="alert alert-warning">{notice}</div> : null}

      {loading ? (
        <section className="panel">
          <p className="panel-desc">Loading model evaluation results...</p>
        </section>
      ) : null}

      {model && !loading ? (
        <>
          {/* Evaluation Dataset & Test Record Count */}
          <section className="panel" aria-label="Evaluation Dataset Summary">
            <div className="info-grid">
              <div>
                <div className="info-label">Evaluation Dataset</div>
                <div className="info-value mono">{model.dataset_name || '—'}</div>
              </div>
              <div>
                <div className="info-label">Test Record Count</div>
                <div className="info-value mono">
                  {testRecordCount !== null ? testRecordCount.toLocaleString() : '—'}
                </div>
              </div>
            </div>
          </section>

          {/* 5 Core Evaluation Metrics */}
          <section className="soc-kpi-grid" aria-label="Core Evaluation Metrics">
            <article className="kpi-card kpi-blue">
              <div className="kpi-header">
                <span className="kpi-label">Accuracy</span>
              </div>
              <div className="kpi-value">{formatPercent(model.accuracy)}</div>
            </article>

            <article className="kpi-card kpi-cyan">
              <div className="kpi-header">
                <span className="kpi-label">Precision</span>
              </div>
              <div className="kpi-value">{formatPercent(model.precision)}</div>
            </article>

            <article className="kpi-card kpi-green">
              <div className="kpi-header">
                <span className="kpi-label">Recall</span>
              </div>
              <div className="kpi-value">{formatPercent(model.recall)}</div>
            </article>

            <article className="kpi-card kpi-orange">
              <div className="kpi-header">
                <span className="kpi-label">Macro F1-Score</span>
              </div>
              <div className="kpi-value">{formatPercent(model.macro_f1)}</div>
            </article>

            <article className="kpi-card kpi-blue">
              <div className="kpi-header">
                <span className="kpi-label">Weighted F1-Score</span>
              </div>
              <div className="kpi-value">
                {formatPercent(model.weighted_f1 ?? model.f1_score)}
              </div>
            </article>
          </section>

          {/* Classification Report */}
          <section className="panel" aria-label="Classification Report">
            <div className="panel-header-row" style={{ marginBottom: 12 }}>
              <h2 className="panel-title">Classification Report</h2>
            </div>

            {perClassRows.length === 0 ? (
              <div className="empty-state">Per-class classification report unavailable.</div>
            ) : (
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Class</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1-Score</th>
                      <th>Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {perClassRows.map((row) => (
                      <tr key={row.label}>
                        <td style={{ fontWeight: 600 }}>{row.label}</td>
                        <td className="mono">{formatPercent(row.precision)}</td>
                        <td className="mono">{formatPercent(row.recall)}</td>
                        <td className="mono">{formatPercent(row.f1)}</td>
                        <td className="mono">
                          {row.support !== undefined && row.support !== null
                            ? Number(row.support).toLocaleString()
                            : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Confusion Matrix */}
          <section className="panel" aria-label="Confusion Matrix">
            <div className="panel-header-row" style={{ marginBottom: 12 }}>
              <h2 className="panel-title">Confusion Matrix</h2>
            </div>

            {confusionMatrix.length === 0 ? (
              <div className="empty-state">Confusion matrix unavailable.</div>
            ) : (
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Actual \ Predicted</th>
                      {classLabels.map((lbl) => (
                        <th key={lbl} style={{ fontSize: '0.78rem' }}>
                          {lbl}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {confusionMatrix.map((rowVals, rowIdx) => (
                      <tr key={classLabels[rowIdx] || rowIdx}>
                        <th style={{ textAlign: 'left', fontSize: '0.8rem' }}>
                          {classLabels[rowIdx] || `Class ${rowIdx}`}
                        </th>
                        {rowVals.map((cell, colIdx) => (
                          <td
                            key={colIdx}
                            className="mono"
                            style={{
                              fontWeight: rowIdx === colIdx && cell > 0 ? 700 : 400,
                              color: rowIdx === colIdx && cell > 0 ? '#38bdf8' : undefined,
                            }}
                          >
                            {Number(cell).toLocaleString()}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
}
