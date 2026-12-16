import apiClient from './apiClient';
import { fetchActiveModelEvaluation } from './detectionService';

/**
 * List explainable incident reports from GET /api/reports.
 */
export async function fetchReports({ limit = 100 } = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 100, 1), 500),
  };
  const { data } = await apiClient.get('/api/reports', { params });
  return data;
}

/**
 * Retrieve full report_json, summary, and feedback entries from GET /api/reports/{report_id}.
 */
export async function fetchReportDetail(reportId) {
  const { data } = await apiClient.get(`/api/reports/${reportId}`);
  return data;
}

/**
 * Submit analyst or admin verdict feedback for an incident via POST /api/feedback.
 */
export async function submitIncidentFeedback({
  incident_id,
  verdict,
  corrected_label = null,
  notes = null,
}) {
  const payload = {
    incident_id: Number(incident_id),
    verdict,
  };
  if (corrected_label && corrected_label.trim()) {
    payload.corrected_label = corrected_label.trim();
  }
  if (notes && notes.trim()) {
    payload.notes = notes.trim();
  }
  const { data } = await apiClient.post('/api/feedback', payload);
  return data;
}

export { fetchActiveModelEvaluation };
