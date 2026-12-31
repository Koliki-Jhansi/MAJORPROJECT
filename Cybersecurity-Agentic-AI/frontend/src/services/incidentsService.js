import apiClient from './apiClient';

/**
 * List security incidents from GET /api/incidents with optional severity/status server filters.
 */
export async function fetchIncidents({ severity, status, maliciousOnly = false, limit = 100 } = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 100, 1), 500),
  };
  if (severity && severity !== 'all') params.severity = severity;
  if (status && status !== 'all') params.status = status;
  if (maliciousOnly) params.malicious_only = true;

  const { data } = await apiClient.get('/api/incidents', { params });
  return data;
}

/**
 * Retrieve full incident detail, investigation, MITRE mapping, risk breakdown, and response actions.
 */
export async function fetchIncidentDetail(incidentId) {
  const { data } = await apiClient.get(`/api/incidents/${incidentId}`);
  return data;
}

/**
 * Retrieve the latest persisted incident for a given network event ID, if one exists.
 */
export async function fetchIncidentByEvent(eventId) {
  const { data } = await apiClient.get(`/api/incidents/by-event/${eventId}`);
  return data;
}

/**
 * Admin-only: approve pending response actions for an incident via POST /api/incidents/{id}/approve.
 */
export async function approveIncident(incidentId, reason = '') {
  const payload = reason && reason.trim() ? { reason: reason.trim() } : undefined;
  const { data } = await apiClient.post(`/api/incidents/${incidentId}/approve`, payload);
  return data;
}

/**
 * Admin-only: reject pending response actions for an incident via POST /api/incidents/{id}/reject.
 */
export async function rejectIncident(incidentId, reason = '') {
  const payload = reason && reason.trim() ? { reason: reason.trim() } : undefined;
  const { data } = await apiClient.post(`/api/incidents/${incidentId}/reject`, payload);
  return data;
}

/**
 * Mark a reviewed incident as resolved via POST /api/incidents/{id}/resolve.
 */
export async function resolveIncident(incidentId, reason = '') {
  const payload = reason && reason.trim() ? { reason: reason.trim() } : undefined;
  const { data } = await apiClient.post(`/api/incidents/${incidentId}/resolve`, payload);
  return data;
}

/**
 * Analyst or Admin: record review assessment and notes without approving response actions.
 */
export async function submitIncidentReview(incidentId, { assessment, notes }) {
  const { data } = await apiClient.post(`/api/incidents/${incidentId}/review`, {
    assessment,
    notes: notes.trim(),
  });
  return data;
}

/**
 * Evaluate security policy and simulate a response action via POST /api/response/simulate.
 */
export async function simulateResponseAction({
  incident_id,
  action_type = 'simulate_block_ip',
  target_ip = null,
  approved = false,
  reason = '',
}) {
  const payload = {
    incident_id: Number(incident_id),
    action_type,
    approved: Boolean(approved),
  };
  if (target_ip && target_ip.trim()) {
    payload.target_ip = target_ip.trim();
  }
  if (reason && reason.trim()) {
    payload.reason = reason.trim();
  }
  const { data } = await apiClient.post('/api/response/simulate', payload);
  return data;
}

/**
 * List historical response decisions and simulated executions from GET /api/response/history.
 */
export async function fetchResponseHistory({ limit = 50 } = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 50, 1), 500),
  };
  const { data } = await apiClient.get('/api/response/history', { params });
  return data;
}
