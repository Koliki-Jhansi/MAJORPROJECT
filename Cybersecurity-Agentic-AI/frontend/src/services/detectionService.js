import apiClient, { extractApiError } from './apiClient';

const MAX_EVENT_PAGE_LIMIT = 50;

/**
 * Fetch active ML model metadata and evaluation metrics from GET /api/ml/evaluation.
 */
export async function fetchActiveModelEvaluation() {
  const { data } = await apiClient.get('/api/ml/evaluation');
  return data;
}

/**
 * Fetch live detection KPI aggregates and attack distribution from GET /api/dashboard/stats.
 */
export async function fetchDetectionOverviewStats() {
  const { data } = await apiClient.get('/api/dashboard/stats');
  return data;
}

/**
 * Fetch a single event and its persisted DetectionResult history from GET /api/events/{event_id}.
 */
export async function fetchEventDetectionHistory(eventId) {
  const { data } = await apiClient.get(`/api/events/${eventId}`);
  return data;
}

/**
 * Fetch paginated events and hydrate persisted detections only for events that could have
 * detection records (skipping unanalyzed 'ingested' events to avoid unnecessary requests).
 */
export async function fetchClassifiedThreats({
  severity = 'all',
  attackCategory = 'all',
  search = '',
  limit = MAX_EVENT_PAGE_LIMIT,
  offset = 0,
} = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || MAX_EVENT_PAGE_LIMIT, 1), 200),
    offset: Math.max(Number(offset) || 0, 0),
  };
  if (severity && severity !== 'all') params.severity = severity;
  if (attackCategory && attackCategory !== 'all') params.attack_category = attackCategory;
  if (search && search.trim()) params.search = search.trim();

  const { data } = await apiClient.get('/api/ml/threats', { params });
  return data;
}

export async function fetchThreatDetail(eventId) {
  const { data } = await apiClient.get(`/api/ml/threats/${eventId}`);
  return data;
}

export async function fetchResponseGuide(eventId) {
  const { data } = await apiClient.get(`/api/ml/response-guide/${eventId}`);
  return data;
}

export async function fetchModelFeatures() {
  const { data } = await apiClient.get('/api/ml/model-features');
  return data;
}

export async function generateManualResponseGuide(payload) {
  const { data } = await apiClient.post('/api/ml/response-guide/manual', payload);
  return data;
}

export async function uploadManualCsvForResponseGuide(file) {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await apiClient.post('/api/ml/response-guide/manual-csv', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  });
  return data;
}

export async function analyzeIncidentText(description) {
  const { data } = await apiClient.post('/api/ml/analyze-text', {
    description: String(description || ''),
  });
  return data;
}

export async function fetchEventsWithDetections({ limit = MAX_EVENT_PAGE_LIMIT, offset = 0 } = {}) {
  const safeLimit = Math.min(Math.max(Number(limit) || MAX_EVENT_PAGE_LIMIT, 1), MAX_EVENT_PAGE_LIMIT);
  const safeOffset = Math.max(Number(offset) || 0, 0);

  const { data: eventsPage } = await apiClient.get('/api/events', {
    params: { limit: safeLimit, offset: safeOffset },
  });

  const items = eventsPage?.items || [];
  const candidateEvents = items.filter(
    (evt) => (evt.status || '').toLowerCase() !== 'ingested'
  );

  const detailResults = await Promise.allSettled(
    candidateEvents.map((evt) => fetchEventDetectionHistory(evt.id))
  );

  const detections = [];
  const detailErrors = [];

  candidateEvents.forEach((evt, idx) => {
    const res = detailResults[idx];
    if (res.status === 'rejected') {
      detailErrors.push(`Event #${evt.id}: ${extractApiError(res.reason)}`);
      return;
    }

    const detail = res.value;
    const eventDetections = Array.isArray(detail?.detections) ? detail.detections : [];
    eventDetections.forEach((det) => {
      detections.push({
        detection_id: det.id,
        event_id: detail.id,
        event_uid: detail.event_uid,
        source_type: detail.source_type,
        source_ip: detail.source_ip,
        destination_ip: detail.destination_ip,
        source_port: detail.source_port,
        destination_port: detail.destination_port,
        protocol: detail.protocol,
        event_status: detail.status,
        model_name: det.model_name,
        is_malicious: det.is_malicious,
        predicted_label: det.predicted_label,
        attack_category: det.attack_category,
        confidence: det.confidence,
        inference_time_ms: det.inference_time_ms,
        created_at: det.created_at,
      });
    });
  });

  return {
    totalEvents: eventsPage?.total ?? items.length,
    limit: eventsPage?.limit ?? safeLimit,
    offset: eventsPage?.offset ?? safeOffset,
    evaluatedEventsCount: candidateEvents.length,
    detections,
    detailErrors,
  };
}
