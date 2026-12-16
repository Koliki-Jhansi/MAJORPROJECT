import apiClient from './apiClient';

/**
 * Upload a CSV or Suricata EVE JSON file to POST /api/events/upload.
 */
export async function uploadEventsFile(
  file,
  { maxRows = 200, runWorkflow = true, onUploadProgress } = {}
) {
  const formData = new FormData();
  formData.append('file', file);

  const { data } = await apiClient.post('/api/events/upload', formData, {
    params: {
      max_rows: maxRows,
      run_workflow: runWorkflow,
    },
    headers: {
      'Content-Type': undefined,
    },
    timeout: 60000,
    onUploadProgress: (progressEvent) => {
      if (!onUploadProgress || !progressEvent.total) return;
      const pct = Math.round((progressEvent.loaded * 100) / progressEvent.total);
      onUploadProgress(pct);
    },
  });
  return data;
}

/**
 * List ingested network events from GET /api/events.
 */
export async function fetchEvents({ limit = 25, offset = 0 } = {}) {
  const { data } = await apiClient.get('/api/events', {
    params: { limit, offset },
  });
  return data;
}

/**
 * Retrieve single event details, raw_features, and detections from GET /api/events/{id}.
 */
export async function fetchEventDetail(eventId) {
  const { data } = await apiClient.get(`/api/events/${eventId}`);
  return data;
}

/**
 * Run the 6-agent LangGraph detection & response workflow on an existing event_id.
 */
export async function analyzeEventWithAgents(eventId) {
  const { data } = await apiClient.post(
    '/api/agents/run',
    { event_id: eventId },
    { timeout: 30000 }
  );
  return data;
}

export async function fetchEventsSummary() {
  const { data } = await apiClient.get('/api/events/summary');
  return data;
}

/**
 * Process a bounded batch of unprocessed ingested events via POST /api/agents/process-batch.
 */
export async function processUnprocessedBatch(batchSize = 50) {
  const { data } = await apiClient.post(
    '/api/agents/process-batch',
    { batch_size: Number(batchSize) || 50 },
    { timeout: 120000 }
  );
  return data;
}

export async function evaluateUnevaluatedEvents({ retryFailed = false, limit = 200 } = {}) {
  const { data } = await apiClient.post('/api/events/evaluate-unevaluated', null, {
    params: { retry_failed: Boolean(retryFailed), limit: Number(limit) || 200 },
    timeout: 180000,
  });
  return data;
}
