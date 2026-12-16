import apiClient from './apiClient';
import {
  analyzeEventWithAgents,
  fetchEvents,
  processUnprocessedBatch,
} from './eventsService';

/**
 * Fetch global status, run counts, and average latency for all 6 agents from GET /api/agents/status.
 */
export async function fetchAgentsStatus() {
  const { data } = await apiClient.get('/api/agents/status');
  return data;
}

/**
 * Fetch persisted AgentExecutionLog entries from GET /api/agents/logs.
 */
export async function fetchAgentLogs({ agentName, workflowRunId, limit = 50 } = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 50, 1), 500),
  };
  if (agentName) params.agent_name = agentName;
  if (workflowRunId) params.workflow_run_id = workflowRunId.trim();

  const { data } = await apiClient.get('/api/agents/logs', { params });
  return data;
}

/**
 * Reuse fetchEvents from eventsService.js to populate the controlled execution event selector.
 */
export async function fetchEventsForExecution({ limit = 50, offset = 0 } = {}) {
  return fetchEvents({ limit, offset });
}

export async function fetchProcessedAgentEvents({
  classification = 'all',
  search = '',
  limit = 25,
  offset = 0,
} = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 25, 1), 2000),
    offset: Math.max(Number(offset) || 0, 0),
  };
  if (classification && classification !== 'all') params.classification = classification;
  if (search && search.trim()) params.search = search.trim();
  const { data } = await apiClient.get('/api/agents/events', { params });
  return data;
}

export async function fetchEventAgentExecution(eventId) {
  const { data } = await apiClient.get(`/api/agents/events/${eventId}/execution`);
  return data;
}

export { analyzeEventWithAgents, processUnprocessedBatch };
