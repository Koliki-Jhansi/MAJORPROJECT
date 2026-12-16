import apiClient from './apiClient';

/**
 * Fetch read-only historical model training runs from GET /api/ml/history.
 */
export async function fetchModelHistory({ limit = 50 } = {}) {
  const params = {
    limit: Math.min(Math.max(Number(limit) || 50, 1), 200),
  };
  const { data } = await apiClient.get('/api/ml/history', { params });
  return data;
}
