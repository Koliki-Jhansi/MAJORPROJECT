import apiClient, { extractApiError } from './apiClient';

/**
 * Fetch live SOC summary statistics from GET /api/dashboard/stats.
 */
export async function fetchSocOverviewData() {
  const errors = [];
  let stats = null;

  try {
    const { data } = await apiClient.get('/api/dashboard/stats');
    stats = data;
  } catch (err) {
    errors.push(`Dashboard stats: ${extractApiError(err)}`);
  }

  return {
    stats,
    errors,
  };
}
