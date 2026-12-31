import apiClient from './apiClient';

/**
 * Register a new SOC user account.
 * FastAPI schema: { username, email, password, full_name?, role }
 */
export async function registerUser(payload) {
  const { data } = await apiClient.post('/api/auth/register', payload);
  return data;
}

/**
 * Authenticate an existing user and receive JWT + user profile.
 * FastAPI schema: { username_or_email, password }
 * Returns: { access_token, token_type, user }
 */
export async function loginUser(payload) {
  const { data } = await apiClient.post('/api/auth/login', payload);
  return data;
}

/**
 * Fetch the currently authenticated user profile from GET /api/auth/me.
 */
export async function fetchCurrentUser() {
  const { data } = await apiClient.get('/api/auth/me');
  return data;
}

/**
 * List all registered SOC users (admin only).
 */
export async function fetchUsers() {
  const { data } = await apiClient.get('/api/auth/users');
  return data;
}

/**
 * Update a user's role or active status (admin only).
 */
export async function updateUserAccess(userId, payload) {
  const { data } = await apiClient.patch(`/api/auth/users/${userId}`, payload);
  return data;
}
