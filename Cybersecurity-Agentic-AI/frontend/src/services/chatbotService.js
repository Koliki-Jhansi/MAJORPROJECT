import apiClient from './apiClient';

export async function sendChatbotMessage({ message, sessionId = null, triggerWorkflow = true }) {
  const { data } = await apiClient.post('/api/chatbot/message', {
    message,
    session_id: sessionId,
    trigger_workflow: triggerWorkflow,
  });
  return data;
}

export async function fetchChatbotSessions() {
  const { data } = await apiClient.get('/api/chatbot/sessions');
  return data.items || [];
}

export async function fetchChatbotSessionDetail(sessionId) {
  const { data } = await apiClient.get(`/api/chatbot/sessions/${sessionId}`);
  return data;
}

export async function escalateChatbotSession(sessionId, reason = '') {
  const { data } = await apiClient.post(`/api/chatbot/sessions/${sessionId}/escalate`, {
    reason: reason || null,
  });
  return data;
}
