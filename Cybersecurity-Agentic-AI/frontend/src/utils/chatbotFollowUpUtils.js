/**
 * Utilities for normalizing and formatting chatbot follow-up questions
 * so each question renders separately, without truncation, with consistent numbering.
 */

/**
 * Split a single string that may contain multiple newline- or question-mark-separated
 * questions into individual trimmed question strings.
 *
 * @param {string} text
 * @returns {string[]}
 */
function splitCombinedQuestions(text) {
  const lines = String(text)
    .split(/\r?\n+/)
    .map((line) => line.trim())
    .filter(Boolean);

  const result = [];
  for (const line of lines) {
    // Split on "? " only when followed by another non-empty sentence/question.
    const parts = line
      .split(/\?\s+(?=\S)/)
      .map((part, idx, arr) => {
        const cleaned = part.trim();
        if (!cleaned) return '';
        if (idx < arr.length - 1 && !cleaned.endsWith('?')) {
          return `${cleaned}?`;
        }
        return cleaned;
      })
      .filter(Boolean);
    result.push(...parts);
  }
  return result;
}

/**
 * Normalize raw follow-up questions from the API into a deduplicated array
 * of individual non-empty question strings without truncation.
 *
 * @param {string[] | string | null | undefined} rawQuestions
 * @returns {string[]}
 */
export function normalizeFollowUpQuestions(rawQuestions) {
  if (!rawQuestions) return [];

  const inputs = Array.isArray(rawQuestions) ? rawQuestions : [rawQuestions];
  const seen = new Set();
  const normalized = [];

  for (const entry of inputs) {
    if (typeof entry !== 'string') continue;
    const pieces = splitCombinedQuestions(entry);
    for (const piece of pieces) {
      // Strip redundant leading numbering like "1. ", "1.Do...", or "1. 1. " so UI numbering is consistent.
      const withoutPrefix = piece.replace(/^(?:\d+[.)]\s*)+/, '').trim();
      if (!withoutPrefix) continue;
      const key = withoutPrefix.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      normalized.push(withoutPrefix);
    }
  }

  return normalized;
}

/**
 * Format normalized follow-up questions with 1-based numbering metadata.
 *
 * @param {string[] | string | null | undefined} rawQuestions
 * @returns {Array<{ index: number, numberLabel: string, text: string }>}
 */
export function formatFollowUpListItems(rawQuestions) {
  return normalizeFollowUpQuestions(rawQuestions).map((text, index) => ({
    index,
    numberLabel: `${index + 1}.`,
    text,
  }));
}

/**
 * Submit a chatbot message or follow-up option while preserving session history
 * and preventing duplicate submissions from rapid repeated clicks.
 *
 * @param {object} params
 * @returns {Promise<{ submitted: boolean, result?: object, reason?: string }>}
 */
export async function submitChatbotTurn({
  text,
  activeSessionId,
  sendingRef,
  setSending,
  setError,
  setNotice,
  sendMessageFn,
  setActiveSessionId,
  setLatestResult,
  setMessages,
  onSuccessClear,
  loadSessionsFn,
}) {
  const trimmed = String(text || '').trim();
  if (!trimmed) {
    return { submitted: false, reason: 'empty' };
  }
  if (sendingRef.current) {
    return { submitted: false, reason: 'in_flight' };
  }

  sendingRef.current = true;
  setSending(true);
  setError('');
  setNotice('');

  try {
    const res = await sendMessageFn({
      message: trimmed,
      sessionId: activeSessionId,
      triggerWorkflow: true,
    });
    setActiveSessionId(res.session_id ?? activeSessionId);
    setLatestResult(res);
    setMessages((prev) => [
      ...prev,
      {
        id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        role: 'user',
        text: trimmed,
        detected_language: res.language?.code,
      },
      {
        id: `a-${Date.now() + 1}-${Math.random().toString(36).slice(2, 7)}`,
        role: 'assistant',
        text: res.reply,
        detected_language: res.language?.code,
        translation_uncertain: res.language?.translation_uncertain,
        priority: res.priority?.priority,
        confidence: res.incident?.confidence,
        incident_id: res.workflow?.incident_id,
      },
    ]);
    if (typeof onSuccessClear === 'function') {
      onSuccessClear();
    }
    if (typeof loadSessionsFn === 'function') {
      await loadSessionsFn();
    }
    return { submitted: true, result: res };
  } catch (err) {
    setError(err?.response?.data?.detail || 'Failed to process your security report.');
    return { submitted: false, reason: 'error' };
  } finally {
    sendingRef.current = false;
    setSending(false);
  }
}
