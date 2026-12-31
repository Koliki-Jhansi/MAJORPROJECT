import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Bot,
  CheckCircle2,
  Globe,
  MessageSquarePlus,
  Send,
  ShieldAlert,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import {
  escalateChatbotSession,
  fetchChatbotSessionDetail,
  fetchChatbotSessions,
  sendChatbotMessage,
} from '../services/chatbotService';
import {
  formatFollowUpListItems,
  submitChatbotTurn,
} from '../utils/chatbotFollowUpUtils';

function priorityBadgeClass(priority) {
  const p = String(priority || '').toLowerCase();
  if (p === 'critical') return 'badge-danger';
  if (p === 'high') return 'badge-warning';
  if (p === 'medium') return 'badge-cyan';
  if (p === 'not applicable') return 'badge-muted';
  return 'badge-success';
}

const SAMPLE_PROMPTS = [
  {
    lang: 'English',
    text: 'Someone logged into my corporate email account from an unknown location and tried changing my password.',
  },
  {
    lang: 'Telugu',
    text: 'మా కంపెనీ వెబ్‌సైట్‌పై అధిక ట్రాఫిక్ కారణంగా సర్వర్ డౌన్ అయింది (DDoS).',
  },
  {
    lang: 'Hindi',
    text: 'मुझे एक नकली ईमेल मिला है जिसमें पासवर्ड बदलने का लिंक है (फ़िशिंग)।',
  },
  {
    lang: 'Tamil',
    text: 'எங்கள் உள்நுழைவு பக்கத்தில் தொடர்ந்து தோல்வியுற்ற உள்நுழைவு முயற்சிகள் நடக்கின்றன.',
  },
];

export default function ChatbotAssistantPage() {
  const [sessions, setSessions] = useState([]);
  const [activeSessionId, setActiveSessionId] = useState(null);
  const [messages, setMessages] = useState([]);
  const [latestResult, setLatestResult] = useState(null);
  const [inputText, setInputText] = useState('');
  const [sending, setSending] = useState(false);
  const sendingRef = useRef(false);
  const [escalating, setEscalating] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  async function loadSessions() {
    try {
      const items = await fetchChatbotSessions();
      setSessions(items);
    } catch {
      // Session list failure is non-fatal
    }
  }

  useEffect(() => {
    loadSessions();
  }, []);

  async function handleSelectSession(sessionId) {
    setError('');
    setNotice('');
    setActiveSessionId(sessionId);
    setLatestResult(null);
    try {
      const detail = await fetchChatbotSessionDetail(sessionId);
      setMessages(detail.messages || []);
    } catch (err) {
      setError(err?.response?.data?.detail || 'Failed to load conversation history.');
    }
  }

  function handleNewSession() {
    setActiveSessionId(null);
    setMessages([]);
    setLatestResult(null);
    setError('');
    setNotice('');
  }

  async function submitMessageText(messageText, { clearInput = false } = {}) {
    return submitChatbotTurn({
      text: messageText,
      activeSessionId,
      sendingRef,
      setSending,
      setError,
      setNotice,
      sendMessageFn: sendChatbotMessage,
      setActiveSessionId,
      setLatestResult,
      setMessages,
      onSuccessClear: clearInput ? () => setInputText('') : undefined,
      loadSessionsFn: loadSessions,
    });
  }

  async function handleSend(e) {
    e.preventDefault();
    await submitMessageText(inputText, { clearInput: true });
  }

  async function handleFollowUpClick(questionText) {
    await submitMessageText(questionText, { clearInput: false });
  }

  async function handleEscalate() {
    if (!activeSessionId || escalating) return;
    setEscalating(true);
    setError('');
    setNotice('');
    try {
      const res = await escalateChatbotSession(activeSessionId);
      setNotice(
        `Incident ${res.incident_uid || ''} escalated for administrator review (simulation mode only).`
      );
      setLatestResult((prev) =>
        prev
          ? {
              ...prev,
              workflow: {
                ...prev.workflow,
                admin_escalation_status: res.admin_escalation_status,
              },
            }
          : prev
      );
    } catch (err) {
      setError(err?.response?.data?.detail || 'Could not escalate session.');
    } finally {
      setEscalating(false);
    }
  }

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <section className="panel">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <div>
            <h1 className="page-title" style={{ marginBottom: 4 }}>
              Multilingual AI Security Assistant
            </h1>
            <p className="panel-desc" style={{ marginBottom: 0 }}>
              Report cybersecurity issues in English, Telugu, Hindi, Tamil, or other languages for
              priority assessment, immediate guidance, and six-agent investigation.
            </p>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" onClick={handleNewSession}>
            <MessageSquarePlus size={15} />
            <span>New Chat</span>
          </button>
        </div>
      </section>

      <div
        className="chatbot-layout"
        style={{
          display: 'grid',
          gridTemplateColumns: 'minmax(220px, 260px) minmax(0, 1fr)',
          gap: 16,
          alignItems: 'start',
        }}
      >
        {/* Left: Conversation History */}
        <aside className="panel" aria-label="Conversation History">
          <div className="info-label" style={{ marginBottom: 10 }}>
            Recent Sessions
          </div>
          {sessions.length === 0 ? (
            <p className="text-muted" style={{ fontSize: '0.88rem', margin: 0 }}>
              No sessions yet. Start by describing a security concern.
            </p>
          ) : (
            <div style={{ display: 'grid', gap: 6 }}>
              {sessions.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => handleSelectSession(s.id)}
                  className={`btn btn-sm ${
                    activeSessionId === s.id ? 'btn-primary' : 'btn-ghost'
                  }`}
                  style={{
                    justifyContent: 'flex-start',
                    textAlign: 'left',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  {s.title}
                </button>
              ))}
            </div>
          )}
        </aside>

        {/* Right: Chat & Structured Triage */}
        <div style={{ display: 'grid', gap: 16, minWidth: 0 }}>
          <section className="panel" aria-label="Chat Conversation">
            {error ? (
              <div className="alert alert-error" role="alert" style={{ marginBottom: 12 }}>
                <AlertCircle size={16} style={{ flexShrink: 0 }} />
                <span>{error}</span>
              </div>
            ) : null}
            {notice ? (
              <div className="alert alert-success" role="status" style={{ marginBottom: 12 }}>
                <CheckCircle2 size={16} style={{ flexShrink: 0 }} />
                <span>{notice}</span>
              </div>
            ) : null}

            {/* Quick Multilingual Examples */}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
              {SAMPLE_PROMPTS.map((sp) => (
                <button
                  key={sp.lang}
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setInputText(sp.text)}
                >
                  <Globe size={13} />
                  <span>{sp.lang} Example</span>
                </button>
              ))}
            </div>

            {/* Messages */}
            <div
              style={{
                display: 'grid',
                gap: 10,
                maxHeight: 340,
                overflowY: 'auto',
                padding: '8px 4px',
                marginBottom: 12,
              }}
            >
              {messages.length === 0 ? (
                <div className="info-item" style={{ textAlign: 'center' }}>
                  <Bot size={22} style={{ marginBottom: 6 }} />
                  <div style={{ fontWeight: 600 }}>Describe any suspicious activity</div>
                  <div className="text-muted" style={{ fontSize: '0.88rem' }}>
                    For example: suspicious logins, phishing emails, malware alerts, or website
                    slowdowns.
                  </div>
                </div>
              ) : (
                messages.map((m) => (
                  <div
                    key={m.id}
                    className="info-item"
                    style={{
                      borderLeft:
                        m.role === 'user'
                          ? '3px solid var(--accent-cyan, #38bdf8)'
                          : '3px solid var(--accent-green, #22c55e)',
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 8,
                        marginBottom: 4,
                        flexWrap: 'wrap',
                      }}
                    >
                      <strong style={{ fontSize: '0.85rem' }}>
                        {m.role === 'user' ? 'You' : 'AI Security Assistant'}
                      </strong>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {m.detected_language ? (
                          <span className="badge badge-muted">
                            Lang: {m.detected_language.toUpperCase()}
                          </span>
                        ) : null}
                        {m.priority ? (
                          <span className={`badge ${priorityBadgeClass(m.priority)}`}>
                            Priority: {m.priority}
                          </span>
                        ) : null}
                      </div>
                    </div>
                    <div style={{ whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>{m.text}</div>
                  </div>
                ))
              )}
            </div>

            {/* Input Form */}
            <form onSubmit={handleSend} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <input
                type="text"
                className="form-input"
                style={{ flex: '1 1 280px' }}
                placeholder="Describe your security issue in English, Telugu, Hindi, Tamil, or another language..."
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                disabled={sending}
              />
              <button type="submit" className="btn btn-primary" disabled={sending || !inputText.trim()}>
                <Send size={15} />
                <span>{sending ? 'Analyzing...' : 'Send'}</span>
              </button>
            </form>
          </section>

          {/* Structured Triage, Priority, Recommendations & Workflow Status */}
          {latestResult ? (
            <section className="panel" aria-label="Structured Security Assessment">
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 8,
                  flexWrap: 'wrap',
                  marginBottom: 12,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <ShieldAlert size={18} />
                  <h2 style={{ margin: 0, fontSize: '1.05rem' }}>
                    {latestResult.incident?.incident_type}
                  </h2>
                </div>
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {latestResult.intent ? (
                    <span className="badge badge-muted">
                      Intent: {latestResult.intent.replace(/_/g, ' ')}
                    </span>
                  ) : null}
                  <span className={`badge ${priorityBadgeClass(latestResult.priority?.priority)}`}>
                    Priority: {latestResult.priority?.priority}
                  </span>
                  <span className="badge badge-muted">
                    Language: {latestResult.language?.name}
                  </span>
                  <span className="badge badge-cyan">
                    Confidence: {Math.round((latestResult.incident?.confidence || 0) * 100)}%
                  </span>
                </div>
              </div>

              {latestResult.language?.translation_uncertain ||
              latestResult.incident?.uncertainty_reason ? (
                <div className="alert alert-warning" role="status" style={{ marginBottom: 12 }}>
                  <AlertCircle size={16} style={{ flexShrink: 0 }} />
                  <span>
                    {latestResult.incident?.uncertainty_reason ||
                      'Translation certainty was limited; please confirm the details below.'}
                  </span>
                </div>
              ) : null}

              <div className="detail-grid" style={{ marginBottom: 12 }}>
                <div className="info-item">
                  <div className="info-label">Incident Details</div>
                  <div style={{ fontSize: '0.9rem', lineHeight: 1.55, marginTop: 6 }}>
                    <div>
                      <span className="text-muted">Suspected Category:</span>{' '}
                      <strong>{latestResult.incident?.suspected_attack_category}</strong>
                    </div>
                    <div>
                      <span className="text-muted">Affected Asset:</span>{' '}
                      {latestResult.incident?.affected_asset || 'Not specified'}
                    </div>
                    <div>
                      <span className="text-muted">Source IP:</span>{' '}
                      {latestResult.incident?.source_ip || 'Not provided'}
                    </div>
                    <div>
                      <span className="text-muted">Evidence:</span>{' '}
                      {latestResult.incident?.evidence_availability}
                    </div>
                  </div>
                </div>

                <div className="info-item">
                  <div className="info-label">Investigation &amp; Escalation Status</div>
                  <div style={{ fontSize: '0.9rem', lineHeight: 1.55, marginTop: 6 }}>
                    <div>
                      <span className="text-muted">Six-Agent Workflow:</span>{' '}
                      <strong>{latestResult.workflow?.investigation_status}</strong>
                    </div>
                    <div>
                      <span className="text-muted">Admin Escalation:</span>{' '}
                      {latestResult.workflow?.admin_escalation_status}
                    </div>
                    <div>
                      <span className="text-muted">Priority Rationale:</span>{' '}
                      {latestResult.priority?.rationale}
                    </div>
                    <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
                      {latestResult.workflow?.incident_id ? (
                        <Link to="/incidents" className="btn btn-ghost btn-sm">
                          View Incident ({latestResult.workflow.incident_uid})
                        </Link>
                      ) : null}
                      {latestResult.workflow?.incident_id ? (
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={escalating}
                          onClick={handleEscalate}
                        >
                          {escalating ? 'Escalating...' : 'Escalate to Admin'}
                        </button>
                      ) : null}
                    </div>
                  </div>
                </div>
              </div>

              {/* 5-Part Recommendations */}
              <div className="info-item" style={{ marginBottom: 12 }}>
                <div className="info-label">Recommended Actions &amp; Security Guidance</div>
                <div style={{ display: 'grid', gap: 10, marginTop: 8, fontSize: '0.9rem' }}>
                  <div>
                    <strong>1. What You Should Do Immediately:</strong>
                    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                      {(latestResult.recommendations?.immediate_actions || []).map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <strong>2. Why This Action Is Necessary:</strong>{' '}
                    {latestResult.recommendations?.why_necessary}
                  </div>
                  <div>
                    <strong>3. What Should Be Investigated:</strong>
                    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                      {(latestResult.recommendations?.investigation_steps || []).map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <strong>4. Administrator Assistance:</strong>{' '}
                    {latestResult.recommendations?.admin_assistance_required
                      ? latestResult.recommendations?.admin_escalation_reason ||
                        'Administrator review and approval required.'
                      : 'Not required for this normal activity.'}
                  </div>
                  <div>
                    <strong>5. Preventive Measures:</strong>
                    <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                      {(latestResult.recommendations?.preventive_measures || []).map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>

              {/* Follow-up Questions */}
              {(() => {
                const followUpItems = formatFollowUpListItems(
                  latestResult.follow_up_questions
                );
                if (followUpItems.length === 0) return null;
                return (
                  <div className="info-item">
                    <div className="info-label">Follow-Up Questions (Click to Answer)</div>
                    <ol className="chatbot-followup-list">
                      {followUpItems.map((item) => (
                        <li key={item.index} style={{ minWidth: 0 }}>
                          <button
                            type="button"
                            className="chatbot-followup-item"
                            disabled={sending}
                            onClick={() => handleFollowUpClick(item.text)}
                          >
                            <span className="chatbot-followup-number">
                              {item.numberLabel}
                            </span>
                            <span className="chatbot-followup-text">{item.text}</span>
                          </button>
                        </li>
                      ))}
                    </ol>
                  </div>
                );
              })()}
            </section>
          ) : null}
        </div>
      </div>
    </div>
  );
}
