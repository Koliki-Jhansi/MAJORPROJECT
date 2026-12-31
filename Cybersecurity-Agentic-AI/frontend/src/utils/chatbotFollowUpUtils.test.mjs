import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  formatFollowUpListItems,
  normalizeFollowUpQuestions,
  submitChatbotTurn,
} from './chatbotFollowUpUtils.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test('renders multiple follow-up questions separately with sequential numbering', () => {
  const input = [
    'Are you using Windows, macOS, or Linux?',
    'Is this a Microsoft/Apple/Google account or a local device account?',
    'Did you forget your password or your sign-in PIN?',
  ];

  const items = formatFollowUpListItems(input);
  assert.equal(items.length, 3);
  assert.deepEqual(
    items.map((item) => item.numberLabel),
    ['1.', '2.', '3.']
  );
  assert.deepEqual(
    items.map((item) => item.text),
    input
  );
});

test('never truncates long follow-up questions', () => {
  const longQuestion =
    'Can you confirm whether the suspicious login attempt originated from an unrecognized corporate VPN exit node, a personal mobile hotspot, or a third-party cloud service provider outside your normal working hours?';

  const items = formatFollowUpListItems([longQuestion, 'Have other devices on the same network lost connectivity?']);
  assert.equal(items.length, 2);
  assert.equal(items[0].text, longQuestion);
  assert.equal(items[0].text.length, longQuestion.length);
  assert.equal(items[1].numberLabel, '2.');
});

test('splits combined multi-question strings and strips duplicate numbering', () => {
  const combined = [
    '1. Is Wi-Fi failing on all devices or only this laptop?\n2. Do other websites load, or is every page unreachable?',
    'Does restarting the router restore connectivity? What operating system are you using?',
  ];

  const normalized = normalizeFollowUpQuestions(combined);
  assert.deepEqual(normalized, [
    'Is Wi-Fi failing on all devices or only this laptop?',
    'Do other websites load, or is every page unreachable?',
    'Does restarting the router restore connectivity?',
    'What operating system are you using?',
  ]);
});

test('deduplicates identical questions and ignores empty entries', () => {
  const items = formatFollowUpListItems([
    '  ',
    null,
    'Which operating system are you using?',
    'which operating system are you using?',
    'When did the issue start?',
  ]);

  assert.equal(items.length, 2);
  assert.equal(items[0].text, 'Which operating system are you using?');
  assert.equal(items[1].text, 'When did the issue start?');
});

test('strips duplicated or spaceless leading numbering like "1. 1.Do you see..."', () => {
  const items = formatFollowUpListItems([
    '1. 1.Do you see an unfamiliar source IP address?',
    '2.Can you still access the account?',
  ]);

  assert.equal(items.length, 2);
  assert.equal(items[0].numberLabel, '1.');
  assert.equal(items[0].text, 'Do you see an unfamiliar source IP address?');
  assert.equal(items[1].numberLabel, '2.');
  assert.equal(items[1].text, 'Can you still access the account?');
});

test('ChatbotAssistantPage uses non-truncating wrapping follow-up list classes', () => {
  const pagePath = path.resolve(__dirname, '../pages/ChatbotAssistantPage.jsx');
  const cssPath = path.resolve(__dirname, '../assets/styles.css');
  const pageSource = fs.readFileSync(pagePath, 'utf8');
  const cssSource = fs.readFileSync(cssPath, 'utf8');

  assert.match(pageSource, /formatFollowUpListItems/);
  assert.match(pageSource, /submitChatbotTurn/);
  assert.match(pageSource, /handleFollowUpClick/);
  assert.match(pageSource, /disabled=\{sending\}/);
  assert.match(pageSource, /chatbot-followup-list/);
  assert.match(pageSource, /chatbot-followup-item/);
  assert.match(pageSource, /chatbot-followup-number/);
  assert.match(pageSource, /chatbot-followup-text/);

  assert.match(cssSource, /\.chatbot-followup-item[\s\S]*white-space:\s*normal;/);
  assert.match(cssSource, /\.chatbot-followup-item[\s\S]*touch-action:\s*manipulation;/);
  assert.match(cssSource, /\.chatbot-followup-item:disabled/);
  assert.match(cssSource, /\.chatbot-followup-text[\s\S]*overflow-wrap:\s*anywhere;/);
  assert.match(cssSource, /@media\s*\(max-width:\s*768px\)[\s\S]*\.chatbot-layout/);
});

test('clicking each of the three follow-up options submits in the existing session and preserves history', async () => {
  const options = [
    'Which specific system, account, website, or device is affected?',
    'Can you still access the account, or have you been locked out?',
    'Do you see any unfamiliar login activity, unknown IP addresses, or unrecognized devices in your account security logs?',
  ];

  for (const selectedOption of options) {
    let activeSessionId = 42;
    let messages = [
      { id: 'u-1', role: 'user', text: 'Someone changed my password without permission.' },
      { id: 'a-1', role: 'assistant', text: 'Initial triage reply.' },
    ];
    let latestResult = null;
    let sending = false;
    const sendingRef = { current: false };
    const sentPayloads = [];
    let reloadCount = 0;

    const outcome = await submitChatbotTurn({
      text: selectedOption,
      activeSessionId,
      sendingRef,
      setSending: (v) => { sending = v; },
      setError: () => {},
      setNotice: () => {},
      sendMessageFn: async (payload) => {
        sentPayloads.push(payload);
        return {
          session_id: 42,
          reply: `Follow-up response for: ${payload.message}`,
          language: { code: 'en', translation_uncertain: false },
          priority: { priority: 'High' },
          incident: { confidence: 0.85 },
          workflow: { incident_id: 99 },
        };
      },
      setActiveSessionId: (id) => { activeSessionId = id; },
      setLatestResult: (res) => { latestResult = res; },
      setMessages: (updater) => { messages = updater(messages); },
      loadSessionsFn: async () => { reloadCount += 1; },
    });

    assert.equal(outcome.submitted, true);
    assert.equal(sending, false);
    assert.equal(sendingRef.current, false);
    assert.equal(activeSessionId, 42);
    assert.equal(sentPayloads.length, 1);
    assert.equal(sentPayloads[0].sessionId, 42);
    assert.equal(sentPayloads[0].message, selectedOption);
    assert.equal(messages.length, 4);
    assert.equal(messages[2].role, 'user');
    assert.equal(messages[2].text, selectedOption);
    assert.equal(messages[3].role, 'assistant');
    assert.equal(messages[3].text, `Follow-up response for: ${selectedOption}`);
    assert.equal(latestResult?.priority?.priority, 'High');
    assert.equal(reloadCount, 1);
  }
});

test('prevents duplicate submissions from rapid repeated follow-up clicks', async () => {
  const sendingRef = { current: false };
  let sending = false;
  let messages = [];
  let resolveRequest;
  let callCount = 0;

  const sendMessageFn = () => {
    callCount += 1;
    return new Promise((resolve) => {
      resolveRequest = resolve;
    });
  };

  const firstCall = submitChatbotTurn({
    text: 'Can you still access the account, or have you been locked out?',
    activeSessionId: 7,
    sendingRef,
    setSending: (v) => { sending = v; },
    setError: () => {},
    setNotice: () => {},
    sendMessageFn,
    setActiveSessionId: () => {},
    setLatestResult: () => {},
    setMessages: (updater) => { messages = updater(messages); },
  });

  // Second rapid click before first resolves must be blocked
  const secondCall = await submitChatbotTurn({
    text: 'Can you still access the account, or have you been locked out?',
    activeSessionId: 7,
    sendingRef,
    setSending: (v) => { sending = v; },
    setError: () => {},
    setNotice: () => {},
    sendMessageFn,
    setActiveSessionId: () => {},
    setLatestResult: () => {},
    setMessages: (updater) => { messages = updater(messages); },
  });

  assert.equal(secondCall.submitted, false);
  assert.equal(secondCall.reason, 'in_flight');
  assert.equal(callCount, 1);
  assert.equal(sending, true);

  resolveRequest({
    session_id: 7,
    reply: 'Updated guidance.',
    language: { code: 'en', translation_uncertain: false },
    priority: { priority: 'High' },
    incident: { confidence: 0.85 },
    workflow: { incident_id: 10 },
  });

  const firstOutcome = await firstCall;
  assert.equal(firstOutcome.submitted, true);
  assert.equal(sending, false);
  assert.equal(sendingRef.current, false);
  assert.equal(messages.length, 2);
});
