import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeManualTestDescription } from './manualTextAnalyzer.js';

test('DDoS: paraphrased distributed overload description returns DDoS', () => {
  const desc =
    "A company's public website is receiving an unusually large number of requests from thousands of different source IP addresses. The server is overloaded, response times are extremely slow, and legitimate users are unable to access the website. The traffic continues continuously, causing service disruption.";
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'DDoS');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('DDoS: thousands of compromised computers from different locations returns DDoS (not DoS)', () => {
  const desc =
    'Thousands of compromised computers are generating simultaneous traffic from different geographical locations, overwhelming bandwidth and server resources and causing service disruption.';
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'DDoS');
  assert.equal(res.classificationResult, 'Likely Malicious');
  assert.ok(res.observations[0].includes('Multiple traffic sources'));
  assert.ok(res.observations[0].includes('Coordinated request volume'));
});

test('DDoS: infected devices across multiple networks sending coordinated requests returns DDoS (not UNCERTAIN)', () => {
  const desc =
    'Infected devices distributed across multiple networks are sending coordinated requests to overwhelm an online ticket-booking platform, exhausting server capacity and making the service unavailable for legitimate users.';
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'DDoS');
  assert.equal(res.classificationResult, 'Likely Malicious');
  assert.ok(res.observations[0].includes('Multiple traffic sources'));
  assert.ok(res.observations[0].includes('Server resource exhaustion'));
});

test('Bot: standalone remote instructions & C2 communication without flood returns Bot', () => {
  const res = analyzeManualTestDescription(
    'Compromised endpoints are receiving remote instructions from a command-and-control server and performing automated malicious activity without user knowledge.'
  );
  assert.equal(res.detectedAttackType, 'Bot');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('DDoS: botnet-generated distributed traffic overwhelming a server returns DDoS', () => {
  const res = analyzeManualTestDescription(
    'Botnet-generated distributed traffic from multiple IP addresses is flooding the website and causing service unavailability.'
  );
  assert.equal(res.detectedAttackType, 'DDoS');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('DoS: single-source resource exhaustion returns DoS (distinct from DDoS)', () => {
  const res = analyzeManualTestDescription(
    'A single source host is sending excessive connections and causing server resource exhaustion and service disruption.'
  );
  assert.equal(res.detectedAttackType, 'DoS');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Ambiguous traffic overload without source or attack evidence returns UNCERTAIN', () => {
  const res = analyzeManualTestDescription(
    'The server is experiencing high traffic and looks overloaded.'
  );
  assert.equal(res.detectedAttackType, 'UNCERTAIN');
  assert.equal(res.classificationResult, 'UNCERTAIN');
});

test('PortScan: probing multiple internal servers and port numbers with rejected/open services returns PortScan (not UNCERTAIN)', () => {
  const desc =
    "A company's network security team detects an unfamiliar computer attempting to establish connections with multiple servers across the internal network. The computer systematically checks different port numbers on each server to identify which network services are active and accessible. Several connection attempts are rejected, while a few reveal open services that could potentially be exploited.";
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'PortScan');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('PortScan: probing hundreds of ports returns PortScan (not DDoS)', () => {
  const res = analyzeManualTestDescription(
    'An external host is probing hundreds of port numbers to check open and closed ports and discover exposed services through systematic connection attempts across ports.'
  );
  assert.equal(res.detectedAttackType, 'PortScan');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Brute Force: employee login portal password guessing returns Brute Force', () => {
  const desc =
    "An attacker is targeting a company's employee login portal by repeatedly trying different passwords against the same user account. Hundreds of authentication attempts are failing within a short period. The attacker is attempting to guess the correct password and gain unauthorized access to the account.";
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'Brute Force');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('SQL Injection: paraphrased database query manipulation returns Web Attack – SQL Injection', () => {
  const desc =
    'An attacker is targeting an online banking website by entering malicious SQL commands into the login form and search fields. The attacker is attempting to manipulate database queries to bypass authentication and access confidential customer information without authorization.';
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'Web Attack – SQL Injection');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('XSS: paraphrased browser script injection, cookie theft, and unauthorized redirects return Web Attack – XSS (never UNCERTAIN)', () => {
  const xssExamples = [
    'Injecting JavaScript into a website comment.',
    "Running malicious scripts in another user's browser.",
    'Stealing session cookies through a vulnerable webpage.',
    'Executing unauthorized browser-side code on the profile page.',
    'An attacker submits malicious JavaScript inside a product review field, causing injected scripts to execute in other users browsers, steal session cookies, and trigger unauthorized browser redirects.',
  ];
  for (const desc of xssExamples) {
    const res = analyzeManualTestDescription(desc);
    assert.equal(res.detectedAttackType, 'Web Attack – XSS', `Failed for: ${desc}`);
    assert.equal(res.classificationResult, 'Likely Malicious', `Failed for: ${desc}`);
    assert.ok(res.observations[0].includes('Indicators found'), `Missing indicator observation for: ${desc}`);
  }
});

test('Bot: periodic outbound C2 communication returns Bot', () => {
  const res = analyzeManualTestDescription(
    'An infected endpoint is making periodic outbound callbacks to an unfamiliar external domain for command and control.'
  );
  assert.equal(res.detectedAttackType, 'Bot');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Infiltration: privilege escalation & lateral movement returns Infiltration', () => {
  const res = analyzeManualTestDescription(
    'An attacker achieved privilege escalation on a compromised server and began lateral movement toward internal systems.'
  );
  assert.equal(res.detectedAttackType, 'Infiltration');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Infiltration: compromised internal account, lateral pivoting & sensitive file collection returns Infiltration', () => {
  const desc =
    "An employee notices that an unknown person has gained unauthorized access to the company's internal network using a compromised employee account. The intruder is accessing confidential files, moving between internal servers, and attempting to collect sensitive business information without permission. The security team has detected unusual activity from systems that normally do not communicate with each other.";
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'Infiltration');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Infiltration: paraphrased pivoting & confidential document harvesting returns Infiltration', () => {
  const res = analyzeManualTestDescription(
    'An intruder used stolen credentials to pivot across internal hosts and harvest proprietary documents from a restricted file server.'
  );
  assert.equal(res.detectedAttackType, 'Infiltration');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Misspelled / informal description still identifies attack via stemming & fuzzy match', () => {
  const res = analyzeManualTestDescription(
    'Someone keeps trying diferent passwrods and failing authentcation on the login portal.'
  );
  assert.equal(res.detectedAttackType, 'Brute Force');
  assert.equal(res.classificationResult, 'Likely Malicious');
});

test('Authorized cloud project management platform with registered accounts and normal responses returns BENIGN', () => {
  const desc =
    'Employees are using an authorized cloud-based project management platform to update task progress, upload work documents, assign responsibilities, and communicate with team members. All users access the platform through their registered accounts and follow the assigned permissions. File transfers are completed successfully, application response times remain normal, and network monitoring shows no unusual connection patterns or unauthorized access attempts.';
  const res = analyzeManualTestDescription(desc);
  assert.equal(res.detectedAttackType, 'BENIGN');
  assert.equal(res.classificationResult, 'BENIGN');
});

test('Normal online banking, email, and file sharing activities return BENIGN', () => {
  const banking = analyzeManualTestDescription(
    'Customers completed valid authentication to the online banking portal to view normal transactions with expected server responses.'
  );
  assert.equal(banking.detectedAttackType, 'BENIGN');
  assert.equal(banking.classificationResult, 'BENIGN');

  const emailSharing = analyzeManualTestDescription(
    'Staff are using internal email and authorized file sharing applications with stable traffic and no suspicious activity.'
  );
  assert.equal(emailSharing.detectedAttackType, 'BENIGN');
  assert.equal(emailSharing.classificationResult, 'BENIGN');
});

test('Normal employee website access, valid login, and document downloads return BENIGN', () => {
  const res = analyzeManualTestDescription(
    'Employees are accessing approved company websites using valid credentials, browsing authorized pages, downloading approved documents, and showing stable server operation with no suspicious access patterns.'
  );
  assert.equal(res.detectedAttackType, 'BENIGN');
  assert.equal(res.classificationResult, 'BENIGN');
  assert.ok(res.observations[0].includes('Successful authentication'));
  assert.ok(res.observations[0].includes('Authorized user activity'));
});

test('Students and faculty accessing university LMS and online classes return BENIGN', () => {
  const res = analyzeManualTestDescription(
    'Students and faculty are accessing university systems and learning management systems for normal academic activities, attending online classes, and submitting assignments with stable traffic and normal server operation.'
  );
  assert.equal(res.detectedAttackType, 'BENIGN');
  assert.equal(res.classificationResult, 'BENIGN');
  assert.ok(res.observations[0].includes('Authorized user activity'));
  assert.ok(res.observations[0].includes('Normal network usage and stable server behavior'));
});

test('Office and business application usage with valid login returns BENIGN', () => {
  const res = analyzeManualTestDescription(
    'Office staff completed successful login to internal business applications for routine business network usage.'
  );
  assert.equal(res.detectedAttackType, 'BENIGN');
  assert.equal(res.classificationResult, 'BENIGN');
});

test('Standalone "no suspicious activity" without positive normal context remains UNCERTAIN', () => {
  const res = analyzeManualTestDescription('There is no suspicious activity right now.');
  assert.equal(res.detectedAttackType, 'UNCERTAIN');
  assert.equal(res.classificationResult, 'UNCERTAIN');
});

test('Routine business network activity and normal browsing return BENIGN', () => {
  const routine = analyzeManualTestDescription(
    'Routine business network activity and scheduled maintenance running with expected behavior.'
  );
  assert.equal(routine.detectedAttackType, 'BENIGN');
  assert.equal(routine.classificationResult, 'BENIGN');

  const browsing = analyzeManualTestDescription(
    'Users are performing normal browsing on the portal with no suspicious activity.'
  );
  assert.equal(browsing.detectedAttackType, 'BENIGN');
  assert.equal(browsing.classificationResult, 'BENIGN');
});

test('Normal activity mixed with a genuine malicious indicator is NOT classified as BENIGN', () => {
  const mixed = analyzeManualTestDescription(
    'Normal browsing traffic was observed, except an attacker is injecting SQL commands into the search field to manipulate database queries.'
  );
  assert.notEqual(mixed.classificationResult, 'BENIGN');
  assert.equal(mixed.detectedAttackType, 'Web Attack – SQL Injection');
  assert.equal(mixed.classificationResult, 'Likely Malicious');
});

test('Ambiguous or conflicting two-attack descriptions return UNCERTAIN', () => {
  const shortRes = analyzeManualTestDescription('help');
  assert.equal(shortRes.classificationResult, 'UNCERTAIN');

  const genericQty = analyzeManualTestDescription(
    'The server received thousands of requests today and handled them.'
  );
  assert.equal(genericQty.classificationResult, 'UNCERTAIN');

  const conflictRes = analyzeManualTestDescription(
    'The attacker is probing open and closed ports with nmap while also injecting SQL commands to manipulate database queries.'
  );
  assert.equal(conflictRes.detectedAttackType, 'UNCERTAIN');
  assert.equal(conflictRes.classificationResult, 'UNCERTAIN');
});
