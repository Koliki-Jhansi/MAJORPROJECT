/**
 * Semantic behavioral text analyzer for free-form security descriptions.
 * Uses morphological stemming, fuzzy typo tolerance, and multi-concept scoring.
 * Completely separate from the 77-feature XGBoost network-flow model.
 * Never invents confidence scores or forces ambiguous input into a category.
 */

function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 1) return 2;
  const dp = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i += 1) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j += 1) {
      const tmp = dp[j];
      dp[j] = a[i - 1] === b[j - 1] ? prev : 1 + Math.min(prev, dp[j], dp[j - 1]);
      prev = tmp;
    }
  }
  return dp[n];
}

function normalizeText(raw) {
  return (raw || '')
    .toLowerCase()
    .replace(/<script[^>]*>/g, ' scripttag ')
    .replace(/[^a-z0-9\s-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function stemToken(word) {
  if (word.length <= 4) return word;
  return word
    .replace(/(ations|ation|ments|ment|ities|ity|ing|ied|ies|ed|es|s)$/i, '')
    .replace(/(.)\1$/, '$1');
}

function tokenize(normText) {
  if (!normText) return [];
  return normText.split(' ').filter(Boolean);
}

function hasToken(tokens, target) {
  const tStem = stemToken(target);
  return tokens.some((tok) => {
    if (tok === target || stemToken(tok) === tStem) return true;
    if (target.length >= 6 && tok.length >= 6) {
      return levenshtein(tok, target) <= 1;
    }
    return false;
  });
}

function hasAnyToken(tokens, targets) {
  return targets.some((t) => hasToken(tokens, t));
}

function hasPhrase(normText, phrase) {
  return normText.includes(phrase);
}

function hasConceptPair(tokens, groupA, groupB) {
  return hasAnyToken(tokens, groupA) && hasAnyToken(tokens, groupB);
}

function stripNegatedSecurityPhrases(normText) {
  return normText
    .replace(
      /\b(no|without|not|zero|absence of)\s+(any\s+)?(suspicious|unusual|malicious|unauthorized|failed|failing|abnormal|service)\s+[a-z0-9-]+(\s+[a-z0-9-]+)?(\s+(or|and)\s+(any\s+)?(suspicious|unusual|malicious|unauthorized|failed|failing|abnormal)\s+[a-z0-9-]+(\s+[a-z0-9-]+)?)?/g,
      ' '
    )
    .replace(
      /\b(no|without|not|zero)\s+(disruption|overload|attack|attacks|intrusion|anomaly|anomalies|breach)\b/g,
      ' '
    )
    .replace(/\b(could|may|might|potentially)\s+(potentially\s+)?(be\s+)?exploited\b/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractConcepts(rawText) {
  const norm = normalizeText(rawText);
  const tokens = tokenize(norm);
  const attackNorm = stripNegatedSecurityPhrases(norm);
  const attackTokens = tokenize(attackNorm);

  const concepts = {
    // SQL Injection
    sqlExplicit:
      hasPhrase(norm, 'sql injection') ||
      hasToken(tokens, 'sqli') ||
      hasPhrase(norm, 'union select') ||
      hasConceptPair(tokens, ['sql'], ['command', 'query', 'statement', 'syntax', 'inject', 'payload']) ||
      hasConceptPair(tokens, ['manipulate', 'alter', 'inject'], ['database', 'query', 'sql']),
    sqlContext:
      hasConceptPair(tokens, ['bypass', 'skip'], ['authentication', 'login']) ||
      hasPhrase(norm, 'login form') ||
      hasPhrase(norm, 'search field') ||
      hasPhrase(norm, 'input field') ||
      hasConceptPair(tokens, ['database'], ['customer', 'confidential', 'table', 'record', 'dump', 'error']),

    // XSS (script injection, browser execution, cookie theft, unauthorized browser redirects)
    xssExplicit:
      hasToken(tokens, 'xss') ||
      hasPhrase(norm, 'cross-site scripting') ||
      hasPhrase(norm, 'cross site scripting') ||
      hasToken(tokens, 'scripttag') ||
      hasPhrase(norm, 'script tag') ||
      hasConceptPair(
        tokens,
        ['inject', 'injected', 'execute', 'executes', 'executing', 'running', 'run', 'embed', 'insert', 'submit', 'malicious'],
        ['javascript', 'script', 'scripts', 'browser-side']
      ) ||
      hasConceptPair(tokens, ['browser', 'browsers'], ['script', 'scripts', 'javascript', 'malicious', 'redirect', 'redirects', 'code']) ||
      hasConceptPair(tokens, ['steal', 'stealing', 'hijack', 'read', 'capture'], ['cookie', 'cookies', 'session']) ||
      hasConceptPair(tokens, ['comment', 'comments', 'review', 'reviews', 'form', 'field'], ['script', 'scripts', 'javascript', 'unescaped', 'unsanitized']),
    xssContext:
      hasAnyToken(tokens, ['comment', 'comments', 'review', 'reviews', 'browser', 'browsers', 'cookie', 'cookies', 'redirect', 'redirects']) ||
      hasPhrase(norm, 'user-submitted') ||
      hasPhrase(norm, 'user submitted'),

    // Other Web Attacks
    webOther:
      hasToken(tokens, 'csrf') ||
      hasPhrase(norm, 'cross-site request') ||
      hasPhrase(norm, 'path traversal') ||
      hasPhrase(norm, 'directory traversal') ||
      hasPhrase(norm, 'command injection') ||
      hasPhrase(norm, 'file inclusion') ||
      hasPhrase(norm, 'web attack'),

    webContext: hasAnyToken(tokens, ['website', 'webpage', 'web', 'browser', 'endpoint', 'comment', 'http', 'portal']),

    // DDoS / DoS
    ddosExplicit:
      hasToken(tokens, 'ddos') ||
      hasPhrase(norm, 'distributed denial') ||
      hasPhrase(norm, 'syn flood') ||
      hasPhrase(norm, 'udp flood') ||
      hasPhrase(norm, 'http flood') ||
      hasPhrase(norm, 'amplification attack'),

    dosExplicit:
      (/\bdos\b/.test(norm) && !/\bddos\b/.test(norm)) ||
      hasPhrase(norm, 'denial of service') ||
      hasToken(tokens, 'slowloris') ||
      hasToken(tokens, 'slowhttptest') ||
      hasToken(tokens, 'goldeneye'),

    distributedSource:
      hasConceptPair(
        tokens,
        [
          'multiple',
          'different',
          'various',
          'distributed',
          'numerous',
          'thousand',
          'thousands',
          'many',
          'botnet',
          'worldwide',
          'global',
        ],
        [
          'source',
          'sources',
          'ip',
          'ips',
          'address',
          'addresses',
          'host',
          'hosts',
          'client',
          'clients',
          'machine',
          'machines',
          'device',
          'devices',
          'computer',
          'computers',
          'location',
          'locations',
          'region',
          'regions',
          'country',
          'countries',
          'origin',
          'origins',
          'node',
          'nodes',
          'network',
          'networks',
        ]
      ) ||
      hasConceptPair(tokens, ['compromised', 'infected'], ['computer', 'computers', 'device', 'devices', 'host', 'hosts']) ||
      hasToken(tokens, 'botnet'),

    coordinatedVolume:
      hasConceptPair(tokens, ['simultaneous', 'coordinated', 'combined'], ['traffic', 'request', 'requests', 'connection', 'connections']) ||
      hasToken(tokens, 'flood'),

    singleSource: hasConceptPair(
      tokens,
      ['single', 'one', 'lone', 'centralized'],
      ['source', 'ip', 'host', 'machine', 'computer', 'device', 'attacker']
    ),

    highVolumeTraffic:
      hasToken(tokens, 'flood') ||
      hasConceptPair(
        tokens,
        ['excessive', 'massive', 'huge', 'overwhelming', 'spike', 'large', 'continuous'],
        ['traffic', 'request', 'packet', 'connection']
      ),

    serviceOverload:
      hasAnyToken(attackTokens, [
        'overload',
        'overwhelm',
        'exhaustion',
        'exhaust',
        'unresponsive',
        'unavailable',
        'disruption',
        'outage',
        'slow',
        'crash',
        'freeze',
      ]) || hasPhrase(attackNorm, 'unable to access'),

    // PortScan
    portScan:
      hasToken(tokens, 'portscan') ||
      hasPhrase(norm, 'port scan') ||
      hasAnyToken(tokens, ['nmap', 'masscan', 'reconnaissance']) ||
      hasPhrase(norm, 'open and closed') ||
      hasPhrase(norm, 'exposed service') ||
      hasPhrase(norm, 'open service') ||
      hasPhrase(norm, 'active service') ||
      hasConceptPair(tokens, ['scan', 'probe', 'check', 'sweep', 'enumerate', 'discover', 'map'], ['port', 'ports', 'service', 'services']),
    portScanRejectedOrMultiServer:
      hasConceptPair(tokens, ['rejected', 'refused', 'attempting', 'systematic'], ['connection', 'attempts', 'port', 'ports']) ||
      hasConceptPair(tokens, ['multiple', 'different', 'each'], ['server', 'servers', 'host', 'hosts']),

    // Brute Force
    bruteForceExplicit:
      hasPhrase(attackNorm, 'brute force') ||
      hasToken(attackTokens, 'bruteforce') ||
      hasToken(attackTokens, 'patator') ||
      hasPhrase(attackNorm, 'ssh-patator') ||
      hasPhrase(attackNorm, 'ftp-patator') ||
      hasPhrase(attackNorm, 'credential stuffing') ||
      hasPhrase(attackNorm, 'password spraying') ||
      hasPhrase(attackNorm, 'dictionary attack'),

    authAbuse:
      hasConceptPair(
        attackTokens,
        ['repeated', 'multiple', 'many', 'failing', 'failed', 'guess', 'try', 'trying', 'cycle'],
        ['password', 'credential', 'login', 'authentication', 'signin']
      ) || hasToken(attackTokens, 'lockout'),

    // Bot (C2, remote instructions, automated malicious endpoint activity)
    botBehavior:
      hasToken(tokens, 'botnet') ||
      hasPhrase(norm, 'command and control') ||
      /\bc2\b|\bc&c\b/.test(norm) ||
      hasToken(tokens, 'beaconing') ||
      hasConceptPair(tokens, ['periodic', 'automated', 'clockwork', 'regular'], ['outbound', 'beacon', 'callback', 'domain']) ||
      hasConceptPair(tokens, ['remote', 'automated'], ['instruction', 'instructions', 'control', 'controlling']) &&
        hasAnyToken(tokens, ['endpoint', 'endpoints', 'device', 'devices', 'host', 'hosts', 'infected', 'compromised']) ||
      hasConceptPair(tokens, ['automated'], ['malicious']) ||
      hasConceptPair(tokens, ['malware', 'infected', 'zombie'], ['host', 'endpoint', 'device', 'communication']),

    // Infiltration (multi-indicator behavioral dimensions on attackTokens/attackNorm)
    infiltrationExplicit:
      hasToken(attackTokens, 'infiltration') ||
      hasToken(attackTokens, 'heartbleed') ||
      hasPhrase(attackNorm, 'lateral movement') ||
      hasPhrase(attackNorm, 'privilege escalation') ||
      hasToken(attackTokens, 'backdoor') ||
      hasToken(attackTokens, 'exploit') ||
      hasPhrase(attackNorm, 'remote code execution') ||
      hasPhrase(attackNorm, 'data exfiltration'),

    infiltrationUnauthorizedInternal:
      hasConceptPair(attackTokens, ['unauthorized', 'intruder', 'illicit'], ['internal', 'network']) &&
      hasAnyToken(attackTokens, ['access', 'network', 'system', 'server']),
    infiltrationCompromisedCreds: hasConceptPair(
      attackTokens,
      ['compromised', 'hijacked', 'stolen', 'breached'],
      ['account', 'credential', 'host', 'server', 'system']
    ),
    infiltrationLateralMove: hasConceptPair(
      attackTokens,
      ['moving', 'move', 'pivoting', 'pivot', 'spreading', 'spread', 'traversing'],
      ['internal', 'server', 'servers', 'system', 'systems', 'host', 'hosts']
    ),
    infiltrationDataCollection:
      hasConceptPair(
        attackTokens,
        ['collect', 'collecting', 'steal', 'copy', 'exfiltrate', 'accessing', 'harvest'],
        ['confidential', 'sensitive', 'proprietary', 'secret']
      ) && hasAnyToken(attackTokens, ['file', 'files', 'data', 'information', 'document', 'record']),
    infiltrationUnusualInternalComm:
      hasConceptPair(attackTokens, ['unusual', 'unexpected', 'anomalous'], ['communicate', 'communication', 'activity']) &&
      hasAnyToken(attackTokens, ['internal', 'systems', 'servers', 'hosts', 'each']),

    // Benign semantic evidence (evaluated on full text)
    benignPositiveReasons: [
      hasConceptPair(
        tokens,
        ['valid', 'successful', 'legitimate', 'verified', 'registered', 'assigned'],
        ['authentication', 'login', 'credential', 'credentials', 'signin', 'account', 'accounts', 'permission', 'permissions']
      )
        ? 'Successful authentication or registered account permissions'
        : null,
      hasConceptPair(
        tokens,
        [
          'employee',
          'employees',
          'student',
          'students',
          'faculty',
          'staff',
          'customer',
          'customers',
          'authorized',
          'approved',
          'company',
          'internal',
          'university',
          'academic',
          'office',
          'cloud',
          'banking',
          'email',
          'registered',
        ],
        [
          'access',
          'accessing',
          'website',
          'websites',
          'webpage',
          'page',
          'pages',
          'portal',
          'system',
          'systems',
          'application',
          'applications',
          'platform',
          'document',
          'documents',
          'download',
          'downloads',
          'downloading',
          'upload',
          'uploading',
          'file',
          'files',
          'transfer',
          'transfers',
          'class',
          'classes',
          'assignment',
          'assignments',
          'submission',
          'submissions',
          'learning',
          'course',
          'browsing',
          'transaction',
          'transactions',
          'sharing',
          'communicate',
          'task',
        ]
      )
        ? 'Authorized user activity'
        : null,
      hasConceptPair(
        tokens,
        ['normal', 'routine', 'expected', 'standard', 'legitimate', 'safe', 'stable', 'healthy', 'ordinary', 'regular', 'successfully'],
        [
          'traffic',
          'browsing',
          'activity',
          'activities',
          'business',
          'academic',
          'usage',
          'operation',
          'server',
          'response',
          'responses',
          'time',
          'times',
          'backup',
          'maintenance',
          'network',
          'connection',
          'connections',
          'transfer',
          'transfers',
          'completed',
        ]
      ) || hasToken(tokens, 'benign')
        ? 'Normal network usage and stable server behavior'
        : null,
    ].filter(Boolean),
    benignNoSuspicious:
      hasPhrase(norm, 'no suspicious') ||
      hasPhrase(norm, 'no unusual') ||
      hasPhrase(norm, 'no malicious') ||
      hasPhrase(norm, 'no unauthorized') ||
      hasPhrase(norm, 'nothing suspicious') ||
      hasPhrase(norm, 'absence of suspicious'),
  };

  return { norm, tokens, concepts };
}

const SOLUTIONS = {
  DDoS: [
    'Enable DDoS protection.',
    'Apply traffic rate limiting.',
    'Filter suspicious incoming traffic.',
    'Monitor server traffic and resource usage.',
  ],
  DoS: [
    'Monitor server resource usage and active connections.',
    'Apply per-source traffic rate limiting and idle connection timeouts.',
    'Filter abusive single-source traffic after verification.',
  ],
  PortScan: [
    'Review firewall logs and restrict unnecessary exposed ports.',
    'Verify whether the source is an authorized security scanner.',
    'Close unused listening services and monitor for follow-up exploitation.',
  ],
  'Brute Force': [
    'Enable multi-factor authentication.',
    'Apply login rate limiting.',
    'Temporarily lock accounts after repeated failed attempts.',
    'Monitor authentication logs.',
  ],
  'Web Attack – Brute Force': [
    'Apply login rate limiting and CAPTCHA/lockout controls on the web authentication endpoint.',
    'Enable multi-factor authentication (MFA) for web accounts.',
    'Monitor web and authentication logs for credential-stuffing activity.',
  ],
  'Web Attack – SQL Injection': [
    'Use parameterized SQL queries.',
    'Validate and sanitize user inputs.',
    'Apply a Web Application Firewall.',
    'Monitor database access logs.',
  ],
  'Web Attack – XSS': [
    'Encode output and sanitize untrusted user inputs.',
    'Enforce a strict Content Security Policy (CSP).',
    'Apply a Web Application Firewall (WAF) and mark session cookies HttpOnly.',
    'Monitor web logs for injected script payloads.',
  ],
  'Web Attack': [
    'Inspect web server and reverse-proxy logs for suspicious requests.',
    'Validate and sanitize inputs on affected endpoints.',
    'Apply or tighten Web Application Firewall (WAF) rules.',
  ],
  Bot: [
    'Investigate affected endpoints for unauthorized background processes.',
    'Run an endpoint malware scan and inspect DNS/proxy logs.',
    'Isolate confirmed infected devices from the network.',
  ],
  Infiltration: [
    'Investigate unauthorized access and audit host accounts and processes.',
    'Isolate affected systems if compromise is confirmed and preserve forensic evidence.',
    'Apply missing security patches and rotate exposed credentials.',
  ],
};

export function analyzeManualTestDescription(rawText) {
  const text = (rawText || '').trim();
  const { norm, concepts } = extractConcepts(text);

  if (text.length < 8) {
    return {
      isUncertain: true,
      detectedAttackType: 'UNCERTAIN',
      classificationResult: 'UNCERTAIN',
      steps: [
        'Provide a clearer description of the observed network or host behavior before taking action.',
      ],
      observations: [
        'The submitted text is too short to classify reliably.',
        'Text-based testing is separate from the 77-feature XGBoost model and never invents confidence scores.',
        'No automatic firewall blocking or containment actions have been executed.',
      ],
    };
  }

  // Score each category from semantic concepts (not generic words)
  const scores = [];

  // 1. Web Attack – SQL Injection
  let sqliScore = 0;
  if (concepts.sqlExplicit) sqliScore += 5;
  if (concepts.sqlContext) sqliScore += 2.5;
  if (concepts.webContext && concepts.sqlExplicit) sqliScore += 1;
  if (sqliScore > 0) scores.push({ type: 'Web Attack – SQL Injection', family: 'web_sqli', score: sqliScore });

  // 2. Web Attack – XSS
  let xssScore = 0;
  const xssReasons = [];
  if (concepts.xssExplicit) {
    xssScore += 5.5;
    xssReasons.push('script/JavaScript injection or browser execution');
  }
  if (concepts.xssContext) {
    xssScore += 1.5;
    xssReasons.push('browser/comment/cookie/redirect context');
  }
  if (concepts.webContext && concepts.xssExplicit) {
    xssScore += 1;
    xssReasons.push('web application context');
  }
  if (concepts.xssExplicit) {
    scores.push({ type: 'Web Attack – XSS', family: 'web_xss', score: xssScore, reasons: xssReasons });
  }

  // 3. Other Web Attack
  if (concepts.webOther) {
    scores.push({ type: 'Web Attack', family: 'web_other', score: 4.5 + (concepts.webContext ? 1 : 0) });
  }

  // 4. PortScan
  if (concepts.portScan) {
    const psReasons = ['Systematic probing of port numbers or network services'];
    if (concepts.portScanRejectedOrMultiServer) {
      psReasons.push('connection attempts across multiple servers or rejected probes');
    }
    scores.push({
      type: 'PortScan',
      family: 'portscan',
      score: 5 + (concepts.portScanRejectedOrMultiServer ? 1.5 : 0),
      reasons: psReasons,
    });
  }

  // 5. Brute Force / Web Attack – Brute Force
  let bfScore = 0;
  if (concepts.bruteForceExplicit) bfScore += 5;
  if (concepts.authAbuse) bfScore += 4;
  if (bfScore > 0) {
    const isExplicitWebBrute =
      hasPhrase(norm, 'web attack') ||
      (hasPhrase(norm, 'web application') && bfScore >= 4 && !hasPhrase(norm, 'employee login portal'));
    scores.push({
      type: isExplicitWebBrute ? 'Web Attack – Brute Force' : 'Brute Force',
      family: 'bruteforce',
      score: bfScore,
    });
  }

  // 6. DDoS vs DoS (distributed evidence takes priority; ambiguous overload without source/explicit DoS stays UNCERTAIN)
  let ddosScore = 0;
  const ddosReasons = [];
  if (concepts.ddosExplicit) {
    ddosScore += 6;
    ddosReasons.push('Explicit DDoS indicator');
  }
  if (concepts.distributedSource) {
    ddosReasons.push('Multiple traffic sources');
  }
  if (concepts.coordinatedVolume || concepts.highVolumeTraffic) {
    ddosReasons.push('Coordinated request volume');
  }
  if (concepts.serviceOverload) {
    ddosReasons.push('Server resource exhaustion and service disruption');
  }
  if (concepts.distributedSource && (concepts.coordinatedVolume || concepts.highVolumeTraffic || concepts.serviceOverload)) {
    ddosScore += 6.5;
  }
  if (ddosScore > 0) {
    scores.push({ type: 'DDoS', family: 'dos_family', score: ddosScore, reasons: ddosReasons });
  }

  let dosScore = 0;
  const dosReasons = [];
  if (concepts.dosExplicit) {
    dosScore += 5;
    dosReasons.push('Explicit DoS indicator');
  }
  if (concepts.singleSource) {
    dosReasons.push('Single or centralized traffic source');
  }
  if (concepts.highVolumeTraffic || concepts.coordinatedVolume) {
    dosReasons.push('Excessive traffic volume');
  }
  if (concepts.serviceOverload) {
    dosReasons.push('Server resource exhaustion and service disruption');
  }
  if (!concepts.distributedSource && !concepts.portScan && bfScore === 0) {
    if (concepts.singleSource && (concepts.highVolumeTraffic || concepts.coordinatedVolume || concepts.serviceOverload)) {
      dosScore += 5.5;
    } else if (!concepts.dosExplicit && (concepts.highVolumeTraffic || concepts.serviceOverload)) {
      // Ambiguous overload without single-source or explicit DoS evidence -> below threshold (UNCERTAIN)
      dosScore += 2;
    }
  }
  if (dosScore > 0 && ddosScore === 0) {
    scores.push({ type: 'DoS', family: 'dos_family', score: dosScore, reasons: dosReasons });
  }

  // 7. Bot (when botnet/infected devices are performing a distributed flood, DDoS is the primary attack)
  if (concepts.botBehavior && ddosScore === 0) {
    scores.push({
      type: 'Bot',
      family: 'bot',
      score: 5,
      reasons: ['Command-and-control or automated infected-device communication'],
    });
  } else if (concepts.botBehavior && ddosScore > 0) {
    ddosReasons.push('Botnet/infected-device infrastructure');
  }

  const infReasons = [];
  if (concepts.infiltrationExplicit) infReasons.push('explicit infiltration/lateral-movement/exploit indicator');
  if (concepts.infiltrationUnauthorizedInternal) infReasons.push('unauthorized internal network access');
  if (concepts.infiltrationCompromisedCreds) infReasons.push('compromised credentials/account');
  if (concepts.infiltrationLateralMove) infReasons.push('lateral movement between internal systems');
  if (concepts.infiltrationDataCollection) infReasons.push('unauthorized sensitive file/data collection');
  if (concepts.infiltrationUnusualInternalComm) infReasons.push('unusual internal system-to-system communication');

  const infDimensions = infReasons.length - (concepts.infiltrationExplicit ? 1 : 0);

  // Do not classify browser-based script execution as Infiltration unless internal lateral/network indicators exist
  if ((concepts.infiltrationExplicit || infDimensions > 0) && !(concepts.xssExplicit && infDimensions === 0)) {
    const infScore = (concepts.infiltrationExplicit ? 5 : 0) + infDimensions * 2;
    scores.push({ type: 'Infiltration', family: 'infiltration', score: infScore, reasons: infReasons });
  }

  scores.sort((a, b) => b.score - a.score);
  const top = scores[0];
  const runnerUp = scores[1];

  // Conflicting distinct attack families with close scores -> UNCERTAIN
  if (
    top &&
    runnerUp &&
    top.family !== runnerUp.family &&
    top.score >= 3 &&
    runnerUp.score >= 3 &&
    top.score - runnerUp.score <= 1.5
  ) {
    return {
      isUncertain: true,
      detectedAttackType: 'UNCERTAIN',
      classificationResult: 'UNCERTAIN',
      steps: [
        `The description contains mixed indicators for both ${top.type} and ${runnerUp.type}. Verify server, firewall, and authentication logs before selecting a containment action.`,
      ],
      observations: [
        `Conflicting attack behaviors detected (${top.type} vs ${runnerUp.type}); returning UNCERTAIN instead of guessing.`,
        'Text-based testing is separate from the 77-feature XGBoost model and never invents confidence scores.',
        'No automatic firewall blocking or containment actions have been executed.',
      ],
    };
  }

  if (top && top.score >= 3) {
    const reasonText =
      Array.isArray(top.reasons) && top.reasons.length > 0
        ? `Indicators found in submitted text: ${top.reasons.join(', ')}.`
        : `Behavioral indicators in the submitted text align with ${top.type}.`;
    return {
      isUncertain: false,
      detectedAttackType: top.type,
      classificationResult: 'Likely Malicious',
      steps: SOLUTIONS[top.type] || SOLUTIONS['Web Attack'],
      observations: [
        reasonText,
        'Text-based testing is separate from the 77-feature XGBoost network-flow model and does not invent confidence scores.',
        'Recommended solutions are guidance only; no real firewall blocking or system changes have been performed.',
      ],
    };
  }

  if (
    concepts.benignPositiveReasons.length > 0 &&
    (!top || top.score === 0) &&
    !concepts.serviceOverload
  ) {
    const allBenignEvidence = [...concepts.benignPositiveReasons];
    if (concepts.benignNoSuspicious) {
      allBenignEvidence.push('No suspicious access patterns');
    }
    return {
      isUncertain: false,
      detectedAttackType: 'BENIGN',
      classificationResult: 'BENIGN',
      steps: [
        'No malicious response or incident containment is required.',
        'Only review local logs if separate alerts or user reports indicate an issue.',
      ],
      observations: [
        `Evidence of legitimate activity: ${allBenignEvidence.join(', ')}.`,
        'Text-based testing is separate from the 77-feature XGBoost model and does not invent confidence scores.',
        'No firewall rules or system changes have been applied.',
      ],
    };
  }

  return {
    isUncertain: true,
    detectedAttackType: 'UNCERTAIN',
    classificationResult: 'UNCERTAIN',
    steps: [
      'Clarify the description with specific observable behaviors (such as distributed traffic overload, port probing, repeated failed logins, SQL query manipulation, or script injection) before taking action.',
    ],
    observations: [
      'The description lacks sufficient behavioral evidence to classify safely; returning UNCERTAIN instead of assuming BENIGN.',
      'Text-based testing is separate from the 77-feature XGBoost model and never invents predictions or confidence scores.',
      'No firewall blocking or containment actions have been performed.',
    ],
  };
}
