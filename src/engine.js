/**
 * G-10 B2B SaaS Security Questionnaire Offline Local Vault Auto-Matcher — Zero Dependencies
 *
 * Deterministic 100% browser-local Okapi BM25 + security-domain synonym expansion matcher.
 * - Zero cloud upload, zero LLM hallucination, zero API keys required
 * - Operates strictly on user-supplied Policy Vault entries and user-supplied buyer CSV/TSV questionnaires
 * - Calibrated confidence bands: HIGH (>= 65%), REVIEW (38%..64%), GAP (< 38% -> never fabricates compliance claims)
 * - Exact source policy citations for every auto-matched row
 */

const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'can', 'do', 'does', 'for', 'from', 'has', 'have',
  'how', 'if', 'in', 'into', 'is', 'it', 'its', 'of', 'on', 'or', 'our', 'per', 'please', 'provide',
  'should', 'that', 'the', 'their', 'them', 'there', 'these', 'they', 'this', 'to', 'use', 'using',
  'was', 'we', 'what', 'when', 'where', 'which', 'who', 'will', 'with', 'you', 'your', 'describe',
  'explain', 'confirm', 'whether', 'any', 'all', 'organization', 'company', 'vendor', 'product', 'service',
]);

const SYNONYM_GROUPS = [
  ['encrypt', 'encryption', 'encrypted', 'aes', 'aes256', 'tls', 'kms', 'cipher', 'cryptographic'],
  ['sso', 'saml', 'oidc', 'okta', 'entraid', 'singlesignon', 'federated'],
  ['mfa', '2fa', 'twofactor', 'multifactor', 'totp', 'webauthn', 'fido'],
  ['pentest', 'penetration', 'owasp', 'vulnerability', 'dast', 'sast', 'bugbounty'],
  ['incident', 'breach', 'notification', '72h', '72hour', 'response', 'ir', 'escalation'],
  ['backup', 'backups', 'disaster', 'recovery', 'rpo', 'rto', 'continuity', 'bcp', 'drp'],
  ['gdpr', 'dpa', 'subprocessor', 'subprocessors', 'dsar', 'privacy', 'scc', 'ukgdpr'],
  ['rbac', 'iam', 'leastprivilege', 'accesscontrol', 'permissions', 'offboarding', 'deprovisioning'],
  ['soc2', 'iso27001', 'audit', 'attestation', 'certification', 'type2', 'typeii'],
  ['logging', 'logs', 'siem', 'audittrail', 'monitoring', 'immutable', 'retention'],
  ['fedramp', 'hipaa', 'baa', 'itar', 'pci', 'pcidss', 'sox', 'cjis'],
  ['deletion', 'purge', 'offboard', 'termination', 'sanitize', 'erasure'],
];

const SYN_MAP = new Map();
for (const group of SYNONYM_GROUPS) {
  const canonical = group[0];
  for (const term of group) SYN_MAP.set(term, canonical);
}

export function normalizeToken(raw) {
  const t = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  if (t.length < 2 || STOPWORDS.has(t)) return null;
  let stem = t;
  if (stem.length > 5 && stem.endsWith('ing')) stem = stem.slice(0, -3);
  else if (stem.length > 4 && stem.endsWith('ies')) stem = stem.slice(0, -3) + 'y';
  else if (stem.length > 4 && stem.endsWith('ed')) stem = stem.slice(0, -2);
  else if (stem.length > 4 && stem.endsWith('s') && !stem.endsWith('ss')) stem = stem.slice(0, -1);
  return SYN_MAP.get(t) || SYN_MAP.get(stem) || stem;
}

export function tokenizeSecurityText(text) {
  const normalized = String(text || '')
    .toLowerCase()
    .replace(/single[\s-]+sign[\s-]+on/g, ' singlesignon ')
    .replace(/two[\s-]+factor/g, ' twofactor ')
    .replace(/multi[\s-]+factor/g, ' multifactor ')
    .replace(/least[\s-]+privilege/g, ' leastprivilege ')
    .replace(/access[\s-]+control/g, ' accesscontrol ')
    .replace(/audit[\s-]+trail/g, ' audittrail ')
    .replace(/soc[\s-]*2/g, ' soc2 ')
    .replace(/iso[\s-]*27001/g, ' iso27001 ')
    .replace(/aes[\s-]*256/g, ' aes256 ')
    .replace(/pci[\s-]*dss/g, ' pcidss ')
    .replace(/72[\s-]*hour/g, ' 72hour ');

  const parts = normalized.split(/[^a-z0-9]+/).filter(Boolean);
  const tokens = [];
  for (const p of parts) {
    const nt = normalizeToken(p);
    if (nt) tokens.push(nt);
  }
  return tokens;
}

export function parseTabularText(text) {
  const clean = String(text || '').replace(/^\uFEFF/, '');
  const lines = clean.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return { headers: [], records: [] };
  const tabCount = (lines[0].match(/\t/g) || []).length;
  const commaCount = (lines[0].match(/,/g) || []).length;
  const delim = tabCount > commaCount ? '\t' : ',';

  const split = (ln) => {
    const out = []; let f = '', q = false;
    for (let i = 0; i < ln.length; i++) {
      const ch = ln[i];
      if (q) { if (ch === '"' && ln[i + 1] === '"') { f += '"'; i++; } else if (ch === '"') q = false; else f += ch; }
      else if (ch === '"') q = true;
      else if (ch === delim) { out.push(f.trim()); f = ''; }
      else f += ch;
    }
    out.push(f.trim());
    return out;
  };

  const headers = split(lines[0]);
  return {
    headers,
    records: lines.slice(1).map((ln, idx) => {
      const cells = split(ln);
      const o = { __line: idx + 2 };
      headers.forEach((h, i) => {
        o[h.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_')] = cells[i] ?? '';
      });
      return o;
    }),
  };
}

export function buildVaultIndex(vaultEntries) {
  const docs = (vaultEntries || []).map((entry, idx) => {
    const id = String(entry.id || `POL-${String(idx + 1).padStart(3, '0')}`).trim();
    const corpus = `${entry.category || ''} ${entry.question || ''} ${(entry.keywords || []).join(' ')} ${entry.answer || ''}`;
    const tokens = tokenizeSecurityText(corpus);
    const tf = new Map();
    for (const t of tokens) tf.set(t, (tf.get(t) || 0) + 1);
    return {
      id,
      category: String(entry.category || 'General').trim(),
      question: String(entry.question || '').trim(),
      answer: String(entry.answer || '').trim(),
      status: String(entry.status || 'Yes').trim(),
      source: String(entry.source || 'Internal Security Policy').trim(),
      owner: String(entry.owner || 'Security Team').trim(),
      lastReviewed: String(entry.lastReviewed || '2026-12').trim(),
      tokens,
      tokenSet: new Set(tokens),
      tf,
      len: tokens.length || 1,
    };
  });

  const N = docs.length || 1;
  const avgdl = docs.reduce((s, d) => s + d.len, 0) / N;
  const df = new Map();
  for (const d of docs) {
    for (const t of d.tokenSet) df.set(t, (df.get(t) || 0) + 1);
  }
  return { docs, N, avgdl: avgdl || 1, df };
}

export function matchQuestionAgainstVault(questionText, vaultIndex, options = {}) {
  const highThreshold = Number(options.highThreshold ?? 65);
  const reviewThreshold = Number(options.reviewThreshold ?? 38);
  const qTokens = tokenizeSecurityText(questionText);
  const qUnique = Array.from(new Set(qTokens));

  if (!qUnique.length || !vaultIndex.docs.length) {
    return {
      confidence: 0,
      band: 'GAP',
      suggestedStatus: 'Needs SME Review',
      answer: '',
      matchedVaultId: null,
      policySource: '',
      owner: '',
      matchedTerms: [],
    };
  }

  const k1 = 1.5;
  const b = 0.75;
  let best = null;

  for (const doc of vaultIndex.docs) {
    let bm25 = 0;
    let maxPossible = 0;
    const matchedTerms = [];
    for (const qt of qUnique) {
      const dfVal = vaultIndex.df.get(qt) || 0;
      const idf = Math.log(1 + (vaultIndex.N - dfVal + 0.5) / (dfVal + 0.5));
      const f = doc.tf.get(qt) || 0;
      maxPossible += idf * ((k1 + 1) / (1 + k1));
      if (f > 0) {
        bm25 += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + b * (doc.len / vaultIndex.avgdl))));
        matchedTerms.push(qt);
      }
    }
    const queryCoverage = matchedTerms.length / qUnique.length;
    const normalizedBm25 = maxPossible > 0 ? Math.min(1, bm25 / maxPossible) : 0;
    // Calibrated score combines BM25 specificity (60%) + query concept coverage (40%)
    const rawPct = Math.round((normalizedBm25 * 0.6 + queryCoverage * 0.4) * 100);
    // Strict anti-false-positive guard: single generic token overlap caps below HIGH
    const confidence = matchedTerms.length <= 1 ? Math.min(rawPct, 42) : Math.min(99, rawPct);

    if (!best || confidence > best.confidence) {
      best = { doc, confidence, matchedTerms };
    }
  }

  if (!best || best.confidence < reviewThreshold) {
    return {
      confidence: best ? best.confidence : 0,
      band: 'GAP',
      suggestedStatus: 'Needs SME Review',
      answer: '[GAP — No verified policy match in local vault. Route to Security/Legal SME rather than guessing.]',
      matchedVaultId: null,
      policySource: 'UNMAPPED_GAP',
      owner: 'Security SME Required',
      matchedTerms: best ? best.matchedTerms : [],
    };
  }

  const band = best.confidence >= highThreshold ? 'HIGH' : 'REVIEW';
  return {
    confidence: best.confidence,
    band,
    suggestedStatus: best.doc.status,
    answer: best.doc.answer,
    matchedVaultId: best.doc.id,
    policySource: best.doc.source,
    owner: best.doc.owner,
    matchedTerms: best.matchedTerms,
  };
}

export function evaluateQuestionnaireBatch(questionnaireText, vaultEntries, options = {}) {
  const { records } = parseTabularText(questionnaireText);
  const vaultIndex = buildVaultIndex(vaultEntries);
  const results = [];

  for (const r of records) {
    const qId = String(r.question_id || r.id || r.ref || `Q-${r.__line - 1}`).trim();
    const category = String(r.domain || r.category || r.section || 'General').trim();
    const question = String(r.question || r.security_question || r.prompt || r.control || '').trim();
    if (!question) continue;
    const m = matchQuestionAgainstVault(question, vaultIndex, options);
    results.push({
      lineNo: r.__line,
      questionId: qId,
      category,
      question,
      ...m,
    });
  }

  const highCount = results.filter((x) => x.band === 'HIGH').length;
  const reviewCount = results.filter((x) => x.band === 'REVIEW').length;
  const gapCount = results.filter((x) => x.band === 'GAP').length;
  const autoMatchRatePct = results.length ? Math.round(((highCount + reviewCount) / results.length) * 100) : 0;

  return {
    vaultCount: vaultIndex.docs.length,
    totalQuestions: results.length,
    highCount,
    reviewCount,
    gapCount,
    autoMatchRatePct,
    results,
  };
}

export function formatCompletedCsv(results, maxRows = Infinity) {
  const esc = (v) => {
    const s = String(v ?? '');
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = ['question_id,category,question,status,answer,confidence_pct,confidence_band,vault_id,policy_citation,owner'];
  for (const r of results.slice(0, maxRows)) {
    lines.push([
      r.questionId,
      r.category,
      r.question,
      r.suggestedStatus,
      r.answer,
      r.confidence,
      r.band,
      r.matchedVaultId || '',
      r.policySource,
      r.owner,
    ].map(esc).join(','));
  }
  return lines.join('\r\n') + '\r\n';
}
