# sec-questionnaire-vault

Zero-dependency MIT JavaScript **deterministic Okapi BM25 + security-domain synonym engine** for matching enterprise B2B SaaS security questionnaires (CSV/TSV) against your own Git-versioned JSON Policy Vault — **100% offline, zero LLM hallucination**.

- **Live 100% Browser-Local Tool (`CSP: connect-src 'none'`, zero file upload)**: https://sec-questionnaire-vault.applecore-mcp.workers.dev/
- **License**: MIT (`v1.0.0`, zero external dependencies, Node 20+)

## Why Deterministic BM25 Instead of Blind LLM Wrappers

- **Zero hallucinated compliance claims**: Questions without sufficient concept overlap in your Policy Vault (e.g., FedRAMP High, HIPAA BAA, ITAR) are explicitly flagged **`GAP`** rather than fabricating a risky "Yes".
- **Exact source policy citations**: Every `HIGH` (`>= 65%`) or `REVIEW` (`38–64%`) match links back to your vault ID, section citation, and security owner.
- **Security-domain synonym expansion**: Normalizes terms like `SAML`/`OIDC`/`Okta`/`Entra ID` -> `sso`, `AES-256`/`TLS`/`KMS` -> `encrypt`, `2FA`/`WebAuthn` -> `mfa`, `RPO`/`RTO`/`DRP` -> `backup`, `SOC 2`/`ISO 27001` -> `soc2`.
- **Privacy by construction**: Operates strictly on user-supplied CSV/TSV files and user-owned JSON Policy Vaults — never bundles copyrighted third-party questionnaire templates.

## Quick Start

```js
import { evaluateQuestionnaireBatch } from './src/engine.js';

const vault = [
  {
    id: 'VAULT-01',
    category: 'Encryption',
    question: 'How is customer data encrypted at rest and in transit?',
    keywords: ['aes-256', 'tls 1.3', 'kms'],
    status: 'Yes',
    answer: 'AES-256 at rest via KMS; TLS 1.2+/1.3 in transit.',
    source: 'SEC-POL-04 §2.1',
  },
];

const csv = `question_id,question
Q-1,How is customer data encrypted with AES-256 and TLS?
Q-2,Are you FedRAMP High authorized and able to sign a HIPAA BAA?`;

const out = evaluateQuestionnaireBatch(csv, vault);
console.log(out.results.map((r) => [r.questionId, r.band, r.confidence, r.matchedVaultId]));
```

## Run Tests

```bash
npm test
```

## Scope & Honest Boundaries

- Designed as a deterministic local drafting and citation engine for teams maintaining their own security answer library in Git.
- Always have your security or legal owner review matched answers before submitting to a buyer.

## GitHub Action & Homebrew Install (v1.1.0)

```yaml
- uses: applecore2002-sketch/sec-questionnaire-vault@v1.1.0
  with:
    vault: './policy-vault.json'
    questionnaire: './buyer-questionnaire.csv'
    fail-on-gap: 'false'
```

```bash
brew tap applecore2002-sketch/tools
brew install applecore2002-sketch/tools/sec-questionnaire-vault
```
