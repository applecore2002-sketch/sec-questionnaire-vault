import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateQuestionnaireBatch } from '../src/engine.js';
test('BM25 matches encryption and flags unmapped FedRAMP as GAP', () => {
  const vault = [{ id: 'V1', category: 'Crypto', question: 'Data encryption', keywords: ['aes256', 'tls'], status: 'Yes', answer: 'AES-256 at rest and TLS 1.3 in transit.', source: 'POL-1' }];
  const csv = 'question_id,question\nQ1,How is data encrypted with AES-256 and TLS?\nQ2,Are you FedRAMP High and ITAR certified?';
  const res = evaluateQuestionnaireBatch(csv, vault);
  assert.equal(res.results[0].matchedVaultId, 'V1');
  assert.equal(res.results[1].band, 'GAP');
});
