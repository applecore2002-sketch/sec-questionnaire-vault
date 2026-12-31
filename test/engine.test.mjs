import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { evaluateQuestionnaireBatch } from '../src/engine.js';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

test('BM25 matches encryption and flags unmapped FedRAMP as GAP', () => {
  const vault = [{ id: 'V1', category: 'Crypto', question: 'Data encryption', keywords: ['aes256', 'tls'], status: 'Yes', answer: 'AES-256 at rest and TLS 1.3 in transit.', source: 'POL-1' }];
  const csv = 'question_id,question\nQ1,How is data encrypted with AES-256 and TLS?\nQ2,Are you FedRAMP High and ITAR certified?';
  const res = evaluateQuestionnaireBatch(csv, vault);
  assert.equal(res.results[0].matchedVaultId, 'V1');
  assert.equal(res.results[1].band, 'GAP');
});

test('MIT CLI and GitHub Action entrypoint validate vault and write step summary', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'secvault-act-'));
  const vaultP = path.join(tmp, 'vault.json');
  const csvP = path.join(tmp, 'q.csv');
  const sumP = path.join(tmp, 'summary.md');
  const outP = path.join(tmp, 'output.txt');
  fs.writeFileSync(vaultP, JSON.stringify([{ id: 'V1', question: 'Encryption', keywords: ['aes256', 'tls'], answer: 'AES-256 + TLS 1.3', source: 'SEC-01' }]), 'utf8');
  fs.writeFileSync(csvP, 'question_id,question\nQ1,How is data encrypted with AES-256 and TLS?\nQ2,Are you FedRAMP High?\n', 'utf8');
  const cliOut = execFileSync(process.execPath, [path.join(ROOT, 'bin', 'sec-questionnaire-check.mjs'), '--vault', vaultP, '--input', csvP], { encoding: 'utf8' });
  assert.ok(cliOut.includes('SECVAULT_CHECK total=2'));
  execFileSync(process.execPath, [path.join(ROOT, 'action-entry.mjs')], {
    env: { ...process.env, INPUT_VAULT: vaultP, INPUT_QUESTIONNAIRE: csvP, INPUT_FAIL_ON_GAP: 'false', GITHUB_STEP_SUMMARY: sumP, GITHUB_OUTPUT: outP },
    stdio: 'pipe',
  });
  assert.ok(fs.readFileSync(sumP, 'utf8').includes('SecVault Offline Security Questionnaire Coverage Report'));
  assert.ok(fs.readFileSync(outP, 'utf8').includes('gap=1'));
  fs.rmSync(tmp, { recursive: true, force: true });
});
