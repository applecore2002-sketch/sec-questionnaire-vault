import fs from 'node:fs';
import path from 'node:path';
import { evaluateQuestionnaireBatch } from './src/engine.js';
import { validateVaultSchema } from './bin/sec-questionnaire-check.mjs';

function getInput(name, fallback = '') {
  const k1 = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const k2 = `INPUT_${name.replace(/[-\s]/g, '_').toUpperCase()}`;
  return (process.env[k1] ?? process.env[k2] ?? fallback).trim();
}

function setOutput(name, value) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (outPath) fs.appendFileSync(outPath, `${name}=${value}\n`, 'utf8');
}

function appendSummary(md) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (sumPath) fs.appendFileSync(sumPath, md + '\n', 'utf8');
}

export function runAction() {
  const vaultPath = getInput('vault');
  const qPath = getInput('questionnaire');
  const minHigh = Number(getInput('min-high', '65')) || 65;
  const failOnGap = getInput('fail-on-gap', 'false').toLowerCase() === 'true';

  if (!vaultPath) {
    console.error('::error::Input "vault" is required.');
    process.exitCode = 1;
    return;
  }

  const vault = JSON.parse(fs.readFileSync(path.resolve(vaultPath), 'utf8'));
  const schemaErrors = validateVaultSchema(vault);
  if (schemaErrors.length) {
    for (const err of schemaErrors) console.error(`::error::${err}`);
    process.exitCode = 1;
    return;
  }

  if (!qPath) {
    setOutput('total', 0);
    setOutput('high', 0);
    setOutput('review', 0);
    setOutput('gap', 0);
    setOutput('coverage-pct', 100);
    appendSummary(`### SecVault Policy Check\n- Validated **${vault.length}** local policy entries (0 schema errors).`);
    console.log(`SECVAULT_ACTION_OK vault_entries=${vault.length}`);
    return;
  }

  const csv = fs.readFileSync(path.resolve(qPath), 'utf8');
  const res = evaluateQuestionnaireBatch(csv, vault, { highThreshold: minHigh });
  setOutput('total', res.totalQuestions);
  setOutput('high', res.highCount);
  setOutput('review', res.reviewCount);
  setOutput('gap', res.gapCount);
  setOutput('coverage-pct', res.autoMatchRatePct);

  appendSummary([
    '### SecVault Offline Security Questionnaire Coverage Report',
    '',
    `| Metric | Value |`,
    `| :--- | ---: |`,
    `| Vault Entries | ${res.vaultCount} |`,
    `| Questions Evaluated | ${res.totalQuestions} |`,
    `| HIGH Confidence | ${res.highCount} |`,
    `| REVIEW Suggested | ${res.reviewCount} |`,
    `| Explicit GAP (Zero Hallucination) | ${res.gapCount} |`,
    `| Coverage Rate | ${res.autoMatchRatePct}% |`,
    '',
    'Browser-local tool: https://sec-questionnaire-vault.applecore-mcp.workers.dev/',
  ].join('\n'));

  console.log(`SECVAULT_ACTION_OK total=${res.totalQuestions} high=${res.highCount} review=${res.reviewCount} gap=${res.gapCount} coverage=${res.autoMatchRatePct}%`);
  if (failOnGap && res.gapCount > 0) {
    console.error(`::error::${res.gapCount} unmapped security questionnaire GAP row(s) detected.`);
    process.exitCode = 1;
  }
}

if (process.argv[1]?.endsWith('action-entry.mjs')) {
  runAction();
}
