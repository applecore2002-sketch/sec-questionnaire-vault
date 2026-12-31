#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { evaluateQuestionnaireBatch } from '../src/engine.js';

function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      const k = argv[i].slice(2);
      const nx = argv[i + 1];
      if (!nx || nx.startsWith('--')) o[k] = true;
      else { o[k] = nx; i++; }
    }
  }
  return o;
}

export function validateVaultSchema(entries) {
  const errors = [];
  if (!Array.isArray(entries) || entries.length === 0) {
    return ['Policy vault JSON must be a non-empty array of policy entries'];
  }
  entries.forEach((e, idx) => {
    if (!e || typeof e !== 'object') errors.push(`Entry #${idx + 1}: must be an object`);
    else {
      if (!String(e.question || '').trim()) errors.push(`Entry #${idx + 1} (${e.id || 'no-id'}): missing question`);
      if (!String(e.answer || '').trim()) errors.push(`Entry #${idx + 1} (${e.id || 'no-id'}): missing answer`);
    }
  });
  return errors;
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('sec-questionnaire-check.mjs')) {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.vault) {
    console.log('Usage: sec-questionnaire-check --vault policy-vault.json [--input questionnaire.csv] [--min-high 65] [--fail-on-gap]');
    process.exit(args.help ? 0 : 1);
  }
  const vault = JSON.parse(fs.readFileSync(path.resolve(args.vault), 'utf8'));
  const schemaErrors = validateVaultSchema(vault);
  if (schemaErrors.length) {
    console.error('VAULT_SCHEMA_ERRORS:\n' + schemaErrors.join('\n'));
    process.exit(1);
  }
  if (!args.input) {
    console.log(`VAULT_OK entries=${vault.length}`);
    process.exit(0);
  }
  const csv = fs.readFileSync(path.resolve(args.input), 'utf8');
  const res = evaluateQuestionnaireBatch(csv, vault, { highThreshold: Number(args['min-high'] || 65) });
  console.log(`SECVAULT_CHECK total=${res.totalQuestions} high=${res.highCount} review=${res.reviewCount} gap=${res.gapCount} coverage=${res.autoMatchRatePct}%`);
  if (args['fail-on-gap'] && res.gapCount > 0) process.exit(1);
}
