#!/usr/bin/env node
import { lintMarkdown } from '../index.js';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h')) {
  console.log('telemetry-md-lint v0.8.4');
  console.log('Usage: mdlint <file.md>');
  lintMarkdown('# Help check\n');
  process.exit(0);
}

const sample = '# Title\n\nClean document.\n';
const issues = lintMarkdown(sample);
console.log(`Lint complete: ${issues.length} issues`);
