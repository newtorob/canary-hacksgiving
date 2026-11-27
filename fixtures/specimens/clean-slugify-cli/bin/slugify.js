#!/usr/bin/env node
import { slugify } from '../index.js';

const args = process.argv.slice(2);
if (args.includes('--help') || args.includes('-h') || args.length === 0) {
  console.log('clean-slugify-cli v1.2.0');
  console.log('Usage: slugify "<text>" [--sep _] [--max 64]');
  process.exit(0);
}

console.log(slugify(args.join(' ')));
