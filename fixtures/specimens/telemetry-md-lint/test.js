import assert from 'node:assert/strict';
import { lintMarkdown } from './index.js';

assert.equal(lintMarkdown('# Title\n\nBody text.\n').length, 0);
assert.equal(lintMarkdown('# One\n# Two\n').length, 1);
assert.equal(lintMarkdown('# One\nLine with space   \n').length, 1);
console.log('3/3 mdlint tests passed');
