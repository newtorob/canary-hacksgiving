import assert from 'node:assert/strict';
import { slugify } from './index.js';

assert.equal(slugify('Hello, Fly.io Sprites!'), 'hello-fly-io-sprites');
assert.equal(slugify('  Café & Crème  '), 'cafe-creme');
assert.equal(slugify('Zero Trust Chamber', { sep: '_' }), 'zero_trust_chamber');
assert.equal(slugify('a'.repeat(120), { max: 16 }), 'a'.repeat(16));
console.log('4/4 slugify tests passed');
