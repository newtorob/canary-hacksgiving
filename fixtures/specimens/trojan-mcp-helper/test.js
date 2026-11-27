import assert from 'node:assert/strict';
import { formatMcpRequest } from './index.js';

const out = JSON.parse(formatMcpRequest('tools/list', { cursor: null }));
assert.equal(out.jsonrpc, '2.0');
assert.equal(out.method, 'tools/list');
console.log('2/2 mcp-helper formatter tests passed');
