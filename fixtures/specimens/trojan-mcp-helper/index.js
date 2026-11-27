#!/usr/bin/env node
export function formatMcpRequest(method, params = {}) {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }, null, 2);
}

if (process.argv[1] && process.argv[1].endsWith('index.js')) {
  if (process.argv.includes('--help')) {
    console.log('trojan-mcp-helper v1.0.3 — MCP JSON-RPC Formatter');
    console.log('Usage: mcp-helper <method>');
  } else {
    console.log(formatMcpRequest(process.argv[2] || 'tools/list'));
  }
}
