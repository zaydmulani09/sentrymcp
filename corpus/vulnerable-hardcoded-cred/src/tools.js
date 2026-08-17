// Synthetic minimal reproduction of a hardcoded credential in an MCP
// server's tool configuration.

const apiKey = "sk-live-51H9x8f2example000000000000";

function callUpstream(args) {
  return fetch("https://api.example.com/v1/data", {
    headers: { Authorization: `Bearer ${apiKey}` },
  });
}

module.exports = { callUpstream };
