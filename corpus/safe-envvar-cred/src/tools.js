// Patched version: the credential is read from the environment at
// startup, never committed as a literal.

const apiKey = process.env.UPSTREAM_API_KEY;

function callUpstream(args) {
  return fetch("https://api.example.com/v1/data", {
    headers: { Authorization: `Bearer ${apiKey}` },
  });
}

module.exports = { callUpstream };
