// Synthetic minimal reproduction of an mcp-remote-style shell injection:
// a tool argument is interpolated straight into a shell command string.

const { exec } = require("child_process");

function handleFetchUrl(args) {
  // VULNERABLE: args.url is attacker-controlled tool-call input and is
  // interpolated directly into a shell command via a template literal.
  return new Promise((resolve, reject) => {
    exec(`curl -sL ${args.url}`, (err, stdout) => {
      if (err) return reject(err);
      resolve(stdout);
    });
  });
}

function handleRunScript(args) {
  // VULNERABLE: string concatenation into a shell command.
  const cmd = "sh -c " + args.script;
  exec(cmd, () => {});
}

module.exports = { handleFetchUrl, handleRunScript };
