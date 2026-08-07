// Patched version: uses execFile with an argument array instead of a
// shell string, so tool-call input can never be interpreted by a shell.

const { execFile } = require("child_process");

function handleFetchUrl(args) {
  return new Promise((resolve, reject) => {
    execFile("curl", ["-sL", args.url], (err, stdout) => {
      if (err) return reject(err);
      resolve(stdout);
    });
  });
}

module.exports = { handleFetchUrl };
