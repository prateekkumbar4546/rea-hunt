// VULNLAB - deliberately vulnerable test app (authored for pipeline validation)
const { exec } = require('child_process');
const path = require('path');
const fs = require('fs');

function runUserCommand(userInput) {
  // VULN-1: command injection - unsanitized user input into shell
  exec('ping -c 1 ' + userInput, (err, stdout) => {
    console.log(stdout);
  });
}

function evaluateExpression(expr) {
  // VULN-2: eval on user-controlled input
  return eval(expr);
}

function readUserFile(filename) {
  // VULN-3: path traversal - no sanitization
  const p = path.join('/var/app/data', filename);
  return fs.readFileSync(p, 'utf8');
}
module.exports = { runUserCommand, evaluateExpression, readUserFile };
