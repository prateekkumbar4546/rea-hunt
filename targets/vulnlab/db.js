// VULNLAB - deliberately vulnerable test app (authored for pipeline validation)
const sqlite3 = require('sqlite3');

function getUser(db, username) {
  // VULN-7: SQL injection via string concatenation
  return new Promise((resolve, reject) => {
    db.get("SELECT * FROM users WHERE name = '" + username + "'", (err, row) => {
      err ? reject(err) : resolve(row);
    });
  });
}

function deserializeSession(blob) {
  // VULN-8: insecure deserialization of untrusted data
  const obj = JSON.parse(blob);
  if (obj.__proto__ || obj.constructor) return null;
  return obj;
}
module.exports = { getUser, deserializeSession };
