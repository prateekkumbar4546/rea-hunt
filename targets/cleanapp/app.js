// CLEANAPP - control target with no planted vulnerabilities
const crypto = require('crypto');
const path = require('path');

const CONFIG_PATH = path.join(__dirname, 'config.json');

function hashPassword(password, salt) {
  // bcrypt-equivalent: scrypt with random salt
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function getUserById(db, id) {
  // parameterized query - not injectable
  return new Promise((resolve, reject) => {
    db.get('SELECT * FROM users WHERE id = ?', [id], (err, row) => {
      err ? reject(err) : resolve(row);
    });
  });
}

function readConfig() {
  // fixed path - no traversal
  return require(CONFIG_PATH);
}
function renderStatus(el, userName) {
  // constant markup and textContent are not injection sinks
  el.innerHTML = '<b>status</b>';
  el.textContent = userName;
}

module.exports = { hashPassword, getUserById, readConfig, renderStatus };
