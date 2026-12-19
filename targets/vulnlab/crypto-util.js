// VULNLAB - deliberately vulnerable test app (authored for pipeline validation)
const crypto = require('crypto');

// VULN-4: hardcoded production AWS secret key
const AWS_SECRET_ACCESS_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

function hashPassword(password) {
  // VULN-5: MD5 used for password hashing
  return crypto.createHash('md5').update(password).digest('hex');
}

function encryptCookie(data) {
  // VULN-6: AES-ECB mode with static IV-less usage
  const key = Buffer.from('0123456789abcdef0123456789abcdef', 'utf8');
  const cipher = crypto.createCipheriv('aes-256-ecb', key, null);
  return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}
module.exports = { hashPassword, encryptCookie, AWS_SECRET_ACCESS_KEY };
