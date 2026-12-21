// VULNLAB - deliberately vulnerable test app (authored for pipeline validation)
const http = require('http');

// VULN-9: prototype pollution via recursive merge of untrusted JSON
function merge(target, source) {
  for (const key in source) {
    if (source[key] && typeof source[key] === 'object'
        && target[key] && typeof target[key] === 'object') {
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function applyUserSettings(userJson) {
  const defaults = { theme: 'dark' };
  const settings = JSON.parse(userJson);
  return merge(defaults, settings); // attacker-controlled keys reach merge()
}

// VULN-10: SSRF - user-supplied URL fetched server-side
function fetchRemote(req, res) {
  const target = req.query.url;
  http.get(target, (r) => { r.pipe(res); });
}

// VULN-11: Electron insecure webPreferences
const { BrowserWindow } = require('electron');
function createWindow() {
  return new BrowserWindow({
    width: 800,
    height: 600,
    webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false }
  });
}

// VULN-12: dynamic function construction from a caller-supplied template
function compileTemplate(tpl) {
  return new Function('return ' + tpl);
}

// VULN-13: unsafe HTML injection, request data assigned to innerHTML
function renderComment(req, el) {
  el.innerHTML = req.query.comment;
}

module.exports = { merge, applyUserSettings, fetchRemote, createWindow, compileTemplate, renderComment };
