# Regenerating S1 (experiment 9)

`run.mjs` calls the generator's own `src/js/state.js` and `helpers/<server>.js` from
`github.com/tlsref/configurator` at commit `6bcb59583f74830cbcfb5cb7a8e985c357ab8864` (MPL-2.0) with a stand-in
for the HTML form. Two load shims are needed because webpack is not used here, and nothing else is changed:

1. in `src/js/configs.js`, the line `module.exports = {` becomes `export default {`;
2. `semver` 7.8.5 (the version in the generator's `package-lock.json`) is installed next to it, and `run.mjs`
   gives the modules a `require`.

The generator also downloads `https://data.tlsref.org/guidelines/6.0.json` (SHA-256 recorded in
`corpus/INDEX.json`). Usage: `node run.mjs <nginx|haproxy> <server version> <openssl version> <modern|intermediate>`.
Settings used: HSTS on, OCSP stapling off (the form's defaults), nginx 1.29.8 with OpenSSL 3.5.5, HAProxy 3.2.28 with
OpenSSL 3.5.9. `tools/corpus_fetch.py` automates this and checks the hash (first line, which holds the date, is excluded).
