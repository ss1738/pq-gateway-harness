import { createRequire } from "node:module";
globalThis.require = createRequire(import.meta.url);
import fs from 'node:fs';
const [,, server, version, openssl, config] = process.argv;
const els = {
  'form-generator': { elements: { config: {value: config}, server: {value: server}, guideline: {value: ''},
      version: {value: version}, openssl: {value: openssl}, hsts: {checked: true}, ocsp: {checked: false} } },
  gitrev: { value: '' },
};
globalThis.document = { getElementById: (id) => els[id], location: new URL('https://configurator.tlsref.org/') };
const real = globalThis.fetch;
globalThis.fetch = async (u) => { const r = await real(u); if (r.ok) fs.writeFileSync('guideline-fetched.json', await r.clone().text()); return r; };
const state = (await import('./js/state.js')).default;
const tpl = (await import(`./js/helpers/${server}.js`)).default;
const s = await state();
process.stdout.write(tpl(s.form, s.output));
