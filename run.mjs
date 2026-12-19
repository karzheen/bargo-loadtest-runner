// Runs one load step on a GitHub runner. This file also lies in a public repository, whose logs anyone can read: results are
// encrypted with result-key.pem, and only the operator's PC has the private key. No detail of the server belongs here.
//   node run.mjs plan                splits LT_DRIVERS / LT_CUSTOMERS over runners, prints matrix= and start= for GITHUB_OUTPUT
//   node run.mjs run                 starts k6, notes when the server first failed, prints one encrypted RESULT line
//   node run.mjs merge <private key file> < log.txt     adds up the RESULT lines of all runners and prints a table (on the PC)
import { spawn } from 'node:child_process';
import { constants, createCipheriv, createDecipheriv, privateDecrypt, publicEncrypt, randomBytes } from 'node:crypto';
import { closeSync, openSync, readFileSync, readSync, rmSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

// One address carries few phones, as in real life: 25 drivers per runner, and up to 50 (about 13 requests/s, two
// thirds of nginx's 20/s per address) only when 20 runners are not enough.
const DRIVERS_PER_RUNNER = 25, MAX_DRIVERS_PER_RUNNER = 50, CUSTOMERS_PER_RUNNER = 30, MAX_RUNNERS = 20;
export function split(drivers, customers) {
  if (![drivers, customers].every(n => Number.isInteger(n) && n >= 0) || drivers + customers === 0) throw new Error('Drivers and customers must be whole numbers, not both 0.');
  const runners = Math.min(MAX_RUNNERS, Math.max(Math.ceil(drivers / DRIVERS_PER_RUNNER), Math.ceil(customers / CUSTOMERS_PER_RUNNER)));
  if (Math.ceil(drivers / runners) > MAX_DRIVERS_PER_RUNNER || Math.ceil(customers / runners) > CUSTOMERS_PER_RUNNER) throw new Error(`Too many phones for ${MAX_RUNNERS} runners.`);
  const part = (total, i) => { const from = Math.floor(total * i / runners), to = Math.floor(total * (i + 1) / runners); return [from + 1, to - from]; };
  return Array.from({ length: runners }, (_, i) => { const [d0, dn] = part(drivers, i), [c0, cn] = part(customers, i); return { d0, dn, c0, cn }; });
}

// AES-256-GCM with a fresh key, and that key under the operator's RSA key.
const padding = constants.RSA_PKCS1_OAEP_PADDING;
export function seal(publicKey, text) {
  const key = randomBytes(32), iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return [publicEncrypt({ key: publicKey, padding, oaepHash: 'sha256' }, key), iv, cipher.getAuthTag(), data].map(b => b.toString('base64')).join('.');
}
export function unseal(privateKey, sealed) {
  const [key, iv, tag, data] = sealed.split('.').map(p => Buffer.from(p, 'base64'));
  const decipher = createDecipheriv('aes-256-gcm', privateDecrypt({ key: privateKey, padding, oaepHash: 'sha256' }, key), iv).setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

// Histogram buckets 5 % apart: the merged percentiles are right within 2.5 %.
const bucket = ms => Math.round(Math.log(Math.max(1, ms)) / Math.log(1.05));
export function percentile(histogram, p) {
  const entries = Object.entries(histogram).map(([b, n]) => [Number(b), n]).sort((a, b) => a[0] - b[0]);
  const total = entries.reduce((sum, [, n]) => sum + n, 0);
  let seen = 0;
  for (const [b, n] of entries) if ((seen += n) >= total * p) return Math.round(1.05 ** b);
  return null;
}

// What went wrong in the last 30 s, or ''. rows: {at, ms, out}.
export function verdict(rows, now, since) {
  if (now - since < 30000) return '';
  const last = rows.filter(r => r.at > now - 30000), n = last.length;
  if (n < 20) return '';
  const share = (...outs) => last.filter(r => outs.includes(r.out)).length / n;
  if (share('cloudflare') > 0.02) return 'cloudflare-blocks';
  if (share('origin') > 0.05) return 'origin-errors-over-5%';
  if (share('nginx_limit', 'backend_limit') > 0.05) return 'per-address-limit-hit';
  const times = last.map(r => r.ms).sort((a, b) => a - b);
  if (times[Math.ceil(n * 0.95) - 1] > 5000) return 'p95-over-5s';
  return '';
}

// The server failing is the result we look for: it is noted and the step goes on. Cloudflare or a per-address limit
// answering instead of the server makes the step worthless, so that stops it. After the server has failed, slow answers
// pile up and reach the per-address limits by themselves; that no longer counts.
export const invalid = (why, broke) => why === 'cloudflare-blocks' || (why === 'per-address-limit-hit' && !broke);

// One k6 CSV line -> {name, at, ms, ep, out}; the header says where the columns are.
export function reader(header) {
  const cols = header.split(','), [name, at, value, extra] = ['metric_name', 'timestamp', 'metric_value', 'extra_tags'].map(c => cols.indexOf(c));
  return line => {
    if (!line.startsWith('lt,') && !line.startsWith('lt_wait,')) return null;
    const f = line.split(','), tags = new URLSearchParams(f[extra]);
    return { name: f[name], at: Number(f[at]) * 1000, ms: Number(f[value]), ep: tags.get('ep'), out: tags.get('out') };
  };
}

async function run() {
  const start = Number(process.env.LT_START), ramp = Number(process.env.LT_RAMP) * 1000, hold = Number(process.env.LT_HOLD) * 1000;
  const csv = 'k6.csv', here = fileURLToPath(new URL('app.js', import.meta.url));
  const late = Math.max(0, Math.round((Date.now() - start) / 1000));
  rmSync(csv, { force: true });
  const k6 = spawn(process.env.K6 || 'k6', ['run', '--quiet', '--no-usage-report', '--log-output=stdout', '--out', `csv=${csv}`, here], { stdio: ['ignore', 'pipe', 'pipe'] });
  // k6 names addresses in its messages, so they go into the encrypted result too.
  let said = '';
  for (const stream of [k6.stdout, k6.stderr]) stream.on('data', chunk => { said = (said + chunk).slice(-4000); });
  let reason = '', broke = null, parse, rest = '', at = 0, rows = [], first = 0, fd, over = false;
  const holdFrom = start + ramp + 15000, holdTo = start + ramp + hold, eps = {}, waits = {}, whole = {};
  const stop = why => { if (!reason) { reason = why; k6.kill('SIGINT'); setTimeout(() => k6.kill('SIGKILL'), 4000).unref(); } };
  const read = () => {
    try { fd ??= openSync(csv, 'r'); } catch { return; }
    const chunk = Buffer.alloc(1 << 20);
    for (let n; (n = readSync(fd, chunk, 0, chunk.length, at)) > 0;) {
      at += n; rest += chunk.toString('utf8', 0, n);
      const lines = rest.split('\n'); rest = lines.pop();
      for (const line of lines) {
        if (!parse) { parse = reader(line.trim()); continue; }
        const row = parse(line.trim());
        if (!row) continue;
        if (row.name === 'lt_wait') { (waits[row.ep] ??= {})[bucket(row.ms)] = (waits[row.ep]?.[bucket(row.ms)] ?? 0) + 1; continue; }
        first ||= row.at; rows.push(row);
        whole[row.out] = (whole[row.out] ?? 0) + 1;
        // The table covers only the hold (or, when stopped earlier, everything after the ramp).
        if (row.at >= holdFrom && row.at <= holdTo) { const e = eps[row.ep] ??= { out: {}, h: {} }; e.out[row.out] = (e.out[row.out] ?? 0) + 1; e.h[bucket(row.ms)] = (e.h[bucket(row.ms)] ?? 0) + 1; }
      }
    }
  };
  const timer = setInterval(() => {
    read(); rows = rows.filter(r => r.at > Date.now() - 35000);
    if (first && Date.now() < holdTo) { const why = verdict(rows, Date.now(), first); if (invalid(why, broke)) stop(why);
      else if (why && !broke) { broke = { why, after: Math.round((Date.now() - start) / 1000) }; } }
  }, 2000);
  for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => stop('cancelled'));
  const code = await new Promise(resolve => { k6.on('exit', resolve); k6.on('error', error => { said += error.message; resolve(1); }); });
  if (over) return; over = true;
  clearInterval(timer); read(); if (fd !== undefined) closeSync(fd);
  const seconds = Math.max(0, (Math.min(Date.now(), holdTo) - holdFrom) / 1000);
  const result = JSON.stringify({ range: process.env.LT_RANGE && JSON.parse(process.env.LT_RANGE), reason, broke, code, late, said, seconds: Math.round(seconds), eps, waits, whole });
  console.log('RESULT ' + seal(readFileSync(new URL('result-key.pem', import.meta.url)), result));
  process.exitCode = reason || code ? 1 : 0;
}

export function merge(text, privateKey) {
  const results = [...text.matchAll(/RESULT ([\w+/=.]+)/g)].map(m => JSON.parse(unseal(privateKey, m[1])));
  const eps = {}, waits = {}, whole = {}, add = (to, from) => { for (const k in from) to[k] = (to[k] ?? 0) + from[k]; };
  for (const r of results) {
    for (const ep in r.eps) { const e = eps[ep] ??= { out: {}, h: {} }; add(e.out, r.eps[ep].out); add(e.h, r.eps[ep].h); }
    for (const ep in r.waits) add(waits[ep] ??= {}, r.waits[ep]);
    add(whole, r.whole);
  }
  const all = { out: {}, h: {} };
  for (const ep in eps) { add(all.out, eps[ep].out); add(all.h, eps[ep].h); }
  const seconds = Math.max(1, ...results.map(r => r.seconds));
  const line = (ep, e) => { const n = Object.values(e.out).reduce((a, b) => a + b, 0), bad = e.out.origin ?? 0;
    return { ep, requests: n, per_s: +(n / seconds).toFixed(2), p50: percentile(e.h, .5), p95: percentile(e.h, .95), p99: percentile(e.h, .99), error_pct: +(100 * bad / n).toFixed(2),
      cloudflare: e.out.cloudflare ?? 0, nginx_limit: e.out.nginx_limit ?? 0, backend_limit: e.out.backend_limit ?? 0, quota_PT429: e.out.quota ?? 0, refused_4xx: e.out.client ?? 0 }; };
  return { runners: results.length, seconds, reasons: [...new Set(results.map(r => r.reason).filter(Boolean))], broke: results.map(r => r.broke).filter(Boolean), late: Math.max(0, ...results.map(r => r.late ?? 0)), said: [...new Set(results.map(r => r.said).filter(Boolean))].slice(0, 3), whole, total: line('ALL', all),
    bookings_per_min: +((eps.booking_create?.out.ok ?? 0) * 60 / seconds).toFixed(1), trips_done_per_min: +((eps.driver_complete_cash_job_v2?.out.ok ?? 0) * 60 / seconds).toFixed(1),
    accepted_after: Object.fromEntries(Object.entries(waits).map(([k, h]) => [k, { p50: percentile(h, .5), p95: percentile(h, .95) }])),
    endpoints: Object.entries(eps).map(([ep, e]) => line(ep, e)).sort((a, b) => b.requests - a.requests) };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  if (process.argv[2] === 'plan') {
    const matrix = split(Number(process.env.LT_DRIVERS), Number(process.env.LT_CUSTOMERS));
    // 100 s: time for every runner to start and download k6, so all phones start together.
    console.log(`matrix=${JSON.stringify(matrix.map(JSON.stringify))}\nstart=${Date.now() + 100000}`);
  } else if (process.argv[2] === 'run') await run();
  else if (process.argv[2] === 'merge') { const { endpoints, ...rest } = merge(readFileSync(0, 'utf8'), readFileSync(process.argv[3])); console.log(JSON.stringify(rest, null, 1)); console.table(endpoints); }
  else { console.error('Usage: run.mjs plan | run | merge <private key file>'); process.exitCode = 1; }
}
