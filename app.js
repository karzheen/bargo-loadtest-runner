// k6 script: every virtual user is one phone running the BarGo driver app or the customer app. Started by run.mjs.
// This file also lies in a public repository: no host name, address, key or limit of the server belongs here.
import http from 'k6/http';
import { WebSocket } from 'k6/websockets';
import crypto from 'k6/crypto';
import exec from 'k6/execution';
import { Trend } from 'k6/metrics';
import { classify } from './classify.mjs';

const E = __ENV, API = E.LT_API, SB = E.LT_SUPABASE;
const RANGE = JSON.parse(E.LT_RANGE); // {d0,dn,c0,cn}: first number and how many, for this runner
const RAMP = Number(E.LT_RAMP) * 1000, START = Number(E.LT_START), END = START + RAMP + Number(E.LT_HOLD) * 1000;
const CYCLE = Math.max(180, Number(E.LT_CYCLE)) * 1000; // one booking per customer per cycle
const BACKGROUND = E.LT_DRIVER_MODE === 'background';
// step4: the app after step 4 (#176 live events work): one position stream (the 15 s task), a backup job refresh every 10 s.
const STEP4 = E.LT_DRIVER_MODE === 'step4';
const DRAIN = 40000;
const SERVICES = ['water', 'septic', 'pickup', 'truck', 'truck_4ton', 'ateco', 'crane', 'flat_crane', 'motor'];

export const options = {
  scenarios: { phones: { executor: 'per-vu-iterations', vus: RANGE.dn + RANGE.cn, iterations: 1, maxDuration: `${Math.ceil((END - Date.now() + DRAIN) / 1000) + 60}s`, gracefulStop: '5s' } },
  systemTags: [], userAgent: 'bargo-loadtest',
};

// run.mjs reads these two from the CSV output. ep = endpoint, out = outcome (classify.mjs).
const requests = new Trend('lt', true), waits = new Trend('lt_wait', true);
const sleep = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
const between = (a, b) => a + Math.random() * (b - a);
const pad = (n, width) => String(n).padStart(width, '0');
const password = phone => crypto.hmac('sha256', E.LOADTEST_HEADER_SECRET, 'bargo-loadtest:' + phone, 'hex').slice(0, 32) + 'aA1!';
const common = { 'Content-Type': 'application/json', 'x-loadtest': E.LOADTEST_HEADER_SECRET };

async function call(ep, method, url, body, headers) {
  const started = Date.now();
  let r;
  try { r = await http.asyncRequest(method, url, body === undefined ? null : JSON.stringify(body), { headers: Object.assign({}, common, headers), timeout: '20s' }); }
  catch (error) { r = { status: 0, headers: {}, body: '' }; }
  const out = classify({ status: r.status, headers: r.headers, body: r.body, ep });
  requests.add(Date.now() - started, { ep, out });
  let data = null;
  try { data = r.body ? JSON.parse(r.body) : null; } catch (error) { /* not JSON */ }
  return { ok: out === 'ok', out, status: r.status, data };
}
const key = { apikey: E.LT_PUBLISHABLE_KEY };
const rpc = (token, name, body) => call(name, 'POST', `${SB}/rest/v1/rpc/${name}`, body || {}, Object.assign({ Authorization: `Bearer ${token}` }, key));
const api = (token, ep, path, body, headers) => call(ep, 'POST', API + path, body, Object.assign({ Authorization: `Bearer ${token}` }, headers));

// Live connection: sign in first, answer pings, reconnect after 1, 2, 4 ... 30 s.
function live(token, onEvent) {
  const state = { live: false, stopped: false, send() {}, stop() {} };
  let attempts = 0;
  const open = () => {
    if (state.stopped) return;
    const started = Date.now(); let ready = false, over = false;
    const ws = new WebSocket(API.replace(/^http/, 'ws') + '/live', null, { headers: { 'x-loadtest': E.LOADTEST_HEADER_SECRET } });
    const lost = () => {
      if (over) return; over = true; state.live = false; state.send = () => {};
      if (state.stopped) return;
      requests.add(ready ? 1 : Date.now() - started, { ep: ready ? 'live_dropped' : 'live_connect', out: 'origin' });
      setTimeout(open, Math.min(30000, 1000 * 2 ** Math.min(attempts++, 5)) * between(0.5, 1));
    };
    ws.onopen = () => ws.send(JSON.stringify({ type: 'auth', token }));
    ws.onerror = lost; ws.onclose = lost;
    ws.onmessage = event => {
      const message = JSON.parse(event.data);
      if (message.type === 'ping') { ws.send('{"type":"pong"}'); state.live = message.live === true; }
      else if (message.type === 'ready') {
        ready = true; attempts = 0; state.live = message.live === true;
        requests.add(Date.now() - started, { ep: 'live_connect', out: 'ok' });
        state.send = m => ws.send(JSON.stringify(m));
        onEvent({ type: 'ready' });
      } else onEvent(message);
    };
    state.stop = () => { state.stopped = true; ws.close(); };
  };
  open();
  return state;
}

async function signIn(request) {
  for (let attempt = 1; attempt <= 5; attempt++) {
    const r = await request();
    if (r.ok && r.data && r.data.access_token) return r.data.access_token;
    await sleep(10000);
  }
  return null;
}
const point = () => ({ latitude: 31 + between(-0.003, 0.003), longitude: 42.5 + between(-0.0035, 0.0035) }); // all within 1 km

async function driver(n) {
  const phone = '+96476001' + pad(n, 5);
  const token = await signIn(() => call('driver_login', 'POST', API + '/api/driver/auth/login', { phone, password: password(phone) }));
  if (!token) return;
  await rpc(token, 'driver_login_session', { p_claim: true });
  await rpc(token, 'driver_self');
  const check = async () => { await rpc(token, 'driver_login_session', { p_claim: false }); await rpc(token, 'driver_self'); };
  await check();
  let at = point(), loading = false, again = false, acting = false, online = false, loadedAt = 0, job = null;
  const position = () => ({ p_latitude: at.latitude, p_longitude: at.longitude, p_accuracy: 10 });
  const goOnline = async () => { online = (await rpc(token, 'driver_set_availability', Object.assign({ p_online: true }, position()))).ok; };
  const socket = live(token, event => { if (event.type === 'driver' || event.type === 'ready') refresh('event'); });

  async function refresh(reason) {
    if (loading || acting) { if (reason === 'event') again = true; return; }
    loading = true;
    try {
      let confirmed = false;
      if (reason === 'backup' && Date.now() - loadedAt < 10000) return;
      if (reason !== 'event' && reason !== 'backup' && online) confirmed = (await rpc(token, 'driver_location', position())).data === true;
      if (reason === 'tick' && socket.live && confirmed && Date.now() - loadedAt < 15000) return;
      await snapshot();
    } finally { loading = false; if (again) { again = false; refresh('event'); } }
  }
  async function snapshot() {
    const r = await rpc(token, 'driver_snapshot');
    if (!r.ok || !r.data) return;
    loadedAt = Date.now();
    online = r.data.account ? r.data.account.available === true : online;
    work(r.data);
  }
  async function act(steps) {
    acting = true;
    try { await steps(); await snapshot(); } finally { acting = false; if (again) { again = false; refresh('event'); } }
  }
  let working = '';
  // One step per snapshot; `working` stops the same step from starting twice while the driver "thinks" or drives.
  async function work(data) {
    job = data.jobs.find(j => j.status === 'accepted' || j.status === 'in_progress') || null;
    const id = job && { p_id: job.id, p_assignment: job.assignment_at };
    const step = job ? [job.id, job.status, job.driver_arrived_at, job.service_ended_at, job.work_ended_at].join('|') : data.offer ? data.offer.id : '';
    if (!step || step === working) return;
    working = step;
    const done = () => { if (working === step) working = ''; };
    if (!job) {
      const offered = data.jobs.find(j => j.id === data.offer.bookingId), where = offered && offered.request.locations.pickup;
      if (!where || Math.abs(where.latitude - 31) > 0.1 || Math.abs(where.longitude - 42.5) > 0.1) exec.test.abort('A test driver was offered a booking outside the test area.');
      await sleep(between(3000, 8000));
      await act(() => rpc(token, 'respond_driver_offer_v2', { p_id: data.offer.id, p_accept: Math.random() > 0.08 }));
      return done();
    }
    const go = (wait, steps) => sleep(wait).then(() => act(steps)).then(done);
    if (job.status === 'accepted' && !job.driver_arrived_at) {
      const target = job.request.locations.pickup;
      return go(between(10000, 20000), async () => { at = { latitude: target.latitude, longitude: target.longitude }; await rpc(token, 'driver_location', position()); await rpc(token, 'driver_arrive', id); });
    }
    if (job.status === 'accepted') {
      if (Math.random() < 0.04) return go(5000, () => rpc(token, 'driver_cancel_job', Object.assign({ p_reason: 'cargo_too_heavy', p_note: '' }, id)));
      return go(between(5000, 10000), () => rpc(token, 'driver_job_status_v2', Object.assign({ p_status: 'in_progress' }, id)));
    }
    if (!job.service_ended_at) return go(between(10000, 20000), async () => { await rpc(token, 'driver_location', position()); await rpc(token, 'driver_end_service', id); });
    if (!job.work_ended_at) return go(between(5000, 10000), () => rpc(token, 'driver_end_work', id));
    return go(between(3000, 6000), () => rpc(token, 'driver_complete_cash_job_v2', id));
  }

  await goOnline();
  // Home screen, once.
  rpc(token, 'driver_credit'); rpc(token, 'driver_tier_summary'); rpc(token, 'driver_rating');
  await refresh();
  const timers = [
    // The background task sends every 15 s, also while the app is open.
    setInterval(() => { if (online) rpc(token, 'driver_location', position()); }, 15000),
  ];
  // In a pocket a phone learns of an offer by push. Test phones have no push token, so they ask every 15 s instead.
  if (BACKGROUND) timers.push(setInterval(() => refresh('event'), 15000));
  else timers.push(
    STEP4 ? setInterval(() => refresh('backup'), 10000) : setInterval(() => refresh('tick'), 5000),
    setInterval(() => check(), 60000),
    setInterval(() => { if (job) socket.send(Object.assign({ type: 'location', speed: 10, heading: 90, at: Date.now() }, at)); }, 1000),
  );
  await sleep(END + DRAIN - Date.now());
  timers.forEach(clearInterval);
  if (!job) await rpc(token, 'driver_set_availability', Object.assign({ p_online: false }, position()));
  socket.stop();
}

async function customer(n) {
  const phone = '+96476002' + pad(n, 5), id = '10ad7e57-00c0-4000-8000-' + pad(n, 12);
  const token = await signIn(() => call('customer_login', 'POST', SB + '/auth/v1/token?grant_type=password', { phone, password: password(phone) }, key));
  if (!token) return;
  const active = b => b && ['requested', 'accepted', 'in_progress'].includes(b.status);
  let booking = null, createdAt = 0, refreshedAt = 0, loadedAt = 0, refreshing = false, detailing = false, again = false;
  const data = (ep, action, value) => api(token, ep, '/api/customer', { action, data: value });
  const take = row => {
    if (booking && booking.status === 'requested' && createdAt && row.status === 'accepted') { waits.add(Date.now() - createdAt, { ep: 'create_to_accepted', out: 'ok' }); createdAt = 0; }
    booking = active(row) ? row : null;
  };
  // The list and the notifications together.
  async function list() {
    if (refreshing) return; refreshing = true;
    const [rows] = await Promise.all([data('bookings_list', 'bookings', { limit: 2, service: 'all' }), data('notifications', 'notifications', { limit: 10 })]);
    if (rows.ok) { refreshedAt = Date.now(); const mine = (rows.data.rows || []).find(active); if (mine) take(mine); }
    refreshing = false;
  }
  async function detail() {
    if (!booking) return;
    if (detailing) { again = true; return; } detailing = true;
    const r = await data('booking_detail', 'detail', { id: booking.id });
    if (r.ok && r.data && r.data.id) { loadedAt = Date.now(); take(r.data); }
    detailing = false; if (again) { again = false; detail(); }
  }
  const services = () => rpc(token, 'customer_service_availability_v2', { p_supported_services: SERVICES });
  const banners = () => rpc(token, 'customer_home_banners');
  const socket = live(token, event => { if (event.type === 'booking') detail(); else if (event.type === 'ready') { list(); detail(); } });
  // Opening the app on Home.
  await Promise.all([
    call('profile', 'GET', `${SB}/rest/v1/account_profiles?select=first_name,last_name,username,display_name,birthday,gender&id=eq.${id}`, undefined, Object.assign({ Authorization: `Bearer ${token}` }, key)),
    rpc(token, 'customer_debt'), services(), banners(), list(),
  ]);
  const timers = [
    setInterval(services, 30000),
    setInterval(banners, 30000),
    setInterval(() => { if (!socket.live || Date.now() - refreshedAt >= 30000) list(); }, 15000),
    setInterval(() => { if (!socket.live || Date.now() - loadedAt >= 30000) detail(); }, 15000),
    setInterval(() => data('bookings_tab', 'bookings', { limit: 5, service: 'all' }), between(90000, 150000)), // opens My bookings now and then
  ];
  async function book() {
    if (booking || Date.now() > END - 5000) return;
    const where = point();
    const order = { service: 'truck_4ton', description: 'LOADTEST', locations: { pickup: where, destination: where }, workerCount: 0, vehicleVariant: 'canter' };
    const quote = await api(token, 'quote', '/api/bookings/quote', order);
    if (!quote.ok || !quote.data.id) return;
    await sleep(between(3000, 8000));
    const created = Date.now();
    const r = await api(token, 'booking_create', '/api/bookings', Object.assign({ quoteId: quote.data.id }, order), { 'Idempotency-Key': `loadtest-c${pad(n, 5)}-${created}` });
    if (!r.ok || !r.data.booking) return;
    booking = r.data.booking; createdAt = created; loadedAt = Date.now();
    list();
    const mine = booking.id, dice = Math.random();
    // 5 % cancel while searching, 3 % after a driver accepted.
    if (dice < 0.08) {
      await sleep(dice < 0.05 ? between(2000, 6000) : between(12000, 20000));
      if (!booking || booking.id !== mine || booking.status === 'in_progress' || booking.driver_arrived_at) return;
      await api(token, 'booking_cancel', `/api/bookings/${mine}/status`, { status: 'cancelled', expectedStatus: 'requested', cancellation: { reason: 'not_ready' } });
      detail();
    }
  }
  // Spread over the whole cycle, so bookings arrive evenly from the first minute.
  (async () => { await sleep(START + RAMP + Math.random() * CYCLE - Date.now()); while (Date.now() < END) { book(); await sleep(CYCLE); } })();
  await sleep(END + DRAIN - Date.now());
  timers.forEach(clearInterval);
  socket.stop();
}

export default async function () {
  const index = exec.vu.idInTest - 1;
  // Phones sign in evenly over the ramp.
  await sleep(START + (index + Math.random()) * RAMP * 0.9 / (RANGE.dn + RANGE.cn) - Date.now());
  // Drivers and customers alternate, so both kinds sign in throughout the ramp.
  await (index < RANGE.dn ? driver(RANGE.d0 + index) : customer(RANGE.c0 + index - RANGE.dn));
}
