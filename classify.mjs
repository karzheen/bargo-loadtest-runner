// Says who answered a request. Shared by the k6 script and the tests.
//  ok             2xx
//  cloudflare     Cloudflare blocked it (not the server)
//  nginx_limit    web server limit per address
//  backend_limit  API limit per address or account
//  quota          PT429: booking quota or request limit
//  origin         the server failed: 5xx, 52x, timeout or a dropped connection
//  client         any other 4xx: a refused action, not a capacity failure
export function classify({ status, headers = {}, body = '', ep = '' }) {
  const h = {};
  for (const key of Object.keys(headers)) h[key.toLowerCase()] = String(headers[key]);
  const text = typeof body === 'string' ? body : '';
  if (status >= 200 && status < 300) return 'ok';
  if (h['cf-mitigated']) return 'cloudflare';
  const html = (h['content-type'] || '').includes('text/html');
  if (html && status === 429 && text.includes('nginx')) return 'nginx_limit';
  if (html && [403, 429, 503].includes(status) && !text.includes('nginx')) return 'cloudflare';
  if (!status || status >= 500) return 'origin';
  if (status === 429) {
    if (text.includes('PT429')) return 'quota';
    // A limit carries Retry-After, a quota refusal does not.
    return ep === 'booking_create' && !h['retry-after'] ? 'quota' : 'backend_limit';
  }
  return 'client';
}
