const token = localStorage.getItem('fp_token');
if (!token) window.location.href = '/login.html';

function authHeaders(extra = {}) {
  return { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json', ...extra };
}

function decodeJwtPayload(t) {
  try {
    const payload = t.split('.')[1];
    return JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
  } catch (e) {
    return null;
  }
}

// VULN (frontend security theater): the admin panel link is shown or
// hidden based purely on decoding the JWT payload client-side — no
// signature verification happens here (nor could it meaningfully, with
// a client-side-only check), it just reads the `role` claim and trusts
// it. This is UX convenience, not security: the real enforcement has
// to happen server-side (and as you've already found, it doesn't,
// consistently, on this app). Hiding the button doesn't hide the route.
const claims = decodeJwtPayload(token);
if (claims && ['org_admin', 'super_admin'].includes(claims.role)) {
  document.getElementById('adminLink').classList.remove('hidden');
}
document.getElementById('userBadge').textContent = claims ? `${claims.email} (${claims.role})` : '';

document.getElementById('logoutLink').onclick = async () => {
  await fetch('/api/auth/logout', { method: 'POST', headers: authHeaders() });
  localStorage.removeItem('fp_token');
  localStorage.removeItem('fp_user');
  window.location.href = '/login.html';
};

document.querySelectorAll('nav a[data-tab]').forEach(a => {
  a.onclick = () => {
    document.querySelectorAll('nav a[data-tab]').forEach(x => x.classList.remove('active'));
    document.querySelectorAll('.tab').forEach(x => x.classList.add('hidden'));
    a.classList.add('active');
    document.getElementById('tab-' + a.dataset.tab).classList.remove('hidden');
  };
});

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: authHeaders(),
    body: body ? JSON.stringify(body) : undefined,
  });
  const isJson = (res.headers.get('content-type') || '').includes('application/json');
  return { status: res.status, data: isJson ? await res.json() : await res.text() };
}

// ── Trips ──
async function loadTrips() {
  const { data } = await api('GET', '/api/trips');
  const tbody = document.querySelector('#tripsTable tbody');
  tbody.innerHTML = (data.trips || []).map(t =>
    `<tr><td>${t.id}</td><td>${t.startLoc}</td><td>${t.endLoc}</td><td>${t.distanceKm}</td><td>${t.status}</td></tr>`
  ).join('');
}
async function exportTrips() {
  window.open('/api/trips/export/csv?_=' + Date.now());
  const res = await fetch('/api/trips/export/csv', { headers: authHeaders() });
}
async function lookupTrip() {
  const id = document.getElementById('tripLookupId').value;
  const { status, data } = await api('GET', '/api/trips/' + id);
  document.getElementById('tripLookupResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function runSearch() {
  const pattern = encodeURIComponent(document.getElementById('searchPattern').value);
  const { status, data } = await api('GET', '/api/search/trips?pattern=' + pattern);
  document.getElementById('searchResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function runReport() {
  const sortBy = encodeURIComponent(document.getElementById('reportSort').value || 'id');
  const { status, data } = await api('GET', '/api/reports/custom?sortBy=' + sortBy);
  document.getElementById('reportResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}

// ── Wallet ──
async function loadWallet() {
  const { data } = await api('GET', '/api/wallet');
  document.getElementById('walletBalance').textContent = 'Balance: $' + data.walletBalance;
}
async function redeem() {
  const amount = Number(document.getElementById('redeemAmount').value);
  const { status, data } = await api('POST', '/api/wallet/redeem', { amount });
  document.getElementById('redeemResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function applyCoupon() {
  const code = document.getElementById('couponCode').value;
  const { status, data } = await api('POST', '/api/coupons/apply', { code });
  document.getElementById('couponResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function orderFuel() {
  const quantityLiters = Number(document.getElementById('fuelQty').value);
  const { status, data } = await api('POST', '/api/fuel-orders', { quantityLiters });
  document.getElementById('fuelResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}

// ── Documents ──
async function uploadDoc() {
  const file = document.getElementById('docFile').files[0];
  if (!file) return;
  const form = new FormData();
  form.append('document', file);
  const res = await fetch('/api/documents/upload', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token },
    body: form,
  });
  const data = await res.json();
  document.getElementById('uploadResult').textContent = res.status + '\n' + JSON.stringify(data, null, 2);
}
async function loadDocs() {
  const { data } = await api('GET', '/api/documents');
  document.getElementById('docsList').innerHTML = (data.documents || []).map(d =>
    `<div><a href="${d.storedPath}" target="_blank">${d.filename}</a></div>`
  ).join('');
}

// ── Tickets ──
async function submitTicket() {
  const subject = document.getElementById('ticketSubject').value;
  const message = document.getElementById('ticketMessage').value;
  const { status, data } = await api('POST', '/api/tickets', { subject, message });
  document.getElementById('ticketResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}

// ── Integrations ──
async function testWebhook() {
  const url = document.getElementById('webhookUrl').value;
  const { status, data } = await api('POST', '/api/integrations/webhook-test', { url });
  document.getElementById('webhookResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function partnerSync() {
  const subject = document.getElementById('partnerSubject').value;
  const driverNote = document.getElementById('partnerNote').value;
  const { status, data } = await api('POST', '/api/integrations/partner-sync', { subject, driverNote });
  document.getElementById('partnerResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}

// ── Settings ──
async function loadSettings() {
  const { status, data } = await api('GET', '/api/settings');
  document.getElementById('currentSettings').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function patchSettings() {
  let body;
  try {
    body = JSON.parse(document.getElementById('settingsPatch').value || '{}');
  } catch (e) {
    document.getElementById('settingsResult').textContent = 'Invalid JSON';
    return;
  }
  const { status, data } = await api('PATCH', '/api/settings', body);
  document.getElementById('settingsResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}
async function loadMe() {
  const { status, data } = await api('GET', '/api/users/me');
  document.getElementById('meResult').textContent = status + '\n' + JSON.stringify(data, null, 2);
}

loadTrips();
