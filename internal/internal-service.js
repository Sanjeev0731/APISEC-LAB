// Simulates an internal service that should never be reachable from
// the public internet — the kind of thing a cloud metadata endpoint
// or an internal admin API represents in a real SSRF chain. It binds
// to 127.0.0.1 only, so a client can't hit it directly; it's only
// reachable from code running ON the FleetPilot server itself — which
// is exactly what the SSRF in /api/integrations/webhook-test lets you
// do. Run this alongside the main server (`npm run internal`).
const express = require('express');
const app = express();
const PORT = process.env.INTERNAL_PORT || 7788;

app.get('/secrets', (req, res) => {
  res.json({
    note: 'FleetPilot internal secrets service — not internet-routable.',
    awsAccessKeyId: 'AKIA-LAB-FAKE0000EXAMPLE',
    awsSecretAccessKey: 'LAB/FAKE/Secret/Key/Not/Real/0000000000000000',
    dbAdminPassword: 'internal-db-r00t-lab-only',
    stripeSecretKey: 'sk_test_LAB_FAKE_0000000000000000000000',
  });
});

app.get('/', (req, res) => {
  res.json({ service: 'fleetpilot-internal', status: 'ok' });
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`[internal] listening on http://127.0.0.1:${PORT} (localhost only)`);
});
