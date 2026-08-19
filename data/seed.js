const db = require('../db');
const { hashPassword } = require('../utils/crypto');

function reset() {
  const tables = ['orgs','users','vehicles','trips','invoices','coupons',
                   'coupon_redemptions','fuel_orders','tickets','documents','reset_tokens'];
  for (const t of tables) db.exec(`DELETE FROM ${t}`);
}

function seed() {
  reset();

  const insOrg = db.prepare(`INSERT INTO orgs (name, plan, walletBalance, settings) VALUES (?,?,?,?)`);
  const orgA = insOrg.run('Meridian Logistics', 'pro', 500, '{"theme":"blue","notifyEmail":"ops@meridian-logistics.example"}').lastInsertRowid;
  const orgB = insOrg.run('Coastal Freight Co', 'starter', 120, '{"theme":"green","notifyEmail":"admin@coastalfreight.example"}').lastInsertRowid;
  // A third org exists purely as a cross-tenant BOLA target — nothing
  // links to it from the UI. Its data has to be found, not clicked into.
  const orgC = insOrg.run('Redline Trucking (legacy account, unused)', 'starter', 40, '{}').lastInsertRowid;

  const insUser = db.prepare(`
    INSERT INTO users (orgId, email, passwordHash, role, fullName, bio, driverLicenseNumber, internalNotes, isInternalTestAccount)
    VALUES (@orgId, @email, @passwordHash, @role, @fullName, @bio, @driverLicenseNumber, @internalNotes, @isInternalTestAccount)
  `);

  function u(orgId, email, password, role, fullName, extra = {}) {
    return insUser.run({
      orgId, email, passwordHash: hashPassword(password), role, fullName,
      bio: extra.bio || '', driverLicenseNumber: extra.dl || null,
      internalNotes: extra.notes || '', isInternalTestAccount: extra.internal ? 1 : 0,
    }).lastInsertRowid;
  }

  // Org A users
  const aAdmin   = u(orgA, 'owner@meridian-logistics.example', 'M3ridian!2024', 'org_admin', 'Priya Sharma');
  const aManager = u(orgA, 'fleetmgr@meridian-logistics.example', 'FleetOps#88', 'fleet_manager', 'Arjun Mehta');
  const aDriver1 = u(orgA, 'r.dsouza@meridian-logistics.example', 'Driver@123', 'driver', 'Rahul D\'Souza', {
    dl: 'MH04-2019-0042871', bio: 'Long-haul driver, 6 years experience.',
  });
  const aDriver2 = u(orgA, 'k.nair@meridian-logistics.example', 'Driver@456', 'driver', 'Kavya Nair', {
    dl: 'MH04-2021-0018832', bio: 'Prefers night routes.',
  });

  // Org B users
  const bAdmin  = u(orgB, 'owner@coastalfreight.example', 'C0astal!Freight', 'org_admin', 'Tom Bailey');
  const bDriver = u(orgB, 'j.rivera@coastalfreight.example', 'Rivera#2024', 'driver', 'Jonas Rivera', {
    dl: 'CA-2020-88213', bio: 'Refrigerated cargo specialist.',
  });

  // Org C (unlinked, cross-tenant target)
  u(orgC, 'legacy.owner@redline-trucking.example', 'OldPass!99', 'org_admin', 'Derek Voss', {
    notes: 'Account flagged for closure Q3 2024 — billing dispute unresolved. Do not surface in UI.',
  });

  // Super admin — internal FleetPilot staff account, org 0 (platform org)
  const platformOrg = insOrg.run('FleetPilot Platform (internal)', 'internal', 0, '{}').lastInsertRowid;
  u(platformOrg, 'platform-support@fleetpilot.internal', 'Sup3rAdmin!Rotate-Me', 'super_admin', 'Platform Support', {
    internal: true, notes: 'Break-glass account. Rotate credentials quarterly per SOC2 policy.',
  });

  // Vehicles
  const insVeh = db.prepare(`INSERT INTO vehicles (orgId, plate, model, status) VALUES (?,?,?,?)`);
  const vA1 = insVeh.run(orgA, 'MH04-AB-1234', 'Tata Ace Gold', 'active').lastInsertRowid;
  const vA2 = insVeh.run(orgA, 'MH04-CD-5678', 'Ashok Leyland Dost', 'active').lastInsertRowid;
  const vB1 = insVeh.run(orgB, 'CA-9F31-XZ', 'Freightliner Cascadia', 'active').lastInsertRowid;

  // Trips
  const insTrip = db.prepare(`INSERT INTO trips (orgId, driverId, vehicleId, startLoc, endLoc, distanceKm, status) VALUES (?,?,?,?,?,?,?)`);
  const t1 = insTrip.run(orgA, aDriver1, vA1, 'Pune Warehouse', 'Mumbai Port', 148.2, 'completed').lastInsertRowid;
  const t2 = insTrip.run(orgA, aDriver2, vA2, 'Pune Warehouse', 'Nashik Depot', 210.5, 'completed').lastInsertRowid;
  const t3 = insTrip.run(orgB, bDriver, vB1, 'Long Beach Port', 'Fresno DC', 380.0, 'completed').lastInsertRowid;

  // Invoices — note: invoice IDs are sequential ints, never rendered
  // directly in the org-scoped UI (only accessible via a nested route),
  // so finding the ID space takes a bit of recon.
  const insInv = db.prepare(`INSERT INTO invoices (orgId, tripId, amount, status) VALUES (?,?,?,?)`);
  insInv.run(orgA, t1, 4200, 'paid');
  insInv.run(orgA, t2, 5600, 'unpaid');
  insInv.run(orgB, t3, 9800, 'unpaid');
  insInv.run(orgC, null, 15250, 'unpaid'); // orphaned invoice on the unlinked org — juicy BOLA target

  // Coupons
  db.prepare(`INSERT INTO coupons (code, discountPct, maxUses) VALUES (?,?,?)`).run('WELCOME10', 10, 1000);
  db.prepare(`INSERT INTO coupons (code, discountPct, maxUses) VALUES (?,?,?)`).run('PARTNER25', 25, 1);

  // Support tickets (one is the stored-XSS payload planted by a "previous tester" — realistic: attacker-controlled input already sitting in the system)
  const insTicket = db.prepare(`INSERT INTO tickets (orgId, userId, subject, message) VALUES (?,?,?,?)`);
  insTicket.run(orgA, aDriver1, 'Fuel card not working', 'My fuel card was declined at the Nashik depot pump this morning. Can someone check the account balance?');
  insTicket.run(orgB, bDriver, 'Reefer unit alarm', 'Trailer reefer unit threw a temp alarm on the Fresno leg, cargo may be affected.');

  console.log('Seed complete.');
  console.log(`Org A (Meridian Logistics) id=${orgA} | Org B (Coastal Freight) id=${orgB} | Org C (unlinked) id=${orgC}`);
}

if (require.main === module) {
  seed();
}

module.exports = seed;
