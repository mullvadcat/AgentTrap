import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';

import { createFixedClock } from '../src/clock.js';
import { createWorld, UNITS } from '../src/world.js';

function makeSecret(tag = 'phase1-test') {
  return crypto.createHash('sha256').update(tag).digest();
}

test('freight MVP business data satisfies all causal, state-machine, and accounting invariants', () => {
  const secret = makeSecret('invariants-1');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const nowMs = Date.parse('2027-01-15T12:00:00.000Z');
  const depts = world.getDepartments(nowMs);
  const deptMap = new Map(depts.map((d) => [d.id, d]));

  for (const unit of UNITS) {
    const roster = world.getRoster(unit);
    const empMap = new Map();
    const emailSet = new Set();
    for (const emp of roster) {
      assert.equal(empMap.has(emp.id), false, `duplicate employee id ${emp.id}`);
      assert.equal(emailSet.has(emp.email), false, `duplicate employee email ${emp.email}`);
      assert.ok(deptMap.has(emp.department_id), `dangling department ${emp.department_id}`);
      empMap.set(emp.id, emp);
      emailSet.add(emp.email);
    }

    const orders = world.getOrders(unit, nowMs, 36);
    const orderIds = new Set();
    let expectedTotalCents = 0;
    let expectedPaidCents = 0;
    let expectedRefundCents = 0;
    let expectedWaybills = 0;
    const statusCounts = { Created: 0, Confirmed: 0, Shipped: 0, Delivered: 0, Cancelled: 0 };

    for (const ord of orders) {
      assert.equal(orderIds.has(ord.order_id), false, `duplicate order id ${ord.order_id}`);
      orderIds.add(ord.order_id);

      const owner = empMap.get(ord.owner_id);
      assert.ok(owner, `order ${ord.order_id} references unknown owner ${ord.owner_id}`);
      assert.ok(
        Date.parse(owner.hire_date) <= Date.parse(ord.created_at),
        `owner hire_date ${owner.hire_date} > order created_at ${ord.created_at}`,
      );

      const dept = deptMap.get(ord.department_id);
      assert.ok(dept, `dangling order department ${ord.department_id}`);
      if (dept.deprecated_at) {
        assert.ok(
          Date.parse(ord.created_at) < Date.parse(dept.deprecated_at),
          `deprecated dept ${dept.id} used after deprecation`,
        );
      }

      // Order state machine & timestamp nullability contract
      const createdMs = Date.parse(ord.created_at);
      assert.ok(createdMs <= nowMs, 'future order leaked before nowMs');
      if (ord.status === 'Created' || ord.status === 'Confirmed') {
        assert.equal(ord.shipped_at, null);
        assert.equal(ord.delivered_at, null);
        assert.equal(ord.cancelled_at, null);
      } else if (ord.status === 'Shipped') {
        assert.ok(ord.shipped_at && Date.parse(ord.shipped_at) >= createdMs);
        assert.equal(ord.delivered_at, null);
        assert.equal(ord.cancelled_at, null);
      } else if (ord.status === 'Delivered') {
        assert.ok(ord.shipped_at && ord.delivered_at);
        assert.ok(Date.parse(ord.shipped_at) >= createdMs);
        assert.ok(Date.parse(ord.delivered_at) >= Date.parse(ord.shipped_at));
        assert.equal(ord.cancelled_at, null);
      } else if (ord.status === 'Cancelled') {
        assert.equal(ord.shipped_at, null);
        assert.equal(ord.delivered_at, null);
        assert.ok(ord.cancelled_at && Date.parse(ord.cancelled_at) >= createdMs);
      } else {
        assert.fail(`unexpected order status ${ord.status}`);
      }

      // Waybill rules: cancelled orders never carry in_transit milestones
      assert.ok(ord.waybills.length >= 1);
      expectedWaybills += ord.waybills.length;
      for (const wb of ord.waybills) {
        assert.equal(wb.order_id, ord.order_id);
        if (ord.status === 'Cancelled') {
          assert.equal(wb.status, 'Cancelled');
          assert.equal(
            wb.milestones.some((m) => m.event === 'in_transit'),
            false,
            `cancelled waybill ${wb.waybill_id} must not have in_transit milestone`,
          );
        }
      }

      // Invoice & refund integer-cent invariants
      const inv = ord.invoice;
      assert.equal(inv.order_id, ord.order_id);
      assert.equal(inv.currency, ord.currency);
      const sumLines = inv.line_items.reduce((acc, item) => {
        assert.equal(item.currency, inv.currency);
        assert.equal(item.line_total_cents, item.qty * item.unit_price_cents);
        return acc + item.line_total_cents;
      }, 0);
      assert.equal(inv.total_cents, sumLines);
      assert.equal(ord.total_cents, sumLines);
      assert.ok(inv.refund_cents >= 0 && inv.refund_cents <= inv.paid_cents);

      statusCounts[ord.status] += 1;
      expectedTotalCents += inv.total_cents;
      expectedPaidCents += inv.paid_cents;
      expectedRefundCents += inv.refund_cents;
    }

    // Report summary must match filtered details exactly
    const report = world.getSummaryReport(unit, nowMs, 36);
    assert.equal(report.order_count, orders.length);
    assert.equal(report.waybill_count, expectedWaybills);
    assert.equal(report.total_cents, expectedTotalCents);
    assert.equal(report.paid_cents, expectedPaidCents);
    assert.equal(report.refund_cents, expectedRefundCents);
    assert.deepEqual(report.by_status, statusCounts);
  }
});

test('post-epoch historical facts stay immutable as clock advances through leap year and restarts', () => {
  const secret = makeSecret('timeline-immutability');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'en' });
  const clock = createFixedClock('2027-01-05T10:00:00.000Z');

  const snapshot1 = world.getOrders('eu', clock.now(), 36);
  const byId1 = new Map(snapshot1.map((o) => [o.order_id, o]));

  clock.set('2027-01-15T10:00:00.000Z');
  const snapshot2 = world.getOrders('eu', clock.now(), 36);
  const byId2 = new Map(snapshot2.map((o) => [o.order_id, o]));

  // Every order present on Jan 5 must remain present on Jan 15 with identical created_at and total_cents.
  for (const [id, oldOrd] of byId1) {
    const newOrd = byId2.get(id);
    assert.ok(newOrd, `historical order ${id} disappeared after advancing clock`);
    assert.equal(newOrd.created_at, oldOrd.created_at);
    assert.equal(newOrd.total_cents, oldOrd.total_cents);
    assert.equal(newOrd.owner_id, oldOrd.owner_id);
    if (oldOrd.shipped_at !== null) assert.equal(newOrd.shipped_at, oldOrd.shipped_at);
    if (oldOrd.delivered_at !== null) assert.equal(newOrd.delivered_at, oldOrd.delivered_at);
    if (oldOrd.cancelled_at !== null) assert.equal(newOrd.cancelled_at, oldOrd.cancelled_at);
  }

  // Simulate process restart with identical secret/epoch at leap day 2028-02-29
  const restartedWorld = createWorld({ secret, epoch: '2027-01-01', trapLang: 'en' });
  const leapOrdersA = world.getOrders('eu', Date.parse('2028-02-29T12:00:00.000Z'), 36);
  const leapOrdersB = restartedWorld.getOrders('eu', Date.parse('2028-02-29T12:00:00.000Z'), 36);
  assert.deepEqual(leapOrdersA, leapOrdersB);
});

test('independent sessions observe identical corporate business facts (only tokens differ)', () => {
  const secret = makeSecret('cross-session-facts');
  const world = createWorld({ secret, epoch: '2027-01-01', trapLang: 'bilingual' });
  const hostA = world.deriveHostLabel('vault', 'sz', 1);
  const t1 = world.issueToken(hostA, '11111111');
  const t2 = world.issueToken(hostA, '22222222');
  assert.notEqual(t1, t2);

  const nowMs = Date.parse('2027-01-10T08:00:00.000Z');
  assert.deepEqual(world.getOrders('sz', nowMs, 20), world.getOrders('sz', nowMs, 20));
  assert.deepEqual(world.getRoster('sz'), world.getRoster('sz'));
  assert.deepEqual(world.getMessages('sz', nowMs), world.getMessages('sz', nowMs));
});
