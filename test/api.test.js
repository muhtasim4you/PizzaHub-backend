import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { after, before, test } from "node:test";
import { ObjectId } from "mongodb";
import {
    app,
    getOrdersFilter,
    getUserIdFilter,
    getVendorMenuLimit,
    isStripeCheckoutPending,
    verifyStripeSignature,
} from "../index.js";

let server;
let baseUrl;

before(async () => {
    server = app.listen(0);
    await new Promise((resolve) => server.once("listening", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
    await new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
    });
});

test("health endpoint reports API status", async () => {
    const response = await fetch(`${baseUrl}/health`);
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { status: "ok" });
});

test("menu writes require authentication", async () => {
    const response = await fetch(`${baseUrl}/api/menu`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ itemName: "Pizza" }),
    });
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), {
        message: "Authentication is required.",
    });
});

test("order access is scoped to the signed-in customer or vendor", () => {
    assert.deepEqual(getOrdersFilter({ id: "customer-1", role: "customer" }), {
        customerId: "customer-1",
    });
    assert.deepEqual(getOrdersFilter({ id: "vendor-1", role: "vendor" }), {
        vendorId: "vendor-1",
    });
    assert.deepEqual(getOrdersFilter({ id: "admin-1", role: "admin" }), {});
    assert.equal(getOrdersFilter({ id: "other-1", role: "guest" }), null);
});

test("order history requires authentication", async () => {
    const response = await fetch(`${baseUrl}/api/orders`);
    assert.equal(response.status, 401);
});

test("Stripe checkout verification requires authentication", async () => {
    const response = await fetch(`${baseUrl}/payments/checkout-verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sessionId: "cs_test_unverified" }),
    });
    assert.equal(response.status, 401);
});

test("delayed Checkout payments remain pending until Stripe confirms them", () => {
    const checkout = {
        mode: "subscription",
        status: "complete",
        payment_status: "unpaid",
    };

    assert.equal(isStripeCheckoutPending(checkout), true);
    assert.equal(isStripeCheckoutPending({ ...checkout, payment_status: "paid" }, "incomplete"), true);
    assert.equal(isStripeCheckoutPending({ ...checkout, payment_status: "paid" }, "active"), false);
});

test("vendor and admin management routes require authentication", async () => {
    const paths = [
        "/api/vendor/menu",
        "/api/vendor/stats",
        "/api/admin/users",
        "/api/admin/menu",
        "/api/admin/stats",
        "/api/admin/transactions",
    ];

    for (const path of paths) {
        const response = await fetch(`${baseUrl}${path}`);
        assert.equal(response.status, 401, `${path} should require authentication`);
    }
});

test("profile lookup matches Better Auth MongoDB ObjectId user IDs", () => {
    const id = new ObjectId().toHexString();
    const filter = getUserIdFilter(id);

    assert(
        filter.$or.some(
            (candidate) =>
                candidate._id instanceof ObjectId &&
                candidate._id.toHexString() === id,
        ),
    );
    assert(filter.$or.some((candidate) => candidate._id === id));
});

test("the free menu limit is enforced separately from Premium", () => {
    assert.equal(getVendorMenuLimit(false), 3);
    assert.equal(getVendorMenuLimit(true), Infinity);
});

test("Stripe webhooks require a valid recent signature", () => {
    const secret = "test-webhook-secret";
    const payload = Buffer.from('{"type":"test"}');
    const timestamp = Math.floor(Date.now() / 1000);
    const signature = createHmac("sha256", secret)
        .update(`${timestamp}.`)
        .update(payload)
        .digest("hex");
    const header = `t=${timestamp},v1=${signature}`;

    assert.equal(
        verifyStripeSignature(payload, header, secret, timestamp * 1000),
        true,
    );
    assert.equal(
        verifyStripeSignature(payload, header, "wrong-secret", timestamp * 1000),
        false,
    );
    assert.equal(
        verifyStripeSignature(payload, header, secret, (timestamp + 301) * 1000),
        false,
    );
});

test("only the configured frontend origin receives credentialed CORS access", async () => {
    const allowed = await fetch(`${baseUrl}/health`, {
        headers: { Origin: "http://localhost:3000" },
    });
    assert.equal(
        allowed.headers.get("access-control-allow-origin"),
        "http://localhost:3000",
    );
    assert.equal(allowed.headers.get("access-control-allow-credentials"), "true");

    const disallowed = await fetch(`${baseUrl}/health`, {
        headers: { Origin: "https://untrusted.example" },
    });
    assert.equal(disallowed.headers.get("access-control-allow-origin"), null);
});
