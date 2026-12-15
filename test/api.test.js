import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { ObjectId } from "mongodb";
import { app, getOrdersFilter, getUserIdFilter } from "../index.js";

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
