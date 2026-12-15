import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { ObjectId } from "mongodb";
import { app, getUserIdFilter } from "../index.js";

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
