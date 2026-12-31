const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { publicKey, tokens } = require("./testKeys");
const keyFile = path.join(os.tmpdir(), "gateway-test-public.pem");

fs.writeFileSync(keyFile, publicKey);
process.env.JWT_PUBLIC_KEY_PATH = keyFile;

const { app, registry } = require("../server");

async function setup() {
    // Fake service that returns the Authorization header it received
    const upstream = express();
    
    upstream.use((req, res) =>
        res.json({ path: req.originalUrl, authorization: req.headers.authorization || null }),
    );
    
    const up = upstream.listen(0);
    const target = `http://127.0.0.1:${up.address().port}`;
    
    for (const name of [
        "auth-service",
        "catalog-service",
        "inventory-service",
        "orders-service",
        "payments-service",
        "shipping-service",
    ]) {
        registry.set(name, target);
    }
    
    const gw = app.listen(0);
    const base = `http://127.0.0.1:${gw.address().port}`;
    
    const http = async (method, url, token) => {
        const headers = {};
        if (token) headers.Authorization = `Bearer ${token}`;
        const r = await fetch(base + url, { method, headers });
        const text = await r.text();
        return { status: r.status, body: text ? JSON.parse(text) : null };
    };
    
    return {
        http,
        close: () => {
            gw.close();
            up.close();
        },
    };
}

test("routes publiques : passent sans JWT", async () => {
    const { http, close } = await setup();
    assert.equal((await http("POST", "/api/auth/login")).status, 200);
    assert.equal((await http("GET", "/products/1")).status, 200);
    assert.equal((await http("GET", "/api/inventory/1")).status, 200);
    assert.equal((await http("POST", "/api/inventory/check")).status, 200);
    close();
});

test("routes protégées : 401 sans JWT ou avec un JWT invalide / expiré / mauvaise audience", async () => {
    const { http, close } = await setup();
    assert.equal((await http("GET", "/api/orders")).status, 401);
    assert.equal((await http("POST", "/api/inventory/reserve")).status, 401);

    for (const t of [tokens.expired(), tokens.badSignature(), tokens.wrongAudience()]) {
        assert.equal((await http("GET", "/api/shipments", t)).status, 401);
    }

    close();
});

test("JWT valide : la requête est transmise avec le même header Authorization", async () => {
    const { http, close } = await setup();
    const token = tokens.customer();
    const res = await http("GET", "/api/orders?userId=x", token);
    assert.equal(res.status, 200);
    assert.equal(res.body.authorization, `Bearer ${token}`);
    close();
});
