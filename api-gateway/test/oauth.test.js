const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const express = require("express");
const { publicKey, tokens, clientToken } = require("./testKeys");

const keyFile = path.join(os.tmpdir(), "gateway-oauth-test-public.pem");
fs.writeFileSync(keyFile, publicKey);
process.env.JWT_PUBLIC_KEY_PATH = keyFile;
const { app, registry } = require("../server");

async function setup(t) {
    // Fake service: returns what it received (path, Authorization header, raw body)
    const upstream = express();
    upstream.use(express.text({ type: "*/*" }));
    
    upstream.use((req, res) =>
        res.json({ path: req.originalUrl, authorization: req.headers.authorization || null, body: req.body || "" }),
    );
    
    const up = upstream.listen(0);
    const target = `http://127.0.0.1:${up.address().port}`;
    
    for (const name of ["auth-service", "catalog-service", "payments-service", "inventory-service"]) {
        registry.set(name, target);
    }
    
    const gw = app.listen(0);
    
    t.after(() => {
        gw.close();
        up.close();
    });
    
    const base = `http://127.0.0.1:${gw.address().port}`;
    
    return async (method, url, { bearer, headers = {}, body } = {}) => {
        if (bearer) headers.Authorization = `Bearer ${bearer}`;
    
        const r = await fetch(base + url, { method, headers, body });
        const text = await r.text();
    
        return { status: r.status, body: text ? JSON.parse(text) : null };
    };
}

test("a. POST /api/auth/oauth/token is public: Basic header and form body reach Auth unchanged", async (t) => {
    const http = await setup(t);
    const basic = "Basic " + Buffer.from("supplier-a:secret").toString("base64");

    const r = await http("POST", "/api/auth/oauth/token", {
        headers: { Authorization: basic, "Content-Type": "application/x-www-form-urlencoded" },
        body: "grant_type=client_credentials",
    });

    assert.equal(r.status, 200);
    assert.equal(r.body.path, "/api/auth/oauth/token");
    assert.equal(r.body.authorization, basic);
    assert.equal(r.body.body, "grant_type=client_credentials");
});

test("b. valid partner token is accepted and forwarded (the service checks the scope)", async (t) => {
    const http = await setup(t);
    const tok = clientToken("supplier-a", "catalog:create catalog:update");
    const r = await http("POST", "/products", { bearer: tok, headers: { "Content-Type": "application/json" }, body: "{}" });

    assert.equal(r.status, 200);
    // the gateway forwards "/products" as "/products/" (prefix + "/"): Catalog maps both
    assert.equal(r.body.path, "/products/");
    assert.equal(r.body.authorization, `Bearer ${tok}`);
    // a partner without scopes also passes the gateway: the 403 comes from the service
    assert.equal((await http("POST", "/products", { bearer: clientToken("partner-noscope", "") })).status, 200);
});

test("c. invalid partner tokens: 401 at the gateway", async (t) => {
    const http = await setup(t);

    const bad = [
        clientToken("supplier-a", "catalog:create", { audience: ["catalog-service"] }), // no api-gateway
        clientToken("supplier-a", "catalog:create", { extra: { role: "ADMIN" } }), // role forbidden
        clientToken("supplier-a", "catalog:create", { extra: { client_id: "supplier-b" } }), // client_id != sub
    ];

    for (const tok of bad) {
        const r = await http("PATCH", "/products/1", { bearer: tok });
        assert.equal(r.status, 401);
        assert.equal(r.body.error, "unauthorized");
    }
});

test("d. user tokens still work exactly as in Problem 2", async (t) => {
    const http = await setup(t);

    assert.equal((await http("GET", "/api/payments", { bearer: tokens.admin() })).status, 200);
    assert.equal((await http("GET", "/api/payments", { bearer: tokens.expired() })).status, 401);
    assert.equal((await http("GET", "/api/payments")).status, 401);
});