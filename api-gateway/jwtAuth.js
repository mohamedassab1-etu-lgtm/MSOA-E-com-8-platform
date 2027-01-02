const fs = require("fs");
const jwt = require("jsonwebtoken");

const ROLES = ["CUSTOMER", "ADMIN"];

function readPublicKey() {
    const path = process.env.JWT_PUBLIC_KEY_PATH || "/etc/jwt/jwt-public.pem";
    return fs.readFileSync(path, "utf8");
}

function createJwtAuth({
    audience, // this service's own name, e.g. "orders-service"
    issuer = process.env.JWT_ISSUER || "auth-service",
    publicKey, // optional: PEM string (tests); otherwise read from file
    clockTolerance = 30,
} = {}) {
    if (!audience) throw new Error("createJwtAuth: audience is required");
    
    let key = publicKey || null;
    
    const getKey = () => key || (key = readPublicKey());
    
    function unauthorized(res, message) {
        res.set("WWW-Authenticate", "Bearer");
        return res.status(401).json({ error: "unauthorized", message });
    }
    
    function forbidden(res, message) {
        return res.status(403).json({ error: "forbidden", message });
    }
    
    function verify(token) {
        const payload = jwt.verify(token, getKey(), {
            algorithms: ["RS256"], // decision 13: never trust the token's own "alg"
            issuer,
            audience, // decision 3: our name must be in the "aud" list
            clockTolerance, // decision 4
        });
    
        if (typeof payload.sub !== "string" || !payload.sub) {
            throw new jwt.JsonWebTokenError("invalid claims");
        }
    
        if (payload.token_use === "client") {
            // LAB9 P4: OAuth partner token (client credentials): no role, a scope, client_id = sub
            const ok =
                payload.client_id === payload.sub &&
                typeof payload.scope === "string" &&
                payload.role === undefined;

            if (!ok) throw new jwt.JsonWebTokenError("invalid client claims");
        } else if (!ROLES.includes(payload.role)) {
            // user token (token_use "user", or absent for the P2 tokens)
            throw new jwt.JsonWebTokenError("invalid claims");
        }
        return payload;
    }

    // 401 if the token is missing or invalid; on success req.user = { id, email, role }
    function authenticate(req, res, next) {
        const header = req.headers.authorization || "";
    
        if (!header.startsWith("Bearer ")) return unauthorized(res, "Missing bearer token");
    
        try {
            const p = verify(header.slice(7));
    
            req.user = {
                id: p.sub,
                sub: p.sub,
                email: p.email,
                role: p.role,
                tokenUse: p.token_use || "user",
                clientId: p.client_id,
                scopes: typeof p.scope === "string" ? p.scope.split(" ").filter(Boolean) : [],
            };
    
            next();
        } catch (err) {
            return unauthorized(
                res,
                err.name === "TokenExpiredError" ? "Token expired" : "Invalid token",
            );
        }
    }
    
    // 403 if the authenticated user does not have one of the roles
    const requireRole =
        (...roles) =>
            (req, res, next) =>
                req.user && roles.includes(req.user.role) ? next() : forbidden(res, "Insufficient role");
    
    const isAdmin = (req) => !!req.user && req.user.role === "ADMIN";
    const isOwner = (req, ownerId) => !!req.user && String(ownerId) === String(req.user.id);
    
    return { authenticate, requireRole, isAdmin, isOwner, forbidden, unauthorized, verify };
}

module.exports = { createJwtAuth };