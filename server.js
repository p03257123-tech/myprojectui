require("dotenv").config();

const express = require("express");
const session = require("express-session");
const axios = require("axios");
const path = require("path");
const jwt = require("jsonwebtoken"); // used only for decode

const app = express();

const API_BASE_URL = process.env.API_BASE_URL || "http://localhost:5000";
const PORT = process.env.PORT || 3000;

// view engine
app.set("views", path.join(__dirname, "views"));
app.set("view engine", "ejs");

// body parsers
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// session
app.use(
    session({
        secret: process.env.SESSION_SECRET || "dev-secret",
        resave: false,
        saveUninitialized: false
    })
);

// expose auth info to views
app.use((req, res, next) => {
    res.locals.isAuthenticated = !!req.session.token;
    res.locals.userEmail = req.session.userEmail || null;
    res.locals.roles = req.session.roles || [];
    res.locals.orgId = req.session.orgId || null;
    next();
});

// helper: axios client with JWT
function apiClient(req) {
    const token = req.session.token;

    const instance = axios.create({
        baseURL: API_BASE_URL
    });

    if (token) {
        instance.defaults.headers.common["Authorization"] = "Bearer " + token;
    }

    return instance;
}

// auth middlewares
function requireAuth(req, res, next) {
    if (!req.session.token) return res.redirect("/login");
    next();
}

function requireRole(role) {
    return (req, res, next) => {
        const roles = req.session.roles || [];
        if (!roles.includes(role)) {
            return res.status(403).send("Forbidden: requires role " + role);
        }
        next();
    };
}

// decode JWT and store roles/orgId in session
function setSessionFromToken(req, token) {
    let payload = null;
    try {
        payload = jwt.decode(token);
    } catch {
        payload = null;
    }

    let roles = [];
    if (payload) {
        // Try several possible role claim fields
        const rawRoles =
            payload.role ||
            payload.roles ||
            payload["http://schemas.microsoft.com/ws/2008/06/identity/claims/role"];

        if (Array.isArray(rawRoles)) {
            roles = rawRoles;
        } else if (typeof rawRoles === "string") {
            roles = [rawRoles];
        }

        const orgClaim = payload.org || payload.orgId || payload["org_id"];
        if (orgClaim) {
            req.session.orgId = parseInt(orgClaim, 10) || null;
        }
    }

    req.session.roles = roles;
}
function parseDecimal(value) {
    if (value === undefined || value === null || value === "") return 0;
    const n = parseFloat(String(value).replace(",", ""));
    return isNaN(n) ? 0 : n;
}

function buildLinesFromBody(body) {
    let accountCodes = body.lineAccountCode || [];
    let debits = body.lineDebit || [];
    let credits = body.lineCredit || [];

    // If it's a single string instead of array, wrap it into an array
    if (!Array.isArray(accountCodes)) accountCodes = [accountCodes];
    if (!Array.isArray(debits)) debits = [debits];
    if (!Array.isArray(credits)) credits = [credits];

    const lines = [];

    for (let i = 0; i < accountCodes.length; i++) {
        const acct = (accountCodes[i] || "").trim();
        if (!acct) continue; // skip blank rows

        lines.push({
            accountCode: acct,
            debit: parseDecimal(debits[i]),
            credit: parseDecimal(credits[i])
        });
    }

    return lines;
}


// routes
app.get("/", (req, res) => {
    if (!req.session.token) return res.redirect("/login");

    const roles = req.session.roles || [];
    if (roles.includes("ADMIN")) return res.redirect("/admin");
    return res.redirect("/portal");
});

// login screen
app.get("/login", (req, res) => {
    if (req.session.token) return res.redirect("/");
    const error = req.query.error || null;
    res.render("login", { error });
});

// handle login -> calls /auth/login on .NET API
app.post("/login", async (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.redirect("/login?error=" + encodeURIComponent("Email and password required"));
    }

    try {
        const client = axios.create({ baseURL: API_BASE_URL });
        const response = await client.post("/auth/login", { email, password });

        const token =
            response.data.accessToken ||
            response.data.token ||
            response.data.Token ||
            response.data.AccessToken;

        if (!token) {
            return res.redirect("/login?error=" + encodeURIComponent("No token returned from API"));
        }

        req.session.token = token;
        req.session.userEmail = email;
        setSessionFromToken(req, token);

        const roles = req.session.roles || [];
        if (roles.includes("ADMIN")) return res.redirect("/admin");
        return res.redirect("/portal");
    } catch (err) {
        console.error("Login error:", err.response?.data || err.message);
        return res.redirect("/login?error=" + encodeURIComponent("Login failed"));
    }
});

// logout
app.post("/logout", (req, res) => {
    req.session.destroy(() => res.redirect("/login"));
});

// ---------- ADMIN PAGE ----------

// admin dashboard
app.get("/admin", requireAuth, requireRole("ADMIN"), async (req, res) => {
    const error = req.query.error || null;
    const success = req.query.success || null;

    // we could also load orgs/accounts list here if you want
    res.render("admin", { error, success });
});

// create organization -> POST /api/organizations
app.post("/admin/organizations", requireAuth, requireRole("ADMIN"), async (req, res) => {
    const { name, baseCurrency } = req.body;

    if (!name) {
        return res.redirect("/admin?error=" + encodeURIComponent("Organization name is required"));
    }

    try {
        const client = apiClient(req);
        await client.post("/api/organizations", {
            name,
            baseCurrency: baseCurrency || "USD"
        });

        return res.redirect("/admin?success=" + encodeURIComponent("Organization created"));
    } catch (err) {
        console.error("Create org error:", err.response?.data || err.message);
        return res.redirect("/admin?error=" + encodeURIComponent("Failed to create organization"));
    }
});

// create account -> POST /accounts
app.post("/admin/accounts", requireAuth, requireRole("ADMIN"), async (req, res) => {
    const { code, name, type, currency } = req.body;

    if (!code || !name || !type) {
        return res.redirect("/admin?error=" + encodeURIComponent("Code, Name, Type required"));
    }

    try {
        const client = apiClient(req);
        await client.post("/accounts", {
            code,
            name,
            type,
            currency: currency || null
        });

        return res.redirect("/admin?success=" + encodeURIComponent("Account created"));
    } catch (err) {
        console.error("Create account error:", err.response?.data || err.message);
        return res.redirect("/admin?error=" + encodeURIComponent("Failed to create account"));
    }
});

// create user -> POST /auth/register
app.post("/admin/users", requireAuth, requireRole("ADMIN"), async (req, res) => {
    const { orgId, email, password, roles } = req.body;

    if (!email || !password) {
        return res.redirect("/admin?error=" + encodeURIComponent("Email and password required"));
    }

    let rolesList = [];
    if (roles) {
        // roles can be comma-separated string or single role
        rolesList = roles
            .split(",")
            .map(r => r.trim())
            .filter(r => r.length > 0);
    }

    const finalOrgId = parseInt(orgId || req.session.orgId || 0, 10);
    if (!finalOrgId) {
        return res.redirect("/admin?error=" + encodeURIComponent("OrgId is required"));
    }

    try {
        const client = apiClient(req);
        await client.post("/auth/register", {
            orgId: finalOrgId,
            email,
            password,
            roles: rolesList.length ? rolesList : ["ACCOUNTANT"]
        });

        return res.redirect("/admin?success=" + encodeURIComponent("User created"));
    } catch (err) {
        console.error("Create user error:", err.response?.data || err.message);
        return res.redirect("/admin?error=" + encodeURIComponent("Failed to create user"));
    }
});
// create journal entry from Admin page
app.post(
    "/admin/journal-entries",
    requireAuth,
    requireRole("ADMIN"),
    async (req, res) => {
        const { date, memo } = req.body;

        if (!date) {
            return res.redirect("/admin?error=" + encodeURIComponent("Date is required for a journal entry"));
        }

        const lines = buildLinesFromBody(req.body);

        if (lines.length === 0) {
            return res.redirect("/admin?error=" + encodeURIComponent("At least one journal line is required"));
        }

        try {
            const client = apiClient(req);
            await client.post("/journal/entries", {
                date,
                memo: memo || null,
                lines
            });

            return res.redirect("/admin?success=" + encodeURIComponent("Journal entry posted"));
        } catch (err) {
            console.error("Admin journal error:", err.response?.data || err.message);
            return res.redirect("/admin?error=" + encodeURIComponent("Failed to post journal entry"));
        }
    }
);

app.post("/portal/journal-entries", requireAuth, async (req, res) => {
    const roles = req.session.roles || [];
    if (!roles.some(r => ["ADMIN", "BURSAR", "ACCOUNTANT"].includes(r))) {
        return res.status(403).send("Forbidden: requires ADMIN, BURSAR, or ACCOUNTANT");
    }

    const { date, memo } = req.body;

    if (!date) {
        return res.redirect("/portal?error=" + encodeURIComponent("Date is required for a journal entry"));
    }

    const lines = buildLinesFromBody(req.body);

    if (lines.length === 0) {
        return res.redirect("/portal?error=" + encodeURIComponent("At least one journal line is required"));
    }

    try {
        const client = apiClient(req);
        await client.post("/journal/entries", {
            date,
            memo: memo || null,
            lines
        });

        return res.redirect("/portal?success=" + encodeURIComponent("Journal entry posted"));
    } catch (err) {
        console.error("Portal journal error:", err.response?.data || err.message);
        return res.redirect("/portal?error=" + encodeURIComponent("Failed to post journal entry"));
    }
});


// generic admin API caller: POST -> show raw JSON
app.post("/admin/api-call", requireAuth, requireRole("ADMIN"), async (req, res) => {
    const { method, path, body } = req.body;

    if (!path) {
        return res.status(400).send("Path is required");
    }

    const cleanPath = path.startsWith("/") ? path : "/" + path;
    const verb = (method || "GET").toUpperCase();

    let parsedBody = null;
    if (body && body.trim().length > 0) {
        try {
            parsedBody = JSON.parse(body);
        } catch {
            return res.status(400).send("Body is not valid JSON");
        }
    }

    try {
        const client = apiClient(req);
        const response = await client.request({
            url: cleanPath,
            method: verb,
            data: parsedBody
        });

        return res
            .status(response.status)
            .json({ status: response.status, data: response.data });
    } catch (err) {
        console.error("Admin API call error:", err.response?.data || err.message);
        if (err.response) {
            return res
                .status(err.response.status)
                .json({ status: err.response.status, error: err.response.data });
        }
        return res.status(500).json({ status: 500, error: err.message });
    }
});

// ---------- PORTAL PAGE (for any role) ----------

app.get("/portal", requireAuth, async (req, res) => {
    const error = req.query.error || null;
    const success = req.query.success || null;
    const roles = req.session.roles || [];

    let suggestions = [];

    // if user has roles allowed to see bank suggestions
    if (roles.some(r => ["ADMIN", "BURSAR", "ACCOUNTANT", "AUDITOR"].includes(r))) {
        try {
            const client = apiClient(req);
            const r = await client.get("/bank/suggestions");
            suggestions = Array.isArray(r.data) ? r.data : [];
        } catch (e) {
            console.log("Suggestions error:", e.response?.data || e.message);
        }
    }

    res.render("portal", {
        error,
        success,
        suggestions
    });
});

// create bank rule from portal (ADMIN or ACCOUNTANT)
app.post(
    "/portal/bank/rules",
    requireAuth,
    (req, res, next) => {
        const roles = req.session.roles || [];
        if (!roles.some(r => ["ADMIN", "ACCOUNTANT"].includes(r))) {
            return res.status(403).send("Forbidden: requires ADMIN or ACCOUNTANT");
        }
        next();
    },
    async (req, res) => {
        const { pattern, accountCode } = req.body;

        if (!pattern || !accountCode) {
            return res.redirect(
                "/portal?error=" +
                encodeURIComponent("Pattern and Account Code are required for a bank rule")
            );
        }

        try {
            const client = apiClient(req);
            await client.post("/bank/rules", { pattern, accountCode });

            return res.redirect(
                "/portal?success=" + encodeURIComponent("Bank rule created successfully")
            );
        } catch (err) {
            console.error("Portal create bank rule error:", err.response?.data || err.message);
            return res.redirect(
                "/portal?error=" + encodeURIComponent("Failed to create bank rule")
            );
        }
    }
);

// create journal entry from Portal (for ADMIN, BURSAR, ACCOUNTANT)
app.post("/portal/journal-entries", requireAuth, async (req, res) => {
    const roles = req.session.roles || [];
    if (!roles.some(r => ["ADMIN", "BURSAR", "ACCOUNTANT"].includes(r))) {
        return res.status(403).send("Forbidden: requires ADMIN, BURSAR, or ACCOUNTANT");
    }

    const { date, memo, line1AccountCode, line1Debit, line1Credit, line2AccountCode, line2Debit, line2Credit } = req.body;

    if (!date) {
        return res.redirect("/portal?error=" + encodeURIComponent("Date is required for a journal entry"));
    }

    const lines = [];

    if (line1AccountCode) {
        lines.push({
            accountCode: line1AccountCode,
            debit: parseDecimal(line1Debit),
            credit: parseDecimal(line1Credit)
        });
    }

    if (line2AccountCode) {
        lines.push({
            accountCode: line2AccountCode,
            debit: parseDecimal(line2Debit),
            credit: parseDecimal(line2Credit)
        });
    }

    if (lines.length === 0) {
        return res.redirect("/portal?error=" + encodeURIComponent("At least one journal line is required"));
    }

    try {
        const client = apiClient(req);
        await client.post("/journal/entries", {
            date,
            memo: memo || null,
            lines
        });

        return res.redirect("/portal?success=" + encodeURIComponent("Journal entry posted"));
    } catch (err) {
        console.error("Portal journal error:", err.response?.data || err.message);
        return res.redirect("/portal?error=" + encodeURIComponent("Failed to post journal entry"));
    }
});

// refresh suggestions
app.post("/portal/bank/suggestions/refresh", requireAuth, (req, res) => {
    res.redirect("/portal");
});

// start
app.listen(PORT, () => {
    console.log(`Node UI running at http://localhost:${PORT}`);
    console.log(`Talking to API at ${API_BASE_URL}`);
});
