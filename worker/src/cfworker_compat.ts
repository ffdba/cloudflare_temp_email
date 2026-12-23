import { Context, Hono } from 'hono'

import { newAddress } from './common'
import { getAdminPasswords, getDomains } from './utils'
import { timingSafeEqualStrings } from './utils/crypto'

// Compatibility adapter for generic "CFWorker" mailbox clients that expect:
//   POST /api/mailboxes  { domain, count }        -> { emails: [...] }
//   GET  /api/messages?email=<addr>&limit=<n>     -> { messages: [...] }
// Auth: admin password via "Authorization: Bearer <token>" or "X-Admin-Token".
// The native admin API (/admin/* with x-admin-auth) is unchanged.

export const api = new Hono<HonoCustomType>()

const checkCompatAuth = (c: Context<HonoCustomType>): boolean => {
    const bearer = c.req.raw.headers.get("authorization") || "";
    const token = c.req.raw.headers.get("x-admin-token")
        || (bearer.toLowerCase().startsWith("bearer ") ? bearer.slice(7).trim() : "");
    if (!token) return false;
    return getAdminPasswords(c).some(
        p => typeof p === "string" && timingSafeEqualStrings(p, token)
    );
}

// Diagnostic shape only (presence/lengths, never secret values) so a client
// that gets 401 can tell an empty token from a mismatched one.
const authDebug = (c: Context<HonoCustomType>) => {
    const bearer = c.req.raw.headers.get("authorization") || "";
    const xAdmin = c.req.raw.headers.get("x-admin-token") || "";
    const token = xAdmin
        || (bearer.toLowerCase().startsWith("bearer ") ? bearer.slice(7).trim() : "");
    return {
        has_authorization: bearer.length > 0,
        has_x_admin_token: xAdmin.length > 0,
        token_length: token.length,
        admin_passwords_configured: getAdminPasswords(c).length,
        admin_password_lengths: getAdminPasswords(c).map(p => p.length),
    };
}

const unauthorized = (c: Context<HonoCustomType>) =>
    c.json({ ok: false, error: "unauthorized", debug: authDebug(c) }, 401);

const randomName = (length = 12): string => {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789";
    const bytes = new Uint8Array(length);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, b => chars[b % chars.length]).join("");
}

const createMailboxes = async (c: Context<HonoCustomType>) => {
    if (!checkCompatAuth(c)) {
        return unauthorized(c);
    }
    let domain = "";
    let count = 1;
    if (c.req.method === "POST") {
        const body = await c.req.json().catch(() => ({} as Record<string, unknown>));
        domain = String(body.domain || "").trim().toLowerCase().replace(/^@/, "");
        count = Number(body.count ?? body.quantity ?? 1);
    } else {
        const query = c.req.query();
        domain = String(query.domain || "").trim().toLowerCase().replace(/^@/, "");
        count = Number(query.count ?? 1);
    }
    const domains = getDomains(c);
    if (!domain) domain = domains[0] || "";
    if (!domains.includes(domain)) {
        return c.json({ ok: false, error: `domain not allowed: ${domain}` }, 400);
    }
    count = Math.max(1, Math.min(Number.isFinite(count) ? Math.floor(count) : 1, 50));

    const emails: string[] = [];
    for (let i = 0; i < count; i++) {
        let created: string | null = null;
        let lastError: Error | null = null;
        for (let attempt = 0; attempt < 5 && !created; attempt++) {
            try {
                const res = await newAddress(c, {
                    name: randomName(),
                    domain,
                    enablePrefix: false,
                    checkLengthByConfig: false,
                    checkAllowDomains: false,
                    enableCheckNameRegex: false,
                    sourceMeta: 'cfworker-compat',
                });
                created = res.address;
            } catch (e) {
                lastError = e as Error;
            }
        }
        if (!created) {
            return c.json(
                { ok: false, error: `failed to create mailbox: ${lastError?.message || "unknown"}` },
                500
            );
        }
        emails.push(created);
    }
    return c.json({
        ok: true,
        emails,
        mailboxes: emails.map(email => ({ email, address: email })),
    });
}

const parseSubject = (raw: string): string => {
    const headerEnd = raw.search(/\r?\n\r?\n/);
    const headers = (headerEnd >= 0 ? raw.slice(0, headerEnd) : raw)
        .replace(/\r?\n[ \t]+/g, " ");
    const match = headers.match(/^Subject:[ \t]*(.*)$/im);
    return match ? match[1].trim() : "";
}

const listMessages = async (c: Context<HonoCustomType>) => {
    if (!checkCompatAuth(c)) {
        return unauthorized(c);
    }
    const query = c.req.query();
    const email = String(query.email || query.address || query.to_address || "")
        .trim().toLowerCase();
    if (!email) {
        return c.json({ ok: false, error: "email is required" }, 400);
    }
    const limit = Math.max(1, Math.min(Number(query.limit) || 25, 100));
    const { results } = await c.env.DB.prepare(
        `SELECT id, message_id, source, address, raw, created_at
         FROM raw_mails WHERE address = ? ORDER BY id DESC LIMIT ?`
    ).bind(email, limit).all();
    const messages = (results || []).map((row: Record<string, unknown>) => {
        const raw = typeof row.raw === "string" ? row.raw : "";
        // D1 CURRENT_TIMESTAMP is UTC "YYYY-MM-DD HH:MM:SS". Emit explicit
        // ISO-8601 UTC (and epoch) so clients comparing against a local-time
        // baseline do not treat fresh mail as hours old.
        const created = String(row.created_at || "");
        const iso = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(created)
            ? created.replace(" ", "T") + "Z"
            : created;
        const epoch = iso ? Math.floor(Date.parse(iso) / 1000) : 0;
        return {
            id: row.id,
            message_id: row.message_id || "",
            from: row.source || "",
            sender: row.source || "",
            to_address: row.address || email,
            recipient: row.address || email,
            email: row.address || email,
            subject: parseSubject(raw),
            body: raw,
            text: raw,
            created_at: iso,
            received_at: iso,
            receivedDateTime: iso,
            date: iso,
            timestamp: epoch,
        };
    });
    return c.json({ ok: true, messages, count: messages.length });
}

api.post('/api/mailboxes', createMailboxes)
api.get('/api/mailboxes', createMailboxes)
api.get('/api/messages', listMessages)
