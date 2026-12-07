const enc = new TextEncoder();

const hex = b =>
  Array.from(new Uint8Array(b), x =>
    x.toString(16).padStart(2, "0")
  ).join("");

const random = () =>
  hex(crypto.getRandomValues(new Uint8Array(32)));

const digest = async s =>
  hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hash(p, s) {
  const k = await crypto.subtle.importKey(
    "raw",
    enc.encode(p),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  return hex(
    await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: enc.encode(s),
        iterations: 100000,
        hash: "SHA-256"
      },
      k,
      256
    )
  );
}

function equal(a, b) {
  if (a.length !== b.length) return false;

  let d = 0;

  for (let i = 0; i < a.length; i++) {
    d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return d === 0;
}

async function checkSchema(env) {
  try {
    await env.DB.prepare(
      "SELECT id,email,password_hash FROM users LIMIT 0"
    ).all();

    await env.DB.prepare(
      "SELECT token_hash,user_id,expires_at FROM sessions LIMIT 0"
    ).all();

    return true;
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env) {
    const u = new URL(request.url);
    const origin = request.headers.get("Origin");

    const allowed =
      "https://sabrenaexclusive-cyber.github.io";

    const headers = {
      "Cache-Control": "no-store",
      "Vary": "Origin",
      "X-Content-Type-Options": "nosniff"
    };

    if (origin === allowed) {
      Object.assign(headers, {
        "Access-Control-Allow-Origin": allowed,
        "Access-Control-Allow-Headers":
          "Content-Type, Authorization",
        "Access-Control-Allow-Methods":
          "GET, POST, OPTIONS"
      });
    }

    const json = (v, status = 200) =>
      Response.json(v, { status, headers });

    if (origin && origin !== allowed) {
      return json({ error: "Origin denied" }, 403);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers
      });
    }

    try {
      const limiter =
        typeof env.AUTH_RATE_LIMITER?.limit === "function";

      const enabled = env.AUTH_ENABLED === "true";

      // Backend health and readiness
      if (
        request.method === "GET" &&
        ["/", "/health"].includes(u.pathname)
      ) {
        let database = false;

        try {
          const row = await env.DB.prepare(
            "SELECT 1 AS ok"
          ).first();

          database = row?.ok === 1;
        } catch {}

        const schema = database
          ? await checkSchema(env)
          : false;

        const ready =
          database && schema && limiter && enabled;

        return json({
          service: "AutoWeb AI V9",
          database: database ? "ready" : "unavailable",
          payments: "disabled",
          mode: ready ? "authentication" : "setup",
          authentication: enabled
            ? ready
              ? "enabled"
              : "blocked"
            : "staged",
          auth_schema: schema ? "ready" : "missing",
          rate_limiter: limiter ? "bound" : "missing",
          revision: "v9-auth-readiness-3"
        });
      }

      // Keep authentication gated
      if (!enabled || !limiter) {
        return json(
          { error: "Setup in progress" },
          503
        );
      }

      // Signup and login
      if (
        request.method === "POST" &&
        ["/signup", "/login"].includes(u.pathname)
      ) {
        const ip = request.headers.get(
          "CF-Connecting-IP"
        );

        if (!ip) {
          return json(
            { error: "Service unavailable" },
            503
          );
        }

        const { success } =
          await env.AUTH_RATE_LIMITER.limit({
            key: ip
          });

        if (!success) {
          return json(
            { error: "Too many requests" },
            429
          );
        }

        if (
          !request.headers
            .get("Content-Type")
            ?.startsWith("application/json")
        ) {
          return json(
            { error: "JSON required" },
            415
          );
        }

        const raw = await request.text();

        if (raw.length > 8192) {
          return json(
            { error: "Request too large" },
            413
          );
        }

        let body;

        try {
          body = JSON.parse(raw);
        } catch {
          return json(
            { error: "Invalid JSON" },
            400
          );
        }

        const email =
          typeof body?.email === "string"
            ? body.email.trim().toLowerCase()
            : "";

        const p = body?.password;

        if (
          !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
          email.length > 254 ||
          typeof p !== "string" ||
          p.length < 12 ||
          p.length > 128
        ) {
          return json(
            { error: "Invalid credentials" },
            400
          );
        }

        let id;

        if (u.pathname === "/signup") {
          id = crypto.randomUUID();

          const salt = random();
          const passwordHash =
            salt + ":" + await hash(p, salt);

          const result = await env.DB.prepare(
            "INSERT OR IGNORE INTO users (id,email,password_hash) VALUES (?,?,?)"
          )
            .bind(id, email, passwordHash)
            .run();

          if (!result.meta.changes) {
            return json(
              { error: "Unable to register" },
              409
            );
          }
        } else {
          const user = await env.DB.prepare(
            "SELECT id,password_hash FROM users WHERE email=?"
          )
            .bind(email)
            .first();

          const [salt, stored] = (
            user?.password_hash || "dummy:invalid"
          ).split(":");

          const computed = await hash(p, salt);

          if (
            !user ||
            !equal(computed, stored || "")
          ) {
            return json(
              { error: "Invalid credentials" },
              401
            );
          }

          id = user.id;
        }

        // Create secure session
        const token = random();

        const expires =
          Math.floor(Date.now() / 1000) + 86400;

        await env.DB.prepare(
          "INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)"
        )
          .bind(
            await digest(token),
            id,
            expires
          )
          .run();

        return json({
          token,
          expires_at: expires
        });
      }

      // Validate session
      const token = request.headers
        .get("Authorization")
        ?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];

      if (!token) {
        return json(
          { error: "Unauthorized" },
          401
        );
      }

      const th = await digest(token);

      const session = await env.DB.prepare(
        "SELECT user_id FROM sessions WHERE token_hash=? AND expires_at>?"
      )
        .bind(
          th,
          Math.floor(Date.now() / 1000)
        )
        .first();

      if (!session) {
        return json(
          { error: "Unauthorized" },
          401
        );
      }

      // Logout
      if (
        request.method === "POST" &&
        u.pathname === "/logout"
      ) {
        await env.DB.prepare(
          "DELETE FROM sessions WHERE token_hash=?"
        )
          .bind(th)
          .run();

        return json({ ok: true });
      }

      // Current user
      if (
        request.method === "GET" &&
        u.pathname === "/me"
      ) {
        const user = await env.DB.prepare(
          "SELECT id,email FROM users WHERE id=?"
        )
          .bind(session.user_id)
          .first();

        return json({ user });
      }

      return json(
        { error: "Not available" },
        404
      );

    } catch {
      return json(
        { error: "Service unavailable" },
        503
      );
    }
  }
};
