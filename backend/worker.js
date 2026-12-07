const enc = new TextEncoder();

const hex = b =>
  Array.from(new Uint8Array(b), x =>
    x.toString(16).padStart(2, "0")
  ).join("");

const random = () =>
  hex(crypto.getRandomValues(new Uint8Array(32)));

const digest = async s =>
  hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

const now = () => Math.floor(Date.now() / 1000);

const site =
  "https://sabrenaexclusive-cyber.github.io/autoweb-ai-projects/";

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

async function stripe(env, path, params, key) {
  const headers = {
    Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`
  };

  if (key) {
    headers["Idempotency-Key"] = key;
  }

  if (params) {
    headers["Content-Type"] =
      "application/x-www-form-urlencoded";
  }

  const r = await fetch(
    "https://api.stripe.com/v1/" + path,
    {
      method: params ? "POST" : "GET",
      headers,
      body: params
        ? new URLSearchParams(params)
        : undefined
    }
  );

  if (!r.ok) {
    throw Error("Stripe request failed");
  }

  return r.json();
}

async function verified(request, env, raw) {
  const parts = (
    request.headers.get("Stripe-Signature") || ""
  )
    .split(",")
    .map(x => x.trim().split("="));

  const t = parts.find(x => x[0] === "t")?.[1];

  if (
    !t ||
    !/^\d+$/.test(t) ||
    Math.abs(now() - Number(t)) > 300
  ) {
    return false;
  }

  const k = await crypto.subtle.importKey(
    "raw",
    enc.encode(env.STRIPE_WEBHOOK_SECRET),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const sig = hex(
    await crypto.subtle.sign(
      "HMAC",
      k,
      enc.encode(t + "." + raw)
    )
  );

  return parts.some(
    x => x[0] === "v1" && equal(sig, x[1] || "")
  );
}

async function subscription(env, id) {
  return stripe(
    env,
    "subscriptions/" + encodeURIComponent(id)
  );
}

async function sync(env, s) {
  const customer =
    typeof s.customer === "string"
      ? s.customer
      : s.customer?.id;

  const user = await env.DB.prepare(
    "SELECT id FROM users WHERE stripe_customer_id=?"
  )
    .bind(customer)
    .first();

  if (!user) return;

  const item = s.items?.data?.find(
    x => x.price?.id === env.STRIPE_PRICE_ID
  );

  const end =
    item?.current_period_end ??
    s.current_period_end ??
    0;

  await env.DB.prepare(`
    INSERT INTO subscriptions (
      stripe_subscription_id,
      user_id,
      stripe_price_id,
      status,
      current_period_end
    )
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(stripe_subscription_id)
    DO UPDATE SET
      stripe_price_id=excluded.stripe_price_id,
      status=excluded.status,
      current_period_end=excluded.current_period_end,
      updated_at=CURRENT_TIMESTAMP
  `)
    .bind(
      s.id,
      user.id,
      item?.price.id || "unmatched",
      item ? s.status : "ineligible",
      end
    )
    .run();
}

export default {
  async fetch(request, env) {
    const u = new URL(request.url);

    const origin = request.headers.get("Origin");

    const allowed = new URL(site).origin;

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

    const limiter =
      typeof env.AUTH_RATE_LIMITER?.limit === "function";

    const auth =
      env.AUTH_ENABLED === "true" && limiter;

    const configured = !!(
      env.STRIPE_SECRET_KEY &&
      env.STRIPE_PRICE_ID &&
      env.STRIPE_WEBHOOK_SECRET
    );

    const payments =
      auth &&
      configured &&
      env.PAYMENTS_ENABLED === "true";

    try {

      // ====================================
      // BACKEND HEALTH
      // ====================================

      if (
        request.method === "GET" &&
        ["/", "/health"].includes(u.pathname)
      ) {
        await env.DB.prepare("SELECT 1").first();

        await env.DB.prepare(
          "SELECT stripe_customer_id FROM users LIMIT 0"
        ).all();

        await env.DB.prepare(
          "SELECT stripe_subscription_id,current_period_end FROM subscriptions LIMIT 0"
        ).all();

        await env.DB.prepare(
          "SELECT event_id FROM payment_events LIMIT 0"
        ).all();

        return json({
          service: "AutoWeb AI V9",
          database: "ready",
          authentication: auth ? "enabled" : "staged",
          rate_limiter: limiter ? "bound" : "missing",
          payments: payments ? "enabled" : "disabled",
          stripe_configured: configured,
          revision: "v9-billing-staged-1"
        });
      }

      // ====================================
      // STRIPE WEBHOOK
      // ====================================

      if (
        request.method === "POST" &&
        u.pathname === "/webhook"
      ) {
        if (!configured) {
          return json(
            { error: "Not configured" },
            503
          );
        }

        const raw = await request.text();

        if (
          raw.length > 1048576 ||
          !(await verified(request, env, raw))
        ) {
          return json(
            { error: "Invalid signature" },
            400
          );
        }

        const e = JSON.parse(raw);

        const processed = await env.DB.prepare(
          "SELECT event_id FROM payment_events WHERE event_id=?"
        )
          .bind(e.id)
          .first();

        if (processed) {
          return json({ received: true });
        }

        const o = e.data.object;

        let id;

        if (e.type.startsWith("customer.subscription.")) {
          id = o.id;
        } else if (
          e.type === "checkout.session.completed"
        ) {
          id = o.subscription;
        } else if (e.type.startsWith("invoice.")) {
          id =
            o.parent?.subscription_details?.subscription ||
            o.subscription;
        }

        if (typeof id === "string") {
          await sync(
            env,
            await subscription(env, id)
          );
        }

        await env.DB.prepare(
          "INSERT OR IGNORE INTO payment_events(event_id,event_type) VALUES(?,?)"
        )
          .bind(e.id, e.type)
          .run();

        return json({ received: true });
      }

      // ====================================
      // AUTHENTICATION PROTECTION
      // ====================================

      if (!auth) {
        return json(
          { error: "Setup in progress" },
          503
        );
      }

      // ====================================
      // SIGNUP AND LOGIN
      // ====================================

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

        const rate =
          await env.AUTH_RATE_LIMITER.limit({
            key: ip
          });

        if (!rate.success) {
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

        let b;

        try {
          b = JSON.parse(raw);
        } catch {
          return json(
            { error: "Invalid JSON" },
            400
          );
        }

        const email =
          typeof b?.email === "string"
            ? b.email.trim().toLowerCase()
            : "";

        const p = b?.password;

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

          const r = await env.DB.prepare(
            "INSERT OR IGNORE INTO users(id,email,password_hash) VALUES(?,?,?)"
          )
            .bind(id, email, passwordHash)
            .run();

          if (!r.meta.changes) {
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

        const token = random();

        const expires = now() + 86400;

        await env.DB.prepare(
          "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)"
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

      // ====================================
      // SESSION VALIDATION
      // ====================================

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

      const user = await env.DB.prepare(`
        SELECT
          users.id,
          users.email,
          users.stripe_customer_id
        FROM sessions
        JOIN users ON users.id=sessions.user_id
        WHERE token_hash=?
        AND expires_at>?
      `)
        .bind(th, now())
        .first();

      if (!user) {
        return json(
          { error: "Unauthorized" },
          401
        );
      }

      // ====================================
      // LOGOUT
      // ====================================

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

      // ====================================
      // PREMIUM MEMBERSHIP
      // ====================================

      const sub = await env.DB.prepare(`
        SELECT status,current_period_end
        FROM subscriptions
        WHERE user_id=?
        AND stripe_price_id=?
        AND status IN ('active','trialing')
        AND current_period_end>?
        ORDER BY current_period_end DESC
        LIMIT 1
      `)
        .bind(
          user.id,
          env.STRIPE_PRICE_ID || "",
          now()
        )
        .first();

      // ====================================
      // USER DASHBOARD API
      // ====================================

      if (
        request.method === "GET" &&
        u.pathname === "/me"
      ) {
        return json({
          user: {
            id: user.id,
            email: user.email
          },
          premium: !!sub,
          subscription: sub || null,
          payments_enabled: payments
        });
      }

      // ====================================
      // STRIPE CHECKOUT AND BILLING PORTAL
      // ====================================

      if (
        request.method === "POST" &&
        ["/checkout", "/portal"].includes(u.pathname)
      ) {
        if (!payments) {
          return json(
            { error: "Payments disabled" },
            503
          );
        }

        const billingRate =
          await env.AUTH_RATE_LIMITER.limit({
            key: "billing:" + user.id
          });

        if (!billingRate.success) {
          return json(
            { error: "Too many requests" },
            429
          );
        }

        let customer = user.stripe_customer_id;

        if (!customer) {
          const c = await stripe(
            env,
            "customers",
            {
              email: user.email,
              "metadata[user_id]": user.id
            },
            "autoweb-customer-" + user.id
          );

          await env.DB.prepare(`
            UPDATE users
            SET stripe_customer_id=?
            WHERE id=?
            AND stripe_customer_id IS NULL
          `)
            .bind(c.id, user.id)
            .run();

          const updated = await env.DB.prepare(
            "SELECT stripe_customer_id FROM users WHERE id=?"
          )
            .bind(user.id)
            .first();

          customer = updated.stripe_customer_id;
        }

        // Customer billing portal

        if (u.pathname === "/portal") {
          const p = await stripe(
            env,
            "billing_portal/sessions",
            {
              customer,
              return_url: site
            }
          );

          return json({
            url: p.url
          });
        }

        // Verify monthly subscription price

        const price = await stripe(
          env,
          "prices/" +
            encodeURIComponent(env.STRIPE_PRICE_ID)
        );

        if (
          !price.active ||
          price.recurring?.interval !== "month" ||
          price.recurring?.interval_count !== 1
        ) {
          return json(
            { error: "Monthly price not configured" },
            503
          );
        }

        // Prevent duplicate subscriptions

        const existing = await stripe(
          env,
          "subscriptions?customer=" +
            encodeURIComponent(customer) +
            "&status=all&limit=100"
        );

        if (
          existing.has_more ||
          existing.data.some(
            s =>
              ![
                "canceled",
                "incomplete_expired"
              ].includes(s.status)
          )
        ) {
          return json(
            {
              error:
                "Manage existing subscription in billing portal"
            },
            409
          );
        }

        // Create Stripe checkout session

        const c = await stripe(
          env,
          "checkout/sessions",
          {
            customer,
            mode: "subscription",
            "line_items[0][price]":
              env.STRIPE_PRICE_ID,
            "line_items[0][quantity]": "1",
            success_url:
              site + "?checkout=success",
            cancel_url:
              site + "?checkout=cancelled"
          },
          "autoweb-checkout-" +
            user.id +
            "-" +
            Math.floor(now() / 3600)
        );

        return json({
          url: c.url
        });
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
