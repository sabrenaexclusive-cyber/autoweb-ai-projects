export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method !== "GET" || !["/", "/health"].includes(url.pathname)) {
      return new Response("Not available", {status: 503});
    }
    let ready = false;
    try {
      const result = await env.DB.prepare("SELECT 1 AS ok").first();
      ready = result?.ok === 1;
    } catch {}
    return Response.json({service:"AutoWeb AI V9",database:ready?"ready":"unavailable",payments:"disabled",mode:"setup"}, {status:ready?200:503,headers:{"Cache-Control":"no-store"}});
  }
};
