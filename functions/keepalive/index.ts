const PING_URL = "https://file-lock-json-sg.onrender.com/healthz";

interface TriggerBody {
  version?: number;
  invocation_id?: string;
  trigger?: { type?: string; id?: string; name?: string };
  data?: { scheduled_at?: string };
}

export default async function handler(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== "/cron") {
    return new Response("Not Found", { status: 404 });
  }
  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { Allow: "POST" },
    });
  }

  // Neon's Functions proxy strips client-supplied x-neon-* headers,
  // so only genuine Function Trigger deliveries carry this header.
  const headerInvocationId = (request.headers.get("x-neon-trigger-invocation-id") || "").trim();
  if (!headerInvocationId) {
    return Response.json({ error: "missing_header" }, { status: 401 });
  }

  let body: TriggerBody;
  try {
    body = (await request.json()) as TriggerBody;
  } catch {
    return Response.json({ error: "invalid_body" }, { status: 400 });
  }

  if (body.trigger?.type !== "schedule" || !body.invocation_id) {
    return Response.json({ error: "invalid_body" }, { status: 400 });
  }
  if (body.invocation_id !== headerInvocationId) {
    return Response.json({ error: "invocation_id_mismatch" }, { status: 401 });
  }

  const started = Date.now();
  try {
    const res = await fetch(PING_URL, {
      method: "GET",
      headers: { "User-Agent": "NeonKeepAlive/1.0" },
      signal: AbortSignal.timeout(12_000),
    });
    const elapsedMs = Date.now() - started;
    // Drain body cleanly without buffering large responses
    await res.text().catch(() => "");
    console.log(
      `[keepalive] status=${res.status} ok=${res.ok} elapsed_ms=${elapsedMs} scheduled_at=${body.data?.scheduled_at ?? ""}`
    );
    return Response.json(
      { ok: res.ok, status: res.status, elapsed_ms: elapsedMs },
      { status: res.ok ? 200 : 502 }
    );
  } catch (err) {
    const elapsedMs = Date.now() - started;
    const message = err instanceof Error ? err.message : "fetch_failed";
    console.error(`[keepalive] error=${message} elapsed_ms=${elapsedMs}`);
    return Response.json({ ok: false, error: message, elapsed_ms: elapsedMs }, { status: 502 });
  }
}
