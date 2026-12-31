// Call Translate own tone proxy.
// Browser page -> this Worker -> AI4Bharat IndicF5 (Hugging Face Space).
// Secret needed in Cloudflare: HF_TOKEN (Hugging Face read token).
// Optional vars: FIREBASE_PROJECT_ID, ALLOWED_ORIGIN.
// Optional KV binding: RATE_LIMIT_KV (durable rate limit; memory used if absent).

const CLONE_HOST = "https://ai4bharat-indicf5.hf.space";
const DEFAULT_ORIGIN = "https://srinivastulasi.github.io";
const DEFAULT_PROJECT_ID = "call-translate-a1985";
const MAX_VOICE_BYTES = 5 * 1024 * 1024;
const MAX_TARGET_CHARS = 300;
const MAX_REFERENCE_CHARS = 500;
const RATE_LIMIT_MAX = 6;
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000;
const CLONE_TIMEOUT_MS = 140 * 1000;

let cachedApi = null;
let cachedJwks = null;
let cachedJwksAt = 0;
const memoryRate = new Map();

function allowedOrigin(env) {
  return env.ALLOWED_ORIGIN || DEFAULT_ORIGIN;
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const headers = { "Vary": "Origin" };
  if (origin === allowedOrigin(env)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
    headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type";
    headers["Access-Control-Max-Age"] = "86400";
  }
  return headers;
}

function jsonResponse(request, env, status, body) {
  const headers = corsHeaders(request, env);
  headers["Content-Type"] = "application/json; charset=utf-8";
  return new Response(JSON.stringify(body), { status: status, headers: headers });
}

function errorResponse(request, env, status, step, message, detail) {
  const body = { ok: false, step: step, error: message };
  if (detail) {
    body.detail = String(detail).slice(0, 500);
  }
  return jsonResponse(request, env, status, body);
}

function base64UrlToBytes(text) {
  const padded = text.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(text.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJwtPart(text) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(text)));
}

async function getJwks() {
  const now = Date.now();
  if (cachedJwks && now - cachedJwksAt < 60 * 60 * 1000) {
    return cachedJwks;
  }
  const response = await fetch("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com");
  if (!response.ok) {
    throw new Error("Firebase key fetch fail, HTTP " + response.status);
  }
  cachedJwks = await response.json();
  cachedJwksAt = now;
  return cachedJwks;
}

async function verifyFirebaseToken(request, env) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) {
    throw new Error("Google login token ledu. First login chey.");
  }
  const token = header.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("Login token tappu format.");
  }
  const head = decodeJwtPart(parts[0]);
  const payload = decodeJwtPart(parts[1]);
  const projectId = env.FIREBASE_PROJECT_ID || DEFAULT_PROJECT_ID;
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (head.alg !== "RS256") {
    throw new Error("Login token algorithm tappu.");
  }
  if (payload.aud !== projectId) {
    throw new Error("Login token vere project di.");
  }
  if (payload.iss !== "https://securetoken.google.com/" + projectId) {
    throw new Error("Login token issuer tappu.");
  }
  if (!payload.sub || payload.exp <= nowSeconds || payload.iat > nowSeconds + 300) {
    throw new Error("Login token expire ayindi. Malli login chey.");
  }
  const jwks = await getJwks();
  const jwk = (jwks.keys || []).find((key) => key.kid === head.kid);
  if (!jwk) {
    throw new Error("Login token key dorakaledu.");
  }
  const cryptoKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const signed = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const signature = base64UrlToBytes(parts[2]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signed);
  if (!valid) {
    throw new Error("Login token signature tappu.");
  }
  return payload.sub;
}

async function checkRateLimit(env, uid) {
  const now = Date.now();
  if (env.RATE_LIMIT_KV) {
    const bucket = Math.floor(now / RATE_LIMIT_WINDOW_MS);
    const key = "clone:" + uid + ":" + bucket;
    const current = Number(await env.RATE_LIMIT_KV.get(key)) || 0;
    if (current >= RATE_LIMIT_MAX) {
      return false;
    }
    await env.RATE_LIMIT_KV.put(key, String(current + 1), { expirationTtl: 3700 });
    return true;
  }
  const entry = memoryRate.get(uid) || { count: 0, start: now };
  if (now - entry.start >= RATE_LIMIT_WINDOW_MS) {
    entry.count = 0;
    entry.start = now;
  }
  if (entry.count >= RATE_LIMIT_MAX) {
    memoryRate.set(uid, entry);
    return false;
  }
  entry.count += 1;
  memoryRate.set(uid, entry);
  return true;
}

function hfHeaders(env, extra) {
  const headers = extra || {};
  headers["Authorization"] = "Bearer " + env.HF_TOKEN;
  return headers;
}

async function discoverApi(env, signal) {
  if (cachedApi) {
    return cachedApi;
  }
  const response = await fetch(CLONE_HOST + "/config", { headers: hfHeaders(env), signal: signal });
  if (!response.ok) {
    throw new Error("Clone service check fail, HTTP " + response.status);
  }
  const config = await response.json();
  const dependencies = config.dependencies || [];
  const match = dependencies.find((item) => item.api_name && item.inputs && item.inputs.length === 3);
  if (match) {
    cachedApi = { apiName: match.api_name.replace("/", ""), fnIndex: match.id };
  } else {
    cachedApi = { apiName: "synthesize_speech", fnIndex: 0 };
  }
  return cachedApi;
}

async function uploadVoice(env, voice, signal) {
  const form = new FormData();
  form.append("files", voice, "voice.wav");
  const response = await fetch(CLONE_HOST + "/gradio_api/upload", {
    method: "POST",
    headers: hfHeaders(env),
    body: form,
    signal: signal
  });
  if (!response.ok) {
    const detail = await response.text();
    throw new Error("Voice upload fail, HTTP " + response.status + ": " + detail.slice(0, 200));
  }
  const paths = await response.json();
  const first = Array.isArray(paths) ? paths[0] : null;
  const path = typeof first === "string" ? first : first && first.path;
  if (!path) {
    throw new Error("Voice upload ayindi kani file path raledu.");
  }
  return { path: path, orig_name: "voice.wav", meta: { _type: "gradio.FileData" } };
}

function outputPath(output) {
  if (!output) {
    return "";
  }
  if (typeof output === "string") {
    return output;
  }
  if (output.path) {
    return output.path;
  }
  if (output.url) {
    const marker = "/gradio_api/file=";
    const index = output.url.indexOf(marker);
    return index >= 0 ? decodeURIComponent(output.url.slice(index + marker.length)) : "";
  }
  return "";
}

async function runClone(env, api, data, signal) {
  const sessionHash = Math.random().toString(36).slice(2) + Date.now().toString(36);
  const eventsResponse = await fetch(CLONE_HOST + "/gradio_api/queue/data?session_hash=" + sessionHash, {
    headers: hfHeaders(env, { "Accept": "text/event-stream" }),
    signal: signal
  });
  if (!eventsResponse.ok || !eventsResponse.body) {
    throw new Error("Clone queue connection fail, HTTP " + eventsResponse.status);
  }
  const join = await fetch(CLONE_HOST + "/gradio_api/queue/join", {
    method: "POST",
    headers: hfHeaders(env, { "Content-Type": "application/json" }),
    body: JSON.stringify({ data: data, fn_index: api.fnIndex, session_hash: sessionHash }),
    signal: signal
  });
  if (!join.ok) {
    const detail = await join.text();
    throw new Error("Clone queue join fail, HTTP " + join.status + ": " + detail.slice(0, 200));
  }
  const reader = eventsResponse.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const chunk = await reader.read();
    if (chunk.done) {
      break;
    }
    buffer += decoder.decode(chunk.value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      if (!line.startsWith("data:")) {
        continue;
      }
      let message = null;
      try {
        message = JSON.parse(line.slice(5).trim());
      } catch (error) {
        continue;
      }
      if (message.msg === "process_completed") {
        const output = message.output && message.output.data ? message.output.data[0] : null;
        const path = outputPath(output);
        if (!path) {
          const detail = message.output && message.output.error ? message.output.error : "Clone audio path raledu.";
          throw new Error(detail);
        }
        return path;
      }
      if (message.msg === "queue_full" || message.success === false) {
        const detail = message.output && message.output.error ? message.output.error : (message.title || "Clone queue full");
        throw new Error(detail);
      }
    }
  }
  throw new Error("Clone queue close ayindi, audio raledu.");
}

async function handleClone(request, env) {
  const origin = request.headers.get("Origin") || "";
  if (origin !== allowedOrigin(env)) {
    return errorResponse(request, env, 403, "cors", "Ee website nunchi matrame call cheyali.");
  }
  if (!env.HF_TOKEN) {
    return errorResponse(request, env, 500, "config", "Worker lo HF_TOKEN secret set cheyale.");
  }
  let uid = "";
  try {
    uid = await verifyFirebaseToken(request, env);
  } catch (error) {
    return errorResponse(request, env, 401, "auth", error.message);
  }
  const allowed = await checkRateLimit(env, uid);
  if (!allowed) {
    return errorResponse(request, env, 429, "rate-limit", "Own tone limit ayipoyindi. Konchem sepu tarvata try chey.");
  }
  let form = null;
  try {
    form = await request.formData();
  } catch (error) {
    return errorResponse(request, env, 400, "input", "Voice form tappu ga vachindi.", error.message);
  }
  const voice = form.get("voice");
  const referenceText = String(form.get("referenceText") || "").trim();
  const targetText = String(form.get("targetText") || "").trim();
  if (!voice || typeof voice === "string" || voice.size === 0) {
    return errorResponse(request, env, 400, "input", "Voice sample ledu.");
  }
  if (voice.size > MAX_VOICE_BYTES) {
    return errorResponse(request, env, 400, "input", "Voice sample chala peddadi. 10 seconds matrame pampu.");
  }
  if (!referenceText || referenceText.length > MAX_REFERENCE_CHARS) {
    return errorResponse(request, env, 400, "input", "Reference text ledu leda chala peddadi.");
  }
  if (!targetText || targetText.length > MAX_TARGET_CHARS) {
    return errorResponse(request, env, 400, "input", "Telugu text ledu leda chala peddadi.");
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CLONE_TIMEOUT_MS);
  try {
    const api = await discoverApi(env, controller.signal);
    const fileRef = await uploadVoice(env, voice, controller.signal);
    const data = [targetText, fileRef, referenceText];
    const path = await runClone(env, api, data, controller.signal);
    const workerOrigin = new URL(request.url).origin;
    const audioUrl = workerOrigin + "/audio?path=" + encodeURIComponent(path);
    return jsonResponse(request, env, 200, { ok: true, audioUrl: audioUrl });
  } catch (error) {
    const message = error.name === "AbortError" ? "Clone 140 seconds lo raledu. Queue slow undi." : error.message;
    return errorResponse(request, env, 502, "clone", message);
  } finally {
    clearTimeout(timer);
  }
}

async function handleAudio(request, env) {
  if (!env.HF_TOKEN) {
    return errorResponse(request, env, 500, "config", "Worker lo HF_TOKEN secret set cheyale.");
  }
  const url = new URL(request.url);
  const path = url.searchParams.get("path") || "";
  const safePath = /^\/tmp\/[A-Za-z0-9._\-/]+$/.test(path) && !path.includes("..");
  if (!safePath) {
    return errorResponse(request, env, 400, "input", "Audio path tappu.");
  }
  const upstream = await fetch(CLONE_HOST + "/gradio_api/file=" + path, { headers: hfHeaders(env) });
  if (!upstream.ok || !upstream.body) {
    return errorResponse(request, env, 502, "audio", "Clone audio dorakaledu, HTTP " + upstream.status + ". Malli generate chey.");
  }
  const headers = corsHeaders(request, env);
  headers["Content-Type"] = upstream.headers.get("Content-Type") || "audio/wav";
  headers["Cache-Control"] = "private, max-age=300";
  return new Response(upstream.body, { status: 200, headers: headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      const origin = request.headers.get("Origin") || "";
      if (origin !== allowedOrigin(env)) {
        return errorResponse(request, env, 403, "cors", "Ee website nunchi matrame call cheyali.");
      }
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse(request, env, 200, { ok: true, service: "call-translate-own-tone" });
    }
    if (request.method === "POST" && url.pathname === "/clone") {
      return handleClone(request, env);
    }
    if (request.method === "GET" && url.pathname === "/audio") {
      return handleAudio(request, env);
    }
    return errorResponse(request, env, 404, "route", "Ee page ledu. /health, /clone, /audio matrame unnayi.");
  }
};
