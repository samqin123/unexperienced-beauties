// 人生中没有体验过的各种美好 · 注册与个人数据同步 API
// 运行于腾讯云 EdgeOne Pages Edge Functions，数据存 EdgeOne KV。
//
// 前置条件：在 EdgeOne 控制台开通 KV 存储、创建命名空间，
// 并绑定到本项目，绑定变量名必须为 beauties_kv。
//
// API：
//   POST /api/auth/register {username, password} -> {ok, token, user, data}
//   POST /api/auth/login    {username, password} -> {ok, token, user, data}
//   POST /api/auth/logout   Authorization: Bearer <token>
//   GET  /api/me            Authorization: Bearer <token> -> {ok, user, data}
//   PUT  /api/data          Authorization: Bearer <token> {data}
//
// 说明（测试版）：无邮箱验证、暂不支持找回密码；密码以 PBKDF2 加盐哈希存储，
// 会话 token 只存哈希。KV 为最终一致性，极端并发下可能有秒级延迟。

const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 天
const PBKDF2_ITERATIONS = 100000;
const MAX_DATA_BYTES = 512 * 1024;
const USERNAME_RE = /^[a-zA-Z0-9_一-龥]{3,20}$/;

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=UTF-8",
      "cache-control": "no-store",
    },
  });
}

function kv() {
  // beauties_kv 是在 EdgeOne 控制台绑定 KV 命名空间时设置的变量名（全局变量）。
  return typeof beauties_kv !== "undefined" ? beauties_kv : null;
}

function toHex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return toHex(arr.buffer);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return toHex(digest);
}

async function hashPassword(password, saltHex) {
  const salt = new Uint8Array(
    saltHex.match(/.{2}/g).map((h) => parseInt(h, 16)),
  );
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    key,
    256,
  );
  return toHex(bits);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function createSession(store, usernameKey) {
  const token = randomHex(32);
  const tokenHash = await sha256Hex(token);
  await store.put(
    `session:${tokenHash}`,
    JSON.stringify({
      usernameKey,
      expiresAt: Date.now() + SESSION_TTL_SECONDS * 1000,
    }),
    { expirationTtl: SESSION_TTL_SECONDS },
  );
  return token;
}

async function requireUser(store, request) {
  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const raw = await store.get(`session:${tokenHash}`);
  if (!raw) return null;
  try {
    const session = JSON.parse(raw);
    if (!session.usernameKey || session.expiresAt < Date.now()) return null;
    return { usernameKey: session.usernameKey, tokenHash };
  } catch {
    return null;
  }
}

async function readUserData(store, usernameKey) {
  const raw = await store.get(`data:${usernameKey}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

// 基础限流：同一 IP 每分钟最多 20 次注册/登录尝试（KV 最终一致，仅作粗粒度防护）。
async function rateLimited(store, request, action) {
  const ip =
    request.headers.get("eo-connecting-ip") ||
    request.headers.get("x-forwarded-for") ||
    "unknown";
  const minute = Math.floor(Date.now() / 60000);
  const key = `rl:${action}:${await sha256Hex(ip)}:${minute}`;
  const count = Number((await store.get(key)) || 0) + 1;
  await store.put(key, String(count), { expirationTtl: 120 });
  return count > 20;
}

async function parseBody(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function validateCredentials(body) {
  const username = String(body?.username || "").trim();
  const password = String(body?.password || "");
  if (!USERNAME_RE.test(username)) {
    return { error: "用户名需为 3-20 位字母、数字、下划线或中文" };
  }
  if (password.length < 8 || password.length > 128) {
    return { error: "密码至少 8 位" };
  }
  return { username, password, usernameKey: username.toLowerCase() };
}

export async function onRequest({ request }) {
  const store = kv();
  if (!store) {
    return json(
      { ok: false, error: "云端存储尚未开通（KV 未绑定），请先以游客模式使用" },
      503,
    );
  }

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "");
  const method = request.method.toUpperCase();

  try {
    if (path === "/api/auth/register" && method === "POST") {
      if (await rateLimited(store, request, "register")) {
        return json({ ok: false, error: "尝试太频繁，请稍后再试" }, 429);
      }
      const cred = validateCredentials(await parseBody(request));
      if (cred.error) return json({ ok: false, error: cred.error }, 400);

      const existing = await store.get(`user:${cred.usernameKey}`);
      if (existing) {
        return json({ ok: false, error: "这个用户名已被注册，换一个试试" }, 409);
      }
      const salt = randomHex(16);
      const passwordHash = await hashPassword(cred.password, salt);
      await store.put(
        `user:${cred.usernameKey}`,
        JSON.stringify({
          username: cred.username,
          salt,
          passwordHash,
          iterations: PBKDF2_ITERATIONS,
          createdAt: new Date().toISOString(),
        }),
      );
      const token = await createSession(store, cred.usernameKey);
      return json({
        ok: true,
        token,
        user: { username: cred.username },
        data: null,
      });
    }

    if (path === "/api/auth/login" && method === "POST") {
      if (await rateLimited(store, request, "login")) {
        return json({ ok: false, error: "尝试太频繁，请稍后再试" }, 429);
      }
      const cred = validateCredentials(await parseBody(request));
      if (cred.error) return json({ ok: false, error: cred.error }, 400);

      const raw = await store.get(`user:${cred.usernameKey}`);
      if (!raw) return json({ ok: false, error: "用户名或密码不正确" }, 401);
      const user = JSON.parse(raw);
      const passwordHash = await hashPassword(cred.password, user.salt);
      if (!timingSafeEqual(passwordHash, user.passwordHash)) {
        return json({ ok: false, error: "用户名或密码不正确" }, 401);
      }
      const token = await createSession(store, cred.usernameKey);
      return json({
        ok: true,
        token,
        user: { username: user.username },
        data: await readUserData(store, cred.usernameKey),
      });
    }

    if (path === "/api/auth/logout" && method === "POST") {
      const session = await requireUser(store, request);
      if (session) await store.delete(`session:${session.tokenHash}`);
      return json({ ok: true });
    }

    if (path === "/api/me" && method === "GET") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const raw = await store.get(`user:${session.usernameKey}`);
      const username = raw ? JSON.parse(raw).username : session.usernameKey;
      return json({
        ok: true,
        user: { username },
        data: await readUserData(store, session.usernameKey),
      });
    }

    if (path === "/api/data" && method === "PUT") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const body = await parseBody(request);
      if (!body || typeof body.data !== "object" || body.data === null) {
        return json({ ok: false, error: "数据格式不正确" }, 400);
      }
      const serialized = JSON.stringify(body.data);
      if (new TextEncoder().encode(serialized).length > MAX_DATA_BYTES) {
        return json({ ok: false, error: "个人记录太大了，暂时无法同步" }, 413);
      }
      await store.put(`data:${session.usernameKey}`, serialized);
      return json({ ok: true, updatedAt: new Date().toISOString() });
    }

    return json({ ok: false, error: "接口不存在" }, 404);
  } catch (err) {
    return json({ ok: false, error: "服务器开小差了，请稍后再试" }, 500);
  }
}
