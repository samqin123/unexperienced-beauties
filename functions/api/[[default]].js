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
//   GET  /api/cards?limit=60                 -> {ok, cards} 社区大厅分享卡
//   POST /api/cards         Authorization: Bearer <token> {card} 分享美好
//   DELETE /api/cards/<id>  Authorization: Bearer <token> 撤回自己的分享
//   POST /api/notifications  Authorization: Bearer <token> 梦想被实现时通知分享者
//   GET  /api/notifications  Authorization: Bearer <token> 站内消息列表
//   POST /api/stats {events:[{id,action,count}]} 匿名聚合计数（只记卡片 id 与动作）
//   GET  /api/stats?days=7   近 N 天聚合计数（运营调整主题配比用，无个人身份）
//   POST /api/notifications/read Authorization: Bearer <token> 标记已读
//   GET  /api/wcd/status   世界癌症日入口状态与计数（只暴露计数）
//   GET  /api/wcd/entries  汇集页已发布的一句话（原句+自愿署名）
//   POST /api/wcd {text, signature?} 收集窗内提交，护栏初筛后发布或留置
//   POST /api/wcd/withdraw {id, code} 凭一次性撤回码撤回自己的句子
//   GET/POST /api/wcd/admin 管理员留置队列（放行/删除）
// 注意：EdgeOne KV 的 key 只支持字母、数字、下划线，用户名等先哈希再拼 key。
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
    `session_${tokenHash}`,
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
  const raw = await store.get(`session_${tokenHash}`);
  if (!raw) return null;
  try {
    const session = JSON.parse(raw);
    if (!session.usernameKey || session.expiresAt < Date.now()) return null;
    return { usernameKey: session.usernameKey, tokenHash };
  } catch {
    return null;
  }
}

async function userRecordKey(usernameKey) {
  return `user_${await sha256Hex(usernameKey)}`;
}

async function userDataKey(usernameKey) {
  return `data_${await sha256Hex(usernameKey)}`;
}

async function readUserData(store, usernameKey) {
  const raw = await store.get(await userDataKey(usernameKey));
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
  const key = `rl_${action}_${await sha256Hex(ip)}_${minute}`;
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


// ---- 内容检查（测试版关键词规则，后端为权威判定）----
// 命中暴力/色情/辱骂内容：拒绝提交、记录违规、通知管理员。不自动冻结账号，
// 冻结由管理员在站内消息里手工确认（POST /api/admin/freeze），可解冻。
// 管理员账号：在 EdgeOne 项目环境变量里设置 ADMIN_USERNAME 为管理员的站内用户名，
// 违规信息会发到该账号的站内消息；未设置时只记录在 KV（violation_ 前缀）。
const MODERATION_RULES = [
  { category: "色情", words: ["色情网站","黄色网站","黄片","约炮","裸聊","卖淫","嫖娼","援交","成人视频","porn","xxx视频","onlyfans"] },
  { category: "暴力", words: ["杀人方法","砍死","弄死你","打死你","制作炸弹","炸弹制作","制毒","贩毒","买卖枪支","枪支买卖","自杀方法","割腕方法"] },
  { category: "辱骂", words: ["傻逼","煞笔","操你妈","草你妈","贱人","婊子","去死吧","狗杂种","王八蛋","fuckyou","bitch"] },
];

function moderateText(text) {
  const normalized = String(text || "").toLowerCase().replace(/[\s\p{P}\p{S}]/gu, "");
  for (const rule of MODERATION_RULES) {
    for (const word of rule.words) {
      if (normalized.includes(word)) return rule.category;
    }
  }
  return null;
}

// 危机表达识别：留言出现自伤/轻生念头时不拒绝、不惩罚，温和回应并通知管理员。
// 这不是心理咨询替代，只是把人往身边的人与专业帮助推一把。
const CRISIS_WORDS = ["想死","不想活","活不下去","活着没意思","结束生命","自杀","轻生","伤害自己","自残","一了百了","撑不下去了想死"];
const CRISIS_SUPPORT = "看到你写下这些，我们很在意你。如果你现在很难受，或者有伤害自己的念头，请先联系身边信任的人陪你一会儿，不要一个人扛着这一刻；也可以拨打当地紧急电话 110 / 120，或全国统一心理援助热线 12356（24 小时）。你的留言我们看到了，会认真对待。";
function crisisText(text) {
  const normalized = String(text || "").replace(/\s/g, "");
  return CRISIS_WORDS.some((w) => normalized.includes(w));
}
async function notifyAdmin(store, env, record) {
  const admin = String(env?.ADMIN_USERNAME || "").trim();
  if (!admin) return;
  const adminHash = await sha256Hex(admin.toLowerCase());
  const now = Date.now();
  await store.put(
    `msg_${adminHash}_${String(now).padStart(13, "0")}_${record.id}`,
    JSON.stringify(record),
  );
}

async function handleViolation(store, env, usernameKey, username, category, excerpt) {
  const userKey = await userRecordKey(usernameKey);
  const raw = await store.get(userKey);
  const user = raw ? JSON.parse(raw) : { username };
  const count = (user.violationCount || 0) + 1;
  user.violationCount = count;
  await store.put(userKey, JSON.stringify(user));

  const now = Date.now();
  const id = randomHex(8);
  const record = {
    id, type: "violation", username, category,
    excerpt: String(excerpt || "").slice(0, 200),
    violationCount: count,
    createdAt: new Date(now).toISOString(), read: false,
  };
  await store.put(`violation_${String(now).padStart(13, "0")}_${id}`, JSON.stringify(record));

  const admin = String(env?.ADMIN_USERNAME || "").trim();
  if (admin && admin.toLowerCase() !== usernameKey) {
    const adminHash = await sha256Hex(admin.toLowerCase());
    await store.put(
      `msg_${adminHash}_${String(now).padStart(13, "0")}_${id}`,
      JSON.stringify({
        id, type: "violation", from: username, cardId: "",
        cardTitle: `违规内容（${category}）`,
        note: record.excerpt,
        realizedAt: "", createdAt: record.createdAt, read: false,
      }),
    );
  }
  return { count };
}

async function frozenResponse(store, usernameKey) {
  const raw = await store.get(await userRecordKey(usernameKey));
  if (!raw) return null;
  const user = JSON.parse(raw);
  if (user.frozenUntil && user.frozenUntil > Date.now()) {
    return json({
      ok: false, code: "frozen",
      error: "账号因违规已被暂时冻结",
      frozenUntil: new Date(user.frozenUntil).toISOString(),
    }, 403);
  }
  return null;
}

async function checkModeration(store, env, session, texts) {
  const category = moderateText(texts.filter(Boolean).join(" "));
  if (!category) return null;
  const raw = await store.get(await userRecordKey(session.usernameKey));
  const username = raw ? JSON.parse(raw).username : session.usernameKey;
  await handleViolation(
    store, env, session.usernameKey, username, category, texts.join(" "),
  );
  return json({
    ok: false, code: "violation", category,
    error: `内容涉及${category}，已被拒绝并记录，管理员会收到通知`,
  }, 403);
}


// ---- 世界癌症日一句话故事入口（2027-02-04，United by Unique 收官年呼应）----
// 收集窗：2027-02-01 00:00 至 2027-02-05 00:00（Asia/Shanghai），即 2 月 1 日开放、
// 2 月 4 日结束收集；汇集页长期保留。提交先待检查，确定性护栏初筛：
// 干净提交发布到汇集页；命中医疗建议/治愈暗示/施压措辞/违规/危机表达的留置不公开，
// 管理员在站内放行或删除。提交者凭一次性撤回码撤回自己的句子。
// 不收集联系方式等非必要信息；署名可选。
const WCD_OPEN_MS = Date.UTC(2027, 0, 31, 16, 0, 0); // 2027-02-01 00:00 CST
const WCD_CLOSE_MS = Date.UTC(2027, 1, 4, 16, 0, 0); // 2027-02-05 00:00 CST
const WCD_MAX_TOTAL = 2000;
const WISH_DEADLINE_MS = Date.UTC(2026, 11, 31, 15, 59, 59); // 2026-12-31 23:59:59 CST
// 祝福配图白名单：只存图库编号，11 张新年图；不合规回退随机一张
const WISH_PHOTO_KEYS = ["nylantern", "nypapercut", "nydecor", "nyfireworks", "nyorange", "nycouplet", "nycandy", "nysheep", "nydumpling", "nytangyuan", "nyreunion"];
function wishPhotoOrRandom(v) {
  const key = String(v || "");
  return WISH_PHOTO_KEYS.includes(key) ? key : WISH_PHOTO_KEYS[Math.floor(Math.random() * WISH_PHOTO_KEYS.length)];
}
const WCD_GRAY_RULES = [
  { category: "医疗建议", words: ["治疗方案","应该吃药","吃什么药","用药剂量","剂量","偏方","保健品","化疗方案","靶向药","免疫治疗","做手术","停药","换药","疗效","治愈率","生存率","复发率"] },
  { category: "治愈暗示", words: ["一定能治好","一定会好","肯定能好","根治","包治","治好癌症","战胜病魔","打败癌症","战胜癌症","康复如初","药到病除"] },
  { category: "施压措辞", words: ["必须坚强","一定要坚强","要坚强","不能放弃","不要放弃","不许放弃","坚持住","熬过去就好了","你一定可以的","加油你一定","正能量满满","不许哭","别哭了"] },
];
function wcdPhase(now) {
  if (now < WCD_OPEN_MS) return "preview";
  if (now < WCD_CLOSE_MS) return "open";
  return "closed";
}
function wcdScreen(text) {
  if (crisisText(text)) return { held: true, reason: "危机表达", crisis: true };
  const violation = moderateText(text);
  if (violation) return { held: true, reason: "违规内容（" + violation + "）" };
  const normalized = String(text || "").replace(/\s/g, "");
  for (const rule of WCD_GRAY_RULES) {
    for (const word of rule.words) {
      if (normalized.includes(word)) return { held: true, reason: rule.category };
    }
  }
  // 链接与联系方式不进汇集页（防广告、防收集个人信息）
  if (/https?:\/\/|www\.|微信|vx[:：]|qq[:：]|\d{11}/i.test(text)) {
    return { held: true, reason: "含链接或联系方式" };
  }
  return { held: false, reason: "" };
}
async function wcdList(store) {
  const listed = await store.list({ prefix: "wcd_", limit: 256 });
  const keys = (listed?.keys || [])
    .map((k) => (typeof k === "string" ? k : k.key))
    .filter((k) => k && /^wcd_\d{13}_[a-f0-9]{16}$/.test(k))
    .sort();
  const entries = [];
  for (const key of keys) {
    const raw = await store.get(key);
    if (!raw) continue;
    try { entries.push({ key, ...JSON.parse(raw) }); } catch {}
  }
  return entries;
}
async function wcdIsAdmin(store, env, request) {
  const session = await requireUser(store, request);
  if (!session) return null;
  const admin = String(env?.ADMIN_USERNAME || "").trim().toLowerCase();
  if (!admin || session.usernameKey !== admin) return null;
  return session;
}

export async function onRequest({ request, env }) {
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

      if (moderateText(cred.username)) {
        return json({ ok: false, code: "violation", error: "用户名包含违规内容，请换一个" }, 400);
      }
      const existing = await store.get(await userRecordKey(cred.usernameKey));
      if (existing) {
        return json({ ok: false, error: "这个用户名已被注册，换一个试试" }, 409);
      }
      const salt = randomHex(16);
      const passwordHash = await hashPassword(cred.password, salt);
      await store.put(
        await userRecordKey(cred.usernameKey),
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

      const raw = await store.get(await userRecordKey(cred.usernameKey));
      if (!raw) return json({ ok: false, error: "用户名或密码不正确" }, 401);
      const user = JSON.parse(raw);
      const passwordHash = await hashPassword(cred.password, user.salt);
      if (!timingSafeEqual(passwordHash, user.passwordHash)) {
        return json({ ok: false, error: "用户名或密码不正确" }, 401);
      }
      if (user.frozenUntil && user.frozenUntil > Date.now()) {
        return json({
          ok: false, code: "frozen",
          error: "账号因违规已被暂时冻结",
          frozenUntil: new Date(user.frozenUntil).toISOString(),
        }, 403);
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
      if (session) await store.delete(`session_${session.tokenHash}`);
      return json({ ok: true });
    }

    if (path === "/api/me" && method === "GET") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const raw = await store.get(await userRecordKey(session.usernameKey));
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
      await store.put(await userDataKey(session.usernameKey), serialized);
      return json({ ok: true, updatedAt: new Date().toISOString() });
    }


    if (path === "/api/cards" && method === "GET") {
      const limit = Math.min(
        Math.max(Number(url.searchParams.get("limit")) || 60, 1),
        100,
      );
      const listed = await store.list({ prefix: "shared_", limit: 256 });
      const keys = (listed.keys || [])
        .map((k) => (typeof k === "string" ? k : k.key))
        .filter(Boolean)
        .sort()
        .reverse()
        .slice(0, limit);
      const cards = [];
      for (const key of keys) {
        const raw = await store.get(key);
        if (!raw) continue;
        try {
          const card = JSON.parse(raw);
          delete card.contributorKey;
          delete card.withdrawHash;
          cards.push(card);
        } catch {}
      }
      return json({ ok: true, cards });
    }

    if (path === "/api/cards" && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录后才能分享美好" }, 401);
      if (await rateLimited(store, request, "share")) {
        return json({ ok: false, error: "分享太频繁了，请稍后再试" }, 429);
      }
      const body = await parseBody(request);
      const input = body?.card || {};
      const title = String(input.title || "").trim().slice(0, 60);
      const note = String(input.note || "").trim().slice(0, 300);
      const category = String(input.category || "").trim().slice(0, 30);
      const mood = String(input.mood || "").trim().slice(0, 30);
      const photo = String(input.photo || "");
      const photoSource = String(input.photoSource || "").slice(0, 500);
      if (!title) return json({ ok: false, error: "卡片需要一个标题" }, 400);
      if (photo && !photo.startsWith("https://") && !photo.startsWith("data:image/")) {
        return json({ ok: false, error: "配图格式不正确" }, 400);
      }
      const frozen = await frozenResponse(store, session.usernameKey);
      if (frozen) return frozen;
      const violation = await checkModeration(store, env, session, [title, note, category, mood]);
      if (violation) return violation;
      const rawUser = await store.get(await userRecordKey(session.usernameKey));
      const contributor = rawUser
        ? JSON.parse(rawUser).username
        : session.usernameKey;
      const now = Date.now();
      const id = randomHex(8);
      const card = {
        id,
        title,
        note,
        category,
        mood,
        photo,
        photoSource,
        contributor,
        contributorKey: session.usernameKey,
        createdAt: new Date(now).toISOString(),
      };
      const serialized = JSON.stringify(card);
      if (new TextEncoder().encode(serialized).length > 256 * 1024) {
        return json({ ok: false, error: "卡片太大了（配图过大），换一张小一点的图试试" }, 413);
      }
      await store.put(`shared_${String(now).padStart(13, "0")}_${id}`, serialized);
      const { contributorKey, ...publicCard } = card;
      return json({ ok: true, card: publicCard });
    }

    if (path.startsWith("/api/cards/") && method === "DELETE") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const id = path.slice("/api/cards/".length);
      if (!/^[a-f0-9]{16}$/.test(id)) {
        return json({ ok: false, error: "卡片不存在" }, 404);
      }
      const listed = await store.list({ prefix: "shared_", limit: 256 });
      const key = (listed.keys || [])
        .map((k) => (typeof k === "string" ? k : k.key))
        .find((k) => k && k.endsWith(`_${id}`));
      if (!key) return json({ ok: false, error: "卡片不存在" }, 404);
      const raw = await store.get(key);
      const card = raw ? JSON.parse(raw) : null;
      if (!card || card.contributorKey !== session.usernameKey) {
        return json({ ok: false, error: "只能撤回自己分享的卡片" }, 403);
      }
      await store.delete(key);
      return json({ ok: true });
    }


    if (path === "/api/notifications" && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录后才能通知分享者" }, 401);
      if (await rateLimited(store, request, "notify")) {
        return json({ ok: false, error: "通知太频繁了，请稍后再试" }, 429);
      }
      const body = await parseBody(request);
      const toContributor = String(body?.toContributor || "").trim();
      const cardTitle = String(body?.cardTitle || "").trim().slice(0, 60);
      if (!toContributor || !cardTitle) {
        return json({ ok: false, error: "通知内容不完整" }, 400);
      }
      const frozen = await frozenResponse(store, session.usernameKey);
      if (frozen) return frozen;
      const violation = await checkModeration(store, env, session, [cardTitle, String(body?.note || "")]);
      if (violation) return violation;
      const recipientKey = toContributor.toLowerCase();
      if (recipientKey === session.usernameKey) return json({ ok: true });
      const recipient = await store.get(await userRecordKey(recipientKey));
      if (!recipient) return json({ ok: false, error: "分享者不存在" }, 404);
      const rawSender = await store.get(await userRecordKey(session.usernameKey));
      const from = rawSender ? JSON.parse(rawSender).username : session.usernameKey;
      const now = Date.now();
      const id = randomHex(8);
      const message = {
        id,
        type: "dream_realized",
        from,
        cardId: String(body?.cardId || "").slice(0, 64),
        cardTitle,
        note: String(body?.note || "").trim().slice(0, 300),
        realizedAt: String(body?.realizedAt || "").slice(0, 40),
        createdAt: new Date(now).toISOString(),
        read: false,
      };
      const recipientHash = await sha256Hex(recipientKey);
      await store.put(
        `msg_${recipientHash}_${String(now).padStart(13, "0")}_${id}`,
        JSON.stringify(message),
      );
      return json({ ok: true });
    }

    if (path === "/api/notifications" && method === "GET") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const recipientHash = await sha256Hex(session.usernameKey);
      const listed = await store.list({ prefix: `msg_${recipientHash}_`, limit: 256 });
      const keys = (listed.keys || [])
        .map((k) => (typeof k === "string" ? k : k.key))
        .filter(Boolean)
        .sort()
        .reverse()
        .slice(0, 100);
      const messages = [];
      for (const key of keys) {
        const raw = await store.get(key);
        if (!raw) continue;
        try { messages.push(JSON.parse(raw)); } catch {}
      }
      return json({
        ok: true,
        unread: messages.filter((m) => !m.read).length,
        messages,
      });
    }

    if (path === "/api/notifications/read" && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const body = await parseBody(request);
      const ids = Array.isArray(body?.ids) ? new Set(body.ids) : null;
      const recipientHash = await sha256Hex(session.usernameKey);
      const listed = await store.list({ prefix: `msg_${recipientHash}_`, limit: 256 });
      const keys = (listed.keys || [])
        .map((k) => (typeof k === "string" ? k : k.key))
        .filter(Boolean);
      for (const key of keys) {
        const raw = await store.get(key);
        if (!raw) continue;
        try {
          const message = JSON.parse(raw);
          if (!message.read && (body?.all || (ids && ids.has(message.id)))) {
            message.read = true;
            await store.put(key, JSON.stringify(message));
          }
        } catch {}
      }
      return json({ ok: true });
    }


    if ((path === "/api/admin/freeze" || path === "/api/admin/unfreeze") && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const admin = String(env?.ADMIN_USERNAME || "").trim().toLowerCase();
      if (!admin || session.usernameKey !== admin) {
        return json({ ok: false, error: "只有管理员可以冻结账号" }, 403);
      }
      const body = await parseBody(request);
      const target = String(body?.username || "").trim();
      if (!target) return json({ ok: false, error: "缺少用户名" }, 400);
      const targetKey = await userRecordKey(target.toLowerCase());
      const raw = await store.get(targetKey);
      if (!raw) return json({ ok: false, error: "用户不存在" }, 404);
      const user = JSON.parse(raw);
      if (path === "/api/admin/freeze") {
        const hours = Math.min(Math.max(Number(body?.hours) || 24, 1), 24 * 30);
        user.frozenUntil = Date.now() + hours * 3600e3;
        await store.put(targetKey, JSON.stringify(user));
        return json({ ok: true, frozenUntil: new Date(user.frozenUntil).toISOString() });
      }
      delete user.frozenUntil;
      await store.put(targetKey, JSON.stringify(user));
      return json({ ok: true });
    }


    if (path === "/api/admin/init" && method === "POST") {
      // 管理员初始化：默认密码来自环境变量 ADMIN_PASSWORD（站长在控制台设置）。
      // 账号不存在则创建，已存在则重置为默认密码。凭默认密码操作，限流防爆破。
      const adminName = String(env?.ADMIN_USERNAME || "").trim();
      const adminPassword = String(env?.ADMIN_PASSWORD || "");
      if (!adminName || !adminPassword) {
        return json({ ok: false, error: "管理员尚未配置（缺少 ADMIN_USERNAME / ADMIN_PASSWORD）" }, 503);
      }
      if (await rateLimited(store, request, "admininit")) {
        return json({ ok: false, error: "尝试太频繁，请稍后再试" }, 429);
      }
      const body = await parseBody(request);
      const username = String(body?.username || "").trim();
      const password = String(body?.password || "");
      if (username.toLowerCase() !== adminName.toLowerCase() ||
          !timingSafeEqual(await sha256Hex(password), await sha256Hex(adminPassword))) {
        return json({ ok: false, error: "管理员用户名或默认密码不正确" }, 401);
      }
      const usernameKey = adminName.toLowerCase();
      const userKey = await userRecordKey(usernameKey);
      const raw = await store.get(userKey);
      const user = raw ? JSON.parse(raw) : { username: adminName, createdAt: new Date().toISOString() };
      user.username = adminName;
      user.salt = randomHex(16);
      user.passwordHash = await hashPassword(adminPassword, user.salt);
      user.iterations = PBKDF2_ITERATIONS;
      delete user.frozenUntil;
      await store.put(userKey, JSON.stringify(user));
      const token = await createSession(store, usernameKey);
      return json({ ok: true, token, user: { username: adminName }, data: await readUserData(store, usernameKey) });
    }

    if (path === "/api/auth/change-password" && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const body = await parseBody(request);
      const currentPassword = String(body?.currentPassword || "");
      const newPassword = String(body?.newPassword || "");
      if (newPassword.length < 8 || newPassword.length > 128) {
        return json({ ok: false, error: "新密码至少 8 位" }, 400);
      }
      const userKey = await userRecordKey(session.usernameKey);
      const raw = await store.get(userKey);
      if (!raw) return json({ ok: false, error: "用户不存在" }, 404);
      const user = JSON.parse(raw);
      const currentHash = await hashPassword(currentPassword, user.salt);
      if (!timingSafeEqual(currentHash, user.passwordHash)) {
        return json({ ok: false, error: "当前密码不正确" }, 401);
      }
      user.salt = randomHex(16);
      user.passwordHash = await hashPassword(newPassword, user.salt);
      user.iterations = PBKDF2_ITERATIONS;
      await store.put(userKey, JSON.stringify(user));
      return json({ ok: true });
    }


    if (path === "/api/stats" && method === "POST") {
      // 匿名聚合统计：只记卡片 id 与动作类型计数，不记 IP/账号/指纹。
      // 前端本地合并、节流后批量上报；这里再做上限校验，防刷与防 KV 撑爆。
      const body = await parseBody(request);
      const events = Array.isArray(body?.events) ? body.events.slice(0, 50) : [];
      const day = new Date(Date.now() + 8 * 3600e3).toISOString().slice(0, 10).replace(/-/g, "");
      const key = `stats_${day}`;
      let stats = { date: day, cards: {} };
      try { const raw = await store.get(key); if (raw) stats = JSON.parse(raw); } catch {}
      if (!stats.cards || typeof stats.cards !== "object") stats.cards = {};
      let accepted = 0;
      for (const ev of events) {
        const id = String(ev?.id || "");
        const action = String(ev?.action || "");
        if (!/^[a-zA-Z0-9_]{1,40}$/.test(id)) continue;
        if (!["open", "pin", "lived", "share"].includes(action)) continue;
        if (!stats.cards[id] && Object.keys(stats.cards).length >= 500) continue;
        const count = Math.min(Math.max(Math.floor(Number(ev?.count)) || 1, 1), 20);
        const entry = stats.cards[id] || { open: 0, pin: 0, lived: 0, share: 0 };
        entry[action] = (entry[action] || 0) + count;
        stats.cards[id] = entry;
        accepted++;
      }
      if (accepted) {
        stats.updatedAt = new Date().toISOString();
        await store.put(key, JSON.stringify(stats));
      }
      return json({ ok: true, accepted });
    }

    if (path === "/api/stats" && method === "GET") {
      const days = Math.min(Math.max(Number(url.searchParams.get("days")) || 7, 1), 31);
      const out = [];
      for (let i = 0; i < days; i++) {
        const day = new Date(Date.now() + 8 * 3600e3 - i * 86400e3).toISOString().slice(0, 10).replace(/-/g, "");
        const raw = await store.get(`stats_${day}`);
        if (raw) { try { out.push(JSON.parse(raw)); } catch {} }
      }
      return json({ ok: true, days: out });
    }

    if (path === "/api/visits" && (method === "GET" || method === "POST")) {
      // 累计访问计数：前端同一浏览器会话只 POST 一次，刷新走 GET。
      const raw = await store.get("visits_total");
      let total = Number(raw) || 0;
      if (method === "POST") {
        total += 1;
        await store.put("visits_total", String(total));
      }
      return json({ ok: true, total });
    }


    if (path === "/api/board" && method === "GET") {
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit")) || 60, 1), 100);
      const listed = await store.list({ prefix: "board_", limit: 256 });
      const keys = (listed?.keys || []).map((k) => k.key).sort().reverse().slice(0, limit);
      const messages = [];
      for (const key of keys) {
        const raw = await store.get(key);
        if (raw) messages.push(JSON.parse(raw));
      }
      return json({ ok: true, messages });
    }

    if (path === "/api/board" && method === "POST") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录后才能留言" }, 401);
      if (await rateLimited(store, request, "board")) {
        return json({ ok: false, error: "留言太频繁，请稍后再试" }, 429);
      }
      const body = await parseBody(request);
      const text = String(body?.text || "").trim().slice(0, 300);
      if (!text) return json({ ok: false, error: "留言不能为空" }, 400);
      const frozen = await frozenResponse(store, session.usernameKey);
      if (frozen) return frozen;
      const violation = await checkModeration(store, env, session, [text]);
      if (violation) return violation;
      const rawUser = await store.get(await userRecordKey(session.usernameKey));
      const author = rawUser ? JSON.parse(rawUser).username : session.usernameKey;
      const now = Date.now();
      const id = randomHex(8);
      const message = { id, author, text, createdAt: new Date(now).toISOString() };
      await store.put(`board_${String(now).padStart(13, "0")}_${id}`, JSON.stringify(message));
      if (crisisText(text)) {
        await notifyAdmin(store, env, {
          id, type: "crisis", from: author, cardId: "",
          cardTitle: "留言板出现危机表达，请尽快看一眼",
          note: text.slice(0, 300), realizedAt: "",
          createdAt: message.createdAt, read: false,
        });
        return json({ ok: true, message, support: CRISIS_SUPPORT });
      }
      return json({ ok: true, message });
    }

    if (path.startsWith("/api/board/") && method === "DELETE") {
      const session = await requireUser(store, request);
      if (!session) return json({ ok: false, error: "登录已过期，请重新登录" }, 401);
      const id = decodeURIComponent(path.slice("/api/board/".length));
      if (!/^[a-z0-9]{8,32}$/i.test(id)) return json({ ok: false, error: "留言不存在" }, 404);
      const listed = await store.list({ prefix: "board_", limit: 256 });
      const key = (listed?.keys || []).map((k) => k.key).find((k) => k.endsWith(`_${id}`));
      if (!key) return json({ ok: false, error: "留言不存在" }, 404);
      const raw = await store.get(key);
      const message = raw ? JSON.parse(raw) : null;
      const admin = String(env?.ADMIN_USERNAME || "").trim().toLowerCase();
      const isAuthor = message && message.author.toLowerCase() === session.usernameKey;
      if (!isAuthor && session.usernameKey !== admin) {
        return json({ ok: false, error: "只有作者或管理员可以删除" }, 403);
      }
      await store.delete(key);
      return json({ ok: true });
    }


    if (path === "/api/wcd/status" && method === "GET") {
      const entries = await wcdList(store);
      return json({
        ok: true,
        phase: wcdPhase(Date.now()),
        opensAt: "2027-02-01",
        closesAt: "2027-02-04",
        publishedCount: entries.filter((e) => e.status === "published").length,
        pendingCount: entries.filter((e) => e.status === "held").length,
      });
    }

    if (path === "/api/wcd/entries" && method === "GET") {
      const limit = Math.min(Math.max(Number(url.searchParams.get("limit")) || 200, 1), 256);
      const entries = (await wcdList(store))
        .filter((e) => e.status === "published")
        .slice(-limit)
        .map((e) => ({ id: e.id, text: e.text, signature: e.signature || "", createdAt: e.createdAt }));
      return json({ ok: true, phase: wcdPhase(Date.now()), entries });
    }

    if (path === "/api/wcd" && method === "POST") {
      const now = Date.now();
      const phase = wcdPhase(now);
      if (phase !== "open") {
        return json({
          ok: false, code: phase,
          error: phase === "preview"
            ? "入口将在 2027 年 2 月 1 日开放，先把想说的话放在心里，慢慢想。"
            : "这次收集已在 2027 年 2 月 4 日结束，汇集页会一直留着。",
        }, 403);
      }
      // 频率上限：同一 IP 每小时最多 5 句（粗粒度，防刷与 KV 配额）
      const ip = request.headers.get("eo-connecting-ip") || request.headers.get("x-forwarded-for") || "unknown";
      const hourKey = `rl_wcd_${await sha256Hex(ip)}_${Math.floor(now / 3600e3)}`;
      const hourCount = Number((await store.get(hourKey)) || 0) + 1;
      await store.put(hourKey, String(hourCount), { expirationTtl: 3700 });
      if (hourCount > 5) return json({ ok: false, error: "这一小时留的话够多了，歇一歇再来。" }, 429);
      const body = await parseBody(request);
      const text = String(body?.text || "").trim().slice(0, 120);
      const signature = String(body?.signature || "").trim().slice(0, 20);
      if (!text) return json({ ok: false, error: "写一句话就好，短短的也可以。" }, 400);
      const total = Number((await store.get("wcd_total")) || 0);
      if (total >= WCD_MAX_TOTAL) return json({ ok: false, error: "这次收集的句子已经很多了，谢谢你的心意。" }, 429);
      const screen = wcdScreen(text + " " + signature);
      const id = randomHex(8);
      const withdrawCode = randomHex(6);
      const entry = {
        id, text, signature,
        status: screen.held ? "held" : "published",
        reason: screen.reason || "",
        withdrawHash: await sha256Hex(withdrawCode),
        createdAt: new Date(now).toISOString(),
      };
      await store.put(`wcd_${String(now).padStart(13, "0")}_${id}`, JSON.stringify(entry));
      await store.put("wcd_total", String(total + 1));
      if (screen.crisis) {
        await notifyAdmin(store, env, {
          id, type: "crisis", from: signature || "匿名访客", cardId: "",
          cardTitle: "世界癌症日入口出现危机表达，请尽快看一眼",
          note: text.slice(0, 300), realizedAt: "",
          createdAt: entry.createdAt, read: false,
        });
        return json({ ok: true, id, withdrawCode, status: "held", support: CRISIS_SUPPORT });
      }
      if (screen.held) {
        await notifyAdmin(store, env, {
          id, type: "wcd_held", from: signature || "匿名访客", cardId: "",
          cardTitle: `世界癌症日入口有一句留置待看（${screen.reason}）`,
          note: text.slice(0, 300), realizedAt: "",
          createdAt: entry.createdAt, read: false,
        });
      }
      return json({ ok: true, id, withdrawCode, status: entry.status });
    }

    if (path === "/api/wcd/withdraw" && method === "POST") {
      const body = await parseBody(request);
      const id = String(body?.id || "");
      const code = String(body?.code || "");
      if (!/^[a-f0-9]{16}$/.test(id) || !code) return json({ ok: false, error: "撤回码不正确。" }, 400);
      const entries = await wcdList(store);
      const entry = entries.find((e) => e.id === id);
      if (!entry) return json({ ok: false, error: "这句话不在了。" }, 404);
      if (!timingSafeEqual(await sha256Hex(code), entry.withdrawHash || "")) {
        return json({ ok: false, error: "撤回码不正确。" }, 403);
      }
      await store.delete(entry.key);
      return json({ ok: true });
    }

    if (path === "/api/wcd/admin" && method === "GET") {
      if (!(await wcdIsAdmin(store, env, request))) return json({ ok: false, error: "只有管理员可以看留置队列。" }, 403);
      const held = (await wcdList(store))
        .filter((e) => e.status === "held")
        .map((e) => ({ id: e.id, text: e.text, signature: e.signature || "", reason: e.reason || "", createdAt: e.createdAt }));
      return json({ ok: true, held });
    }

    if (path === "/api/wcd/admin" && method === "POST") {
      if (!(await wcdIsAdmin(store, env, request))) return json({ ok: false, error: "只有管理员可以处理留置。" }, 403);
      const body = await parseBody(request);
      const id = String(body?.id || "");
      const action = String(body?.action || "");
      const entries = await wcdList(store);
      const entry = entries.find((e) => e.id === id);
      if (!entry) return json({ ok: false, error: "这句话不在了。" }, 404);
      if (action === "delete") {
        await store.delete(entry.key);
        return json({ ok: true });
      }
      if (action === "publish") {
        const { key, ...record } = entry;
        record.status = "published";
        record.reason = "";
        await store.put(key, JSON.stringify(record));
        return json({ ok: true });
      }
      return json({ ok: false, error: "动作不正确。" }, 400);
    }


    if (path === "/api/wish" && method === "GET") {
      const listed = await store.list({ prefix: "shared_", limit: 256 });
      const keys = (listed?.keys || []).map((k) => (typeof k === "string" ? k : k.key)).filter(Boolean).sort();
      const wishes = [];
      for (const key of keys) {
        const raw = await store.get(key);
        if (!raw) continue;
        try {
          const c = JSON.parse(raw);
          if (c.wish) wishes.push({ id: c.id, text: c.title, nickname: c.contributor, recipient: String(c.recipient || "").replace(/@/g, "").slice(0, 12), photo: WISH_PHOTO_KEYS.includes(c.photo) ? c.photo : "", likes: Math.max(0, Number((await store.get(`like_${c.id}`)) || 0)), createdAt: c.createdAt });
        } catch {}
      }
      return json({ ok: true, phase: Date.now() <= WISH_DEADLINE_MS ? "open" : "closed", count: wishes.length, wishes });
    }

    if (path === "/api/wish" && method === "POST") {
      const now = Date.now();
      if (now > WISH_DEADLINE_MS) {
        return json({ ok: false, code: "closed", error: "跨年愿望收集已在 2026 年 12 月 31 日结束，愿望汇集页会一直留着。" }, 403);
      }
      const ip = request.headers.get("eo-connecting-ip") || request.headers.get("x-forwarded-for") || "unknown";
      const hourKey = `rl_wish_${await sha256Hex(ip)}_${Math.floor(now / 3600e3)}`;
      const hourCount = Number((await store.get(hourKey)) || 0) + 1;
      await store.put(hourKey, String(hourCount), { expirationTtl: 3700 });
      if (hourCount > 5) return json({ ok: false, error: "这一小时许的愿够多了，歇一歇再来。" }, 429);
      const body = await parseBody(request);
      const text = String(body?.text || "").trim().slice(0, 60);
      let nickname = String(body?.nickname || "").trim().slice(0, 20);
      const recipient = String(body?.recipient || "").replace(/@/g, "").trim().slice(0, 12);
      if (!text) return json({ ok: false, error: "写一句话愿望就好。" }, 400);
      const session = await requireUser(store, request);
      let contributorKey = "";
      if (session) {
        const frozen = await frozenResponse(store, session.usernameKey);
        if (frozen) return frozen;
        const rawUser = await store.get(await userRecordKey(session.usernameKey));
        nickname = rawUser ? JSON.parse(rawUser).username : session.usernameKey;
        contributorKey = session.usernameKey;
      }
      if (!nickname) return json({ ok: false, error: "留个昵称吧，愿望卡上会写明是你许的。" }, 400);
      if (crisisText(text + " " + recipient)) {
        const id = randomHex(8);
        await notifyAdmin(store, env, {
          id, type: "crisis", from: nickname, cardId: "",
          cardTitle: "跨年愿望入口出现危机表达，请尽快看一眼",
          note: text.slice(0, 300), realizedAt: "",
          createdAt: new Date(now).toISOString(), read: false,
        });
        return json({ ok: true, status: "held", support: CRISIS_SUPPORT });
      }
      const violation = moderateText(text + " " + nickname + " " + recipient);
      if (violation || /https?:\/\/|www\.|微信|vx[:：]|qq[:：]|\d{11}/i.test(text + " " + nickname + " " + recipient)) {
        const id = randomHex(8);
        await notifyAdmin(store, env, {
          id, type: "violation", from: nickname, cardId: "",
          cardTitle: `跨年愿望违规内容已拒绝（${violation || "链接/联系方式"}）`,
          note: text.slice(0, 300), realizedAt: "",
          createdAt: new Date(now).toISOString(), read: false,
        });
        return json({ ok: false, code: "violation", error: "这句话里有不适合贴到大厅的内容，换个说法再许愿吧。管理员会收到通知。" }, 403);
      }
      const total = Number((await store.get("wish_total")) || 0);
      if (total >= 2000) return json({ ok: false, error: "这次收集的愿望已经很多了，谢谢你的心意。" }, 429);
      const id = randomHex(8);
      const withdrawCode = randomHex(6);
      const card = {
        id, title: text, note: "", category: "一句愿望", mood: "",
        photo: wishPhotoOrRandom(body?.photo), photoSource: "", contributor: nickname, contributorKey,
        wish: true, guestWish: !session, recipient,
        withdrawHash: await sha256Hex(withdrawCode),
        createdAt: new Date(now).toISOString(),
      };
      await store.put(`shared_${String(now).padStart(13, "0")}_${id}`, JSON.stringify(card));
      await store.put("wish_total", String(total + 1));
      return json({ ok: true, id, withdrawCode, status: "published", guest: !session });
    }

    if (path === "/api/wish/like" && method === "POST") {
      // 爱心计数：匿名聚合，只存总数，不记账号/IP/指纹（限流用 IP 哈希小时桶，过期自动清）
      const body = await parseBody(request);
      const id = String(body?.id || "");
      const delta = body?.delta === -1 ? -1 : body?.delta === 1 ? 1 : 0;
      if (!/^[a-f0-9]{16}$/.test(id) || !delta) return json({ ok: false, error: "爱心没送对地方。" }, 400);
      const now = Date.now();
      const ip = request.headers.get("eo-connecting-ip") || request.headers.get("x-forwarded-for") || "unknown";
      const rlKey = `rl_like_${await sha256Hex(ip)}_${Math.floor(now / 3600e3)}`;
      const rlCount = Number((await store.get(rlKey)) || 0) + 1;
      await store.put(rlKey, String(rlCount), { expirationTtl: 3700 });
      if (rlCount > 120) return json({ ok: false, error: "爱心送得太快了，歇一歇。" }, 429);
      const listed = await store.list({ prefix: "shared_", limit: 256 });
      const key = (listed?.keys || []).map((k) => (typeof k === "string" ? k : k.key)).find((k) => k && k.endsWith(`_${id}`));
      if (!key) return json({ ok: false, error: "愿望不存在。" }, 404);
      const rawCard = await store.get(key);
      const card = rawCard ? JSON.parse(rawCard) : null;
      if (!card || !card.wish) return json({ ok: false, error: "愿望不存在。" }, 404);
      const likes = Math.max(0, Number((await store.get(`like_${id}`)) || 0) + delta);
      await store.put(`like_${id}`, String(likes));
      return json({ ok: true, id, likes });
    }

    if (path === "/api/wish/withdraw" && method === "POST") {
      const body = await parseBody(request);
      const id = String(body?.id || "");
      const code = String(body?.code || "");
      if (!/^[a-f0-9]{16}$/.test(id)) return json({ ok: false, error: "愿望不存在。" }, 404);
      const listed = await store.list({ prefix: "shared_", limit: 256 });
      const key = (listed?.keys || []).map((k) => (typeof k === "string" ? k : k.key)).find((k) => k && k.endsWith(`_${id}`));
      if (!key) return json({ ok: false, error: "愿望不存在。" }, 404);
      const raw = await store.get(key);
      const card = raw ? JSON.parse(raw) : null;
      if (!card || !card.wish) return json({ ok: false, error: "愿望不存在。" }, 404);
      const isAdmin = !!(await wcdIsAdmin(store, env, request));
      if (!isAdmin && !timingSafeEqual(await sha256Hex(code), card.withdrawHash || "")) {
        return json({ ok: false, error: "撤回码不正确。" }, 403);
      }
      await store.delete(key);
      return json({ ok: true });
    }

    return json({ ok: false, error: "接口不存在" }, 404);
  } catch (err) {
    return json({ ok: false, error: "服务器开小差了，请稍后再试" }, 500);
  }
}
