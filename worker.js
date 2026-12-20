// ============================================================
// YL Note · 云笔记后端（账号与 YLACSS 打通 / 不动旧数据版）
// 原则：只新增 acss_accounts 一张映射表，不删除、不改动 users / notes 里的任何老记录
// ============================================================

const ACSS_BASE = (env) => (env && env.ACSS_BASE) || 'https://acss.ylai.website';

function generateToken() {
  return crypto.randomUUID() + '-' + Date.now().toString(36);
}

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      ...headers,
    },
  });
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

let schemaReady = false;

/**
 * 只创建缺失的表 / 索引；不对已有表做 ALTER，更不删除任何数据。
 * users、notes 原样保留，老账号与老笔记不受影响。
 */
async function ensureSchema(env) {
  if (schemaReady) return;
  try {
    await env.DB.prepare(`CREATE TABLE IF NOT EXISTS acss_accounts (
      email TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      nickname TEXT,
      token TEXT,
      created_at INTEGER
    )`).run();
    await env.DB.prepare(
      'CREATE INDEX IF NOT EXISTS idx_acss_accounts_token ON acss_accounts(token)'
    ).run();
  } catch (e) {}
  schemaReady = true;
}

async function acssLogin(env, email, password) {
  try {
    const res = await fetch(ACSS_BASE(env) + '/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    return res.ok;
  } catch (e) {
    return false;
  }
}

async function acssProfile(env, email) {
  try {
    const res = await fetch(ACSS_BASE(env) + '/api/get-profile?email=' + encodeURIComponent(email));
    const data = await res.json();
    if (data && data.success) return data;
  } catch (e) {}
  return null;
}

/** token → 账号映射（不碰 users 表） */
async function authUser(env, token) {
  if (!token) return null;
  return await env.DB.prepare(
    'SELECT email, user_id, nickname FROM acss_accounts WHERE token = ?'
  ).bind(token).first();
}

/**
 * 为某个邮箱找一个笔记 user_id：
 * 先看映射表；没有映射就试着认领一条还没有主人的旧 users 记录（只读，不改它）；
 * 都找不到就分配一个新的、不和任何旧 id 冲突的编号。
 */
async function userIdFor(env, email, nickname) {
  const linked = await env.DB.prepare('SELECT user_id FROM acss_accounts WHERE email = ?')
    .bind(email).first();
  if (linked) return linked.user_id;

  // 尝试认领旧账号：老 users 表是 username 字段，可能不存在，查不到就跳过
  try {
    const legacy = await env.DB.prepare(
      `SELECT id FROM users
       WHERE username IN (?, ?, ?)
         AND id NOT IN (SELECT user_id FROM acss_accounts)
       LIMIT 1`
    ).bind(email, email.split('@')[0], nickname || '').first();
    if (legacy) return legacy.id;
  } catch (e) {}

  // 新编号：取 users 和映射表里的最大 id + 1，避免撞到任何老 id
  let maxOld = 0;
  try {
    const row = await env.DB.prepare('SELECT COALESCE(MAX(id), 0) AS m FROM users').first();
    maxOld = row ? row.m : 0;
  } catch (e) {}
  const row2 = await env.DB.prepare('SELECT COALESCE(MAX(user_id), 0) AS m FROM acss_accounts').first();
  return Math.max(maxOld, row2 ? row2.m : 0) + 1;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'OPTIONS') return new Response(null, { headers: CORS });

    if (!path.startsWith('/api/')) {
      if (path === '/') return env.ASSETS.fetch(request);
      if (path.includes('.')) return env.ASSETS.fetch(request);
      const indexUrl = new URL(request.url);
      indexUrl.pathname = '/index.html';
      return env.ASSETS.fetch(new Request(indexUrl, request));
    }

    try {
      await ensureSchema(env);

      // 登录：账户中心校验密码，笔记只发自己的 token
      if (path === '/api/login' && method === 'POST') {
        const { email, password } = await request.json();
        if (!email || !password) return json({ success: false, message: '邮箱和密码不能为空' }, 400, CORS);

        const ok = await acssLogin(env, email, password);
        if (!ok) return json({ success: false, message: '邮箱或密码错误' }, 401, CORS);

        const profile = await acssProfile(env, email);
        const nickname = (profile && profile.nickname) || email.split('@')[0];
        const userId = await userIdFor(env, email, nickname);
        const token = generateToken();
        const now = Date.now();

        await env.DB.prepare(
          `INSERT INTO acss_accounts (email, user_id, nickname, token, created_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(email) DO UPDATE SET user_id = excluded.user_id,
             nickname = excluded.nickname, token = excluded.token`
        ).bind(email, userId, nickname, token, now).run();

        return json({
          success: true,
          token,
          user: { id: userId, username: nickname, nickname, email },
        }, 200, CORS);
      }

      if (path === '/api/register') {
        return json({
          success: false,
          message: '账号统一由 YL 账户中心管理，请到 https://acss.ylai.website 注册',
        }, 400, CORS);
      }

      // 校验登录态，顺手同步昵称（只改映射表的显示名）
      if (path === '/api/verify' && method === 'POST') {
        const { token } = await request.json();
        const acc = await authUser(env, token);
        if (!acc) return json({ success: false, message: '登录失效' }, 401, CORS);

        const profile = await acssProfile(env, acc.email);
        let nickname = acc.nickname;
        if (profile && profile.nickname && profile.nickname !== nickname) {
          nickname = profile.nickname;
          await env.DB.prepare('UPDATE acss_accounts SET nickname = ? WHERE email = ?')
            .bind(nickname, acc.email).run();
        }
        return json({
          success: true,
          user: { id: acc.user_id, username: nickname, nickname, email: acc.email },
        }, 200, CORS);
      }

      // 笔记列表
      if (path === '/api/notes' && method === 'POST') {
        const { token } = await request.json();
        const acc = await authUser(env, token);
        if (!acc) return json({ success: false, message: '登录失效' }, 401, CORS);

        const { results } = await env.DB.prepare(
          'SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC'
        ).bind(acc.user_id).all();
        return json({ success: true, notes: results }, 200, CORS);
      }

      // 保存
      if (path === '/api/notes/save' && method === 'POST') {
        const { token, id, title, content } = await request.json();
        const acc = await authUser(env, token);
        if (!acc) return json({ success: false, message: '登录失效' }, 401, CORS);

        const now = Date.now();
        if (id) {
          const exist = await env.DB.prepare('SELECT id FROM notes WHERE id = ? AND user_id = ?')
            .bind(id, acc.user_id).first();
          if (!exist) return json({ success: false, message: '笔记不存在' }, 404, CORS);
          await env.DB.prepare(
            'UPDATE notes SET title = ?, content = ?, updated_at = ? WHERE id = ? AND user_id = ?'
          ).bind(title || '', content || '', now, id, acc.user_id).run();
          return json({ success: true, id }, 200, CORS);
        }
        const result = await env.DB.prepare(
          'INSERT INTO notes (user_id, title, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)'
        ).bind(acc.user_id, title || '', content || '', now, now).run();
        return json({ success: true, id: result.meta.last_row_id }, 200, CORS);
      }

      // 删除
      if (path === '/api/notes/delete' && method === 'POST') {
        const { token, id } = await request.json();
        const acc = await authUser(env, token);
        if (!acc) return json({ success: false, message: '登录失效' }, 401, CORS);
        if (!id) return json({ success: false, message: '参数缺失' }, 400, CORS);

        await env.DB.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?')
          .bind(id, acc.user_id).run();
        return json({ success: true }, 200, CORS);
      }

      return json({ success: false, message: 'Not Found' }, 404, CORS);
    } catch (e) {
      return json({ success: false, message: e.message }, 500, CORS);
    }
  },
};
