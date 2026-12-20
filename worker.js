// ============================================================
// YL Note · 云笔记后端（账号与 YLACSS 打通版）
// 账号密码校验全部交给 YL 账户中心，这里只按邮箱建立笔记身份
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

/** 让 YL 账户中心校验邮箱 + 密码 */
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

/** 取账户中心里的昵称 / 头像（只用于显示，失败不影响登录） */
async function acssProfile(env, email) {
  try {
    const res = await fetch(ACSS_BASE(env) + '/api/get-profile?email=' + encodeURIComponent(email));
    const data = await res.json();
    if (data && data.success) return data;
  } catch (e) {}
  return null;
}

/** 用笔记库里的 token 找用户 */
async function authUser(env, token) {
  if (!token) return null;
  const user = await env.DB.prepare(
    'SELECT id, email, nickname FROM users WHERE token = ?'
  ).bind(token).first();
  return user || null;
}

/** 按邮箱找用户，没有就建一个（笔记侧身份，不存密码） */
async function ensureUser(env, email, nickname) {
  let user = await env.DB.prepare('SELECT id, email, nickname FROM users WHERE email = ?')
    .bind(email).first();
  if (!user) {
    const now = Date.now();
    await env.DB.prepare(
      'INSERT INTO users (email, nickname, created_at) VALUES (?, ?, ?)'
    ).bind(email, nickname || email, now).run();
    user = await env.DB.prepare('SELECT id, email, nickname FROM users WHERE email = ?')
      .bind(email).first();
  } else if (nickname && nickname !== user.nickname) {
    await env.DB.prepare('UPDATE users SET nickname = ? WHERE id = ?')
      .bind(nickname, user.id).run();
    user.nickname = nickname;
  }
  return user;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'OPTIONS') return new Response(null, { headers: CORS });

    // 非 /api/ 一律返回静态页面
    if (!path.startsWith('/api/')) {
      if (path === '/') return env.ASSETS.fetch(request);
      if (path.includes('.')) return env.ASSETS.fetch(request);
      const indexUrl = new URL(request.url);
      indexUrl.pathname = '/index.html';
      return env.ASSETS.fetch(new Request(indexUrl, request));
    }

    try {
      // 登录：走账户中心校验，笔记这边只发自己的 token
      if (path === '/api/login' && method === 'POST') {
        const { email, password } = await request.json();
        if (!email || !password) return json({ success: false, message: '邮箱和密码不能为空' }, 400, CORS);

        const ok = await acssLogin(env, email, password);
        if (!ok) return json({ success: false, message: '邮箱或密码错误' }, 401, CORS);

        const profile = await acssProfile(env, email);
        const nickname = (profile && profile.nickname) || email.split('@')[0];
        const user = await ensureUser(env, email, nickname);

        const token = generateToken();
        await env.DB.prepare('UPDATE users SET token = ? WHERE id = ?').bind(token, user.id).run();

        return json({
          success: true,
          token,
          user: { id: user.id, username: nickname, nickname, email },
        }, 200, CORS);
      }

      // 老的注册接口关掉：账号统一在账户中心注册
      if (path === '/api/register') {
        return json({
          success: false,
          message: '账号统一由 YL 账户中心管理，请到 https://acss.ylai.website 注册',
        }, 400, CORS);
      }

      // 校验 token，顺手刷新昵称（设置里改了名，这里显示也会跟着变，但账号不变）
      if (path === '/api/verify' && method === 'POST') {
        const { token } = await request.json();
        const user = await authUser(env, token);
        if (!user) return json({ success: false, message: '登录失效' }, 401, CORS);

        const profile = await acssProfile(env, user.email);
        if (profile && profile.nickname && profile.nickname !== user.nickname) {
          await env.DB.prepare('UPDATE users SET nickname = ? WHERE id = ?')
            .bind(profile.nickname, user.id).run();
          user.nickname = profile.nickname;
        }
        return json({
          success: true,
          user: { id: user.id, username: user.nickname, nickname: user.nickname, email: user.email },
        }, 200, CORS);
      }

      // 笔记列表
      if (path === '/api/notes' && method === 'POST') {
        const { token } = await request.json();
        const user = await authUser(env, token);
        if (!user) return json({ success: false, message: '登录失效' }, 401, CORS);

        const { results } = await env.DB.prepare(
          'SELECT * FROM notes WHERE user_id = ? ORDER BY updated_at DESC'
        ).bind(user.id).all();
        return json({ success: true, notes: results }, 200, CORS);
      }

      // 保存（新建 / 更新）
      if (path === '/api/notes/save' && method === 'POST') {
        const { token, id, title, content } = await request.json();
        const user = await authUser(env, token);
        if (!user) return json({ success: false, message: '登录失效' }, 401, CORS);

        const now = Date.now();
        if (id) {
          const exist = await env.DB.prepare('SELECT id FROM notes WHERE id = ? AND user_id = ?')
            .bind(id, user.id).first();
          if (!exist) return json({ success: false, message: '笔记不存在' }, 404, CORS);
          await env.DB.prepare(
            'UPDATE notes SET title = ?, content = ?, updated_at = ? WHERE id = ? AND user_id = ?'
          ).bind(title || '', content || '', now, id, user.id).run();
          return json({ success: true, id }, 200, CORS);
        }
        const result = await env.DB.prepare(
          'INSERT INTO notes (user_id, title, content, created_at, updated_at) VALUES (?, ?, ?, ?, ?)'
        ).bind(user.id, title || '', content || '', now, now).run();
        return json({ success: true, id: result.meta.last_row_id }, 200, CORS);
      }

      // 删除
      if (path === '/api/notes/delete' && method === 'POST') {
        const { token, id } = await request.json();
        const user = await authUser(env, token);
        if (!user) return json({ success: false, message: '登录失效' }, 401, CORS);
        if (!id) return json({ success: false, message: '参数缺失' }, 400, CORS);

        await env.DB.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?')
          .bind(id, user.id).run();
        return json({ success: true }, 200, CORS);
      }

      return json({ success: false, message: 'Not Found' }, 404, CORS);
    } catch (e) {
      return json({ success: false, message: e.message }, 500, CORS);
    }
  },
};
