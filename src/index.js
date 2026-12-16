
const COOKIE_NAME = "moz_admin_session";
const SESSION_SECONDS = 8 * 60 * 60;
const PBKDF2_ITERATIONS = 100000;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers
    }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value) {
  const normal = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normal + "=".repeat((4 - (normal.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

async function passwordHash(password) {
  const salt = randomBytes(16);

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    key,
    256
  );

  return `pbkdf2$${PBKDF2_ITERATIONS}$${base64url(salt)}$${base64url(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  try {
    if (typeof stored !== "string") return false;

    const [algorithm, iterations, saltText, hashText] = stored.split("$");

    if (algorithm !== "pbkdf2" || !saltText || !hashText) return false;

    const count = Number(iterations);

    if (!Number.isInteger(count) || count < 1 || count > 100000) {
      return false;
    }

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: fromBase64url(saltText),
        iterations: count,
        hash: "SHA-256"
      },
      key,
      256
    );

    const actual = new Uint8Array(bits);
    const expected = fromBase64url(hashText);

    if (actual.length !== expected.length) return false;

    let difference = 0;

    for (let i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ expected[i];
    }

    return difference === 0;
  } catch {
    return false;
  }
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(value)
    )
  );
}

async function createSession(userId, env) {
  const payload = base64url(
    new TextEncoder().encode(
      JSON.stringify({
        id: userId,
        exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS
      })
    )
  );

  const signature = base64url(
    await hmac(payload, env.ADMIN_SETUP_SECRET)
  );

  return `${payload}.${signature}`;
}

async function readSession(request, env) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie
    .split(";")
    .map((v) => v.trim())
    .find((v) => v.startsWith(COOKIE_NAME + "="));

  if (!item) return null;

  try {
    const token = item.slice(COOKIE_NAME.length + 1);
    const [payload, signature] = token.split(".");

    if (!payload || !signature) return null;

    const expected = base64url(
      await hmac(payload, env.ADMIN_SETUP_SECRET)
    );

    if (signature !== expected) return null;

    const data = JSON.parse(
      new TextDecoder().decode(fromBase64url(payload))
    );

    if (
      !data.id ||
      typeof data.exp !== "number" ||
      data.exp < Math.floor(Date.now() / 1000)
    ) {
      return null;
    }

    return data;
  } catch {
    return null;
  }
}

function sessionCookie(value) {
  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`;
}

function clearCookie() {
  return `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;
}

function sameOrigin(request) {
  const origin = request.headers.get("Origin");

  if (!origin) return false;

  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

async function bodyJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function makeSlug(value) {
  return String(value || "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 140);
}

async function validateCategory(env, categoryId) {
  if (categoryId === null) return true;

  const category = await env.DB.prepare(
    "SELECT id FROM categories WHERE id = ?"
  ).bind(categoryId).first();

  return Boolean(category);
}

async function adminRouter(request, env, url) {
  const path = url.pathname;
  const method = request.method;

  if (!env.ADMIN_SETUP_SECRET) {
    return json({
      success: false,
      error: "Segredo administrativo não configurado."
    }, 500);
  }

  if (method !== "GET" && !sameOrigin(request)) {
    return json({
      success: false,
      error: "Origem não autorizada."
    }, 403);
  }

  // Configurar primeiro administrador
  if (path === "/api/admin/setup" && method === "POST") {
    const data = await bodyJson(request);

    if (!data || data.secret !== env.ADMIN_SETUP_SECRET) {
      return json({
        success: false,
        error: "Chave de configuração inválida."
      }, 403);
    }

    const existing = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM users"
    ).first();

    if ((existing?.total ?? 0) > 0) {
      return json({
        success: false,
        error: "O administrador já foi configurado."
      }, 409);
    }

    const username = String(data.username || "").trim();
    const password = String(data.password || "");

    if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)) {
      return json({
        success: false,
        error: "Nome de utilizador inválido. Usa 3 a 40 caracteres."
      }, 400);
    }

    if (password.length < 12 || password.length > 128) {
      return json({
        success: false,
        error: "A palavra-passe deve ter entre 12 e 128 caracteres."
      }, 400);
    }

    const hash = await passwordHash(password);

    try {
      await env.DB.prepare(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')"
      ).bind(username, hash).run();

      return json({
        success: true,
        message: "Administrador criado com sucesso."
      }, 201);
    } catch (error) {
      console.error("Erro ao criar administrador:", error);

      return json({
        success: false,
        error: "Não foi possível criar o administrador."
      }, 500);
    }
  }

  // Login
  if (path === "/api/admin/login" && method === "POST") {
    const data = await bodyJson(request);

    if (!data) {
      return json({ success: false, error: "Pedido inválido." }, 400);
    }

    const username = String(data.username || "").trim();
    const password = String(data.password || "");

    if (username.length > 40 || password.length > 128) {
      return json({ success: false, error: "Credenciais inválidas." }, 400);
    }

    const user = await env.DB.prepare(
      "SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1"
    ).bind(username).first();

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      return json({
        success: false,
        error: "Utilizador ou palavra-passe incorrectos."
      }, 401);
    }

    const token = await createSession(user.id, env);

    return json({
      success: true,
      user: {
        username: user.username,
        role: user.role
      }
    }, 200, {
      "Set-Cookie": sessionCookie(token)
    });
  }

  // Logout
  if (path === "/api/admin/logout" && method === "POST") {
    return json({ success: true }, 200, {
      "Set-Cookie": clearCookie()
    });
  }

  // Confirmar sessão
  const session = await readSession(request, env);

  if (path === "/api/admin/me" && method === "GET") {
    if (!session) {
      return json({
        success: false,
        authenticated: false
      }, 401);
    }

    const user = await env.DB.prepare(
      "SELECT id, username, role FROM users WHERE id = ?"
    ).bind(session.id).first();

    if (!user) {
      return json({
        success: false,
        authenticated: false
      }, 401);
    }

    return json({
      success: true,
      authenticated: true,
      user
    });
  }

  if (!session) {
    return json({
      success: false,
      error: "É necessário iniciar sessão."
    }, 401);
  }

  const currentUser = await env.DB.prepare(
    "SELECT id, username, role FROM users WHERE id = ?"
  ).bind(session.id).first();

  if (!currentUser || currentUser.role !== "admin") {
    return json({
      success: false,
      error: "Acesso não autorizado."
    }, 403);
  }

  // Listar notícias
  if (path === "/api/admin/articles" && method === "GET") {
    const result = await env.DB.prepare(`
      SELECT a.*, c.name AS category
      FROM articles a
      LEFT JOIN categories c ON a.category_id = c.id
      ORDER BY a.created_at DESC
    `).all();

    return json(result.results);
  }

  // Criar notícia
  if (path === "/api/admin/articles" && method === "POST") {
    const data = await bodyJson(request);

    if (!data) {
      return json({ success: false, error: "Dados inválidos." }, 400);
    }

    const title = String(data.title || "").trim();
    const content = String(data.content || "").trim();
    const summary = String(data.summary || "").trim();
    const image = String(data.image_url || "").trim();
    const status = data.status === "published" ? "published" : "draft";
    const categoryId = Number(data.category_id) || null;

    if (!title || title.length > 250 || !content) {
      return json({
        success: false,
        error: "O título e o conteúdo são obrigatórios."
      }, 400);
    }

    if (image && !/^https:\/\/[^\s]+$/i.test(image)) {
      return json({
        success: false,
        error: "O endereço da imagem deve começar por https://."
      }, 400);
    }

    if (!(await validateCategory(env, categoryId))) {
      return json({
        success: false,
        error: "A categoria seleccionada não existe."
      }, 400);
    }

    const baseSlug = makeSlug(data.slug || title);

    if (!baseSlug) {
      return json({
        success: false,
        error: "Título inválido para criar o endereço."
      }, 400);
    }

    const slug = `${baseSlug}-${Date.now().toString(36)}`;

    const publishedAt = status === "published"
      ? new Date().toISOString()
      : null;

    const result = await env.DB.prepare(`
      INSERT INTO articles
      (title, slug, summary, content, image_url, category_id, author, status, meta_title, meta_description, published_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      title,
      slug,
      summary,
      content,
      image || null,
      categoryId,
      "Redacção MOZ NOTÍCIAS",
      status,
      String(data.meta_title || title).slice(0, 250),
      String(data.meta_description || summary).slice(0, 320),
      publishedAt
    ).run();

    return json({
      success: true,
      id: result.meta.last_row_id,
      slug
    }, 201);
  }

  // Identificar notícia pelo ID
  const articleMatch = path.match(/^\/api\/admin\/articles\/(\d+)$/);

  // Editar notícia
  if (articleMatch && method === "PUT") {
    const id = Number(articleMatch[1]);
    const data = await bodyJson(request);

    if (!data) {
      return json({ success: false, error: "Dados inválidos." }, 400);
    }

    const title = String(data.title || "").trim();
    const content = String(data.content || "").trim();
    const summary = String(data.summary || "").trim();
    const image = String(data.image_url || "").trim();
    const status = data.status === "published" ? "published" : "draft";
    const categoryId = Number(data.category_id) || null;

    if (!title || title.length > 250 || !content) {
      return json({
        success: false,
        error: "O título e o conteúdo são obrigatórios."
      }, 400);
    }

    if (image && !/^https:\/\/[^\s]+$/i.test(image)) {
      return json({
        success: false,
        error: "O endereço da imagem deve começar por https://."
      }, 400);
    }

    const existing = await env.DB.prepare(
      "SELECT id, slug, published_at FROM articles WHERE id = ?"
    ).bind(id).first();

    if (!existing) {
      return json({
        success: false,
        error: "Notícia não encontrada."
      }, 404);
    }

    if (!(await validateCategory(env, categoryId))) {
      return json({
        success: false,
        error: "A categoria seleccionada não existe."
      }, 400);
    }

    // Preservar sempre o endereço original da notícia.
    const slug = existing.slug;

    const publishedAt = status === "published"
      ? (existing.published_at || new Date().toISOString())
      : null;

    await env.DB.prepare(`
      UPDATE articles SET
        title = ?,
        slug = ?,
        summary = ?,
        content = ?,
        image_url = ?,
        category_id = ?,
        status = ?,
        meta_title = ?,
        meta_description = ?,
        published_at = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).bind(
      title,
      slug,
      summary,
      content,
      image || null,
      categoryId,
      status,
      String(data.meta_title || title).slice(0, 250),
      String(data.meta_description || summary).slice(0, 320),
      publishedAt,
      id
    ).run();

    return json({
      success: true,
      message: "Notícia actualizada com sucesso.",
      id,
      slug
    });
  }

  // Apagar notícia
  if (articleMatch && method === "DELETE") {
    const id = Number(articleMatch[1]);

    const result = await env.DB.prepare(
      "DELETE FROM articles WHERE id = ?"
    ).bind(id).run();

    if (!result.meta.changes) {
      return json({
        success: false,
        error: "Notícia não encontrada."
      }, 404);
    }

    return json({
      success: true,
      message: "Notícia eliminada."
    });
  }

  // Categorias para administração
  if (path === "/api/admin/categories" && method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, name, slug FROM categories ORDER BY name"
    ).all();

    return json(result.results);
  }

  return json({
    success: false,
    error: "Rota não encontrada."
  }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname.startsWith("/api/admin/")) {
        return await adminRouter(request, env, url);
      }

      if (url.pathname === "/api/status" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT COUNT(*) AS total FROM articles"
        ).first();

        return json({
          success: true,
          message: "MOZ NOTÍCIAS ligado à base de dados!",
          total_artigos: result?.total ?? 0
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(/^\/api\/article\/([a-z0-9-]+)$/i);

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        return json(article);
      }

     
      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

      // Obter artigo completo pelo slug
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

      if (articleMatch && request.method === "GET") {
        const slug = articleMatch[1];

        // Buscar artigo publicado
        const article = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.content,
            articles.image_url,
            articles.author,
            articles.status,
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.slug = ?
            AND articles.status = 'published'
          LIMIT 1
        `).bind(slug).first();

        if (!article) {
          return json({
            success: false,
            error: "Notícia não encontrada."
          }, 404);
        }

        // Buscar notícias relacionadas
        const relatedResult = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: relatedResult.results || []
        });
      }

        const result = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
          ORDER BY articles.published_at DESC
        `).all();


        // Buscar notícias relacionadas
        // Primeiro, notícias da mesma categoria; depois, outras recentes.
        const related = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
            AND articles.id != ?
          ORDER BY
            CASE
              WHEN articles.category_id = ? THEN 0
              ELSE 1
            END,
            articles.published_at DESC
          LIMIT 4
        `).bind(article.id, article.category_id).all();

        return json({
          ...article,
          related: related.results || []
        });
      }

      if (url.pathname === "/api/categories" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT id, name, slug FROM categories ORDER BY name"
        ).all();

        return json(result.results);
      }

      return env.ASSETS.fetch(request);

    } catch (error) {
      console.error("ERRO ADMIN MOZ NOTÍCIAS:", error);

      return json({
        success: false,
        error: error.message || "Erro desconhecido"
      }, 500);
    }
  }
};

