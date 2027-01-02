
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

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

function canonicalOrigin(origin) {
  const hostname = new URL(origin).hostname;
  return "https://www.moznoticias.com";
}

function articlePermalink(article, origin) {
  const category = makeSlug(article.category_slug || article.category || "noticias");
  return `${canonicalOrigin(origin)}/${category}/${makeSlug(article.slug)}/`;
}

function categoryPermalink(category, origin) {
  return `${canonicalOrigin(origin)}/${makeSlug(category.slug)}/`;
}

function xmlEscape(value) {
  return String(value ?? "").replace(/[<>&'"]/g, (char) => ({
    "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;"
  })[char]);
}

function htmlResponse(html, status = 200, headers = {}) {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "public, max-age=60, s-maxage=300",
      ...headers
    }
  });
}

// Não guardar Promises D1 em variáveis globais: cada Promise pertence ao pedido
// que a criou no Cloudflare Workers. O batch mantém a inicialização num único pedido.
async function ensureEditorialTables(env) {
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS article_stats (
      article_id INTEGER PRIMARY KEY,
      views INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS article_extras (
      article_id INTEGER PRIMARY KEY,
      related_url TEXT,
      FOREIGN KEY(article_id) REFERENCES articles(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS article_daily_stats (
      article_id INTEGER NOT NULL,
      view_date TEXT NOT NULL,
      views INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (article_id, view_date),
      FOREIGN KEY(article_id) REFERENCES articles(id) ON DELETE CASCADE
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS page_stats (
      page_path TEXT PRIMARY KEY,
      page_type TEXT NOT NULL,
      page_title TEXT NOT NULL,
      views INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS page_daily_stats (
      page_path TEXT NOT NULL,
      view_date TEXT NOT NULL,
      page_type TEXT NOT NULL,
      page_title TEXT NOT NULL,
      views INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (page_path, view_date)
    )`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS article_comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      article_id INTEGER NOT NULL,
      author_name TEXT NOT NULL DEFAULT 'Anónimo',
      body TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      ip_hash TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      moderated_at TEXT,
      FOREIGN KEY(article_id) REFERENCES articles(id) ON DELETE CASCADE
    )`),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_article_comments_article_status ON article_comments(article_id, status, created_at)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_article_comments_ip_created ON article_comments(ip_hash, created_at)")
  ]);
}

async function ensureJobPostingTable(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS article_job_details (
    article_id INTEGER PRIMARY KEY,
    job_title TEXT,
    hiring_organization TEXT,
    hiring_organization_url TEXT,
    hiring_organization_email TEXT,
    date_posted TEXT,
    valid_through TEXT,
    job_location TEXT,
    job_region TEXT,
    job_country TEXT,
    application_url TEXT,
    application_email TEXT,
    employment_type TEXT,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(article_id) REFERENCES articles(id) ON DELETE CASCADE
  )`).run();

  // Add the optional email columns to existing JobPosting tables.
  const columns = await env.DB.prepare("PRAGMA table_info(article_job_details)").all();
  const columnNames = new Set((columns.results || []).map(column => column.name));
  if (!columnNames.has("hiring_organization_email")) {
    await env.DB.prepare("ALTER TABLE article_job_details ADD COLUMN hiring_organization_email TEXT").run();
  }
  if (!columnNames.has("application_email")) {
    await env.DB.prepare("ALTER TABLE article_job_details ADD COLUMN application_email TEXT").run();
  }
}

function isJobPostingCategory(category) {
  const slug = makeSlug(category || "");
  return ["emprego", "empregos", "vagas", "oportunidades-de-emprego"].includes(slug);
}

async function prepareJobPostingDetails(env, categoryId, data) {
  if (!categoryId) return { isJobCategory: false, details: null };
  const category = await env.DB.prepare("SELECT name, slug FROM categories WHERE id = ?").bind(categoryId).first();
  if (!category || !isJobPostingCategory(category.slug || category.name)) {
    return { isJobCategory: false, details: null };
  }

  const details = {
    job_title: String(data.job_title || "").trim().slice(0, 180),
    hiring_organization: String(data.hiring_organization || "").trim().slice(0, 180),
    hiring_organization_url: String(data.hiring_organization_url || "").trim(),
    hiring_organization_email: String(data.hiring_organization_email || "").trim().slice(0, 254),
    date_posted: String(data.date_posted || "").trim(),
    valid_through: String(data.valid_through || "").trim(),
    job_location: String(data.job_location || "").trim().slice(0, 120),
    job_region: String(data.job_region || "").trim().slice(0, 120),
    job_country: String(data.job_country || "").trim().toUpperCase(),
    application_url: String(data.application_url || "").trim(),
    application_email: String(data.application_email || "").trim().slice(0, 254),
    employment_type: String(data.employment_type || "").trim().toUpperCase()
  };

  for (const key of ["hiring_organization_url", "application_url"]) {
    if (details[key] && !/^https:\/\/[^\s]+$/i.test(details[key])) {
      return { error: "Os endereços da entidade recrutadora e da candidatura devem começar por https://." };
    }
  }
  const isValidEmail = value => !value || /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
  if (!isValidEmail(details.hiring_organization_email) || !isValidEmail(details.application_email)) {
    return { error: "Indica um endereço de e-mail válido nos campos de contacto." };
  }
  const isValidIsoDate = value => {
    if (!/^\\d{4}-\\d{2}-\\d{2}$/.test(value)) return false;
    const parsed = new Date(value + "T00:00:00Z");
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
  };
  const isValidIsoDateTime = value => /^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2})?(?:Z|[+-]\\d{2}:\\d{2})$/.test(value) && Number.isFinite(Date.parse(value));
  if (details.date_posted && !isValidIsoDate(details.date_posted)) {
    return { error: "A data original do anúncio deve estar no formato AAAA-MM-DD." };
  }
  if (details.valid_through && !isValidIsoDate(details.valid_through) && !isValidIsoDateTime(details.valid_through)) {
    return { error: "O prazo deve ser uma data AAAA-MM-DD ou uma data e hora ISO 8601." };
  }
  if (details.date_posted && details.valid_through && details.valid_through.slice(0, 10) < details.date_posted) {
    return { error: "O prazo de candidatura não pode ser anterior à data de publicação da vaga." };
  }
  if (details.job_country && !/^[A-Z]{2}$/.test(details.job_country)) {
    return { error: "O país deve ser indicado pelo código ISO de duas letras, por exemplo MZ." };
  }
  const allowedTypes = new Set(["FULL_TIME", "PART_TIME", "CONTRACTOR", "TEMPORARY", "INTERN", "OTHER"]);
  if (details.employment_type && !allowedTypes.has(details.employment_type)) {
    return { error: "Selecciona um tipo de emprego válido." };
  }
  return { isJobCategory: true, details };
}

async function saveJobPostingDetails(env, articleId, prepared) {
  await ensureJobPostingTable(env);
  if (!prepared?.isJobCategory || !prepared.details) {
    await env.DB.prepare("DELETE FROM article_job_details WHERE article_id = ?").bind(articleId).run();
    return;
  }
  const d = prepared.details;
  const hasAnyValue = Object.values(d).some(value => Boolean(value));
  if (!hasAnyValue) {
    await env.DB.prepare("DELETE FROM article_job_details WHERE article_id = ?").bind(articleId).run();
    return;
  }
  await env.DB.prepare(`INSERT INTO article_job_details
    (article_id, job_title, hiring_organization, hiring_organization_url, hiring_organization_email, date_posted, valid_through, job_location, job_region, job_country, application_url, application_email, employment_type)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(article_id) DO UPDATE SET
      job_title = excluded.job_title,
      hiring_organization = excluded.hiring_organization,
      hiring_organization_url = excluded.hiring_organization_url,
      hiring_organization_email = excluded.hiring_organization_email,
      date_posted = excluded.date_posted,
      valid_through = excluded.valid_through,
      job_location = excluded.job_location,
      job_region = excluded.job_region,
      job_country = excluded.job_country,
      application_url = excluded.application_url,
      application_email = excluded.application_email,
      employment_type = excluded.employment_type,
      updated_at = CURRENT_TIMESTAMP`).bind(
        articleId, d.job_title || null, d.hiring_organization || null,
        d.hiring_organization_url || null, d.hiring_organization_email || null,
        d.date_posted || null, d.valid_through || null, d.job_location || null, d.job_region || null,
        d.job_country || null, d.application_url || null, d.application_email || null,
        d.employment_type || null
      ).run();
}

function buildJobPosting(article, details, canonical) {
  if (!details) return null;
  const required = [
    details.job_title, details.hiring_organization, details.date_posted,
    details.job_location, details.job_country
  ];
  if (required.some(value => !String(value || "").trim())) return null;

  const today = new Date().toISOString().slice(0, 10);
  const isValidIsoDate = value => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const parsed = new Date(value + "T00:00:00Z");
    return !Number.isNaN(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
  };
  if (!isValidIsoDate(details.date_posted) || details.date_posted > today) return null;
  if (details.valid_through && (
      !Number.isFinite(Date.parse(details.valid_through)) ||
      details.valid_through.slice(0, 10) < today ||
      details.valid_through.slice(0, 10) < details.date_posted
  )) return null;
  if (!/^[A-Z]{2}$/.test(details.job_country)) return null;

  const plainDescription = String(article.content || "")
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
  if (plainDescription.length < 50) return null;

  const jobPosting = {
    "@type": "JobPosting",
    title: details.job_title,
    description: plainDescription,
    datePosted: details.date_posted,
    hiringOrganization: {
      "@type": "Organization",
      name: details.hiring_organization,
      ...(details.hiring_organization_url ? { sameAs: details.hiring_organization_url } : {}),
      ...(details.hiring_organization_email ? { email: details.hiring_organization_email } : {})
    },
    jobLocation: {
      "@type": "Place",
      address: {
        "@type": "PostalAddress",
        addressLocality: details.job_location,
        ...(details.job_region ? { addressRegion: details.job_region } : {}),
        addressCountry: details.job_country
      }
    },
    url: canonical
  };
  if (details.valid_through) jobPosting.validThrough = /^\\d{4}-\\d{2}-\\d{2}$/.test(details.valid_through) ? details.valid_through + "T23:59:59Z" : details.valid_through;
  if (details.employment_type) jobPosting.employmentType = details.employment_type;
  return jobPosting;
}


async function recordPageView(env, pathname, pageType, pageTitle) {
  await ensureEditorialTables(env);
  const path = String(pathname || "/").split("?")[0].slice(0, 500) || "/";
  const type = String(pageType || "page").slice(0, 40);
  const title = String(pageTitle || path).slice(0, 250);
  await Promise.all([
    env.DB.prepare(`INSERT INTO page_stats (page_path, page_type, page_title, views)
      VALUES (?, ?, ?, 1)
      ON CONFLICT(page_path) DO UPDATE SET
        page_type = excluded.page_type,
        page_title = excluded.page_title,
        views = page_stats.views + 1,
        updated_at = CURRENT_TIMESTAMP`).bind(path, type, title).run(),
    env.DB.prepare(`INSERT INTO page_daily_stats (page_path, view_date, page_type, page_title, views)
      VALUES (?, date('now'), ?, ?, 1)
      ON CONFLICT(page_path, view_date) DO UPDATE SET
        page_type = excluded.page_type,
        page_title = excluded.page_title,
        views = page_daily_stats.views + 1`).bind(path, type, title).run()
  ]);
}

function normalizeRelatedArticleUrl(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw, "https://www.moznoticias.com");
    if (!["moznoticias.com", "www.moznoticias.com"].includes(parsed.hostname.toLowerCase())) return null;
    if (parsed.protocol !== "https:") return null;
    if (!/^\/[a-z0-9-]+\/[a-z0-9-]+\/?$/i.test(parsed.pathname)) return null;
    return "https://www.moznoticias.com" + parsed.pathname.replace(/\/$/, "") + "/";
  } catch {
    return null;
  }
}

async function relatedArticleIsPublished(env, relatedUrl, excludeId = 0) {
  if (!relatedUrl) return true;
  const slug = relatedUrl.match(/^https:\/\/www\.moznoticias\.com\/[^/]+\/([^/]+)\/$/)?.[1];
  if (!slug) return false;
  const row = await env.DB.prepare("SELECT id FROM articles WHERE slug = ? AND status = 'published' AND id != ? LIMIT 1")
    .bind(slug, excludeId).first();
  return Boolean(row);
}

function isLikelyHumanRequest(request) {
  const ua = request.headers.get("User-Agent") || "";
  return !/(bot|crawler|spider|slurp|preview|facebookexternalhit|whatsapp|telegram|headless)/i.test(ua);
}

async function getPopularArticles(env, excludeId = 0) {
  const result = await env.DB.prepare(`
    SELECT a.title, a.slug, c.name AS category, c.slug AS category_slug,
           COALESCE(s.views, 0) AS views
    FROM articles a
    LEFT JOIN categories c ON c.id = a.category_id
    LEFT JOIN article_stats s ON s.article_id = a.id
    WHERE a.status = 'published' AND a.id != ?
    ORDER BY COALESCE(s.views, 0) DESC,
             COALESCE(a.published_at, a.created_at) DESC
    LIMIT 5
  `).bind(excludeId).all();
  return result.results || [];
}

async function siteTemplate(request, env) {
  // Com html_handling: "none", carregar explicitamente o HTML principal.
  // As páginas de categorias e artigos usam este ficheiro como modelo.
  const assetUrl = new URL("/index.html", request.url);
  const assetRequest = new Request(assetUrl, request);
  return env.ASSETS.fetch(assetRequest);
}

function injectSeo(html, { title, description, canonical, image, type = "website", jsonLd = null }) {
  const tags = [
    '<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-3299406928386892" crossorigin="anonymous"><\/script>',
    `<link rel="canonical" href="${escapeHTML(canonical)}">`,
    `<meta name="robots" content="max-image-preview:large">`,
    `<meta property="og:type" content="${escapeHTML(type)}">`,
    `<meta property="og:site_name" content="MOZ NOTÍCIAS">`,
    `<meta property="og:title" content="${escapeHTML(title)}">`,
    `<meta property="og:description" content="${escapeHTML(description)}">`,
    `<meta property="og:url" content="${escapeHTML(canonical)}">`,
    image ? `<meta property="og:image" content="${escapeHTML(image)}">` : "",
    `<meta name="twitter:card" content="${image ? "summary_large_image" : "summary"}">`,
    `<meta name="twitter:title" content="${escapeHTML(title)}">`,
    `<meta name="twitter:description" content="${escapeHTML(description)}">`,
    image ? `<meta name="twitter:image" content="${escapeHTML(image)}">` : "",
    jsonLd ? `<script type="application/ld+json">${JSON.stringify(jsonLd).replace(/</g, "\\u003c")}</script>` : ""
  ].filter(Boolean).join("\n");
  const descriptionTag = `<meta name="description" content="${escapeHTML(description)}">`;
  html = html.replace(/<meta name="description"[^>]*>/i, descriptionTag);
  return html.replace("</head>", `${tags}\n</head>`)
    .replace(/<title>[\s\S]*?<\/title>/i, `<title>${escapeHTML(title)}</title>`);
}

function sanitizeArticleHtml(input) {
  const allowed = new Set(["p","br","strong","b","em","i","u","h2","h3","ul","ol","li","blockquote","a","img","figure","figcaption","div","span"]);
  // Recupera etiquetas de conteúdos antigos guardados como texto escapado.
  // A lista de permissões abaixo continua a filtrar etiquetas e atributos.
  let decoded = String(input || "");
  // Alguns registos podem ter sido escapados mais de uma vez.
  // Repetir a descodificação limitada antes de aplicar a lista de permissões.
  for (let pass = 0; pass < 3; pass++) {
    const previous = decoded;
    decoded = decoded.replace(/&lt;/gi, "<").replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"').replace(/&#39;|&apos;/gi, "'")
      .replace(/&#(\d+);/g, (m, n) => { const code = Number(n); return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m; })
      .replace(/&#x([0-9a-f]+);/gi, (m, n) => { const code = parseInt(n, 16); return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m; })
      .replace(/&amp;/gi, "&");
    if (decoded === previous) break;
  }
  return decoded
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(script|style|iframe|object|svg|math)[^>]*>[\s\S]*?<\/\1\s*>/gi, "")
    .replace(/<\/?([a-z0-9-]+)\b([^>]*)>/gi, (whole, tagName, rawAttrs) => {
      const tag = tagName.toLowerCase();
      if (!allowed.has(tag)) return "";
      if (whole.startsWith("</")) return ["br","img"].includes(tag) ? "" : "</" + tag + ">";
      const attrs = [];
      const attrPattern = /([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/g;
      let match;
      while ((match = attrPattern.exec(rawAttrs))) {
        const name = match[1].toLowerCase();
        const value = match[2] ?? match[3] ?? match[4] ?? "";
        if (name === "href" && tag === "a" && /^(https:\/\/|mailto:|\/)/i.test(value)) attrs.push('href="' + escapeHTML(value) + '" target="_blank" rel="nofollow noopener noreferrer"');
        if (name === "src" && tag === "img" && /^https:\/\//i.test(value)) attrs.push('src="' + escapeHTML(value) + '" loading="lazy" decoding="async"');
        if (["alt","title"].includes(name) && ["img","a"].includes(tag)) attrs.push(name + '="' + escapeHTML(value) + '"');
        if (["width","height"].includes(name) && tag === "img" && /^\d{1,4}$/.test(value)) attrs.push(name + '="' + value + '"');
        if (name === "style" && ["p","div","span","figure","img"].includes(tag)) {
          const safe = value.split(";").map(part => part.trim()).filter(part => /^(text-align:\s*(left|center|right|justify)|float:\s*(left|right)|width:\s*\d{1,3}%|max-width:\s*100%)$/i.test(part)).join(";");
          if (safe) attrs.push('style="' + escapeHTML(safe) + '"');
        }
      }
      return "<" + tag + (attrs.length ? " " + attrs.join(" ") : "") + ">";
    });
}

function formatArticleSources(input) {
  const html = sanitizeArticleHtml(input);
  return html.replace(/(<h[23]\b[^>]*>\s*Fontes\s+e\s+ligações\s*:?\s*<\/h[23]>)([\s\S]*?)(?=<h[1-6]\b|$)/i, (whole, heading, body) => {
    if (/<ul\b/i.test(body)) return heading + body;
    const paragraphs = body.match(/<p\b[^>]*>[\s\S]*?<\/p>/gi) || [];
    const items = paragraphs.length
      ? paragraphs.map(item => item.replace(/^<p\b[^>]*>/i, "").replace(/<\/p>$/i, "").trim()).filter(Boolean)
      : [body.trim()].filter(Boolean);
    if (!items.length) return heading;
    return heading + "<ul>" + items.map(item => "<li>" + item + "</li>").join("") + "</ul>";
  });
}
function renderArticleMarkup(article, canonical, related = [], popular = []) {
  const categoryUrl = `/${makeSlug(article.category_slug || "noticias")}/`;
  const date = article.published_at || new Date().toISOString();
  const popularMarkup = popular.map(item => {
    const href = articlePermalink(item, canonical);
    return `<li><a href="${href}">${escapeHTML(item.title)}</a><small>${Number(item.views || 0).toLocaleString("pt-MZ")} visualizações</small></li>`;
  }).join("");
  const relatedMarkup = related.map(item => {
    const href = articlePermalink(item, canonical);
    const imageUrl = item.image_url && item.image_url.startsWith("https://www.moznoticias.com/media/articles/")
      ? item.image_url.replace(/\\.[^.]+$/, "-640.webp")
      : item.image_url;
    const imageMarkup = item.image_url
      ? `<img class="news-image" src="${escapeHTML(imageUrl)}" alt="${escapeHTML(item.title)}" loading="lazy" decoding="async" onerror="this.onerror=null;this.src='${escapeHTML(item.image_url)}'">`
      : "";
    return `<article class="news-card"><a href="${href}">${imageMarkup}<div class="news-content"><span class="category">${escapeHTML(item.category || "Notícias")}</span><h3>${escapeHTML(item.title)}</h3></div></a></article>`;
  }).join("");
  return `<div id="articleView" data-server-rendered="true">
    <div class="article-layout">
      <article class="article-page">
        <nav aria-label="Breadcrumb"><a href="/">Início</a> › <a href="${categoryUrl}">${escapeHTML(article.category || "Notícias")}</a> › <span>${escapeHTML(article.title)}</span></nav>
        <span class="category">${escapeHTML(article.category || "Notícias")}</span>
        <h1>${escapeHTML(article.title)}</h1>
        <div class="article-info">Por ${escapeHTML("Eliseu Raimundo")} · <time datetime="${escapeHTML(date)}">${escapeHTML(date.slice(0,10))}</time></div>
        ${article.image_url ? `<img class="article-cover" src="${escapeHTML(article.image_url)}" width="1200" height="675" alt="${escapeHTML(article.title)}" loading="eager" decoding="async" fetchpriority="high">` : ""}
        ${article.summary ? `<div class="article-summary">${escapeHTML(article.summary)}</div>` : ""}
        <div class="article-body">${formatArticleSources(article.content)}</div>
        ${article.related_url ? `<div class="read-also"><strong>Leia também:</strong> <a href="${escapeHTML(article.related_url)}">${escapeHTML(article.related_title || "Leia esta notícia relacionada")}</a></div>` : ""}
        <section class="share-section" aria-label="Partilhar notícia">
          <h2>Partilhar esta notícia</h2>
          <div class="share-actions">
            <a href="https://wa.me/?text=${encodeURIComponent(article.title + " " + canonical)}" target="_blank" rel="noopener noreferrer" aria-label="Partilhar no WhatsApp">WhatsApp</a>
            <a href="https://www.facebook.com/sharer/sharer.php?u=${encodeURIComponent(canonical)}" target="_blank" rel="noopener noreferrer" aria-label="Partilhar no Facebook">Facebook</a>
            <a href="https://t.me/share/url?url=${encodeURIComponent(canonical)}&text=${encodeURIComponent(article.title)}" target="_blank" rel="noopener noreferrer" aria-label="Partilhar no Telegram">Telegram</a>
            <button type="button" id="copyArticleLink">Copiar ligação</button>
          </div>
          <p id="shareStatus" role="status" aria-live="polite"></p>
        </section>
        <script>
        (() => {
          const button = document.getElementById("copyArticleLink");
          const status = document.getElementById("shareStatus");
          if (!button || !status) return;
          button.addEventListener("click", async () => {
            try {
              await navigator.clipboard.writeText(${JSON.stringify(canonical)});
              status.textContent = "Ligação copiada com sucesso.";
            } catch (error) {
              status.textContent = "Não foi possível copiar automaticamente. Copie o endereço desta página.";
            }
          });
        })();
        </script>
        <section class="author-profile" aria-label="Perfil jornalístico do autor" style="display:flex;align-items:center;gap:18px;margin:30px 0 22px;padding:20px;border:1px solid #e5eaf2;border-radius:12px;background:#f8faff;flex-wrap:wrap">
          <div aria-hidden="true" style="width:54px;height:54px;flex:0 0 54px;border-radius:50%;display:grid;place-items:center;background:#e6efff;color:#0755c9;font-size:22px;font-weight:900">E</div>
          <div style="flex:1;min-width:180px"><h2 style="margin:0 0 7px;font-size:18px">Perfil jornalístico</h2><strong>Eliseu Raimundo</strong><p style="margin:7px 0 0;line-height:1.6">Autor do MOZ NOTÍCIAS. Assina os artigos publicados neste portal. Para informações, correcções ou contacto editorial, consulte os <a href="/contactos/">contactos</a> e a <a href="/politica-editorial/">política editorial</a>.</p></div>
        </section>
        <section class="comments-section" aria-labelledby="commentsTitle" style="margin:24px 0 34px;padding:20px;border:1px solid #e5eaf2;border-radius:12px;background:#fff">
          <h2 id="commentsTitle" style="margin:0 0 8px;font-size:21px">Comentários</h2>
          <p style="margin:0 0 18px;color:#64748b;font-size:14px">Partilha a tua opinião com respeito. Os comentários são revistos antes de aparecerem no site.</p>
          <div id="commentsList" aria-live="polite" style="display:grid;gap:12px;margin-bottom:22px"><p style="color:#64748b">A carregar comentários...</p></div>
          <form id="commentForm" style="display:grid;gap:11px">
            <label for="commentName" style="font-weight:700;font-size:14px">Nome (opcional)</label>
            <input id="commentName" maxlength="60" placeholder="O teu nome ou deixa em branco para Anónimo" style="width:100%;padding:12px;border:1px solid #d7dfeb;border-radius:8px;font:inherit">
            <label for="commentBody" style="font-weight:700;font-size:14px">O teu comentário</label>
            <textarea id="commentBody" required minlength="2" maxlength="1500" rows="4" placeholder="Escreve aqui o teu comentário..." style="width:100%;padding:12px;border:1px solid #d7dfeb;border-radius:8px;font:inherit;resize:vertical"></textarea>
            <div aria-hidden="true" style="position:absolute;left:-10000px;width:1px;height:1px;overflow:hidden"><label for="commentWebsite">Não preencher</label><input id="commentWebsite" tabindex="-1" autocomplete="off"></div>
            <button id="commentSubmit" type="submit" style="justify-self:start;padding:11px 18px;border:0;border-radius:8px;background:#0755c9;color:#fff;font-weight:700;cursor:pointer">Enviar comentário</button>
            <p id="commentMessage" role="status" aria-live="polite" style="margin:0;font-size:13px;color:#64748b"></p>
          </form>
        </section>
        <script>
        (() => {
          const slug = ${JSON.stringify(article.slug)};
          const list = document.getElementById("commentsList"), form = document.getElementById("commentForm");
          const message = document.getElementById("commentMessage"), button = document.getElementById("commentSubmit");
          async function loadComments() {
            try {
              const response = await fetch("/api/comments?slug=" + encodeURIComponent(slug), {cache:"no-store"});
              const data = await response.json();
              if (!response.ok || !data.success) throw new Error(data.error || "Não foi possível carregar os comentários.");
              list.replaceChildren();
              if (!data.comments.length) { const p=document.createElement("p"); p.textContent="Ainda não há comentários aprovados. Sê o primeiro a comentar."; p.style.color="#64748b"; list.append(p); return; }
              data.comments.forEach(item => { const card=document.createElement("article"); card.style.cssText="padding:13px 15px;border:1px solid #edf0f5;border-radius:9px;background:#f8faff"; const name=document.createElement("strong"); name.textContent=item.author_name || "Anónimo"; const body=document.createElement("p"); body.textContent=item.body || ""; body.style.cssText="margin:7px 0 0;line-height:1.6;white-space:pre-wrap;overflow-wrap:anywhere"; card.append(name,body); list.append(card); });
            } catch(error) { list.textContent=error.message; }
          }
          form.addEventListener("submit", async event => {
            event.preventDefault(); button.disabled=true; button.textContent="A enviar..."; message.textContent="";
            try {
              const response=await fetch("/api/comments",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({slug,name:document.getElementById("commentName").value,body:document.getElementById("commentBody").value,website:document.getElementById("commentWebsite").value})});
              const data=await response.json(); if(!response.ok || !data.success) throw new Error(data.error || "Não foi possível enviar o comentário.");
              form.reset(); message.textContent=data.message || "Comentário enviado para aprovação.";
            } catch(error) { message.textContent=error.message; }
            finally { button.disabled=false; button.textContent="Enviar comentário"; }
          });
          loadComments();
        })();
        </script>
        <section class="related-section"><div class="section-title"><h2>Notícias Relacionadas</h2></div><div class="news-grid">${relatedMarkup || '<div class="empty">Ainda não existem notícias relacionadas.</div>'}</div></section>
        <p><a class="back-link" href="${categoryUrl}">Mais notícias de ${escapeHTML(article.category || "Notícias")}</a></p>
      </article>
      <aside class="popular-sidebar"><h2>Notícias populares</h2><ol>${popularMarkup || '<li class="popular-empty">As notícias mais lidas aparecerão aqui.</li>'}</ol></aside>
    </div>
  </div>`;
}


async function renderHomePage(request, env, html) {
  const origin = new URL(request.url).origin;
  const result = await env.DB.prepare(`
    SELECT a.id, a.title, a.slug, a.summary, a.image_url, a.published_at,
           c.name AS category, c.slug AS category_slug
    FROM articles a
    LEFT JOIN categories c ON c.id = a.category_id
    WHERE a.status = 'published'
    ORDER BY COALESCE(a.published_at, a.created_at) DESC
    LIMIT 200
  `).all();
  const articles = result.results || [];

  const formatPublicDate = (value) => {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "" : date.toLocaleDateString("pt-MZ", {
      day: "2-digit", month: "long", year: "numeric"
    });
  };

  const imageMarkup = (article, main = false) => {
    if (!article.image_url || !/^https:\/\//i.test(article.image_url)) return "";
    const original = article.image_url;
    const thumbnail = !main && original.startsWith("https://www.moznoticias.com/media/articles/")
      ? original.replace(/\.[^.]+$/, "-640.webp")
      : original;
    const fallback = thumbnail !== original
      ? " onerror=\"this.onerror=null;this.src='" + escapeHTML(original) + "'\""
      : "";
    return "<img class=\"news-image\" src=\"" + escapeHTML(thumbnail) + "\"" + fallback +
      " width=\"" + (main ? 1200 : 640) + "\" height=\"" + (main ? 675 : 360) +
      "\" alt=\"" + escapeHTML(article.title) + "\" loading=\"" + (main ? "eager" : "lazy") +
      "\" decoding=\"async\"" + (main ? " fetchpriority=\"high\"" : "") + ">";
  };

  const articleCard = (article) => {
    const href = articlePermalink(article, origin);
    return "<article class=\"news-card\"><a href=\"" + href + "\">" +
      imageMarkup(article) +
      "<div class=\"news-content\"><span class=\"category\">" +
      escapeHTML(article.category || "Notícias") + "</span><h3>" +
      escapeHTML(article.title) + "</h3><p>" + escapeHTML(article.summary || "") +
      "</p><div class=\"news-meta\">" + escapeHTML(formatPublicDate(article.published_at)) +
      "</div></div></a></article>";
  };

  // O destaque escolhe uma publicação fora das 12 notícias mais recentes,
  // evitando repetir a grelha "Últimas Notícias" sempre que há arquivo suficiente.
  const leadPool = articles.length > 12 ? articles.slice(12) : articles;
  const lead = leadPool.length ? leadPool[Math.floor(Math.random() * leadPool.length)] : null;
  let leadMarkup = "";
  if (lead) {
    leadMarkup = "<a class=\"lead-main\" href=\"" + articlePermalink(lead, origin) +
      "\" aria-label=\"Ler: " + escapeHTML(lead.title) + "\">" + imageMarkup(lead, true) +
      "<div class=\"lead-copy\"><span class=\"lead-kicker\">EM DESTAQUE</span><h1>" +
      escapeHTML(lead.title) + "</h1><p>" + escapeHTML(lead.summary || "") + "</p></div></a>";
    if (lead.image_url && /^https:\/\//i.test(lead.image_url)) {
      const preloadTag = "<link rel=\"preload\" as=\"image\" href=\"" +
        escapeHTML(lead.image_url) + "\" fetchpriority=\"high\">\n";
      html = html.replace("</head>", preloadTag + "</head>");
    }
  } else {
    leadMarkup = "<div class=\"empty\">Ainda não existem notícias em destaque.</div>";
  }

  const latestMarkup = articles.slice(0, 12).map(articleCard).join("") ||
    "<div class=\"empty\">Ainda não existem notícias publicadas.</div>";
  const sportsArticles = articles.filter(article =>
    makeSlug(article.category_slug || article.category) === "desporto"
  ).slice(0, 6);
  const sportsMarkup = sportsArticles.map(articleCard).join("");
  const jobsArticles = articles.filter(article =>
    ["emprego", "vagas"].includes(makeSlug(article.category_slug || article.category))
  ).slice(0, 6);
  const jobsMarkup = jobsArticles.map(articleCard).join("");

  const categoryBands = ["Nacional", "Política", "Economia", "Sociedade", "Mundo"].map(name => {
    const slug = makeSlug(name);
    const items = articles.filter(article =>
      makeSlug(article.category_slug || article.category) === slug
    ).slice(0, 3);
    if (!items.length) return "";
    return "<section class=\"category-band\"><div class=\"section-title\"><h2>" +
      escapeHTML(name) + "</h2><a href=\"/" + slug + "/\">VER MAIS</a></div>" +
      "<div class=\"news-grid\">" + items.map(articleCard).join("") + "</div></section>";
  }).join("");

  html = html.replace('<div id="homeView">', '<div id="homeView" data-server-rendered="true">');
  html = html.replace("<!-- MOZ_SSR_LEAD -->", leadMarkup);
  html = html.replace("<!-- MOZ_SSR_LATEST -->", latestMarkup);
  html = html.replace("<!-- MOZ_SSR_SPORTS -->", sportsMarkup);
  html = html.replace("<!-- MOZ_SSR_JOBS -->", jobsMarkup);
  if (!sportsArticles.length) html = html.replace(/<section id="sportsSection">[\s\S]*?<\/section>/, "");
  if (!jobsArticles.length) html = html.replace(/<section id="jobsSection">[\s\S]*?<\/section>/, "");
  html = html.replace("<!-- MOZ_SSR_CATEGORY_BANDS -->", categoryBands);

  if (lead) {
    const ticker = '<a id="breakingText" href="' + articlePermalink(lead, origin) +
      '" aria-label="Abrir notícia em destaque">' + escapeHTML(lead.title) + '</a>';
    html = html.replace(/<a id="breakingText"[^>]*>[\s\S]*?<\/a>/, ticker);
  }
  return html;
}

async function findPublishedArticle(env, slug) {
  return env.DB.prepare(`
    SELECT a.*, c.name AS category, c.slug AS category_slug
    FROM articles a LEFT JOIN categories c ON a.category_id = c.id
    WHERE a.slug = ? AND a.status = 'published' LIMIT 1
  `).bind(slug).first();
}

async function renderArticlePage(request, env, article) {
  const origin = new URL(request.url).origin;
  const canonical = articlePermalink(article, origin);
  const description = article.meta_description || article.summary || article.title;
  const date = article.published_at || new Date().toISOString();
  const canonicalBase = canonicalOrigin(origin);

  const [extra, relatedResult, popular] = await Promise.all([
    env.DB.prepare("SELECT related_url FROM article_extras WHERE article_id = ?").bind(article.id).first(),
    env.DB.prepare(`
      SELECT a.title, a.slug, a.summary, a.image_url, a.published_at,
             c.name AS category, c.slug AS category_slug
      FROM articles a LEFT JOIN categories c ON a.category_id = c.id
      WHERE a.status = 'published' AND a.id != ?
      ORDER BY CASE WHEN ? IS NOT NULL AND a.category_id = ? THEN 0 ELSE 1 END,
               COALESCE(a.published_at, a.created_at) DESC
      LIMIT 4
    `).bind(article.id, article.category_id, article.category_id).all(),
    getPopularArticles(env, article.id)
  ]);
  article.related_url = extra?.related_url || "";
  const related = relatedResult.results || [];
  if (article.related_url) {
    const linkedSlug = article.related_url.match(/^https:\/\/www\.moznoticias\.com\/[^/]+\/([^/]+)\/$/)?.[1];
    if (linkedSlug) {
      const linked = await findPublishedArticle(env, linkedSlug);
      article.related_title = linked?.title || "";
    }
  }

  await ensureJobPostingTable(env);
  const jobDetails = isJobPostingCategory(article.category_slug || article.category)
    ? await env.DB.prepare("SELECT * FROM article_job_details WHERE article_id = ?").bind(article.id).first()
    : null;
  const jsonLd = {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "NewsArticle",
        headline: article.title,
        description,
        image: article.image_url ? [{
          "@type": "ImageObject",
          url: article.image_url,
          width: 1200,
          height: 675
        }] : undefined,
        datePublished: date,
        dateModified: article.updated_at || date,
        author: {
          "@type": "Person",
          name: "Eliseu Raimundo",
          url: canonicalBase + "/sobre-nos/",
          worksFor: { "@type": "Organization", name: "MOZ NOTÍCIAS", url: canonicalBase + "/" }
        },
        publisher: {
          "@type": "Organization",
          name: "MOZ NOTÍCIAS",
          url: canonicalBase + "/",
          logo: {
            "@type": "ImageObject",
            url: canonicalBase + "/images/moz-noticias-mark.webp",
            width: 512,
            height: 512
          }
        },
        mainEntityOfPage: { "@type": "WebPage", "@id": canonical }
      },
      {
        "@type": "BreadcrumbList",
        itemListElement: [
          { "@type": "ListItem", position: 1, name: "Início", item: canonicalBase + "/" },
          { "@type": "ListItem", position: 2, name: article.category || "Notícias", item: canonicalBase + "/" + makeSlug(article.category_slug || "noticias") + "/" },
          { "@type": "ListItem", position: 3, name: article.title, item: canonical }
        ]
      }
    ]
  };
  const jobPosting = buildJobPosting(article, jobDetails, canonical);
  if (jobPosting) jsonLd["@graph"].push(jobPosting);
  const response = await siteTemplate(request, env);
  let html = await response.text();
  const articleMarkup = renderArticleMarkup(article, canonical, related, popular);
  const mainStart = html.indexOf('<main class="container">');
  const mainEnd = html.indexOf("</main>", mainStart);
  if (mainStart >= 0 && mainEnd > mainStart) {
    html = html.slice(0, mainStart) +
      '<main class="container">' + articleMarkup + '</main>' +
      html.slice(mainEnd + "</main>".length);
  } else {
    html = html.replace('<div id="articleView" hidden></div>', articleMarkup)
      .replace('<div id="homeView">', '<div id="homeView" hidden>');
  }
  html = injectSeo(html, {
    title: `${article.meta_title || article.title} | MOZ NOTÍCIAS`,
    description, canonical, image: article.image_url, type: "article",
    jsonLd
  });
  return htmlResponse(html, 200, { "Cache-Control": "no-store" });
}

async function renderCategoryPage(request, env, category, articles, pagination = {}) {
  const origin = new URL(request.url).origin;
  const categoryCanonical = categoryPermalink(category, origin);
  const page = Math.max(1, Number(pagination.page) || 1);
  const canonical = page > 1 ? `${categoryCanonical}?page=${page}` : categoryCanonical;
  const totalPages = Math.max(1, Number(pagination.totalPages) || 1);
  const pageSize = Number(pagination.pageSize) || 12;
  const response = await siteTemplate(request, env);
  let html = await response.text();
  const cards = articles.map((article) => {
    const href = articlePermalink(article, origin);
    const thumbnailUrl = article.image_url && article.image_url.startsWith("https://www.moznoticias.com/media/articles/") ? article.image_url.replace(/\.[^.]+$/, "-640.webp") : article.image_url;
    return `<article class="news-card"><a href="${href}">${article.image_url ? `<img class="news-image" src="${escapeHTML(thumbnailUrl)}" onerror="this.onerror=null;this.src='${escapeHTML(article.image_url)}'" alt="${escapeHTML(article.title)}" loading="lazy" decoding="async">` : ""}<div class="news-content"><span class="category">${escapeHTML(article.category || category.name)}</span><h3>${escapeHTML(article.title)}</h3><p>${escapeHTML(article.summary || "")}</p></div></a></article>`;
  }).join("");
  const pageLinks = [];
  const first = Math.max(1, page - 3);
  const last = Math.min(totalPages, Math.max(7, page + 3));
  for (let p = first; p <= last; p++) {
    pageLinks.push(`<a href="${canonical}${p > 1 ? `?page=${p}` : ""}" ${p === page ? 'aria-current="page" class="current"' : ""}>${p}</a>`);
  }
  const paginationMarkup = totalPages > 1 ? `<nav class="pagination" aria-label="Paginação">${page > 1 ? `<a href="${canonical}?page=${page-1}">‹ Anterior</a>` : ""}${pageLinks.join("")}${page < totalPages ? `<a href="${canonical}?page=${page+1}">Seguinte ›</a>` : ""}</nav>` : "";
  const homeStart = html.indexOf('<div id="homeView">');
  const mainEnd = html.indexOf("</main>", homeStart);
  if (homeStart >= 0 && mainEnd > homeStart) {
    const categoryMarkup = `<div id="homeView" data-server-rendered="true"><section><div class="section-title"><h1>${escapeHTML(category.name)}</h1></div><div class="news-grid">${cards || '<div class="empty">Ainda não existem notícias nesta categoria.</div>'}</div><div id="categoryPagination">${paginationMarkup}</div></section></div>`;
    html = html.slice(0, homeStart) + categoryMarkup + html.slice(mainEnd);
  }
  html = injectSeo(html, {
    title: `${category.name}${page > 1 ? ` – Página ${page}` : ""} | MOZ NOTÍCIAS`,
    description: `Últimas notícias de ${category.name} em Moçambique e no mundo.${page > 1 ? ` Página ${page}.` : ""}`,
    canonical,
    jsonLd: { "@context": "https://schema.org", "@type": "CollectionPage", name: category.name, url: canonical }
  });
  return htmlResponse(html);
}

async function validateCategory(env, categoryId) {
  if (categoryId === null) return true;

  const category = await env.DB.prepare(
    "SELECT id FROM categories WHERE id = ?"
  ).bind(categoryId).first();

  return Boolean(category);
}


async function verifyTurnstile(token, request, env) {
  if (!env.TURNSTILE_SECRET) {
    return { ok: false, status: 503, error: "Protecção anti-robô não configurada." };
  }

  if (!token || typeof token !== "string" || token.length > 2048) {
    return { ok: false, status: 400, error: "Confirma a verificação de segurança." };
  }

  const form = new URLSearchParams();
  form.set("secret", env.TURNSTILE_SECRET);
  form.set("response", token);

  const remoteIp = request.headers.get("CF-Connecting-IP");
  if (remoteIp) form.set("remoteip", remoteIp);

  let result;
  try {
    const response = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString()
    });
    result = await response.json();
  } catch (error) {
    console.error("Falha na validação Turnstile:", error);
    return { ok: false, status: 503, error: "Não foi possível validar a segurança. Tenta novamente." };
  }

  const allowedHostnames = String(env.TURNSTILE_HOSTNAMES || "")
    .split(",")
    .map((hostname) => hostname.trim().toLowerCase())
    .filter(Boolean);

  const hostname = String(result?.hostname || "").toLowerCase();

  if (
    result?.success !== true ||
    result?.action !== "login" ||
    !hostname ||
    !allowedHostnames.includes(hostname)
  ) {
    return { ok: false, status: 403, error: "Verificação de segurança inválida. Tenta novamente." };
  }

  return { ok: true };
}

async function ensureScheduledPublishingTable(env) {
  const columns = await env.DB.prepare("PRAGMA table_info(articles)").all();
  const hasScheduledAt = (columns.results || []).some(column => column.name === "scheduled_at");
  if (!hasScheduledAt) {
    await env.DB.prepare("ALTER TABLE articles ADD COLUMN scheduled_at TEXT").run();
  }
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

    const turnstileCheck = await verifyTurnstile(data.turnstileToken, request, env);
    if (!turnstileCheck.ok) {
      return json({ success: false, error: turnstileCheck.error }, turnstileCheck.status);
    }

    const username = String(data.username || "").trim();
    const password = String(data.password || "");

    if (username.length > 40 || password.length > 128) {
      return json({ success: false, error: "Credenciais inválidas." }, 400);
    }

    const user = await env.DB.prepare(
      "SELECT id, username, password_hash, role FROM users WHERE username = ? LIMIT 1"
    ).bind(username).first();

    if (!user || user.role !== "admin" || !(await verifyPassword(password, user.password_hash))) {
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

  await ensureEditorialTables(env);
  await ensureScheduledPublishingTable(env);



  // Geração idempotente das páginas individuais do concurso INS 2026/2027.
  if (path === "/api/admin/jobs/ins-2027" && method === "POST") {
    const category = await env.DB.prepare("SELECT id FROM categories WHERE slug = 'emprego' OR name = 'Emprego' LIMIT 1").first();
    if (!category) return json({ success: false, error: "A categoria Emprego não foi encontrada." }, 400);
    await ensureJobPostingTable(env);
    const vacancies = [
      ["Especialista em Inteligência Epidemiológica",1,12,"Mestrado em Epidemiologia, Saúde Pública ou área equiparada; mais de cinco anos de experiência em análise de dados epidemiológicos, produção de relatórios e mobilização de fundos; domínio de inglês."],
      ["Desenhador Gráfico",1,12,"Licenciatura em Design Gráfico, Comunicação Visual, Marketing ou equivalente; mais de três anos de experiência em temas relacionados com saúde pública."],
      ["Epidemiologista Sénior",1,12,"Mestrado ou doutoramento em Epidemiologia, Saúde Pública ou equivalente; mínimo de oito anos em vigilância, inteligência epidemiológica, gestão de alertas ou resposta a emergências; inglês; pelo menos três publicações científicas como primeiro autor na PubMed, Web of Science ou Scopus; experiência em análise de dados, determinantes sociais da saúde e coordenação de relatórios técnico-científicos e notas de política."],
      ["Especialista em Bioestatística e Modelação Epidemiológica",2,12,"Mestrado em Bioestatística, Estatística, Epidemiologia, Demografia, Saúde Pública Quantitativa, Matemática Aplicada ou área relacionada. Doutoramento na área é vantagem. Mais de cinco anos de experiência em dados quantitativos de saúde, incluindo pelo menos três anos em inquéritos populacionais com amostragem probabilística."],
      ["Assistente Administrativo",2,12,"Nível médio ou formação técnico-profissional; pelo menos quatro anos de experiência comprovada em trabalho administrativo num laboratório de saúde pública."],
      ["Oficial de Ciência de Comunicação em Saúde",1,12,"Licenciatura em Ciência da Informação, Biblioteconomia, Documentação, Gestão da Informação ou área relacionada; mais de três anos de experiência em gestão de informação/documentos, bibliotecas ou repositórios digitais; inglês."],
      ["Técnico de Vigilância em Saúde",1,12,"Licenciatura em Audiovisual, Comunicação, Multimédia, Jornalismo ou área relacionada; formação complementar em produção audiovisual, fotografia ou design gráfico é preferencial; mais de três anos de experiência com Adobe Creative Cloud, incluindo Illustrator, Photoshop, InDesign, Premiere Pro e After Effects. O título e os requisitos são reproduzidos conforme o aviso; confirmar os Termos de Referência."],
      ["Médico Coordenador",1,12,"Mestrado ou doutoramento em Medicina ou Ciências da Saúde; sete anos de experiência em investigação e preparação/submissão de propostas de financiamento a doadores nacionais e internacionais; fluência em inglês."],
      ["Especialista de Saúde Digital",1,12,"Licenciatura em Ciência da Computação, Engenharia Informática ou área relacionada, com especialização em Inteligência Artificial ou Ciência de Dados; mínimo de cinco anos no desenvolvimento de soluções de IA, aprendizagem automática ou Ciência de Dados."],
      ["Gestor de Cupons",2,7,"Licenciatura em Estatística, Ciências da Saúde ou área relacionada; três anos de experiência na gestão e distribuição de convites em processos RDS."],
      ["Supervisor",2,8,"Licenciatura em Saúde Pública, Ciências Sociais ou área relacionada; mais de três anos de experiência na supervisão de actividades de campo em inquéritos ou estudos de saúde pública."],
      ["Recepcionista",2,7,"Licenciatura em Relações Públicas, Secretariado ou área relacionada; mais de três anos de experiência em atendimento ao público e recepção."],
      ["Agente de Limpeza",2,7,"Nível médio de escolaridade; mais de três anos de experiência comprovada em limpeza de edifícios."],
      ["Enfermeiro",4,7,"Licenciatura em Enfermagem; mais de três anos de experiência em aconselhamento e testagem de HIV e outras infecções sexualmente transmissíveis."],
      ["Transcritor",2,2,"Licenciatura em Ciências Sociais, Linguística ou área relacionada; mais de três anos de experiência na transcrição de entrevistas, grupos focais ou gravações áudio; conhecimento de línguas locais."],
      ["Agente Comunitário",4,8,"Ensino secundário concluído ou experiência comprovada de trabalho comunitário; o aviso dá prioridade à experiência com populações-chave."],
      ["Inquiridor",6,6,"Licenciatura em Ciências Sociais ou área relacionada, ou mais de dois anos de experiência em recolha de dados, entrevistas, inquéritos comunitários ou saúde pública."],
      ["Coordenador de Monitoria e Avaliação",1,12,"Licenciatura em Saúde Pública, Ciências Médicas ou área relacionada; mais de cinco anos de experiência na coordenação de quadros lógicos, relatórios narrativos/estatísticos e análise de indicadores; inglês."],
      ["Estatístico",1,12,"Licenciatura em Estatística, Matemática ou área relacionada; cinco anos de experiência em análise estatística e desenvolvimento/validação de modelos avançados, incluindo DLNM, GAM, GAMLSS, modelos hierárquicos, Bayesianos, espaciais e espaço-temporais."],
      ["IA Generativa – Analista Inteligente de Dados",1,12,"Mestrado ou doutoramento em Engenharia Informática; cinco anos de experiência em arquitectura de dados, pipelines inteligentes, governação, segurança de IA e sistemas RAG complexos; duas publicações científicas como primeiro autor em IA, em revistas indexadas com revisão por pares; inglês."],
      ["Especialista em Modelagem de Doenças",2,12,"Mestrado ou doutoramento em Bioestatística, Ciência de Dados, Epidemiologia Quantitativa ou área relacionada; pelo menos cinco anos em função semelhante; domínio avançado de R/Python, Stata, SAS ou ferramentas relevantes; duas publicações como primeiro autor em revistas indexadas com revisão por pares sobre modelação epidemiológica; inglês."],
      ["Economista Sénior de Saúde",1,12,"Mestrado ou doutoramento em Economia da Saúde ou área relacionada; mais de cinco anos de experiência em análise económica na saúde; duas publicações como primeiro autor em revistas indexadas com revisão por pares em Economia da Saúde; inglês."],
      ["Assistente de Pesquisa",2,12,"Licenciatura em Biologia, Nutrição ou Ciências Sociais."]
    ];
    const docs = "<h2>Documentos necessários</h2><ol><li>Requerimento dirigido ao Director-Geral do INS, com assinatura reconhecida.</li><li>Cópia autenticada do Bilhete de Identidade.</li><li>Cópia autenticada do certificado de habilitações académicas ou profissionais.</li><li>Curriculum Vitae com referências.</li></ol>";
    const how = "<h2>Como candidatar-se</h2><p>Enviar um único ficheiro digitalizado, identificado com o nome da vaga, para <a href='mailto:recrutamento@ins.gov.mz'>recrutamento@ins.gov.mz</a>. O assunto do e-mail deve indicar a função a que se candidata.</p><p><strong>Prazo:</strong> 5 de Janeiro de 2027, às 15h30 (hora de Moçambique). A selecção compreende avaliação curricular e entrevista profissional.</p><p>Consultar os Termos de Referência e o calendário em <a href='https://ins.gov.mz/anuncios_publicos' target='_blank' rel='noopener noreferrer'>Anúncios Públicos do INS</a>.</p>";
    const context = "<h2>Local de trabalho e condições</h2><p>O aviso indica Maputo como local de trabalho. O endereço do Instituto Nacional de Saúde é EN1, Bairro da Vila, Parcela n.º 3943, distrito de Marracuene, província de Maputo.</p><p>A remuneração, o horário semanal e o regime de tempo inteiro/parcial não são indicados no aviso consultado. A duração abaixo corresponde ao limite máximo indicado para a função.</p><p><a href='https://ins.gov.mz/wp-content/uploads/2026/12/1.Anuncio_INS_Vigilancia_Observatorio_.pdf' target='_blank' rel='noopener noreferrer'>Consultar o aviso oficial em PDF</a>.</p>";
    const created = [], skipped = [];
    for (const [role, openings, months, requirements] of vacancies) {
      const slug = "ins-" + makeSlug(role) + "-2027";
      const exists = await env.DB.prepare("SELECT id FROM articles WHERE slug = ? LIMIT 1").bind(slug).first();
      if (exists) { skipped.push(slug); continue; }
      const title = "INS abre " + openings + (openings === 1 ? " vaga" : " vagas") + " para " + role;
      const summary = "O Instituto Nacional de Saúde recruta " + openings + (openings === 1 ? " profissional" : " profissionais") + " para " + role + ". Candidaturas até 5 de Janeiro de 2027.";
      const content = "<p>O Instituto Nacional de Saúde (INS) abriu concurso para " + openings + (openings === 1 ? " vaga" : " vagas") + " de <strong>" + escapeHTML(role) + "</strong>, no âmbito do aviso de contratação datado de 18 de Dezembro de 2026.</p><h2>Requisitos da função</h2><p>" + escapeHTML(requirements) + "</p><h2>Número de vagas e duração do contrato</h2><p>O concurso disponibiliza " + openings + (openings === 1 ? " vaga" : " vagas") + ". A duração máxima indicada para esta função é de " + months + (months === 1 ? " mês" : " meses") + ".</p>" + docs + how + context;
      const meta = "INS recruta " + role + ": " + openings + (openings === 1 ? " vaga" : " vagas") + ". Requisitos, documentos e candidatura até 5 de Janeiro de 2027.";
      const inserted = await env.DB.prepare("INSERT INTO articles (title, slug, summary, content, image_url, category_id, author, status, meta_title, meta_description, published_at, scheduled_at) VALUES (?, ?, ?, ?, NULL, ?, 'Eliseu Raimundo', 'published', ?, ?, ?, NULL)")
        .bind(title, slug, summary, content, category.id, title + " | MOZ NOTÍCIAS", meta, new Date().toISOString()).run();
      await env.DB.prepare("INSERT INTO article_job_details (article_id, job_title, hiring_organization, hiring_organization_url, hiring_organization_email, date_posted, valid_through, job_location, job_region, job_country, application_url, application_email, employment_type) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, ?, NULL)")
        .bind(inserted.meta.last_row_id, role, "Instituto Nacional de Saúde", "https://ins.gov.mz/", "2026-12-18", "2027-01-05T13:30:00Z", "Marracuene", "Maputo", "MZ", "recrutamento@ins.gov.mz").run();
      created.push({ title, slug, openings });
    }
    return json({ success: true, created, skipped, totalCreated: created.length, totalOpenings: vacancies.reduce((sum, item) => sum + item[1], 0) });
  }

  // Moderação de comentários, disponível apenas a administradores autenticados.
  if (path === "/api/admin/comments" && method === "GET") {
    const status = ["pending", "approved", "rejected", "all"].includes(url.searchParams.get("status")) ? url.searchParams.get("status") : "pending";
    const rows = await env.DB.prepare(`
      SELECT cm.id, cm.author_name, cm.body, cm.status, cm.created_at,
             a.title AS article_title, a.slug AS article_slug, c.slug AS category_slug
      FROM article_comments cm JOIN articles a ON a.id = cm.article_id
      LEFT JOIN categories c ON c.id = a.category_id
      ${status === "all" ? "" : "WHERE cm.status = ?"}
      ORDER BY CASE cm.status WHEN 'pending' THEN 0 ELSE 1 END, cm.created_at DESC LIMIT 200
    `).bind(...(status === "all" ? [] : [status])).all();
    return json({ success: true, comments: rows.results || [] });
  }
  const commentAdminMatch = path.match(new RegExp("^/api/admin/comments/(\\d+)$"));
  if (commentAdminMatch && method === "PATCH") {
    const data = await bodyJson(request);
    if (!["approved", "rejected"].includes(data?.status)) return json({ success: false, error: "Estado de moderação inválido." }, 400);
    const result = await env.DB.prepare("UPDATE article_comments SET status = ?, moderated_at = CURRENT_TIMESTAMP WHERE id = ?").bind(data.status, Number(commentAdminMatch[1])).run();
    if (!result.meta?.changes) return json({ success: false, error: "Comentário não encontrado." }, 404);
    return json({ success: true, message: data.status === "approved" ? "Comentário aprovado." : "Comentário rejeitado." });
  }
  if (commentAdminMatch && method === "DELETE") {
    const result = await env.DB.prepare("DELETE FROM article_comments WHERE id = ?").bind(Number(commentAdminMatch[1])).run();
    if (!result.meta?.changes) return json({ success: false, error: "Comentário não encontrado." }, 404);
    return json({ success: true });
  }

  // Estatísticas gerais: todas as páginas públicas, não apenas artigos.
  if (path === "/api/admin/stats" && method === "GET") {
    const requested = url.searchParams.get("period") || "30";
    const period = ["7", "30", "90", "all"].includes(requested) ? requested : "30";
    const modifier = period === "all" ? null : `-${period} days`;
    const query = async (sql, bindModifier = true) => bindModifier && modifier
      ? env.DB.prepare(sql).bind(modifier).all()
      : env.DB.prepare(sql).all();
    const totals = modifier
      ? await env.DB.prepare("SELECT COALESCE(SUM(views),0) AS total FROM page_daily_stats WHERE view_date >= date('now', ?)").bind(modifier).first()
      : await env.DB.prepare("SELECT COALESCE(SUM(views),0) AS total FROM page_daily_stats").first();
    const daily = await query(`SELECT view_date AS day, SUM(views) AS views
      FROM page_daily_stats ${modifier ? "WHERE view_date >= date('now', ?)" : ""}
      GROUP BY view_date ORDER BY view_date`);
    const types = await query(`SELECT page_type AS type, SUM(views) AS views
      FROM page_daily_stats ${modifier ? "WHERE view_date >= date('now', ?)" : ""}
      GROUP BY page_type ORDER BY views DESC`);
    const topPages = await query(`SELECT page_path AS path, page_title AS title, page_type AS type, SUM(views) AS views
      FROM page_daily_stats ${modifier ? "WHERE view_date >= date('now', ?)" : ""}
      GROUP BY page_path, page_title, page_type ORDER BY views DESC LIMIT 15`);
    const articleLifetime = await env.DB.prepare("SELECT COALESCE(SUM(views),0) AS total FROM article_stats").first();
    const nonArticleLifetime = await env.DB.prepare("SELECT COALESCE(SUM(views),0) AS total FROM page_stats WHERE page_type != 'article'").first();
    const articleTop = await query(`SELECT a.title, a.slug, c.slug AS category_slug, SUM(d.views) AS views
      FROM article_daily_stats d JOIN articles a ON a.id = d.article_id
      LEFT JOIN categories c ON c.id = a.category_id
      ${modifier ? "WHERE d.view_date >= date('now', ?)" : ""}
      GROUP BY a.id, a.title, a.slug, c.slug ORDER BY views DESC LIMIT 10`);
    return json({
      success: true, period,
      periodViews: totals?.total || 0,
      lifetimeViews: (articleLifetime?.total || 0) + (nonArticleLifetime?.total || 0),
      days: daily.results || [],
      pageTypes: types.results || [],
      topPages: topPages.results || [],
      topArticles: articleTop.results || [],
      historicalNote: "As visualizações diárias de todas as páginas começam a ser registadas a partir desta actualização. O total histórico dos artigos anteriores foi preservado; páginas não relacionadas com artigos passam a ser contabilizadas desde agora."
    });
  }

  // Upload de imagens editoriais para o R2 (ficheiros originais, sem compressão).
  if (path === "/api/admin/upload-image" && method === "POST") {
    if (!env.MEDIA) return json({ success: false, error: "Armazenamento de imagens não configurado." }, 503);
    let form;
    try { form = await request.formData(); } catch { return json({ success: false, error: "Ficheiro inválido." }, 400); }
    const file = form.get("image");
    const allowed = new Set(["image/jpeg", "image/png", "image/webp", "image/avif"]);
    if (!(file instanceof File) || !allowed.has(file.type)) {
      return json({ success: false, error: "Formato não suportado. Usa JPG, PNG, WebP ou AVIF." }, 415);
    }
    if (file.size < 1 || file.size > 10 * 1024 * 1024) {
      return json({ success: false, error: "A imagem deve ter no máximo 10 MB." }, 413);
    }
    const extension = ({ "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/avif": "avif" })[file.type];
    const key = `articles/${new Date().toISOString().slice(0,10)}/${crypto.randomUUID()}.${extension}`;
    await env.MEDIA.put(key, file.stream(), {
      httpMetadata: { contentType: file.type, cacheControl: "public, max-age=31536000, immutable" },
      customMetadata: { originalName: String(file.name || "imagem").slice(0, 120) }
    });
    const thumbnail = form.get("thumbnail");
    let thumbnail_url = null;
    if (thumbnail instanceof File && thumbnail.type === "image/webp" && thumbnail.size > 0 && thumbnail.size <= 2 * 1024 * 1024) {
      const thumbnailKey = key.replace(/\.[^.]+$/, "-640.webp");
      await env.MEDIA.put(thumbnailKey, thumbnail.stream(), {
        httpMetadata: { contentType: "image/webp", cacheControl: "public, max-age=31536000, immutable" },
        customMetadata: { derivative: "640px" }
      });
      thumbnail_url = `https://www.moznoticias.com/media/${thumbnailKey}`;
    }
    return json({ success: true, image_url: `https://www.moznoticias.com/media/${key}`, thumbnail_url, key }, 201);
  }

  // Listar notícias
  if (path === "/api/admin/articles" && method === "GET") {
    await ensureJobPostingTable(env);
    const result = await env.DB.prepare(`
      SELECT a.*, c.name AS category, x.related_url,
             j.job_title, j.hiring_organization, j.hiring_organization_url,
             j.hiring_organization_email, j.date_posted, j.valid_through, j.job_location, j.job_region,
             j.job_country, j.application_url, j.application_email, j.employment_type
      FROM articles a
      LEFT JOIN categories c ON a.category_id = c.id
      LEFT JOIN article_extras x ON x.article_id = a.id
      LEFT JOIN article_job_details j ON j.article_id = a.id
      ORDER BY a.created_at DESC
    `).all();

    return json(result.results);
  }

  // Verificar disponibilidade de slug antes de guardar.
  if (path === "/api/admin/slug-check" && method === "GET") {
    const slug = makeSlug(url.searchParams.get("slug"));
    const excludeId = Number(url.searchParams.get("exclude_id")) || 0;
    if (!slug) return json({ available: false, error: "Indica um slug válido." }, 400);
    const existing = await env.DB.prepare(
      "SELECT id FROM articles WHERE slug = ? AND id != ? LIMIT 1"
    ).bind(slug, excludeId).first();
    return json({ available: !existing, slug });
  }

  // Criar notícia
  if (path === "/api/admin/articles" && method === "POST") {
    const data = await bodyJson(request);

    if (!data) {
      return json({ success: false, error: "Dados inválidos." }, 400);
    }

    const title = String(data.title || "").trim();
    const content = sanitizeArticleHtml(String(data.content || "").trim());
    const summary = String(data.summary || "").trim();
    const image = String(data.image_url || "").trim();
    const relatedUrl = normalizeRelatedArticleUrl(data.related_url);
    const status = ["published", "scheduled"].includes(data.status) ? data.status : "draft";
    const scheduledAt = status === "scheduled" ? String(data.scheduled_at || "").trim() : null;
    if (status === "scheduled" && (!scheduledAt || !Number.isFinite(Date.parse(scheduledAt)) || Date.parse(scheduledAt) <= Date.now())) {
      return json({ success: false, error: "Indica uma data e hora futura válida para agendar a publicação." }, 400);
    }
    const categoryId = Number(data.category_id) || null;

    if (relatedUrl === null) return json({ success: false, error: "O link Leia também deve ser uma publicação do MOZ NOTÍCIAS, no formato https://www.moznoticias.com/categoria/noticia/." }, 400);
    if (relatedUrl && !(await relatedArticleIsPublished(env, relatedUrl))) return json({ success: false, error: "A notícia indicada em Leia também não foi encontrada ou ainda não está publicada." }, 400);

    if (!title || title.length > 250 || summary.length > 300 || !content) {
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
    const preparedJobDetails = await prepareJobPostingDetails(env, categoryId, data);
    if (preparedJobDetails.error) return json({ success: false, error: preparedJobDetails.error }, 400);

    const baseSlug = makeSlug(data.slug || title);

    if (!baseSlug) {
      return json({
        success: false,
        error: "Título inválido para criar o endereço."
      }, 400);
    }

    let slug = baseSlug;
    let suffix = 2;
    while (await env.DB.prepare("SELECT id FROM articles WHERE slug = ? LIMIT 1").bind(slug).first()) {
      slug = `${baseSlug}-${suffix++}`;
      if (suffix > 1000) {
        return json({ success: false, error: "Não foi possível gerar um endereço único." }, 409);
      }
    }

    const publishedAt = status === "published"
      ? new Date().toISOString()
      : null;

    const result = await env.DB.prepare(`
      INSERT INTO articles
      (title, slug, summary, content, image_url, category_id, author, status, meta_title, meta_description, published_at, scheduled_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      title,
      slug,
      summary,
      content,
      image || null,
      categoryId,
      String(data.author || "Eliseu Raimundo").trim().slice(0, 120),
      status,
      String(data.meta_title || title).slice(0, 250),
      String(data.meta_description || summary).slice(0, 320),
      publishedAt,
      scheduledAt
    ).run();

    if (relatedUrl) {
      await env.DB.prepare("INSERT INTO article_extras (article_id, related_url) VALUES (?, ?) ON CONFLICT(article_id) DO UPDATE SET related_url = excluded.related_url")
        .bind(result.meta.last_row_id, relatedUrl).run();
    } else {
      await env.DB.prepare("DELETE FROM article_extras WHERE article_id = ?").bind(result.meta.last_row_id).run();
    }
    await saveJobPostingDetails(env, result.meta.last_row_id, preparedJobDetails);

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
    const content = sanitizeArticleHtml(String(data.content || "").trim());
    const summary = String(data.summary || "").trim();
    const image = String(data.image_url || "").trim();
    const relatedUrl = normalizeRelatedArticleUrl(data.related_url);
    const status = ["published", "scheduled"].includes(data.status) ? data.status : "draft";
    const scheduledAt = status === "scheduled" ? String(data.scheduled_at || "").trim() : null;
    if (status === "scheduled" && (!scheduledAt || !Number.isFinite(Date.parse(scheduledAt)) || Date.parse(scheduledAt) <= Date.now())) {
      return json({ success: false, error: "Indica uma data e hora futura válida para agendar a publicação." }, 400);
    }
    const categoryId = Number(data.category_id) || null;

    if (relatedUrl === null) return json({ success: false, error: "O link Leia também deve ser uma publicação do MOZ NOTÍCIAS, no formato https://www.moznoticias.com/categoria/noticia/." }, 400);
    if (relatedUrl && !(await relatedArticleIsPublished(env, relatedUrl))) return json({ success: false, error: "A notícia indicada em Leia também não foi encontrada ou ainda não está publicada." }, 400);

    if (!title || title.length > 250 || summary.length > 300 || !content) {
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
      "SELECT id, slug, published_at, status, scheduled_at FROM articles WHERE id = ?"
    ).bind(id).first();

    if (!existing) {
      return json({
        success: false,
        error: "Notícia não encontrada."
      }, 404);
    }

    if (relatedUrl && !(await relatedArticleIsPublished(env, relatedUrl, id))) return json({ success: false, error: "A notícia indicada em Leia também não foi encontrada, ainda não está publicada ou é a própria notícia." }, 400);

    if (!(await validateCategory(env, categoryId))) {
      return json({
        success: false,
        error: "A categoria seleccionada não existe."
      }, 400);
    }
    const preparedJobDetails = await prepareJobPostingDetails(env, categoryId, data);
    if (preparedJobDetails.error) return json({ success: false, error: preparedJobDetails.error }, 400);

    // O slug pode ser alterado enquanto a notícia nunca foi publicada.
    // Depois da primeira publicação, o endereço fica permanente.
    const wasPublished = Boolean(existing.published_at) || existing.status === "published";
    let slug = existing.slug;
    if (!wasPublished) {
      slug = makeSlug(data.slug || title);
      if (!slug) return json({ success: false, error: "Slug inválido." }, 400);
      const duplicate = await env.DB.prepare(
        "SELECT id FROM articles WHERE slug = ? AND id != ? LIMIT 1"
      ).bind(slug, id).first();
      if (duplicate) return json({ success: false, error: "Este slug já está em utilização. Escolhe outro." }, 409);
    }

    const publishedAt = status === "published"
      ? (existing.published_at || new Date().toISOString())
      : status === "scheduled" ? null : existing.published_at;

    await env.DB.prepare(`
      UPDATE articles SET
        title = ?,
        slug = ?,
        summary = ?,
        content = ?,
        image_url = ?,
        category_id = ?,
        author = ?,
        status = ?,
        meta_title = ?,
        meta_description = ?,
        published_at = ?,
        scheduled_at = ?,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
    `).bind(
      title,
      slug,
      summary,
      content,
      image || null,
      categoryId,
      String(data.author || "Eliseu Raimundo").trim().slice(0, 120),
      status,
      String(data.meta_title || title).slice(0, 250),
      String(data.meta_description || summary).slice(0, 320),
      publishedAt,
      scheduledAt,
      id
    ).run();

    if (relatedUrl) {
      await env.DB.prepare("INSERT INTO article_extras (article_id, related_url) VALUES (?, ?) ON CONFLICT(article_id) DO UPDATE SET related_url = excluded.related_url")
        .bind(id, relatedUrl).run();
    } else {
      await env.DB.prepare("DELETE FROM article_extras WHERE article_id = ?").bind(id).run();
    }
    await saveJobPostingDetails(env, id, preparedJobDetails);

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
    await ensureJobPostingTable(env);
    await env.DB.prepare("DELETE FROM article_extras WHERE article_id = ?").bind(id).run();
    await env.DB.prepare("DELETE FROM article_job_details WHERE article_id = ?").bind(id).run();
    await env.DB.prepare("DELETE FROM article_stats WHERE article_id = ?").bind(id).run();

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

  // Gestão de categorias editoriais
  if (path === "/api/admin/categories" && method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id, name, slug FROM categories ORDER BY name"
    ).all();
    return json(result.results || []);
  }

  if (path === "/api/admin/categories" && method === "POST") {
    const data = await bodyJson(request);
    const name = String(data?.name || "").trim();
    const slug = makeSlug(data?.slug || name);
    if (name.length < 2 || name.length > 60 || !slug) {
      return json({ success: false, error: "Indica um nome de categoria válido (2 a 60 caracteres)." }, 400);
    }
    const duplicate = await env.DB.prepare(
      "SELECT id FROM categories WHERE slug = ? LIMIT 1"
    ).bind(slug).first();
    if (duplicate) return json({ success: false, error: "Já existe uma categoria com esse endereço." }, 409);
    const result = await env.DB.prepare(
      "INSERT INTO categories (name, slug) VALUES (?, ?)"
    ).bind(name, slug).run();
    return json({ success: true, id: result.meta.last_row_id, name, slug }, 201);
  }

  const categoryAdminMatch = path.startsWith("/api/admin/categories/") ? [path, path.slice("/api/admin/categories/".length)] : null;
  if (categoryAdminMatch && categoryAdminMatch[1] && Number.isInteger(Number(categoryAdminMatch[1])) && method === "PUT") {
    const id = Number(categoryAdminMatch[1]);
    const data = await bodyJson(request);
    const name = String(data?.name || "").trim();
    const slug = makeSlug(data?.slug || name);
    if (name.length < 2 || name.length > 60 || !slug) {
      return json({ success: false, error: "Indica um nome de categoria válido (2 a 60 caracteres)." }, 400);
    }
    const existing = await env.DB.prepare("SELECT id FROM categories WHERE id = ?").bind(id).first();
    if (!existing) return json({ success: false, error: "Categoria não encontrada." }, 404);
    const duplicate = await env.DB.prepare(
      "SELECT id FROM categories WHERE slug = ? AND id != ? LIMIT 1"
    ).bind(slug, id).first();
    if (duplicate) return json({ success: false, error: "Já existe outra categoria com esse endereço." }, 409);
    await env.DB.prepare("UPDATE categories SET name = ?, slug = ? WHERE id = ?").bind(name, slug, id).run();
    return json({ success: true, id, name, slug });
  }

  if (categoryAdminMatch && categoryAdminMatch[1] && Number.isInteger(Number(categoryAdminMatch[1])) && method === "DELETE") {
    const id = Number(categoryAdminMatch[1]);
    const existing = await env.DB.prepare("SELECT id, name FROM categories WHERE id = ?").bind(id).first();
    if (!existing) return json({ success: false, error: "Categoria não encontrada." }, 404);
    const linked = await env.DB.prepare(
      "SELECT COUNT(*) AS total FROM articles WHERE category_id = ?"
    ).bind(id).first();
    if ((linked?.total || 0) > 0) {
      return json({ success: false, error: "Esta categoria tem notícias associadas. Transfere primeiro essas notícias para outra categoria." }, 409);
    }
    await env.DB.prepare("DELETE FROM categories WHERE id = ?").bind(id).run();
    return json({ success: true, message: "Categoria eliminada." });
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
      // Encerrar URLs legados do Blogger antes de qualquer entrega de Assets
      // ou canonicalização de hostname. Não afecta APIs, painel, categorias ou conteúdo novo.
      const legacyPath = url.pathname;
      const isLegacySearchOrFeed =
        /^\/search(?:\/|$)/i.test(legacyPath) ||
        /^\/(?:atom\.xml|rss\.xml)$/i.test(legacyPath) ||
        /^\/feeds(?:\/|$)/i.test(legacyPath);

      if (isLegacySearchOrFeed) {
        return Response.redirect("https://www.moznoticias.com/", 301);
      }

      const isLegacyBloggerArticle =
        /^\/\d{4}\/(?:0[1-9]|1[0-2])\/[^/]+\.html$/i.test(legacyPath);
      const isLegacyBloggerArchive =
        /^\/\d{4}(?:\/(?:0[1-9]|1[0-2]))?\/?$/.test(legacyPath);
      const isLegacyBloggerPage =
        /^\/p\/[^/]+\.html$/i.test(legacyPath);

      if (isLegacyBloggerArticle || isLegacyBloggerArchive || isLegacyBloggerPage) {
        const goneHtml = "<!doctype html><html lang='pt-MZ'><head><meta charset='utf-8'><meta name='robots' content='noindex,nofollow'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Conteúdo removido | MOZ NOTÍCIAS</title></head><body><main><h1>Conteúdo removido permanentemente</h1><p>Este endereço antigo já não está disponível no MOZ NOTÍCIAS.</p></main></body></html>";
        return new Response(request.method === "HEAD" ? null : goneHtml, {
          status: 410,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "X-Robots-Tag": "noindex, nofollow",
            "Cache-Control": "public, max-age=86400"
          }
        });
      }

      // Domínio principal canónico: www.moznoticias.com; URLs de teste redireccionam para o domínio oficial.
      if ((url.hostname === "moznoticias.com" || url.hostname.endsWith(".workers.dev")) && (request.method === "GET" || request.method === "HEAD")) {
        return Response.redirect(`https://www.moznoticias.com${url.pathname}${url.search}`, 301);
      }

      // Entrega pública das imagens armazenadas no R2.
      if (url.pathname.startsWith("/media/") && (request.method === "GET" || request.method === "HEAD")) {
        if (!env.MEDIA) return new Response("Armazenamento indisponível.", { status: 503 });
        const key = decodeURIComponent(url.pathname.slice("/media/".length));
        if (!key || key.includes("..") || key.startsWith("/")) return new Response("Imagem não encontrada.", { status: 404 });
        const object = await env.MEDIA.get(key);
        if (!object) return new Response("Imagem não encontrada.", { status: 404 });
        const headers = new Headers();
        object.writeHttpMetadata(headers);
        headers.set("ETag", object.httpEtag);
        headers.set("Cache-Control", "public, max-age=31536000, immutable");
        headers.set("X-Content-Type-Options", "nosniff");
        return new Response(request.method === "HEAD" ? null : object.body, { headers });
      }

      // Sitemap XML principal.
      if (url.pathname === "/sitemap.xml" && request.method === "GET") {
        const rows = await env.DB.prepare(`
          SELECT a.slug, a.published_at, c.slug AS category_slug
          FROM articles a LEFT JOIN categories c ON a.category_id = c.id
          WHERE a.status = 'published'
          ORDER BY COALESCE(a.published_at, a.created_at) DESC
          LIMIT 50000
        `).all();
        const origin = "https://www.moznoticias.com";
        const urls = [`<url><loc>${xmlEscape(origin + "/")}</loc></url>`,
          ...(rows.results || []).map(a => {
            const loc = `${origin}/${makeSlug(a.category_slug || "noticias")}/${makeSlug(a.slug)}/`;
            const lastmod = a.published_at ? `<lastmod>${xmlEscape(new Date(a.published_at).toISOString())}</lastmod>` : "";
            return `<url><loc>${xmlEscape(loc)}</loc>${lastmod}</url>`;
          })];
        const cats = await env.DB.prepare(`
          SELECT c.slug FROM categories c
          WHERE EXISTS (
            SELECT 1 FROM articles a
            WHERE a.category_id = c.id AND a.status = 'published'
          )
          ORDER BY c.name
        `).all();
        for (const c of cats.results || []) urls.push(`<url><loc>${xmlEscape(`${origin}/${makeSlug(c.slug)}/`)}</loc></url>`);
        for (const page of ["/sobre-nos/", "/contactos/", "/politica-editorial/", "/politica-de-privacidade/"]) {
          urls.push(`<url><loc>${xmlEscape(origin + page)}</loc></url>`);
        }
        return new Response(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.join("")}</urlset>`, {headers:{"Content-Type":"application/xml; charset=utf-8","Cache-Control":"public, max-age=300"}});
      }

      // Google News sitemap: notícias publicadas nas últimas 48 horas.
      if (url.pathname === "/news-sitemap.xml" && request.method === "GET") {
        const rows = await env.DB.prepare(`
          SELECT a.title, a.slug, a.published_at, c.slug AS category_slug
          FROM articles a LEFT JOIN categories c ON a.category_id = c.id
          WHERE a.status = 'published'
            AND a.published_at IS NOT NULL
            AND julianday(a.published_at) >= julianday('now', '-2 days')
          ORDER BY a.published_at DESC LIMIT 1000
        `).all();
        const items = (rows.results || []).map(a => `<url><loc>${xmlEscape(`https://www.moznoticias.com/${makeSlug(a.category_slug || "noticias")}/${makeSlug(a.slug)}/`)}</loc><news:news><news:publication><news:name>MOZ NOTÍCIAS</news:name><news:language>pt</news:language></news:publication><news:publication_date>${xmlEscape(new Date(a.published_at).toISOString())}</news:publication_date><news:title>${xmlEscape(a.title)}</news:title></news:news></url>`);
        return new Response(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:news="http://www.google.com/schemas/sitemap-news/0.9">${items.join("")}</urlset>`, {headers:{"Content-Type":"application/xml; charset=utf-8","Cache-Control":"public, max-age=300"}});
      }

      if (url.pathname === "/robots.txt" && request.method === "GET") {
        return new Response(`User-agent: *\nAllow: /\nDisallow: /admin/\nDisallow: /api/admin/\nSitemap: https://www.moznoticias.com/sitemap.xml\nSitemap: https://www.moznoticias.com/news-sitemap.xml\n`, {headers:{"Content-Type":"text/plain; charset=utf-8"}});
      }

      // Compatibilidade com links antigos do frontend /?artigo=slug.
      const oldArticleSlug = url.searchParams.get("artigo");
      if (url.pathname === "/" && oldArticleSlug) {
        const oldArticle = await findPublishedArticle(env, oldArticleSlug);
        if (oldArticle) return Response.redirect(articlePermalink(oldArticle, url.origin), 301);
      }

      // API pública de categorias: tratar antes das rotas de permalinks.
      if ((/^\/api\/categories\/?$/).test(url.pathname) && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT id, name, slug FROM categories ORDER BY name"
        ).all();
        return json(result.results || []);
      }

      // Páginas institucionais públicas do MOZ NOTÍCIAS.
      const publicPages = {
        "/sobre-nos": "/sobre-nos.html",
        "/sobre-nos/": "/sobre-nos.html",
        "/contactos": "/contactos.html",
        "/contactos/": "/contactos.html",
        "/politica-de-privacidade": "/politica-de-privacidade.html",
        "/politica-de-privacidade/": "/politica-de-privacidade.html",
        "/politica-editorial": "/politica-editorial.html",
        "/politica-editorial/": "/politica-editorial.html"
      };
      const publicAssetPath = publicPages[url.pathname];
      if (publicAssetPath && (request.method === "GET" || request.method === "HEAD")) {
        if (request.method === "GET" && isLikelyHumanRequest(request)) {
          const title = ({"/sobre-nos":"Sobre nós","/sobre-nos/":"Sobre nós","/contactos":"Contactos","/contactos/":"Contactos","/politica-de-privacidade":"Política de Privacidade","/politica-de-privacidade/":"Política de Privacidade","/politica-editorial":"Política Editorial","/politica-editorial/":"Política Editorial"})[url.pathname] || url.pathname;
          await recordPageView(env, url.pathname, "institutional", title);
        }
        const publicAssetUrl = new URL(publicAssetPath, request.url);
        return await env.ASSETS.fetch(new Request(publicAssetUrl.toString(), request));
      }

      // Permalink novo: /categoria/slug/
      const permalinkMatch = url.pathname.match(/^\/([a-z0-9-]+)\/([a-z0-9-]+)\/?$/i);
      if (permalinkMatch && request.method === "GET" && !["api", "admin"].includes(permalinkMatch[1])) {
        const [, categorySlug, articleSlug] = permalinkMatch;
        const article = await findPublishedArticle(env, articleSlug);
        if (!article) return htmlResponse("<!doctype html><html lang='pt'><meta charset='utf-8'><title>Notícia não encontrada | MOZ NOTÍCIAS</title><h1>Notícia não encontrada</h1><p>Esta publicação não está disponível.</p><a href='/'>Voltar ao início</a></html>", 404);
        const correctUrl = articlePermalink(article, url.origin);
        if (url.pathname.replace(/\/$/, "") !== new URL(correctUrl).pathname.replace(/\/$/, "")) {
          return Response.redirect(correctUrl, 301);
        }
        await ensureEditorialTables(env);
        if (request.method === "GET" && isLikelyHumanRequest(request)) {
          await Promise.all([
            recordPageView(env, url.pathname, "article", article.title),
            env.DB.prepare(`INSERT INTO article_stats (article_id, views) VALUES (?, 1)
              ON CONFLICT(article_id) DO UPDATE SET views = views + 1, updated_at = CURRENT_TIMESTAMP`).bind(article.id).run(),
            env.DB.prepare(`INSERT INTO article_daily_stats (article_id, view_date, views)
              VALUES (?, date('now'), 1)
              ON CONFLICT(article_id, view_date) DO UPDATE SET views = views + 1`).bind(article.id).run()
          ]);
        }

        return await renderArticlePage(request, env, article);
      }

      // Arquivo Última Hora: mais notícias por página do que nas categorias.
      if (url.pathname.replace(/\/$/, "") === "/ultima-hora" && request.method === "GET") {
        if (isLikelyHumanRequest(request)) await recordPageView(env, url.pathname + (url.searchParams.get("page") ? "?page=" + url.searchParams.get("page") : ""), "archive", "Última Hora");
        const page = Math.max(1, Math.min(10000, Number(url.searchParams.get("page")) || 1));
        const pageSize = 30;
        const totalRow = await env.DB.prepare("SELECT COUNT(*) AS total FROM articles WHERE status = 'published'").first();
        const totalPages = Math.max(1, Math.ceil((totalRow?.total || 0) / pageSize));
        const safePage = Math.min(page, totalPages);
        const rows = await env.DB.prepare(`
          SELECT a.*, c.name AS category, c.slug AS category_slug
          FROM articles a LEFT JOIN categories c ON a.category_id = c.id
          WHERE a.status = 'published'
          ORDER BY COALESCE(a.published_at, a.created_at) DESC
          LIMIT ? OFFSET ?
        `).bind(pageSize, (safePage - 1) * pageSize).all();
        return await renderCategoryPage(request, env, { id: 0, name: "Última Hora", slug: "ultima-hora" }, rows.results || [], { page: safePage, totalPages, pageSize });
      }

      // Página indexável de categoria: /categoria/
      const categoryMatch = url.pathname.match(/^\/([a-z0-9-]+)\/?$/i);
      if (categoryMatch && request.method === "GET" && !["admin","api","sitemap.xml","robots.txt","news-sitemap.xml"].includes(categoryMatch[1])) {
        const category = await env.DB.prepare("SELECT id, name, slug FROM categories WHERE slug = ? LIMIT 1").bind(categoryMatch[1]).first();
        if (category) {
          if (isLikelyHumanRequest(request)) await recordPageView(env, url.pathname + (url.searchParams.get("page") ? "?page=" + url.searchParams.get("page") : ""), "category", category.name);
          const page = Math.max(1, Math.min(10000, Number(url.searchParams.get("page")) || 1));
          const pageSize = 12;
          const totalRow = await env.DB.prepare("SELECT COUNT(*) AS total FROM articles WHERE status = 'published' AND category_id = ?").bind(category.id).first();
          const totalPages = Math.max(1, Math.ceil((totalRow?.total || 0) / pageSize));
          const safePage = Math.min(page, totalPages);
          const rows = await env.DB.prepare(`
            SELECT a.*, c.name AS category, c.slug AS category_slug
            FROM articles a LEFT JOIN categories c ON a.category_id = c.id
            WHERE a.status = 'published' AND a.category_id = ?
            ORDER BY COALESCE(a.published_at, a.created_at) DESC
            LIMIT ? OFFSET ?
          `).bind(category.id, pageSize, (safePage - 1) * pageSize).all();
          return await renderCategoryPage(request, env, category, rows.results || [], { page: safePage, totalPages, pageSize });
        }
      }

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


      // Comentários públicos: apenas os aprovados.
      if (url.pathname === "/api/comments" && request.method === "GET") {
        await ensureEditorialTables(env);
        const slug = String(url.searchParams.get("slug") || "").trim().slice(0, 180);
        if (!slug) return json({ success: false, error: "Notícia não indicada." }, 400);
        const article = await findPublishedArticle(env, slug);
        if (!article) return json({ success: false, error: "Notícia não encontrada." }, 404);
        const rows = await env.DB.prepare("SELECT author_name, body, created_at FROM article_comments WHERE article_id = ? AND status = 'approved' ORDER BY created_at ASC LIMIT 100").bind(article.id).all();
        return json({ success: true, comments: rows.results || [] });
      }
      // Todos os comentários ficam pendentes até aprovação editorial.
      if (url.pathname === "/api/comments" && request.method === "POST") {
        await ensureEditorialTables(env);
        if (!sameOrigin(request)) return json({ success: false, error: "Origem não autorizada." }, 403);
        const data = await bodyJson(request);
        if (!data || typeof data !== "object") return json({ success: false, error: "Dados inválidos." }, 400);
        if (String(data.website || "").trim()) return json({ success: true, message: "Comentário recebido para análise." }, 202);
        const slug = String(data.slug || "").trim().slice(0, 180);
        const body = String(data.body || "").trim();
        const author = String(data.name || "").trim().slice(0, 60) || "Anónimo";
        if (!slug || body.length < 2 || body.length > 1500) return json({ success: false, error: "Escreve um comentário entre 2 e 1.500 caracteres." }, 400);
        const article = await findPublishedArticle(env, slug);
        if (!article) return json({ success: false, error: "Notícia não encontrada." }, 404);
        const ip = request.headers.get("CF-Connecting-IP") || "unknown";
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(env.ADMIN_SETUP_SECRET) + ":" + ip));
        const ipHash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
        const recent = await env.DB.prepare("SELECT COUNT(*) AS total FROM article_comments WHERE ip_hash = ? AND created_at >= datetime('now', '-10 minutes')").bind(ipHash).first();
        if ((recent?.total || 0) >= 3) return json({ success: false, error: "Atingiste o limite temporário. Tenta novamente mais tarde." }, 429);
        await env.DB.prepare("INSERT INTO article_comments (article_id, author_name, body, status, ip_hash) VALUES (?, ?, ?, 'pending', ?)").bind(article.id, author, body, ipHash).run();
        return json({ success: true, message: "Comentário recebido. Será publicado depois da aprovação da equipa editorial." }, 201);
      }

      // Pesquisa pública: consulta todas as notícias publicadas e ordena por relevância.
      if (url.pathname === "/api/search" && request.method === "GET") {
        const query = String(url.searchParams.get("q") || "").trim().slice(0, 120);
        if (!query) return json({ results: [] });
        const normalizeSearchText = value => String(value || "")
          .replace(/<[^>]*>/g, " ")
          .replace(/&nbsp;|&#160;/gi, " ")
          .normalize("NFD")
          .replace(/[\u0300-\u036f]/g, "")
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, " ")
          .trim();
        const terms = [...new Set(normalizeSearchText(query).split(/\s+/).filter(Boolean))];
        if (!terms.length) return json({ results: [] });
        const rows = await env.DB.prepare(`
          SELECT a.id, a.title, a.slug, a.summary, a.content, a.image_url,
                 a.author, a.published_at, c.name AS category,
                 c.slug AS category_slug
          FROM articles a
          LEFT JOIN categories c ON a.category_id = c.id
          WHERE a.status = 'published'
          ORDER BY COALESCE(a.published_at, a.created_at) DESC
        `).all();
        const results = (rows.results || []).map(article => {
          const title = normalizeSearchText(article.title);
          const summary = normalizeSearchText(article.summary);
          const content = normalizeSearchText(article.content);
          const category = normalizeSearchText(article.category);
          const haystack = [title, summary, content, category].join(" ");
          if (!terms.every(term => haystack.includes(term))) return null;
          let score = 0;
          for (const term of terms) {
            if (title.includes(term)) score += 12;
            if (summary.includes(term)) score += 6;
            if (category.includes(term)) score += 4;
            if (content.includes(term)) score += 1;
          }
          if (title.includes(normalizeSearchText(query))) score += 10;
          return { article, score };
        }).filter(Boolean)
          .sort((a, b) => b.score - a.score ||
            String(b.article.published_at || "").localeCompare(String(a.article.published_at || "")))
          .slice(0, 100)
          .map(item => {
            const { content, ...article } = item.article;
            return article;
          });
        return json({ results });
      }

      // Lista pública: apenas notícias publicadas.
      if (url.pathname === "/api/articles" && request.method === "GET") {
        const result = await env.DB.prepare(`
          SELECT
            articles.id,
            articles.title,
            articles.slug,
            articles.summary,
            articles.image_url,
            articles.author,
            articles.published_at,
            categories.name AS category,
            categories.slug AS category_slug
          FROM articles
          LEFT JOIN categories
            ON articles.category_id = categories.id
          WHERE articles.status = 'published'
          ORDER BY
            COALESCE(articles.published_at, articles.created_at) DESC
          LIMIT 200
        `).all();

        return json(result.results || []);
      }

      // Notícia individual e quatro recomendações relacionadas.
      const articleMatch = url.pathname.match(
        /^\/api\/article\/([a-z0-9-]+)$/i
      );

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
            articles.category_id,
            articles.published_at,
            articles.meta_title,
            articles.meta_description,
            categories.name AS category,
            categories.slug AS category_slug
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

        await ensureEditorialTables(env);
        const extra = await env.DB.prepare("SELECT related_url FROM article_extras WHERE article_id = ?").bind(article.id).first();
        const relatedResult = await env.DB.prepare(`
          SELECT articles.id, articles.title, articles.slug, articles.summary,
                 articles.image_url, articles.author, articles.published_at,
                 categories.name AS category, categories.slug AS category_slug
          FROM articles LEFT JOIN categories ON articles.category_id = categories.id
          WHERE articles.status = 'published' AND articles.id != ?
          ORDER BY CASE WHEN ? IS NOT NULL AND articles.category_id = ? THEN 0 ELSE 1 END,
                   COALESCE(articles.published_at, articles.created_at) DESC
          LIMIT 4
        `).bind(article.id, article.category_id, article.category_id).all();
        const popular = await getPopularArticles(env, article.id);
        let relatedTitle = "";
        const linkedSlug = extra?.related_url?.match(/^https:\/\/www\.moznoticias\.com\/[^/]+\/([^/]+)\/$/)?.[1];
        if (linkedSlug) {
          const linked = await findPublishedArticle(env, linkedSlug);
          relatedTitle = linked?.title || "";
        }

        return json({
          ...article,
          content: sanitizeArticleHtml(article.content),
          related_url: extra?.related_url || "",
          related_title: relatedTitle,
          related: relatedResult.results || [],
          popular
        });
      }

      if ((/^\/api\/categories\/?$/).test(url.pathname) && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT id, name, slug FROM categories ORDER BY name"
        ).all();

        return json(result.results || []);
      }

      // Endpoints desconhecidos não devem ser tratados como ficheiros estáticos.
      if (url.pathname.startsWith("/api/")) {
        return json({
          success: false,
          error: "Rota não encontrada."
        }, 404);
      }



      // Servir as páginas do painel sem provocar redireccionamento entre
      // Com html_handling: "none", pedir explicitamente o index.html do painel.
      const adminPages = {
        "/admin": "/admin/index.html",
        "/admin/": "/admin/index.html",
        "/admin/index.html": "/admin/index.html",
        "/admin/articles.html": "/admin/articles.html",
        "/admin/article.html": "/admin/article.html",
        "/admin/categories.html": "/admin/categories.html",
        "/admin/comments.html": "/admin/comments.html"
      };
      const adminAssetPath = adminPages[url.pathname];
      if (adminAssetPath && (request.method === "GET" || request.method === "HEAD")) {
        const adminAssetUrl = new URL(adminAssetPath + url.search, "https://www.moznoticias.com");
        const adminAssetRequest = new Request(adminAssetUrl.toString(), request);
        const adminAssetResponse = await env.ASSETS.fetch(adminAssetRequest);
        const adminHeaders = new Headers(adminAssetResponse.headers);
        const adminContentType = adminHeaders.get("Content-Type") || "text/html";

        if (adminContentType.toLowerCase().includes("text/html")) {
          adminHeaders.set("Content-Type", "text/html; charset=utf-8");
        }

        return new Response(
          request.method === "HEAD" ? null : adminAssetResponse.body,
          {
            status: adminAssetResponse.status,
            statusText: adminAssetResponse.statusText,
            headers: adminHeaders
          }
        );
      }


      if (url.pathname === "/" && (request.method === "GET" || request.method === "HEAD")) {
        const indexUrl = new URL("/index.html", url.origin);
        const indexRequest = new Request(indexUrl.toString(), request);
        const response = await env.ASSETS.fetch(indexRequest);

        if (!response.ok) {
          console.error("Não foi possível carregar public/index.html:", response.status);
          return htmlResponse("<!doctype html><html lang='pt-MZ'><meta charset='utf-8'><title>MOZ NOTÍCIAS</title><h1>Portal temporariamente indisponível</h1></html>", 503);
        }

        if (request.method === "HEAD") {
          return new Response(null, { status: response.status, headers: response.headers });
        }

        if (isLikelyHumanRequest(request)) await recordPageView(env, "/", "home", "Página inicial");
        let html = await response.text();
        html = await renderHomePage(request, env, html);

        html = injectSeo(html, {
          title: "MOZ NOTÍCIAS | Informação de Moçambique e do Mundo",
          description: "Acompanhe as últimas notícias de Moçambique e do mundo: política, economia, sociedade, desporto, emprego e actualidade.",
          canonical: canonicalOrigin(url.origin) + "/",
          jsonLd: { "@context": "https://schema.org", "@type": "NewsMediaOrganization", name: "MOZ NOTÍCIAS", url: canonicalOrigin(url.origin) + "/", inLanguage: "pt-MZ" }
        });
        return htmlResponse(html, response.status);
      }

      const assetResponse = await env.ASSETS.fetch(request);
      const isPublicHtmlPage = request.method === "GET" &&
        !url.pathname.startsWith("/admin") &&
        !url.pathname.startsWith("/api/") &&
        !url.pathname.startsWith("/media/") &&
        !/\.[a-z0-9]{2,8}$/i.test(url.pathname) &&
        isLikelyHumanRequest(request);
      if (assetResponse.ok && isPublicHtmlPage && assetResponse.headers.get("content-type")?.includes("text/html")) {
        await recordPageView(env, url.pathname, "page", url.pathname);
      }
      if (!assetResponse.ok && request.method === "GET") {
        return htmlResponse("<!doctype html><html lang='pt-MZ'><head><meta charset='utf-8'><meta name='robots' content='noindex,follow'><title>Página não encontrada | MOZ NOTÍCIAS</title></head><body><main><h1>Página não encontrada</h1><p>O endereço que procuras não está disponível.</p><a href='/'>Voltar ao início</a></main></body></html>", 404);
      }
      return assetResponse;

    } catch (error) {
      console.error("ERRO MOZ NOTÍCIAS:", error);

      return json({
        success: false,
        error: error.message || "Erro desconhecido"
      }, 500);
    }
  },
  async scheduled(controller, env, ctx) {
    await ensureScheduledPublishingTable(env);
    const result = await env.DB.prepare(`
      UPDATE articles
      SET status = 'published',
          published_at = scheduled_at,
          scheduled_at = NULL,
          updated_at = CURRENT_TIMESTAMP
      WHERE status = 'scheduled'
        AND scheduled_at IS NOT NULL
        AND datetime(scheduled_at) <= datetime('now')
    `).run();
    console.log("Publicações agendadas processadas:", result.meta?.changes || 0);
  }
};
