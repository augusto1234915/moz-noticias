
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (path === "/api/status" && method === "GET") {
      try {
        const result = await env.DB
          .prepare("SELECT COUNT(*) AS total FROM articles")
          .first();

        return json({
          success: true,
          message: "MOZ NOTÍCIAS ligado à base de dados!",
          total_artigos: result.total
        });
      } catch (error) {
        return json({ success: false, error: error.message }, 500);
      }
    }

    if (path === "/api/articles" && method === "GET") {
      try {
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

        return json(result.results);
      } catch (error) {
        return json({ success: false, error: error.message }, 500);
      }
    }

    if (path === "/api/categories" && method === "GET") {
      try {
        const result = await env.DB
          .prepare("SELECT id, name, slug FROM categories ORDER BY name")
          .all();

        return json(result.results);
      } catch (error) {
        return json({ success: false, error: error.message }, 500);
      }
    }

    if (path.startsWith("/api/admin")) {
      return json({
        success: false,
        message: "Área administrativa em preparação."
      }, 501);
    }

    return env.ASSETS.fetch(request);
  }
};

