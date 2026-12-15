
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Teste da ligação à base de dados
    if (url.pathname === "/api/status") {
      try {
        const result = await env.DB
          .prepare("SELECT COUNT(*) AS total FROM articles")
          .first();

        return Response.json({
          success: true,
          message: "MOZ NOTÍCIAS ligado à base de dados!",
          total_artigos: result.total
        });
      } catch (error) {
        return Response.json({
          success: false,
          error: error.message
        }, { status: 500 });
      }
    }

    // Listar notícias publicadas
    if (url.pathname === "/api/articles") {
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

        return Response.json(result.results);
      } catch (error) {
        return Response.json({
          success: false,
          error: error.message
        }, { status: 500 });
      }
    }

    // Servir os ficheiros do portal
    return env.ASSETS.fetch(request);
  }
};
