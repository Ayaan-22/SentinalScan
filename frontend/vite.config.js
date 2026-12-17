import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";

function seoSiteUrlPlugin(siteUrl) {
  const normalized = (siteUrl || "").trim().replace(/\/+$/, "");
  return {
    name: "sentinalscan-seo-site-url",
    transformIndexHtml(html) {
      if (!normalized) {
        return html.replace("    <!-- __CANONICAL_LINK__ -->\n", "");
      }
      return html
        .replace(
          "<!-- __CANONICAL_LINK__ -->",
          `<link rel="canonical" href="${normalized}/" id="canonical-link" />`,
        )
        .replace(
          'content="/" id="og-url-meta"',
          `content="${normalized}/" id="og-url-meta"`,
        )
        .replaceAll('content="/og-image.png"', `content="${normalized}/og-image.png"`);
    },
    closeBundle() {
      if (!normalized) return;
      const distDir = path.resolve(process.cwd(), "dist");
      const robotsPath = path.join(distDir, "robots.txt");
      const sitemapPath = path.join(distDir, "sitemap.xml");
      if (fs.existsSync(robotsPath)) {
        const robots = fs.readFileSync(robotsPath, "utf8");
        fs.writeFileSync(
          robotsPath,
          robots.replace("Sitemap: /sitemap.xml", `Sitemap: ${normalized}/sitemap.xml`),
        );
      }
      if (fs.existsSync(sitemapPath)) {
        const sitemap = fs.readFileSync(sitemapPath, "utf8");
        fs.writeFileSync(
          sitemapPath,
          sitemap.replaceAll("<loc>/", `<loc>${normalized}/`),
        );
      }
    },
  };
}

// https://vite.dev/config/
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  return {
    plugins: [react(), seoSiteUrlPlugin(env.VITE_SITE_URL)],
  };
});
