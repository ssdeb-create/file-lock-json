import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const staticDir = path.join(root, "static");
const distDir = path.join(root, "dist");
const distStaticDir = path.join(distDir, "static");

const backendUrl = (process.env.LFC_BACKEND_URL || "https://file-lock-json-sg.onrender.com")
  .trim()
  .replace(/\/+$/, "");

if (!/^https:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(backendUrl)) {
  throw new Error(`Invalid LFC_BACKEND_URL: ${backendUrl}`);
}

const rawSiteHost = (
  process.env.VERCEL_PROJECT_PRODUCTION_URL ||
  process.env.VERCEL_URL ||
  "file-lock-json.vercel.app"
)
  .trim()
  .replace(/^https?:\/\//i, "")
  .replace(/\/+$/, "");
const siteOrigin = `https://${rawSiteHost}`;

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distStaticDir, { recursive: true });

for (const entry of fs.readdirSync(staticDir, { withFileTypes: true })) {
  const src = path.join(staticDir, entry.name);
  if (entry.isFile() && entry.name !== "index.html") {
    fs.copyFileSync(src, path.join(distStaticDir, entry.name));
  }
}

let indexHtml = fs.readFileSync(path.join(staticDir, "index.html"), "utf8");
const metaTag = `  <meta name="lfc-backend-url" content="${backendUrl}" />\n</head>`;
if (!indexHtml.includes('name="lfc-backend-url"')) {
  if (!indexHtml.includes("</head>")) {
    throw new Error("static/index.html is missing </head>");
  }
  indexHtml = indexHtml.replace("</head>", metaTag);
}
fs.writeFileSync(path.join(distDir, "index.html"), indexHtml, "utf8");

fs.writeFileSync(
  path.join(distDir, "robots.txt"),
  `User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${siteOrigin}/sitemap.xml\n`,
  "utf8"
);

fs.writeFileSync(
  path.join(distDir, "sitemap.xml"),
  `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    `  <url><loc>${siteOrigin}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n` +
    `</urlset>\n`,
  "utf8"
);

console.log(`Built Vercel frontend into dist/ (backend=${backendUrl}, site=${siteOrigin})`);
