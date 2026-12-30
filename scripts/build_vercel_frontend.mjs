import crypto from "node:crypto";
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

function hashContent(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex").slice(0, 10);
}

function minifyCssSafe(cssText) {
  return cssText
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/[ \t]*([{};:,>])[ \t]*/g, "$1")
    .replace(/\r?\n+/g, "")
    .trim();
}

const UNHASHED_STATIC_FILES = new Set([
  "sw.js",
  "manifest.webmanifest",
  "icon-192.png",
  "icon-512.png",
  "icon-maskable-512.png",
]);

const hashedMap = new Map();
for (const entry of fs.readdirSync(staticDir, { withFileTypes: true })) {
  if (!entry.isFile() || entry.name === "index.html") continue;
  const src = path.join(staticDir, entry.name);
  let buf = fs.readFileSync(src);
  if (entry.name.endsWith(".css")) {
    buf = Buffer.from(minifyCssSafe(buf.toString("utf8")), "utf8");
  }
  if (UNHASHED_STATIC_FILES.has(entry.name)) {
    fs.writeFileSync(path.join(distStaticDir, entry.name), buf);
    continue;
  }
  const ext = path.extname(entry.name);
  const stem = path.basename(entry.name, ext);
  const digest = hashContent(buf);
  const outName = `${stem}.${digest}${ext}`;
  fs.writeFileSync(path.join(distStaticDir, outName), buf);
  hashedMap.set(entry.name, outName);
}

// Rewrite any hashed asset refs (e.g., favicon.svg) inside copied manifest.webmanifest
// and publish root-level sw.js + manifest.webmanifest for full-origin PWA scope.
const distManifestPath = path.join(distStaticDir, "manifest.webmanifest");
if (fs.existsSync(distManifestPath)) {
  let manifestText = fs.readFileSync(distManifestPath, "utf8");
  for (const [origName, hashedName] of hashedMap.entries()) {
    const escaped = origName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    manifestText = manifestText.replace(
      new RegExp(`/static/${escaped}(?:\\?v=[^"'\\s>]+)?`, "g"),
      `/static/${hashedName}`
    );
  }
  fs.writeFileSync(distManifestPath, manifestText, "utf8");
  fs.writeFileSync(path.join(distDir, "manifest.webmanifest"), manifestText, "utf8");
}

const distSwPath = path.join(distStaticDir, "sw.js");
if (fs.existsSync(distSwPath)) {
  fs.copyFileSync(distSwPath, path.join(distDir, "sw.js"));
}

let indexHtml = fs.readFileSync(path.join(staticDir, "index.html"), "utf8");
for (const [origName, hashedName] of hashedMap.entries()) {
  const escaped = origName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  indexHtml = indexHtml.replace(
    new RegExp(`/static/${escaped}(?:\\?v=[^"'\\s>]+)?`, "g"),
    `/static/${hashedName}`
  );
}

const metaTag = `  <meta name="lfc-backend-url" content="${backendUrl}" />\n</head>`;
if (!indexHtml.includes('name="lfc-backend-url"')) {
  if (!indexHtml.includes("</head>")) {
    throw new Error("static/index.html is missing </head>");
  }
  indexHtml = indexHtml.replace("</head>", metaTag);
}
fs.writeFileSync(path.join(distDir, "index.html"), indexHtml, "utf8");

const pagesDir = path.join(root, "pages");
const sitemapUrls = [
  { loc: `${siteOrigin}/`, changefreq: "weekly", priority: "1.0" },
];
const lastmod = new Date().toISOString().slice(0, 10);

if (fs.existsSync(pagesDir)) {
  for (const entry of fs.readdirSync(pagesDir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith(".html")) continue;
    let pageHtml = fs.readFileSync(path.join(pagesDir, entry.name), "utf8");
    for (const [origName, hashedName] of hashedMap.entries()) {
      const escaped = origName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      pageHtml = pageHtml.replace(
        new RegExp(`/static/${escaped}(?:\\?v=[^"'\\s>]+)?`, "g"),
        `/static/${hashedName}`
      );
    }
    fs.writeFileSync(path.join(distDir, entry.name), pageHtml, "utf8");
    const slug = path.basename(entry.name, ".html");
    sitemapUrls.push({
      loc: `${siteOrigin}/${slug}`,
      changefreq: "monthly",
      priority: "0.8",
    });
  }
}

fs.writeFileSync(
  path.join(distDir, "robots.txt"),
  `User-agent: *\nAllow: /\nDisallow: /api/\nSitemap: ${siteOrigin}/sitemap.xml\n`,
  "utf8"
);

const sitemapBody = sitemapUrls
  .map(
    (u) =>
      `  <url><loc>${u.loc}</loc><lastmod>${lastmod}</lastmod><changefreq>${u.changefreq}</changefreq><priority>${u.priority}</priority></url>`
  )
  .join("\n");

fs.writeFileSync(
  path.join(distDir, "sitemap.xml"),
  `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n` +
    `${sitemapBody}\n` +
    `</urlset>\n`,
  "utf8"
);

const rawFingerprints = (process.env.ANDROID_SHA256_FINGERPRINTS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
if (rawFingerprints.length > 0) {
  const wkDir = path.join(distDir, ".well-known");
  fs.mkdirSync(wkDir, { recursive: true });
  const assetLinks = [
    {
      relation: ["delegate_permission/common.handle_all_urls"],
      target: {
        namespace: "android_app",
        package_name: "com.ssdeb.filelock",
        sha256_cert_fingerprints: rawFingerprints,
      },
    },
  ];
  fs.writeFileSync(path.join(wkDir, "assetlinks.json"), JSON.stringify(assetLinks, null, 2) + "\n", "utf8");
}

console.log(
  `Built Vercel frontend into dist/ (backend=${backendUrl}, site=${siteOrigin}, assets=${hashedMap.size}, assetlinks=${rawFingerprints.length > 0})`
);
