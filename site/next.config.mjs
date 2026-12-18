import path from "node:path";
import { createMDX } from "fumadocs-mdx/next";

export default createMDX()({
  turbopack: { root: path.resolve("..") },
  outputFileTracingRoot: path.resolve(".."),
  poweredByHeader: false,
  redirects() {
    return [
      ["projects", "folders"],
      ["files", "transfer"],
    ].flatMap(([from, to]) =>
      ["", ".md"].map((suffix) => ({
        source: `/docs/cli/${from}${suffix}`,
        destination: `/docs/cli/${to}${suffix}`,
        permanent: false,
      }))
    );
  },
  headers() {
    return Promise.resolve([
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          {
            key: "Link",
            value:
              '</llms.txt>; rel="describedby"; type="text/plain", </sitemap.xml>; rel="sitemap", </.well-known/agent-skills/index.json>; rel="service-desc"; type="application/json", </.well-known/search>; rel="search"; type="text/markdown", </.well-known/api-catalog>; rel="api-catalog"',
          },
        ],
      },
    ]);
  },
  rewrites() {
    const has = [{ type: "header", key: "accept", value: ".*text/markdown.*" }];
    return Promise.resolve({
      beforeFiles: [
        { source: "/", has, destination: "/markdown" },
        { source: "/docs.md", destination: "/markdown/docs" },
        { source: "/docs/:slug+.md", destination: "/markdown/docs/:slug+" },
        { source: "/docs/:slug*", has, destination: "/markdown/docs/:slug*" },
      ],
    });
  },
});
