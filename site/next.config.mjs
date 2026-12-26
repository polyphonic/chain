import path from "node:path";
import { createMDX } from "fumadocs-mdx/next";

export default createMDX()({
  turbopack: { root: path.resolve("..") },
  outputFileTracingRoot: path.resolve(".."),
  poweredByHeader: false,
  // The guide and standalone viewer resolve their assets relative to a
  // directory URL. Keep Next's usual slash removal everywhere else.
  skipTrailingSlashRedirect: true,
  redirects() {
    const aliases = [
      ["projects", "folders"],
      ["files", "transfer"],
    ].flatMap(([from, to]) =>
      ["", ".md"].map((suffix) => ({
        source: `/docs/cli/${from}${suffix}`,
        destination: `/docs/cli/${to}${suffix}`,
        permanent: false,
      }))
    );
    return [
      {
        source: "/:path(brand(?:/geometry)?$)",
        destination: "/:path/",
        permanent: true,
      },
      {
        source: "/:path((?!brand(?:/geometry)?/$).+)/",
        destination: "/:path",
        permanent: true,
      },
      ...aliases,
    ];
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
        { source: "/brand/", destination: "/brand/index.html" },
        {
          source: "/brand/geometry/",
          destination: "/brand/geometry/index.html",
        },
        { source: "/", has, destination: "/markdown" },
        { source: "/docs.md", destination: "/markdown/docs" },
        { source: "/docs/:slug+.md", destination: "/markdown/docs/:slug+" },
        { source: "/docs/:slug*", has, destination: "/markdown/docs/:slug*" },
      ],
    });
  },
});
