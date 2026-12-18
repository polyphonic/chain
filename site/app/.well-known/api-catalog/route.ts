import { address } from "@/lib/markdown";

export const dynamic = "force-static";
export function GET() {
  return Response.json(
    {
      linkset: [
        {
          anchor: `${address}/.well-known/search`,
          "service-doc": [{ href: `${address}/llms.txt`, type: "text/plain" }],
          "service-desc": [
            { href: `${address}/openapi.json`, type: "application/json" },
          ],
        },
      ],
    },
    { headers: { "Content-Type": "application/linkset+json" } }
  );
}
