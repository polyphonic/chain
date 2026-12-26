import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
  ViewOptionsPopover,
} from "fumadocs-ui/layouts/docs/page";
import components from "fumadocs-ui/mdx";
import { notFound } from "next/navigation";
import type { ComponentProps } from "react";
import { Consent } from "@/components/analytics";
import { CopyAction } from "@/components/copy-action";
import { renderPage } from "@/lib/markdown";
import { apps, branch, metadata, repo } from "@/lib/site";
import { source } from "@/lib/source";

interface Props {
  params: Promise<{ slug?: string[] }>;
}
function GuideLink({ href, ...props }: ComponentProps<"a">) {
  if (href?.startsWith("https://chainpasswords.com/")) {
    return (
      <a
        {...props}
        href={apps + href.slice("https://chainpasswords.com".length)}
      />
    );
  }
  return <components.a {...props} href={href} />;
}

export const generateStaticParams = () => source.generateParams();

async function resolvePage({ params }: Props) {
  const page = source.getPage((await params).slug);
  if (!page) {
    notFound();
  }
  return page;
}

export async function generateMetadata(props: Props) {
  const page = await resolvePage(props);
  return metadata(
    page.url,
    `${page.data.title} | Chain Docs`,
    page.data.description ?? ""
  );
}
export default async function Page(props: Props) {
  const page = await resolvePage(props);
  const Content = page.data.body;
  const markdownUrl = `${page.url}.md`;
  return (
    <DocsPage toc={page.data.toc}>
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription>{page.data.description}</DocsDescription>
      <div className="flex flex-wrap items-center gap-2 border-b pb-5">
        {/* A pending Markdown fetch can overwrite a later copy after navigation. */}
        <CopyAction
          key={page.url}
          kind="markdown"
          value={await renderPage(page)}
        />
        <ViewOptionsPopover
          githubUrl={`${repo}/blob/${branch}/site/content/docs/${page.path}`}
          markdownUrl={markdownUrl}
        />
      </div>
      <DocsBody>
        <Content components={{ ...components, a: GuideLink, Consent }} />
      </DocsBody>
    </DocsPage>
  );
}
