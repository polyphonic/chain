import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
  MarkdownCopyButton,
  ViewOptionsPopover,
} from "fumadocs-ui/layouts/docs/page";
import components from "fumadocs-ui/mdx";
import { notFound } from "next/navigation";
import { branch, metadata, repo } from "@/lib/site";
import { source } from "@/lib/source";

interface Props {
  params: Promise<{ slug?: string[] }>;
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
      <div className="flex items-center gap-2 border-b pb-5">
        <MarkdownCopyButton markdownUrl={markdownUrl} />
        <ViewOptionsPopover
          githubUrl={`${repo}/blob/${branch}/site/content/docs/${page.path}`}
          markdownUrl={markdownUrl}
        />
      </div>
      <DocsBody>
        <Content components={components} />
      </DocsBody>
    </DocsPage>
  );
}
