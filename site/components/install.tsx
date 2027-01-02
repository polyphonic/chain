"use client";

import * as Tabs from "@radix-ui/react-tabs";
import { ArrowRight, Terminal } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { CopyAction } from "./copy-action";

const methods = [
  {
    name: "Homebrew",
    command: "brew install polyphonic/tap/chain",
    note: "Apple silicon · macOS 15+",
    check:
      "Check that Homebrew is installed. Verify the chain formula in polyphonic/homebrew-tap against the release in polyphonic/chain on GitHub.",
  },
  {
    name: "npm",
    command: "npm install -g chain",
    note: "Apple silicon · macOS 15+ · arm64 Node.js 22+",
    check:
      "Check for arm64 Node.js 22 or later. Use npm view chain@latest version bin repository.url to verify the CLI against the polyphonic/chain release on GitHub.",
  },
];

export function Install() {
  const [method, setMethod] = useState(methods[0].name);
  const selected = methods.find((item) => item.name === method) ?? methods[0];
  const prompt = `Help me install the Chain password manager CLI. I prefer ${selected.name}. Ask before running commands or making changes. Confirm this is an Apple silicon Mac running macOS 15 or later. ${selected.check} Stop if any check fails. With my approval, run ${selected.command}, then check chain --version and chain help --all. Show me how to try chain tui --demo and quit with q. Use sample data only. Never request credentials, open a real vault, enable agent access or create grants.`;
  return (
    <>
      <Tabs.Root className="install" onValueChange={setMethod} value={method}>
        <Tabs.List aria-label="Installation method">
          {methods.map(({ name }) => (
            <Tabs.Trigger key={name} value={name}>
              {name}
            </Tabs.Trigger>
          ))}
        </Tabs.List>
        {methods.map(({ name, command, note }) => (
          <Tabs.Content key={name} value={name}>
            <div className="command">
              <Terminal aria-hidden size={18} />
              <code>{command}</code>
              <CopyAction kind="command" value={command} />
            </div>
            <p>
              {note} · <Link href="/docs/guide">Setup guide</Link> ·{" "}
              <Link href="/docs/guide#windows-x64">Windows x64</Link>
            </p>
          </Tabs.Content>
        ))}
      </Tabs.Root>
      <div className="actions">
        <Link className="action primary" href="/docs">
          Read the docs <ArrowRight size={17} />
        </Link>
        <CopyAction key={method} kind="prompt" value={prompt} />
      </div>
      <details className="prompt">
        <summary>View setup prompt</summary>
        <p>{prompt}</p>
      </details>
    </>
  );
}
