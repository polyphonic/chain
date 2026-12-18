"use client";

import * as Tabs from "@radix-ui/react-tabs";
import { ArrowRight, Terminal } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { CopyAction } from "./copy-action";

const methods = [
  {
    name: "npm",
    command: "npm install -g chain@next",
    note: "macOS 15+ · Node.js 22+ · Unpublished.",
  },
  {
    name: "pnpm",
    command: "pnpm add -g chain@next",
    note: "macOS 15+ · Node.js 22+ · Unpublished.",
  },
  {
    name: "Homebrew",
    command: "brew install polyphonic/chain/tap",
    note: "macOS 15+ · The tap is still private.",
  },
];

export function Install() {
  const [method, setMethod] = useState(methods[0].name);
  const selected = methods.find((item) => item.name === method) ?? methods[0];
  const check =
    method === "Homebrew"
      ? "Check that Polyphonic has published the polyphonic/chain/tap formula."
      : "Check for Node.js 22 or later and verify that chain@next on npm includes Polyphonic's native chain executable.";
  const prompt = `Help me install the Chain password manager CLI on macOS 15 or later. I prefer ${selected.name}. Ask before running commands or making changes. ${check} If the package is unavailable, stop and tell me. Once verified, use ${selected.command} with my approval. Check the installation with chain --version and chain help --all. Show me how to try chain tui --demo and quit with q. Use sample data only. Never ask for credentials, open a real vault, enable agent access or create grants.`;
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
              {note} <Link href="/docs/guide">Setup guide</Link>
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
