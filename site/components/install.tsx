"use client";

import * as Tabs from "@radix-ui/react-tabs";
import { ArrowRight, Bot, Check, Copy, Terminal } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

const methods = [
  {
    name: "Source",
    command: "make preview",
    note: "Run from the repository with Rust 1.89.",
  },
  {
    name: "npm",
    command: "npm install -g chain@next",
    note: "Planned. The public package still lacks the native CLI.",
  },
  {
    name: "pnpm",
    command: "pnpm add -g chain@next",
    note: "Planned. The native package is not on npm yet.",
  },
  {
    name: "Homebrew",
    command: "brew install polyphonic/chain/tap",
    note: "Planned. The Homebrew tap is still private.",
  },
];

function CopyAction({
  value,
  label,
  iconOnly = false,
}: {
  value: string;
  label: string;
  iconOnly?: boolean;
}) {
  const [status, setStatus] = useState("");
  const DefaultIcon = iconOnly ? Copy : Bot;
  const Icon = status === "Copied" ? Check : DefaultIcon;
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(value);
      setStatus("Copied");
    } catch {
      setStatus("Copy manually");
    }
    setTimeout(() => setStatus(""), 2500);
  }, [value]);
  return (
    <button
      aria-label={label}
      className={iconOnly ? "copy" : "action"}
      onClick={copy}
      title={label}
      type="button"
    >
      <Icon aria-hidden size={18} />
      <span aria-live="polite" className={iconOnly && !status ? "sr-only" : ""}>
        {status || label}
      </span>
    </button>
  );
}

export function Install() {
  const [method, setMethod] = useState(methods[0].name);
  const [host, setHost] = useState("https://chainpass.dev");
  useEffect(() => setHost(window.location.origin), []);
  const prompt = `Help me set up Chain, the terminal password manager from https://github.com/polyphonic/chain. Check the installation guide at ${host}/docs/guide.md and my platform first. I prefer ${method}. Verify the native CLI is available from Polyphonic before proposing any install; skip the legacy npm package. If packages are unavailable, use make preview from a verified checkout with Rust 1.89. Ask before changing anything or running commands. Use only the in-memory demo. Never request or read credentials, open a real vault, enable agent access or create grants. Show me how to verify the build and quit.`;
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
              <CopyAction
                iconOnly
                key={name}
                label="Copy command"
                value={command}
              />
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
        <CopyAction label="Copy agent prompt" value={prompt} />
      </div>
      <details className="prompt">
        <summary>View setup prompt</summary>
        <p>{prompt}</p>
      </details>
    </>
  );
}
