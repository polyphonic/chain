"use client";

import { buttonVariants } from "fumadocs-ui/components/ui/button";
import { Bot, Check, Copy } from "lucide-react";
import type { MouseEvent } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { reportInstallCopy } from "@/lib/measurement";

const styles = {
  command: "copy",
  prompt: "action",
  markdown: buttonVariants({
    variant: "secondary",
    size: "sm",
    className: "gap-2",
  }),
};
const labels = {
  command: "Copy command",
  prompt: "Copy agent prompt",
  markdown: "Copy Markdown",
};

// Some embedded browsers support copying a selection but lack writeText.
function copySelection(value: string) {
  const field = document.createElement("textarea");
  const previous = document.activeElement;
  field.value = value;
  field.readOnly = true;
  field.style.cssText =
    "position:fixed;top:0;left:0;opacity:0;pointer-events:none";
  document.body.append(field);
  try {
    field.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    field.remove();
    if (previous instanceof HTMLElement) {
      previous.focus({ preventScroll: true });
    }
  }
}

export function CopyAction({
  kind,
  value,
}: {
  kind: keyof typeof labels;
  value: string;
}) {
  const [status, setStatus] = useState("");
  const manual = useRef<HTMLTextAreaElement>(null);
  const label = labels[kind];
  const DefaultIcon = kind === "prompt" ? Bot : Copy;
  const Icon = status === "Copied" ? Check : DefaultIcon;

  useEffect(() => {
    if (status === "Copied") {
      const timer = setTimeout(() => setStatus(""), 2500);
      return () => clearTimeout(timer);
    }
    manual.current?.select();
  }, [status]);

  const copy = useCallback(
    async (event: MouseEvent<HTMLButtonElement>) => {
      const button = event.currentTarget;
      try {
        await navigator.clipboard.writeText(value);
      } catch {
        if (!(button.isConnected && button.getClientRects().length)) {
          return;
        }
        if (!copySelection(value)) {
          setStatus("Copy manually");
          manual.current?.select();
          return;
        }
      }
      setStatus("Copied");
      if (kind === "command") {
        reportInstallCopy();
      }
    },
    [kind, value]
  );

  return (
    <>
      <button
        aria-label={label}
        className={styles[kind]}
        onClick={copy}
        title={label}
        type="button"
      >
        <Icon aria-hidden size={kind === "markdown" ? 14 : 18} />
        <span
          aria-live="polite"
          className={kind === "command" && !status ? "sr-only" : ""}
        >
          {status || label}
        </span>
      </button>
      {status === "Copy manually" && (
        <label className="basis-full text-sm">
          Clipboard unavailable. Copy the selected text before pasting.
          <textarea
            className="bg-fd-background mt-2 block w-full rounded-md border p-2"
            readOnly
            ref={manual}
            rows={kind === "command" ? 2 : 5}
            value={value}
          />
        </label>
      )}
    </>
  );
}
