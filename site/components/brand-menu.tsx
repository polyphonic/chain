"use client";

import { ContextMenu } from "@base-ui/react/context-menu";
import { BookOpen, Check, Download } from "lucide-react";
import Image from "next/image";
import Link from "next/link";
import { useTheme } from "next-themes";
import type { ComponentProps, KeyboardEvent, TouchEvent } from "react";
import { useCallback, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { version } from "../../packaging/brand/releases.json";
import { Logo } from "./brand-logo";

type Mark = "Wordmark" | "Logo";
type Status = Mark | "failed" | null;

async function svgText(src: string) {
  const response = await fetch(src);
  const type = response.headers.get("content-type");
  if (!(response.ok && type?.startsWith("image/svg+xml"))) {
    throw new Error("SVG unavailable");
  }
  return response.text();
}

async function copySvg(src: string) {
  // WebKit needs the clipboard write to start during the original gesture.
  if (typeof ClipboardItem === "function" && navigator.clipboard?.write) {
    const text = svgText(src).then(
      (svg) => new Blob([svg], { type: "text/plain" })
    );
    await navigator.clipboard.write([
      new ClipboardItem({ "text/plain": text }),
    ]);
  } else {
    await navigator.clipboard.writeText(await svgText(src));
  }
}

function CopyMark({
  name,
  file,
  onResult,
}: {
  name: Mark;
  file: string;
  onResult: (status: Status) => void;
}) {
  const src = `/brand/assets/chain-${file}.svg`;
  const copy = useCallback(async () => {
    try {
      await copySvg(src);
      onResult(name);
    } catch {
      onResult("failed");
    }
  }, [name, onResult, src]);

  return (
    <ContextMenu.Item onClick={copy}>
      <span className="brand-preview">
        <Image
          alt=""
          height={26}
          src={src}
          unoptimized
          width={name === "Logo" ? 26 : 100}
        />
      </span>
      <span>
        Copy {name.toLowerCase()}
        <span className="sr-only"> as SVG</span>
      </span>
    </ContextMenu.Item>
  );
}

export function BrandMenu({ className, href = "/" }: ComponentProps<"a">) {
  const trigger = useRef<HTMLAnchorElement>(null);
  const popup = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const [status, setStatus] = useState<Status>(null);
  const { resolvedTheme } = useTheme();
  const dark = resolvedTheme === "dark";
  const dismiss = useCallback(() => setOpen(false), []);

  const shortcut = useCallback((event: KeyboardEvent) => {
    if (
      event.key === "ContextMenu" ||
      (event.shiftKey && event.key === "F10")
    ) {
      event.preventDefault();
      setOpen(true);
    }
  }, []);

  const focusFirst = useCallback((visible: boolean) => {
    if (visible) {
      popup.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    }
  }, []);

  // A long press on a link can still synthesize a click on release.
  const finishTouch = useCallback(
    (event: TouchEvent) => {
      if (open && event.cancelable) {
        event.preventDefault();
      }
    },
    [open]
  );

  useEffect(() => {
    if (!status) {
      return;
    }
    const timeout = setTimeout(() => setStatus(null), 3500);
    return () => clearTimeout(timeout);
  }, [status]);

  return (
    <ContextMenu.Root
      onOpenChange={setOpen}
      onOpenChangeComplete={focusFirst}
      open={open}
    >
      <ContextMenu.Trigger
        render={
          <Link
            aria-expanded={open}
            aria-haspopup="menu"
            aria-keyshortcuts="Shift+F10 ContextMenu"
            className={className}
            href={href}
            onKeyDown={shortcut}
            onTouchEnd={finishTouch}
            ref={trigger}
          >
            <Logo />
          </Link>
        }
      />
      <ContextMenu.Portal>
        <ContextMenu.Backdrop
          className="fixed inset-0 z-50"
          onClick={dismiss}
        />
        <ContextMenu.Positioner
          anchor={trigger}
          className="z-50"
          collisionPadding={8}
          sideOffset={6}
        >
          <ContextMenu.Popup
            aria-label="Chain brand"
            className="brand-menu select-none"
            finalFocus={trigger}
            ref={popup}
          >
            <div className="brand-previews">
              <CopyMark
                file={dark ? "lockup-white" : "lockup-black"}
                name="Wordmark"
                onResult={setStatus}
              />
              <CopyMark
                file={dark ? "mark-white" : "mark-mono"}
                name="Logo"
                onResult={setStatus}
              />
            </div>
            <ContextMenu.Separator />
            <ContextMenu.LinkItem
              closeOnClick
              download={`chain-brand-kit-v${version}.zip`}
              href="/brand/downloads/chain-brand-kit.zip"
            >
              <Download aria-hidden size={16} /> Download brand assets
            </ContextMenu.LinkItem>
            <ContextMenu.LinkItem closeOnClick href="/brand/">
              <BookOpen aria-hidden size={16} /> Brand guidelines
            </ContextMenu.LinkItem>
          </ContextMenu.Popup>
        </ContextMenu.Positioner>
      </ContextMenu.Portal>
      {status &&
        createPortal(
          <div className="brand-status" role="status">
            {status === "failed" ? (
              "Couldn’t copy. Download the brand assets instead."
            ) : (
              <>
                <Check aria-hidden size={16} />
                {status} copied.
              </>
            )}
          </div>,
          document.body
        )}
    </ContextMenu.Root>
  );
}
