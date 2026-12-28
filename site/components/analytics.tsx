"use client";

import { usePathname } from "next/navigation";
import type { ChangeEvent } from "react";
import { useCallback, useEffect, useState } from "react";
import {
  permission,
  reportLink,
  setPermission,
  visit,
} from "@/lib/measurement";

export function Analytics({ paths }: { paths: string[] }) {
  const path = usePathname();
  useEffect(() => {
    // Never send an arbitrary address typed into a 404 page.
    visit(paths.includes(path) ? path : undefined);
    if (permission() !== "allow") {
      return;
    }
    document.addEventListener("click", reportLink);
    return () => document.removeEventListener("click", reportLink);
  }, [path, paths]);
  return null;
}

export function Consent() {
  const [status, setStatus] = useState<ReturnType<typeof permission>>("off");
  useEffect(() => setStatus(permission()), []);
  const change = useCallback((event: ChangeEvent<HTMLInputElement>) => {
    try {
      setPermission(event.target.checked);
    } catch {
      setStatus("blocked");
    }
  }, []);
  if (status === "off") {
    return <p>Analytics are off on this site.</p>;
  }
  if (status === "blocked") {
    return (
      <p>
        Analytics are off because of your browser’s privacy or storage settings.
      </p>
    );
  }
  return (
    <label className="flex min-h-12 cursor-pointer items-center gap-3">
      <input
        checked={status === "allow"}
        className="size-5"
        onChange={change}
        type="checkbox"
      />
      Share website analytics on this browser
    </label>
  );
}
