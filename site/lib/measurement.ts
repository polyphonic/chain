import { origin } from "./site";

const valid = (value: string | undefined, pattern: RegExp) =>
  value && pattern.test(value) ? value : "";
const gtm = valid(process.env.NEXT_PUBLIC_GTM_ID, /^GTM-[A-Z0-9]+$/u);
const ga = valid(process.env.NEXT_PUBLIC_GA_ID, /^G-[A-Z0-9]+$/u);
const posthog = valid(
  process.env.NEXT_PUBLIC_POSTHOG_KEY,
  /^phc_[a-zA-Z0-9]+$/u
);
const ingest =
  process.env.NEXT_PUBLIC_POSTHOG_REGION === "eu"
    ? "https://eu.i.posthog.com/i/v0/e/"
    : "https://us.i.posthog.com/i/v0/e/";
const preference = "chain.website.measurement";
const consumer = "https://chainpasswords.com";

export function permission() {
  if (location.origin !== origin || !(gtm || ga || posthog)) {
    return "off";
  }
  if (
    navigator.doNotTrack === "1" ||
    ("globalPrivacyControl" in navigator && navigator.globalPrivacyControl)
  ) {
    return "blocked";
  }
  try {
    return localStorage.getItem(preference) === "allow" ? "allow" : "ask";
  } catch {
    return "blocked";
  }
}

export function setPermission(allow: boolean) {
  if (allow) {
    localStorage.setItem(preference, "allow");
  } else {
    localStorage.removeItem(preference);
  }
  location.reload();
}

function dataLayer() {
  const browser = window as Window & { dataLayer?: unknown[] };
  browser.dataLayer ??= [];
  return browser.dataLayer;
}
function tag(..._args: unknown[]) {
  // Google expects an Arguments object for commands and plain objects for GTM events.
  // biome-ignore lint/complexity/noArguments: Google tag command format.
  dataLayer().push(arguments);
}

function loadGoogle() {
  tag("consent", "default", {
    ad_storage: "denied",
    ad_user_data: "denied",
    ad_personalization: "denied",
    analytics_storage: "granted",
  });
  tag("set", "linker", { domains: ["chainpasswords.com", "chainpass.dev"] });
  tag("set", {
    allow_google_signals: false,
    allow_ad_personalization_signals: false,
  });
  if (gtm) {
    dataLayer().push({ "gtm.start": Date.now(), event: "gtm.js" });
  } else {
    tag("js", new Date());
    tag("config", ga, { send_page_view: false });
  }
  const script = document.createElement("script");
  script.async = true;
  script.src = `https://www.googletagmanager.com/${gtm ? `gtm.js?id=${gtm}` : `gtag/js?id=${ga}`}`;
  document.head.append(script);
}

type EventName = "page_view" | "from_consumer" | "to_consumer" | "install_copy";
let current: { path: string; id: string; referrer: string } | undefined;
let started = false;

function track(name: EventName) {
  if (
    !current ||
    location.pathname !== current.path ||
    permission() !== "allow"
  ) {
    return;
  }
  const { path, id, referrer } = current;
  const props = { page_location: origin + path, page_path: path };
  const event = name === "page_view" ? name : `chain_${name}`;
  if (gtm) {
    dataLayer().push({ event, ...props });
  } else if (ga) {
    tag("event", event, props);
  }
  if (posthog) {
    const payload = {
      api_key: posthog,
      event: name === "page_view" ? "$pageview" : name,
      properties: {
        distinct_id: id,
        $host: location.hostname,
        $pathname: path,
        $current_url: props.page_location,
        $geoip_disable: true,
        $process_person_profile: false,
        ...(referrer === consumer && {
          $referring_domain: "chainpasswords.com",
        }),
      },
    };
    fetch(ingest, {
      method: "POST",
      body: JSON.stringify(payload),
      credentials: "omit",
      keepalive: true,
      referrerPolicy: "no-referrer",
      headers: { "Content-Type": "application/json" },
    }).catch(() => {
      /* Analytics must not interrupt navigation. */
    });
  }
}

export function visit(path: string | undefined) {
  if (!path || permission() !== "allow") {
    current = undefined;
    return;
  }
  if (path === current?.path) {
    return;
  }
  // Next.js keeps the layout between routes. Only the first view has an external referrer.
  const referrer = started
    ? origin
    : document.referrer && new URL(document.referrer).origin;
  current = { path, referrer, id: crypto.randomUUID() };
  if (gtm || ga) {
    tag("set", {
      page_location: origin + path,
      page_path: path,
      page_referrer: referrer,
    });
    if (!started) {
      loadGoogle();
    }
  }
  started = true;
  track("page_view");
  if (referrer === consumer) {
    track("from_consumer");
  }
}

export function reportInstallCopy() {
  track("install_copy");
}

export function reportLink(event: MouseEvent) {
  const link = event.target instanceof Element && event.target.closest("a");
  if (link && link.origin === consumer) {
    track("to_consumer");
  }
}
