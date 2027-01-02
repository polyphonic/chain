export async function initializeGuide() {
  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => [...document.querySelectorAll(selector)];
  let viewer;
  const logoLinks = $("#logo-links");
  $(".wordmark").oncontextmenu = (event) => {
    if (!logoLinks.showPopover) {
      return;
    }
    event.preventDefault();
    logoLinks.showPopover();
    const logo = event.currentTarget.getBoundingClientRect();
    const x = event.clientX || logo.left;
    const y = event.clientY || logo.bottom;
    logoLinks.style.left = `${Math.max(0, Math.min(x, innerWidth - logoLinks.offsetWidth))}px`;
    logoLinks.style.top = `${Math.max(0, Math.min(y, innerHeight - logoLinks.offsetHeight))}px`;
    logoLinks.querySelector("a").focus();
  };
  logoLinks.querySelector("a").onclick = () => logoLinks.hidePopover();
  const tokens = await fetch("./tokens.json").then((r) => {
    if (!r.ok) {
      throw new Error("Tokens unavailable");
    }
    return r.json();
  });
  const purposes = {
    canvas: "Page background",
    surface: "Resting surface",
    text: "Primary text",
    secondary: "Secondary text",
    accent: "Focus & selection",
    controlBorder: "Input boundary",
    success: "Completed action",
    danger: "Failure / destructive",
    warning: "Attention required",
    info: "Informative status",
  };
  let toastTimer;
  function toast(message) {
    $("#toast").textContent = message;
    $("#toast").hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      $("#toast").hidden = true;
    }, 3200);
  }
  async function copy(value, label) {
    try {
      await navigator.clipboard.writeText(value);
      toast(`${label} copied.`);
    } catch {
      toast(`Couldn’t copy. Select and copy ${label.toLowerCase()} manually.`);
    }
  }
  function mode() {
    return document.documentElement.dataset.theme;
  }
  function setTheme(value) {
    document.documentElement.dataset.theme = value;
    $("#theme-toggle").setAttribute(
      "aria-label",
      `Switch to ${value === "dark" ? "light" : "dark"} appearance`
    );
    try {
      localStorage.setItem("chain-guide-theme", value);
    } catch {
      // The appearance still applies to this page when storage is unavailable.
    }
    renderPalette();
    renderTokenTable();
  }
  function themeName(value) {
    return value === "silver" ? "999" : "18K";
  }
  function renderPalette() {
    const pairs = [
      ["Canvas", "canvas"],
      ["Graphite", "surface"],
      ["Text", "text"],
      ["Secondary", "secondary"],
      [`${themeName(metal())} accent`, "accent"],
    ];
    $("#palette").replaceChildren(
      ...pairs.map(([name, key]) => {
        const b = document.createElement("button");
        b.className = "swatch";
        b.setAttribute("aria-label", `Copy ${name} ${palette()[key]}`);
        b.innerHTML = `<span class="swatch-color" style="background:${palette()[key]}"></span><strong>${name}</strong><code>${palette()[key]}</code>`;
        b.onclick = () => copy(palette()[key], name);
        return b;
      })
    );
  }
  try {
    const saved = localStorage.getItem("chain-guide-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.dataset.theme = saved;
    }
  } catch {
    // Keep the document's default appearance.
  }
  setTheme(mode());
  $("#theme-toggle").onclick = () =>
    setTheme(mode() === "dark" ? "light" : "dark");
  function renderTokenTable() {
    if (!$("#color-table")) {
      return;
    }
    const dark = { ...tokens.dark, ...tokens.themes[metal()].dark },
      light = { ...tokens.light, ...tokens.themes[metal()].light };
    $("#color-table").innerHTML = Object.entries(purposes)
      .map(
        ([key, label]) =>
          `<tr><td>${key}</td><td><code>${dark[key]}</code></td><td><code>${light[key]}</code></td><td>${label}</td></tr>`
      )
      .join("");
  }
  renderTokenTable();
  function metal() {
    return document.documentElement.dataset.metal || "gold";
  }
  function palette() {
    return { ...tokens[mode()], ...tokens.themes[metal()][mode()] };
  }
  function updateArtwork(value) {
    for (const img of $$("[data-metal-image]")) {
      const kind = img.dataset.metalImage;
      img.src =
        kind === "flat"
          ? `assets/chain-mark-${value === "gold" ? "flat-gold" : "silver"}.svg`
          : `assets/chain-${kind === "avatar" ? "avatar-" : ""}${value}.png`;
      img.alt = `Chain ${themeName(value)} ${kind === "flat" ? "brand mark" : "polished product icon"}`;
    }
    $("#current-avatar-download").href =
      `assets/chain-avatar-${value}-4096.png`;
    document.querySelector('link[rel="icon"]').href =
      `assets/chain-mark-${value === "gold" ? "flat-gold" : "silver"}.svg`;
    viewer?.setSilver(value === "silver");
  }
  function setMetal(value) {
    document.documentElement.dataset.metal = value;
    try {
      localStorage.setItem("chain-guide-metal", value);
    } catch {
      // The theme still applies to this page when storage is unavailable.
    }
    for (const name of ["gold", "silver"]) {
      $(`#metal-${name}`).setAttribute("aria-pressed", String(name === value));
    }
    $("#metal-caption").textContent = `/ ${themeName(value)}`;
    $("#finish-viewer").textContent = value === "gold" ? "999" : "18K";
    updateArtwork(value);
    renderPalette();
    renderTokenTable();
  }
  try {
    const saved = localStorage.getItem("chain-guide-metal");
    if (saved === "silver" || saved === "gold") {
      document.documentElement.dataset.metal = saved;
    }
  } catch {
    // Keep the document's default theme.
  }
  $("#metal-gold").onclick = () => setMetal("gold");
  $("#metal-silver").onclick = () => setMetal("silver");
  setMetal(metal());

  $("#icon-gallery").innerHTML = [
    "key",
    "vault",
    "authenticator",
    "card",
    "note",
    "folder",
  ]
    .map(
      (name) =>
        `<div class="icon-tile"><svg class="icon" aria-hidden="true"><use href="assets/icons/sprite.svg#${name}"/></svg><span>${name[0].toUpperCase() + name.slice(1)}</span></div>`
    )
    .join("");

  const menu = $("#menu-toggle");
  function closeMenu() {
    menu.setAttribute("aria-expanded", "false");
    menu.setAttribute("aria-label", "Open navigation");
    $("#navigation").classList.remove("open");
  }
  menu.onclick = () => {
    const open = menu.getAttribute("aria-expanded") !== "true";
    menu.setAttribute("aria-expanded", String(open));
    menu.setAttribute(
      "aria-label",
      open ? "Close navigation" : "Open navigation"
    );
    $("#navigation").classList.toggle("open", open);
  };
  for (const a of $$("nav a")) {
    a.addEventListener("click", closeMenu);
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeMenu();
    }
  });

  $("#start-viewer").onclick = async () => {
    const button = $("#start-viewer");
    button.disabled = true;
    button.textContent = "Loading…";
    try {
      if (viewer) {
        viewer.resume();
      } else {
        const { createLogoViewer } = await import(
          /* @vite-ignore */ new URL(
            "./geometry/logo-viewer.js",
            document.baseURI
          ).href
        );
        viewer = await createLogoViewer($("#logo-viewer"), {
          onStatus: (message) => {
            $("#viewer-status").textContent = message;
          },
        });
      }
      viewer.setSilver(metal() === "silver");
      $(".hero-poster").hidden = true;
      button.hidden = true;
      $(".live-tools").hidden = false;
    } catch {
      toast("3D is unavailable in this browser. The still logo is shown.");
      $("#viewer-status").textContent =
        "Still image shown because 3D is unavailable.";
    } finally {
      button.disabled = false;
      button.innerHTML = 'Rotate logo <span aria-hidden="true">↗</span>';
    }
  };
  $("#reset-viewer").onclick = () => viewer?.reset();
  $("#finish-viewer").onclick = () =>
    setMetal(metal() === "gold" ? "silver" : "gold");
  $("#stop-viewer").onclick = () => {
    viewer?.pause();
    $(".hero-poster").hidden = false;
    $(".live-tools").hidden = true;
    $("#start-viewer").hidden = false;
    $("#start-viewer").focus();
  };

  const items = [
    {
      name: "Example account",
      user: "demo@example.com",
      site: "https://example.com",
      secret: "Demo-only!42-Chain",
      icon: "key",
    },
    {
      name: "Development token",
      user: "sandbox@example.org",
      site: "https://example.org",
      secret: "synthetic-token-0123",
      icon: "authenticator",
    },
    {
      name: "Test login",
      user: "test@example.net",
      site: "https://example.net",
      secret: "Example-only!789",
      icon: "key",
    },
  ];
  let selected = 0,
    revealed = false,
    deleted = false;
  function current() {
    return items[selected];
  }
  function renderItems() {
    const query = $("#demo-search").value.toLowerCase();
    $("#demo-items").innerHTML = items
      .map((item, index) => ({ item, index }))
      .filter(
        ({ item, index }) =>
          !(index === 0 && deleted) &&
          `${item.name} ${item.user}`.toLowerCase().includes(query)
      )
      .map(
        ({ item, index }) =>
          `<button class="demo-row" data-index="${index}" aria-pressed="${index === selected}"><svg class="icon" aria-hidden="true"><use href="assets/icons/sprite.svg#${item.icon}"/></svg><span>${item.name}<small>${item.user}</small></span></button>`
      )
      .join("");
    $(".empty-demo").hidden = $("#demo-items").children.length !== 0;
    for (const b of $$(".demo-row")) {
      b.onclick = selectDemo;
    }
  }
  function selectDemo(event) {
    selected = Number(event.currentTarget.dataset.index);
    revealed = false;
    renderItems();
    renderDetail();
  }
  function renderDetail() {
    $("#demo-name").textContent = current().name;
    $("#demo-username").textContent = current().user;
    $("#demo-site").textContent = current().site;
    $("#demo-password").textContent = revealed
      ? current().secret
      : "••••••••••••••••";
    $("#reveal-password").setAttribute("aria-pressed", String(revealed));
    $("#reveal-password").setAttribute(
      "aria-label",
      `${revealed ? "Hide" : "Show"} example password`
    );
  }
  $("#demo-search").oninput = renderItems;
  $("#reveal-password").onclick = () => {
    revealed = !revealed;
    renderDetail();
  };
  $("#copy-password").onclick = () =>
    copy(current().secret, "Example password");
  $("#copy-username").onclick = () => copy(current().user, "Example username");
  $("#save-demo").onclick = () => toast("Example changes saved.");
  $("#cancel-demo").onclick = () => {
    $("#name-demo").value = "Example account";
    toast("Example changes discarded.");
  };
  $("#delete-demo").onclick = () => $("#delete-dialog").showModal();
  $("#keep-item").onclick = () => $("#delete-dialog").close();
  $("#confirm-delete").onclick = () => {
    deleted = true;
    selected = 1;
    revealed = false;
    renderItems();
    renderDetail();
    $("#delete-dialog").close();
    toast("Example account hidden. Reload to restore.");
  };
  renderItems();
  renderDetail();
  const tabs = $$('[role="tab"]');
  function activateTab(tab) {
    for (const t of tabs) {
      const active = t === tab;
      t.setAttribute("aria-selected", String(active));
      t.tabIndex = active ? 0 : -1;
      $(`#${t.getAttribute("aria-controls")}`).hidden = !active;
    }
  }
  tabs.forEach((tab, index) => {
    tab.onclick = () => activateTab(tab);
    tab.onkeydown = (e) => {
      let next;
      if (e.key === "ArrowRight") {
        next = (index + 1) % tabs.length;
      } else if (e.key === "ArrowLeft") {
        next = (index + tabs.length - 1) % tabs.length;
      } else if (e.key === "Home") {
        next = 0;
      } else if (e.key === "End") {
        next = tabs.length - 1;
      } else {
        return;
      }
      e.preventDefault();
      activateTab(tabs[next]);
      tabs[next].focus();
    };
  });
}
