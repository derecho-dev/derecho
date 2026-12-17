(() => {
  // 1. Theme toggle persisted in localStorage
  const root = document.documentElement;
  const saved = localStorage.getItem("derecho_theme");
  if (saved === "light" || saved === "dark") {
    root.setAttribute("data-theme", saved);
  }

  const toggleBtn = document.getElementById("theme-toggle");
  const isDark = () => {
    const attr = root.getAttribute("data-theme");
    if (attr === "dark") return true;
    if (attr === "light") return false;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  };

  let renderMainChart = null;
  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      const next = isDark() ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("derecho_theme", next);
      if (renderMainChart) renderMainChart(-1);
      renderSparklines();
    });
  }

  // 1b. Borderless three-dot action menu (header kebab)
  document.querySelectorAll(".kebab-wrap").forEach((wrap) => {
    const trigger = wrap.querySelector(".kebab-trigger");
    const flyout = wrap.querySelector(".kebab-flyout");
    if (!trigger || !flyout) return;
    const items = () => Array.from(flyout.querySelectorAll(".kebab-item"));
    const setOpen = (open) => {
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
      flyout.hidden = !open;
    };
    trigger.addEventListener("click", (e) => {
      e.stopPropagation();
      setOpen(flyout.hidden);
    });
    trigger.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") {
        if (flyout.hidden && e.key === "ArrowDown") {
          e.preventDefault();
          setOpen(true);
          items()[0]?.focus();
        }
      }
    });
    flyout.addEventListener("keydown", (e) => {
      const list = items();
      if (!list.length) return;
      const idx = list.indexOf(document.activeElement);
      if (e.key === "ArrowDown") {
        e.preventDefault();
        list[(idx + 1) % list.length].focus();
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        list[(idx - 1 + list.length) % list.length].focus();
      } else if (e.key === "Home") {
        e.preventDefault();
        list[0].focus();
      } else if (e.key === "End") {
        e.preventDefault();
        list[list.length - 1].focus();
      }
    });
    flyout.addEventListener("click", (e) => {
      if (e.target.closest(".kebab-item")) setOpen(false);
    });
    document.addEventListener("click", (e) => {
      if (!flyout.hidden && !wrap.contains(e.target)) setOpen(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !flyout.hidden) {
        setOpen(false);
        trigger.focus();
      }
    });
    wrap.addEventListener("focusout", (e) => {
      if (!flyout.hidden && e.relatedTarget && !wrap.contains(e.relatedTarget)) {
        setOpen(false);
      }
    });
  });

  // 2. Site switcher (preserves active KPI slice page if on /sites/{id}/{slice})
  const siteSelect = document.getElementById("site-select");
  if (siteSelect) {
    siteSelect.addEventListener("change", () => {
      const cur = new URL(window.location.href);
      const hours = cur.searchParams.get("hours");
      const sliceMatch = cur.pathname.match(/^\/sites\/[^/]+\/([^/]+)$/);
      let next;
      if (sliceMatch && siteSelect.value && siteSelect.value !== "all") {
        next = new URL(
          `/sites/${encodeURIComponent(siteSelect.value)}/${sliceMatch[1]}`,
          window.location.origin,
        );
      } else {
        next = new URL("/", window.location.origin);
        if (siteSelect.value && siteSelect.value !== "all") {
          next.searchParams.set("site", siteSelect.value);
        }
      }
      if (hours) next.searchParams.set("hours", hours);
      for (const k of ["end", "live"])
        if (cur.searchParams.has(k)) next.searchParams.set(k, cur.searchParams.get(k));
      if (siteSelect.value !== "all" && cur.searchParams.has("tab"))
        next.searchParams.set("tab", cur.searchParams.get("tab"));
      window.location.href = next.toString();
    });
  }

  // 3. Format relative timestamps in recent activity table
  function formatTimestamps(scope) {
    // 3b. Format byte counts in AI requests table
    scope.querySelectorAll("[data-bytes]").forEach((el) => {
      const b = Number(el.dataset.bytes || "0");
      if (b >= 1024 * 1024) el.textContent = `${(b / (1024 * 1024)).toFixed(1)} MB`;
      else if (b >= 1024) el.textContent = `${(b / 1024).toFixed(1)} KB`;
      else el.textContent = `${b} B`;
    });
    scope.querySelectorAll("[data-exact]").forEach((el) => {
      el.textContent = new Date(+el.dataset.exact * 1000).toLocaleString(undefined, {
        month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit",
      });
    });
    const nowSec = Math.floor(Date.now() / 1000);
    scope.querySelectorAll("[data-ts]").forEach((el) => {
      const ts = Number(el.dataset.ts || "0");
      if (!ts) return;
      const diff = Math.max(0, nowSec - ts);
      if (diff < 60) el.textContent = `${diff}s ago`;
      else if (diff < 3600) el.textContent = `${Math.floor(diff / 60)}m ago`;
      else if (diff < 86400) el.textContent = `${Math.floor(diff / 3600)}h ago`;
      else el.textContent = `${Math.floor(diff / 86400)}d ago`;
    });
  }
  formatTimestamps(document);

  // Keep the chart and expanded details mounted across report views.
  const rail = document.querySelector(".funnel-rail");
  if (rail) {
    const list = rail.querySelector(".funnel-list");
    const choices = [...list.querySelectorAll("button")];
    const inactive = rail.querySelector(".idle-funnels");
    const selectFunnel = (item) => {
      for (const choice of choices) {
        choice.setAttribute("aria-pressed", String(choice === item));
        document.getElementById(choice.getAttribute("aria-controls")).hidden = choice !== item;
      }
    };
    for (const item of choices) item.onclick = () => selectFunnel(item);
    if (inactive) inactive.onclick = () => {
      const opening = inactive.getAttribute("aria-expanded") !== "true";
      inactive.setAttribute("aria-expanded", String(opening));
      const idle = choices.filter((choice) => choice.hasAttribute("data-inactive"));
      if (!opening && idle.some((choice) => choice.getAttribute("aria-pressed") === "true"))
        selectFunnel(choices[0]);
      for (const choice of idle) choice.hidden = !opening;
      list.scrollTop = opening ? idle[0].offsetTop - choices[0].offsetTop : 0;
    };
  }

  const tabs = [...document.querySelectorAll(".report-tabs a")];
  const recentEl = document.getElementById("recent");
  let reportTab = "overview", onReportTab;
  let pendingFeed;
  function feedKey(url) {
    return ["activity", "rpage"].map((k) => url.searchParams.get(k)).join("/");
  }
  let loadedFeed = feedKey(new URL(location.href));
  async function loadFeed(url) {
    pendingFeed?.abort();
    const request = pendingFeed = new AbortController();
    try {
      const res = await fetch(url, { credentials: "same-origin", signal: request.signal });
      if (!res.ok) throw new Error("Activity unavailable");
      const doc = new DOMParser().parseFromString(await res.text(), "text/html");
      const next = doc.getElementById("recent");
      if (request.signal.aborted) return;
      if (!next) throw new Error("Missing activity");
      recentEl.replaceChildren(...next.childNodes);
      formatTimestamps(recentEl);
      loadedFeed = feedKey(url);
      history.replaceState(null, "", url);
      updateTabLinks();
    } catch (_) {
      if (!request.signal.aborted) location.assign(url);
    }
  }
  recentEl?.addEventListener("click", (e) => {
    const link = e.target.closest(".segmented a, .pager a");
    if (!link || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    loadFeed(new URL(link.href));
  });

  function tabUrl(url, tab) {
    if (tab === "overview") url.searchParams.delete("tab");
    else url.searchParams.set("tab", tab);
    return url;
  }
  function updateTabLinks() {
    for (const link of tabs) {
      const url = new URL(location.href);
      url.hash = "";
      link.href = tabUrl(url, link.dataset.tab);
      if (link.dataset.tab === reportTab) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
    if (!tabs.length) return;
    for (const link of document.querySelectorAll(".topbar .segmented a, .filter-bar a"))
      link.href = tabUrl(new URL(link.href), reportTab);
  }
  function showReportTab() {
    pendingFeed?.abort();
    const url = new URL(location.href);
    const legacy = { "#recent": "activity", "#ai-activity": "ai", "#funnels": "conversions" };
    const tab = url.searchParams.get("tab") || legacy[url.hash];
    reportTab = tabs.some((a) => a.dataset.tab === tab) ? tab : "overview";
    if (legacy[url.hash]) url.hash = "";
    history.replaceState(null, "", tabUrl(url, reportTab));
    updateTabLinks();
    for (const panel of document.querySelectorAll("[data-panel]"))
      panel.hidden = !panel.dataset.panel.split(" ").includes(reportTab);
    if (reportTab === "activity" && loadedFeed !== feedKey(url)) loadFeed(url);
    onReportTab?.();
  }
  if (tabs.length) {
    for (const link of tabs) link.onclick = (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      if (reportTab === link.dataset.tab) return;
      history.pushState(null, "", link.href);
      showReportTab();
    };
    window.addEventListener("popstate", showReportTab);
    showReportTab();
  }

  // 3b2. Manual d.js probe trigger on Fleet Health & Settings
  const probeBtn = document.getElementById("probe-btn");
  if (probeBtn) {
    probeBtn.addEventListener("click", async () => {
      probeBtn.disabled = true;
      probeBtn.textContent = "Checking...";
      try {
        await fetch("/api/v1/probe", { method: "POST", credentials: "same-origin" });
        window.location.reload();
      } catch (_) {
        probeBtn.disabled = false;
        probeBtn.textContent = "Check d.js";
      }
    });
  }

  // 3b3. Webhook test trigger on Settings
  const whTestBtn = document.getElementById("webhook-test-btn");
  const whTestStatus = document.getElementById("webhook-test-status");
  if (whTestBtn) {
    whTestBtn.addEventListener("click", async () => {
      whTestBtn.disabled = true;
      whTestBtn.textContent = "Sending...";
      if (whTestStatus) whTestStatus.textContent = "";
      try {
        const res = await fetch("/api/v1/webhooks/test", {
          method: "POST",
          credentials: "same-origin",
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        const results = Array.isArray(data) ? data : data.results || [];
        const delivered = results.filter((r) => r.ok).length;
        const total = results.length;
        if (whTestStatus) {
          whTestStatus.textContent = `Delivered ${delivered}/${total}`;
        }
      } catch (err) {
        if (whTestStatus) whTestStatus.textContent = `Failed: ${err.message}`;
      } finally {
        whTestBtn.disabled = false;
        whTestBtn.textContent = "Send test";
      }
    });
  }

  // 3b4. Copy snippet buttons on Settings
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    let resetTimer = null;
    btn.addEventListener("click", async () => {
      const text = btn.dataset.copy || "";
      if (!text) return;
      let copied = false;
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
          copied = true;
        }
      } catch (_) {}
      if (!copied) {
        try {
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          copied = document.execCommand("copy");
          document.body.removeChild(ta);
        } catch (_) {}
      }
      if (resetTimer) clearTimeout(resetTimer);
      btn.textContent = copied ? "Copied" : "Copy failed";
      resetTimer = setTimeout(() => {
        btn.textContent = "Copy";
      }, 1400);
    });
  });

  // 3c. Cross-property mini sparklines + continuous time-bucket densification
  const getVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

  function traceMonotoneSpline(ctx, coords) {
    const n = coords.length;
    if (n === 0) return;
    ctx.moveTo(coords[0][0], coords[0][1]);
    if (n === 1) return;
    if (n === 2) {
      ctx.lineTo(coords[1][0], coords[1][1]);
      return;
    }
    const dx = new Array(n - 1);
    const dy = new Array(n - 1);
    const slopes = new Array(n - 1);
    for (let i = 0; i < n - 1; i++) {
      dx[i] = coords[i + 1][0] - coords[i][0];
      dy[i] = coords[i + 1][1] - coords[i][1];
      slopes[i] = dx[i] !== 0 ? dy[i] / dx[i] : 0;
    }
    const tangents = new Array(n);
    tangents[0] = slopes[0] === 0 ? 0 : slopes[0];
    tangents[n - 1] = slopes[n - 2] === 0 ? 0 : slopes[n - 2];
    for (let i = 1; i < n - 1; i++) {
      if (slopes[i - 1] * slopes[i] <= 0) {
        tangents[i] = 0;
      } else {
        const w1 = dx[i - 1] + 2 * dx[i];
        const w2 = 2 * dx[i - 1] + dx[i];
        tangents[i] = (w1 + w2) / (w1 / slopes[i - 1] + w2 / slopes[i]);
      }
    }
    for (let i = 0; i < n - 1; i++) {
      if (slopes[i] === 0) {
        tangents[i] = 0;
        tangents[i + 1] = 0;
      } else {
        const a = tangents[i] / slopes[i];
        const b = tangents[i + 1] / slopes[i];
        const h = Math.hypot(a, b);
        if (h > 3) {
          const t = 3 / h;
          tangents[i] = t * a * slopes[i];
          tangents[i + 1] = t * b * slopes[i];
        }
      }
    }
    for (let i = 0; i < n - 1; i++) {
      const [x0, y0] = coords[i];
      const [x1, y1] = coords[i + 1];
      const seg = dx[i] / 3;
      ctx.bezierCurveTo(x0 + seg, y0 + tangents[i] * seg, x1 - seg, y1 - tangents[i + 1] * seg, x1, y1);
    }
  }

  const strip = document.querySelector(".report-metrics");
  if (strip) {
    const updateEdges = () => {
      strip.classList.toggle("more-left", strip.scrollLeft > 1);
      strip.classList.toggle("more-right", strip.scrollWidth - strip.scrollLeft > strip.clientWidth + 1);
    };
    strip.addEventListener("scroll", updateEdges, { passive: true });
    new ResizeObserver(updateEdges).observe(strip);
    updateEdges();
  }
  const range = document.querySelector(".period");
  const stamp = (seconds) =>
    new Date(seconds * 1000).toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
    });
  function reportUrl() {
    const url = new URL(location.href);
    url.hash = "";
    ["end", "rpage", "live"].forEach((k) => url.searchParams.delete(k));
    return url;
  }
  function inspect(from, end) {
    const url = reportUrl();
    url.searchParams.set("hours", Math.ceil((end - from) / 3600));
    url.searchParams.set("end", end);
    location.assign(url);
  }
  if (range) {
    const { start, end, live } = range.dataset;
    const toggle = range.querySelector("[data-live-toggle]");
    toggle.onchange = () => {
      const url = reportUrl();
      url.searchParams.set("live", toggle.checked);
      location.assign(url);
    };
    range.querySelector("[data-period-label]").textContent =
      stamp(+start) + " – " + (live === "true" ? "now" : stamp(+end - 1));
    const form = document.querySelector("#date-range");
    const floor = Math.floor(Date.now() / 3600000) * 3600;
    const local = (seconds) => {
      const d = new Date(seconds * 1000);
      return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    };
    for (const name of ["start", "end"]) {
      const input = form.elements[name];
      input.min = local(0);
      input.max = local(floor);
      input.value = local(name === "start" ? +start : Math.min(+end, floor));
      input.oninput = () => form.elements.end.setCustomValidity("");
    }
    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const midnight = today.getTime() / 1000;
    const shortcut = document.querySelector("#today");
    shortcut.disabled = midnight >= floor || midnight % 3600 !== 0;
    shortcut.onclick = () => inspect(midnight, floor);
    form.onsubmit = (event) => {
      event.preventDefault();
      const [a, b] = ["start", "end"].map((k) => Date.parse(form.elements[k].value) / 1000);
      if (!(a < b && b - a <= 365 * 86400 && b <= floor)) {
        form.elements.end.setCustomValidity("Choose a later end, up to 365 days after the start.");
        return form.reportValidity();
      }
      inspect(a, b);
    };
  }
  for (const button of document.querySelectorAll(".help")) {
    button.addEventListener("click", () => {
      const note = button.popoverTargetElement,
        rect = button.getBoundingClientRect();
      note.style.left = Math.max(12, Math.min(innerWidth - 332, rect.left - 40)) + "px";
      note.style.top = Math.max(12, Math.min(innerHeight - 220, rect.bottom + 6)) + "px";
    });
  }
  // Compact cards always restore the original server ranking after exploration.
  for (const list of document.querySelectorAll(".meters")) {
    const card = list.closest(".instrument");
    const explore = card.querySelector(".explore");
    const rows = Array.from(list.children);
    if (!explore) continue;
    const fields = [...list.querySelectorAll("[data-old]")];
    for (const field of fields) {
      const old = Number(field.dataset.old),
        change = Number(field.dataset.value) - old;
      const delta = document.createElement("small");
      delta.className = "expanded movement";
      delta.textContent = (change > 0 ? "+" : "") + change.toLocaleString() + " vs prev";
      delta.title = "Previous " + old.toLocaleString();
      field.append(delta);
    }
    if (!fields.length || rows.length < 2) continue;
    const bar = document.createElement("div");
    bar.className = "sort-bar";
    const select = document.createElement("select");
    select.setAttribute("aria-label", "Rank by");
    if (card.classList.contains("provider-card")) {
      const roles = ["assistants", "crawlers", "referrals"];
      for (const role of roles) {
        if (list.querySelector('[data-role="' + role + '"][data-old]'))
          select.add(new Option(({assistants:"Assistant req", crawlers:"Crawler req", referrals:"AI referrals"})[role], role));
      }
      if (select.length > 1) bar.append(select);
    }
    const modes = document.createElement("div");
    modes.className = "sort-modes";
    const [top, changes] = ["Top", "Biggest changes"].map((text) => {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = text;
      modes.append(b);
      return b;
    });
    function sort(movers) {
      top.setAttribute("aria-pressed", String(!movers));
      changes.setAttribute("aria-pressed", String(movers));
      const key = (row) => {
        const cell = select.value ? row.querySelector('[data-role="' + select.value + '"]') : row;
        if (!cell || (movers && !cell.hasAttribute("data-old"))) return -1;
        return movers ? Math.abs(cell.dataset.value - cell.dataset.old) : Number(cell.dataset.value);
      };
      list.append(...[...rows].sort((a, b) => key(b) - key(a)));
    }
    top.onclick = () => sort(false);
    changes.onclick = () => sort(true);
    select.onchange = () => sort(changes.getAttribute("aria-pressed") === "true");
    bar.append(modes);
    explore.append(bar);
    explore.ontoggle = () => {
      if (explore.open) sort(false);
      else list.append(...rows);
    };
  }
  const clientSwitch = document.querySelector(".clients .segmented");
  if (clientSwitch) {
    const lists = [...document.querySelectorAll(".client-list")];
    const controls = lists.map((list) => {
      const button = document.createElement("button");
      button.type = "button";
      const heading = list.querySelector("h3");
      button.textContent = heading.textContent;
      heading.hidden = true;
      clientSwitch.append(button);
      button.onclick = () =>
        lists.forEach((other, i) => {
          other.hidden = list !== other;
          controls[i].setAttribute("aria-pressed", String(list === other));
        });
      return button;
    });
    controls[0]?.click();
    if (!lists.length) clientSwitch.hidden = true;
  }
  if (typeof Intl.DisplayNames === "function") {
    const names = new Intl.DisplayNames(["en"], { type: "region" });
    for (const el of document.querySelectorAll("[data-country]")) {
      const code = el.dataset.country;
      if (!/^[A-Z]{2}$/.test(code)) continue;
      const name = names.of(code);
      if (name && name !== code) {
        const small = document.createElement("small");
        small.textContent = code;
        el.replaceChildren(name, " ", small);
      }
    }
  }
  document
    .querySelectorAll(".role-stats b")
    .forEach((el) => el.classList.toggle("zero", ["0", "—"].includes(el.textContent)));
  const sitesTable = document.querySelector(".sites-table");
  if (sitesTable) {
    const body = sitesTable.tBodies[0];
    const rows = Array.from(body.rows);
    for (const button of sitesTable.querySelectorAll("thead button")) {
      button.onclick = () => {
        const header = button.closest("th");
        const ascending = header.getAttribute("aria-sort") === "descending";
        sitesTable.querySelector("[aria-sort]").removeAttribute("aria-sort");
        header.setAttribute("aria-sort", ascending ? "ascending" : "descending");
        const count = (row) => row.cells[header.cellIndex].dataset.count;
        body.append(...rows.slice().sort((a, b) => {
          const x = count(a), y = count(b);
          // Unavailable metrics sort last in both directions.
          if (x == null || y == null) return Number(x == null) - Number(y == null);
          return ascending ? x - y : y - x;
        }));
      };
    }
    body.addEventListener("click", (e) => {
      if (e.target.closest("a") || window.getSelection()?.toString()) return;
      const link = e.target.closest("tr")?.querySelector("a");
      if (!link) return;
      if (e.ctrlKey || e.metaKey) window.open(link.href, "_blank", "noopener");
      else link.click();
    });
  }

  function densifySeries(rawPoints, hours) {
    if (!rawPoints.length) return [];
    const step = hours <= 168 ? 3600 : hours <= 720 ? 21600 : 86400;
    const start = +range.dataset.start;
    const dense = Array.from({ length: Math.ceil((hours * 3600) / step) }, (_, i) => ({
      hour_ts: start + i * step,
      pageviews: 0,
      ai_crawler_hits: 0,
      bot_hits: 0,
    }));
    for (const point of rawPoints) {
      const bucket = dense[Math.floor((point.hour_ts - start) / step)];
      if (bucket)
        for (const k of ["pageviews", "ai_crawler_hits", "bot_hits"]) bucket[k] += point[k] || 0;
    }
    return dense;
  }

  function renderSparklines() {
    const canvases = document.querySelectorAll("canvas.sparkline");
    if (!canvases.length) return;
    const dpr = window.devicePixelRatio || 1;
    const colors = { bot_hits: "#64748b", ai_crawler_hits: "#a78bfa", pageviews: "#22c55e" };
    canvases.forEach((cv) => {
      const rawPts = JSON.parse(cv.dataset.series || "[]");
      const pts = densifySeries(rawPts, cv.dataset.hours);
      const w = cv.clientWidth, h = cv.clientHeight;
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      const ctx = cv.getContext("2d");
      ctx.scale(dpr, dpr);

      const peak = Math.max(0, ...pts.map((p) => Math.max(p.pageviews, p.ai_crawler_hits, p.bot_hits)));
      if (!peak) {
        ctx.fillStyle = "#4b5563";
        ctx.fillRect(w / 2 - 6, h / 2, 12, 1);
        return;
      }
      const maxVal = Math.max(12, peak * 1.1);
      for (const [name, stroke] of Object.entries(colors)) {
        if (!pts.some((p) => p[name] > 0)) continue;
        const coords = pts.map((p, i) => [
          pts.length === 1 ? w / 2 : 2 + (w - 4) * i / (pts.length - 1),
          h - 2 - (h - 4) * p[name] / maxVal,
        ]);
        ctx.beginPath();
        if (pts.length === 1) {
          ctx.arc(...coords[0], 1.8, 0, Math.PI * 2);
          ctx.fillStyle = stroke;
          ctx.fill();
        } else {
          traceMonotoneSpline(ctx, coords);
          ctx.strokeStyle = stroke;
          ctx.lineWidth = 1.4;
          ctx.lineJoin = "round";
          ctx.stroke();
        }
      }
    });
  }

  renderSparklines();
  window.addEventListener("resize", renderSparklines);

  const canvas = document.getElementById("ts-chart");
  if (!canvas) return;
  const tooltip = document.getElementById("chart-tooltip");
  const labels = {
    traffic: "Pageviews & AI requests",
    other: "Other pageviews",
    views: "Pageviews",
    visitors: "Visitors",
    ai: "AI requests",
    referrals: "AI referrals",
    requests: "Other requests",
    bounce: "Bounce rate",
    duration: "Avg. duration",
    assistants: "Assistants",
    crawlers: "Crawlers",
  };
  const plot = JSON.parse(canvas.dataset.plot);
  const { current, previous, from, end, step, bands } = plot;
  if (canvas.dataset.primaryLabel) labels[canvas.dataset.metricStart] = canvas.dataset.primaryLabel;
  const n = current.length;
  if (!n) return;
  const compare = document.getElementById("compare");
  const resetTraffic = document.getElementById("all-traffic");
  const hasServer = !!document.querySelector('.metric [data-metric="ai"]:enabled');
  const mutedSegments = new Set();
  let legendState;
  const key = document.getElementById("plot-key");
  // Site events follow the same half-open buckets as the bars, even when a
  // bucket has no traffic. Do not merge their timestamps or affect totals.
  const markers = new Map();
  for (const event of plot.annotations || []) {
    if (event.ts < from || event.ts >= end) continue;
    const i = Math.floor((event.ts - from) / step);
    if (!markers.has(i)) markers.set(i, []);
    markers.get(i).push(event);
  }
  if (markers.size) {
    const details = document.createElement("details");
    details.className = "plot-annotations";
    const summary = document.createElement("summary");
    const events = [...markers.values()].flat();
    summary.textContent = events.length === 1 ? "1 annotation" : events.length + " annotations";
    const list = document.createElement("ol");
    for (const event of events) {
      const item = document.createElement("li");
      const time = document.createElement("time");
      const date = new Date(event.ts * 1000);
      time.dateTime = date.toISOString();
      time.textContent = date.toLocaleString();
      const body = document.createElement("span");
      const kind = document.createElement("small");
      kind.textContent = event.kind;
      body.append(kind, event.label);
      if (event.note) {
        const note = document.createElement("p");
        note.textContent = event.note;
        body.append(note);
      }
      item.append(time, body);
      list.append(item);
    }
    details.append(summary, list);
    key.after(details);
  }
  const title = document.getElementById("plot-title");
  const buttons = document.querySelectorAll("button[data-metric]");
  let metric = canvas.dataset.metricStart;
  let hover = -1,
    anchor = -1,
    pointer = -1;
  let x, indexAt;
  const color = (m) =>
    m === "requests"
      ? getVar("--bot")
      : m === "referrals"
        ? getVar("--referral")
        : ["ai", "assistants", "crawlers"].includes(m)
          ? getVar("--ai")
          : getVar("--human");
  const value = (v, m) =>
    v == null ? "—" : v.toLocaleString() + (m === "bounce" ? "%" : m === "duration" ? "s" : "");
  // Keep one point per plotted interval so the scrubber reports exact buckets.
  strip?.querySelectorAll("button[data-metric]").forEach((button) => {
    if (button.disabled) return;
    const m = button.dataset.metric;
    const delta = button.querySelector(".delta");
    const text = delta.textContent.trim();
    delta.textContent = !text
      ? "— No comparison"
      : /^(—|[+-]?0(%|s| pp)?)$/.test(text)
        ? "No change"
        : text + " vs prev";
    const figure = button.querySelector(".kpi-val");
    figure.classList.toggle("zero", /^0s?$/.test(figure.textContent));
    const sample = current.map((b) => b[m] ?? 0);
    // Trim only the empty edge of the preview. Keep the full timeline on the chart.
    const lastPoint = sample.length > 2 && !sample.at(-1) && sample.some(Boolean) ? n - 2 : n - 1;
    const peak = Math.max(1, ...sample);
    const ns = "http://www.w3.org/2000/svg";
    const spark = document.createElementNS(ns, "svg");
    spark.setAttribute("viewBox", "0 0 78 28");
    spark.setAttribute("aria-hidden", "true");
    spark.classList.add("micro");
    if (!sample.some(Boolean)) spark.classList.add("flat");
    const curve = sample.map((v, i) => [
      3 + (72 * i) / Math.max(1, sample.length - 1),
      25 - (22 * v) / peak,
    ]);
    let path = "M" + curve[0];
    for (let i = 1; i <= lastPoint; i++) {
      const [x, y] = curve[i],
        [left, prior] = curve[i - 1];
      const mid = (x + left) / 2;
      path += " C" + mid + " " + prior + " " + mid + " " + y + " " + x + " " + y;
    }
    for (const fill of [true, false]) {
      const trace = document.createElementNS(ns, "path");
      trace.setAttribute("d", fill ? path + " L" + curve[lastPoint][0] + " 26 L3 26 Z" : path);
      spark.append(trace);
    }
    const cursor = document.createElementNS(ns, "line");
    cursor.setAttribute("y2", "28");
    const dot = document.createElementNS(ns, "circle");
    dot.setAttribute("r", "2.7");
    spark.append(cursor, dot);
    button.append(spark);
    const total = figure.textContent, baseline = delta.textContent;
    const hint = button.title;
    const time = new Intl.DateTimeFormat(undefined, {
      month: "short", day: "numeric",
      ...(step < 86400 && { hour: "2-digit", minute: "2-digit", hourCycle: "h23" }),
    });
    let active = -1;
    spark.onpointerenter = spark.onpointermove = (e) => {
      if (e.pointerType === "touch") return;
      const pos = new DOMPoint(e.clientX, e.clientY).matrixTransform(spark.getScreenCTM().inverse());
      const i = Math.round(Math.min(1, Math.max(0, (pos.x - 3) / 72)) * (curve.length - 1));
      if (active === i) return;
      active = i;
      const [cx, cy] = curve[i];
      cursor.setAttribute("x1", cx);
      cursor.setAttribute("x2", cx);
      dot.setAttribute("cx", cx);
      dot.setAttribute("cy", cy);
      spark.classList.add("scrubbing");
      button.title = "";
      figure.textContent = value(current[i][m], m);
      delta.textContent = time.format((from + i * step) * 1000);
    };
    spark.onpointerleave = spark.onpointercancel = () => {
      active = -1;
      spark.classList.remove("scrubbing");
      button.title = hint;
      figure.textContent = total;
      delta.textContent = baseline;
    };
  });
  // Referrals are a subset of views. Use the same disjoint pieces for
  // the bars, hover totals, previous marks and historical band selection.
  function amount(bucket, id) {
    if (id === "other") return Math.max(0, bucket.views - bucket.referrals);
    if (id === "referrals" && resetTraffic) return Math.min(bucket.referrals, bucket.views);
    return bucket[id];
  }
  function segments() {
    if (metric === "traffic" && hasServer) return ["other", "referrals", "ai"];
    if (metric === "traffic" || (metric === "views" && resetTraffic)) return ["other", "referrals"];
    return [metric];
  }
  function stackTotal(bucket, ids) {
    if (ids.length === 1) return amount(bucket, ids[0]);
    return ids.reduce((total, id) => total + amount(bucket, id), 0);
  }
  function paint() {
    const w = canvas.clientWidth,
      h = canvas.clientHeight;
    if (w < 80 || h < 60) return;
    const dpr = devicePixelRatio || 1;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    const aiTimeline = reportTab === "ai";
    const referralLine = aiTimeline && metric !== "referrals" && !!resetTraffic;
    const parts = segments();
    const visible = parts.filter(id => !mutedSegments.has(id));
    const priorLabel = metric === "traffic" || visible.length !== parts.length ? "Previous" :
      "Previous " + labels[metric].replace(/^[A-Z](?![A-Z])/, (letter) => letter.toLowerCase());
    if (title && !title.hidden) {
      title.textContent = metric === "traffic" ? (hasServer ? labels.traffic : "Pageviews over time")
        : referralLine ? labels[metric] + " & AI referrals" : labels[metric] + " over time";
      canvas.setAttribute("aria-label", title.textContent + ". Use arrows to inspect, Shift and arrows to select, Enter to open.");
    }
    const comparable = visible.every(id =>
      ["ai", "requests", "assistants", "crawlers"].includes(id) ? plot.server : plot.same);
    const priorValues = previous && comparable && visible.length
      ? previous.map(b => stackTotal(b, visible)) : [];
    const hasPrev = priorValues.some(v => v != null);
    compare.parentNode.hidden = !hasPrev;
    const showPrev = hasPrev && compare.checked;
    const bandKey = visible[0] === "views" ? "other+referrals" : visible.join("+");
    const band = bands?.[bandKey] || [];
    const typical = band.some((b, i) => b && b[1] > b[0] && (band[i - 1] || band[i + 1]));
    const totals = current.map(b => stackTotal(b, visible));
    const max = Math.max(
      3,
      ...totals,
      ...(referralLine ? current.map((b) => b.referrals) : []),
      ...(showPrev ? priorValues : []),
      ...(typical ? band.map((b) => b?.[1] || 0) : []),
    );
    const power = 10 ** Math.floor(Math.log10(max / 4));
    const tick = Math.max(
      1,
      [1, 2, 2.5, 5, 10].map((v) => v * power).find((v) => v >= max / 4 && Number.isInteger(v)) ||
        Math.ceil(max / 4),
    );
    const count = Math.ceil(max / tick);
    ctx.font = "12px system-ui";
    const axis = (v) =>
      new Intl.NumberFormat(undefined, { notation: "compact" }).format(v) +
      (metric === "bounce" ? "%" : metric === "duration" ? "s" : "");
    const left = ctx.measureText(axis(tick * count)).width + 16,
      right = w - 12,
      base = h - 34;
    const slot = (right - left) / n;
    x = (i) => left + (i + 0.5) * slot;
    indexAt = (e) =>
      Math.max(
        0,
        Math.min(n - 1, Math.floor((e.clientX - canvas.getBoundingClientRect().left - left) / slot)),
      );
    const y = (v) => base - ((base - 14) * v) / (tick * count);
    const muted = getVar("--muted"),
      grid = getVar("--grid");
    ctx.fillStyle = muted;
    ctx.textAlign = "right";
    for (let i = 0; i <= count; i++) {
      ctx.fillText(axis(i * tick), left - 9, y(i * tick) + 4);
      ctx.beginPath();
      ctx.strokeStyle = grid;
      ctx.setLineDash(i ? [2, 5] : []);
      ctx.moveTo(left, y(i * tick));
      ctx.lineTo(right, y(i * tick));
      ctx.stroke();
    }
    ctx.setLineDash([]);
    const capacity = Math.max(2, Math.floor((right - left) / (step === 21600 ? 125 : 88)));
    // Anchor ticks on the newest bucket so its time is visible at every width.
    const stride = Math.max(n === 24 && step === 3600 ? 3 : 1, Math.ceil(n / capacity));
    for (let i = (n - 1) % stride; i < n; i += stride) {
      const time = new Date((from + i * step) * 1000);
      const opts =
        step >= 86400
          ? { month: "short", day: "numeric" }
          : end - from <= 86400
            ? { hour: "numeric", minute: "2-digit" }
            : {
                weekday: "short",
                hour: "numeric",
                ...(end - from > 604800 ? { day: "numeric", month: "short" } : {}),
              };
      const label = time.toLocaleString(undefined, opts);
      const half = ctx.measureText(label).width / 2;
      ctx.textAlign = "center";
      ctx.fillText(label, Math.max(left + half, Math.min(right - half, x(i))), h - 9);
    }
    const ghost = getVar("--text-muted"), slate = "#8494aa";
    const layers = visible.map(id => ({
      id, tone: color(id), alpha: ({other: .88, views: .88, referrals: .92, ai: .90})[id] ?? 1,
    }));
    const group = Math.min(slot * 0.78, 68);
    const bar = group * 0.88;
    if (anchor >= 0 && hover >= 0) {
      ctx.fillStyle = grid;
      ctx.fillRect(
        x(Math.min(anchor, hover)) - slot / 2,
        10,
        (Math.abs(anchor - hover) + 1) * slot,
        base - 10,
      );
    }
    if (typical) {
      // Interpolate both edges identically, stopping at gaps in the history.
      ctx.fillStyle = "rgba(132,148,170,.20)";
      for (let start = 0; start < n; start++) {
        if (!band[start]) continue;
        let last = start;
        while (last + 1 < n && band[last + 1]) last++;
        if (last === start) continue;
        ctx.beginPath();
        ctx.moveTo(x(start), y(band[start][1]));
        for (const edge of [1, 0]) {
          const direction = edge ? 1 : -1;
          let i = edge ? start : last;
          ctx.lineTo(x(i), y(band[i][edge]));
          while (i !== (edge ? last : start)) {
            const next = i + direction, mid = (x(i) + x(next)) / 2;
            ctx.bezierCurveTo(mid, y(band[i][edge]), mid, y(band[next][edge]), x(next), y(band[next][edge]));
            i = next;
          }
        }
        ctx.fill();
        start = last;
      }
    }
    for (let i = 0; i < n; i++) {
      if (i === hover) {
        ctx.fillStyle = grid;
        ctx.globalAlpha = 0.4;
        ctx.fillRect(x(i) - slot / 2, 10, slot, base - 10);
        ctx.globalAlpha = 1;
      }
      const total = totals[i];
      if (total <= 0) continue;
      const top = y(total);
      ctx.save();
      ctx.beginPath();
      ctx.roundRect(x(i) - bar / 2, top, bar, base - top, [2, 2, 0, 0]);
      ctx.clip();
      let level = 0;
      for (const {id, tone, alpha} of layers) {
        const height = amount(current[i], id);
        if (!height) continue;
        ctx.globalAlpha = alpha;
        ctx.fillStyle = tone;
        const bottom = y(level);
        level += height;
        ctx.fillRect(x(i) - bar / 2, y(level), bar, bottom - y(level));
      }
      ctx.restore();
    }
    if (showPrev) {
      // A contrasting keyline keeps caps visible on both the fill and the canvas.
      for (let i = 0; i < n; i++) {
        const prior = priorValues[i];
        if (!(prior > 0)) continue;
        const top = Math.round(y(prior));
        ctx.fillStyle = "rgba(8,12,18,.72)";
        ctx.fillRect(x(i) - bar / 2, top - 2, bar, 4);
        ctx.fillStyle = ghost;
        ctx.fillRect(x(i) - bar / 2, top - 1, bar, 2);
      }
    }
    if (referralLine) {
      // Referrals and bot requests use the same scale but are never added together.
      ctx.save();
      const blue = color("referrals");
      const pointY = (i) => y(current[i].referrals);
      if (current.some((b) => b.referrals > 0)) {
        ctx.beginPath();
        for (let i = 0; i < n; i++) ctx.lineTo(x(i), pointY(i));
        ctx.strokeStyle = "rgba(6,7,9,.48)";
        ctx.lineWidth = 4;
        ctx.lineJoin = "round";
        ctx.stroke();
        ctx.strokeStyle = blue;
        ctx.lineWidth = 2;
        ctx.lineJoin = "round";
        ctx.stroke();
        ctx.fillStyle = blue;
        for (let i = 0; i < n; i++) {
          if (!current[i].referrals) continue;
          ctx.beginPath();
          ctx.arc(x(i), pointY(i), 2.5, 0, Math.PI * 2);
          ctx.fill();
        }
      }
      if (hover >= 0) {
        ctx.beginPath();
        ctx.moveTo(x(hover), 10);
        ctx.lineTo(x(hover), base);
        ctx.setLineDash([3, 4]);
        ctx.strokeStyle = ghost;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.beginPath();
        ctx.arc(x(hover), pointY(hover), 4, 0, Math.PI * 2);
        ctx.fillStyle = ctx.shadowColor = blue;
        ctx.shadowBlur = 6;
        ctx.fill();
        ctx.strokeStyle = "#fff";
        ctx.lineWidth = 2;
        ctx.stroke();
      }
      ctx.restore();
    }
    if (markers.size) {
      ctx.save();
      ctx.fillStyle = ctx.strokeStyle = getVar("--annotation");
      ctx.setLineDash([3, 4]);
      for (const i of markers.keys()) {
        const cx = x(i);
        ctx.globalAlpha = hover === i ? 0.9 : 0.45;
        ctx.beginPath();
        ctx.moveTo(cx, 14);
        ctx.lineTo(cx, base);
        ctx.stroke();
        ctx.globalAlpha = 1;
        const radius = hover === i ? 6 : Math.min(5, Math.max(2, slot * 0.45));
        ctx.beginPath();
        ctx.moveTo(cx, 7 - radius);
        ctx.lineTo(cx + radius, 7);
        ctx.lineTo(cx, 7 + radius);
        ctx.lineTo(cx - radius, 7);
        ctx.fill();
      }
      ctx.restore();
    }
    if (!visible.length) {
      ctx.textAlign = "center";
      ctx.fillStyle = getVar("--text-muted");
      ctx.fillText("Select a series below", w / 2, base / 2);
    }
    if (hover >= 0 && visible.length) {
      const t = from + hover * step;
      const heading = document.createElement("strong");
      heading.textContent = stamp(t);
      const card = document.createElement("section");
      tooltip.replaceChildren(heading, card);
      function entry(name, amount, tone) {
        const row = document.createElement("div");
        if (tone) row.style.setProperty("--tone", tone);
        else row.className = "total";
        const number = document.createElement("b");
        number.textContent = amount;
        row.append(name, number);
        card.append(row);
      }
      const point = current[hover];
      for (const {id, tone} of layers) entry(labels[id], value(amount(point, id), id), tone);
      if (visible.length > 1) entry(metric === "traffic" ? "Combined total" : "Total", value(totals[hover], metric));
      if (referralLine) entry(labels.referrals, value(point.referrals, "referrals"), color("referrals"));
      if (showPrev) {
        entry(priorLabel, value(priorValues[hover], metric), ghost);
        const date = document.createElement("small");
        date.textContent = stamp(t - Math.max(86400, end - from));
        card.append(date);
      }
      if (typical && band[hover]) entry("Typical", band[hover].join(" – "), slate);
      const events = markers.get(hover);
      if (events) {
        const first = events[0];
        const caption = document.createElement("p");
        caption.className = "annotation-caption";
        const meta = document.createElement("small");
        meta.textContent = first.kind + " · " + stamp(first.ts) +
          (events.length > 1 ? " · +" + (events.length - 1) + " more" : "");
        const label = document.createElement("span");
        label.textContent = first.label;
        caption.append(meta, label);
        card.append(caption);
      }
      const tw = tooltip.offsetWidth,
        th = tooltip.offsetHeight;
      // Prefer the side with more room. Lift the tooltip just clear of any
      // columns beneath it, and keep it inside the plot at narrow widths.
      const tx = Math.max(
        0,
        Math.min(w - tw, x(hover) + tw + 14 > w ? x(hover) - tw - 12 : x(hover) + 12),
      );
      let ty = base - th;
      for (let i = 0; i < n; i++) {
        if (x(i) + group / 2 < tx || x(i) - group / 2 > tx + tw) continue;
        if (totals[i] > 0) ty = Math.min(ty, y(totals[i]) - th - 6);
        if (showPrev && priorValues[i] > 0) ty = Math.min(ty, y(priorValues[i]) - th - 6);
        if (referralLine) ty = Math.min(ty, y(current[i].referrals) - th - 6);
      }
      tooltip.style.top = Math.max(0, ty) + "px";
      tooltip.style.left = tx + "px";
    }
    tooltip.classList.toggle("visible", hover >= 0 && visible.length > 0);
    // Keep the buttons in place while scrubbing or using the keyboard.
    const state = [reportTab, metric, showPrev, typical, document.documentElement.dataset.theme].join(":");
    if (legendState === state) return;
    legendState = state;
    const focused = key.contains(document.activeElement) ? document.activeElement.dataset.segment : null;
    key.replaceChildren();
    function legend(text, tone, style = "", id = null) {
      const el = document.createElement(id ? "button" : "span");
      el.textContent = text;
      el.className = style;
      el.style.setProperty("--tone", tone);
      if (id) {
        el.type = "button";
        el.dataset.segment = id;
        el.setAttribute("aria-pressed", String(!mutedSegments.has(id)));
        el.onclick = () => {
          if (mutedSegments.has(id)) mutedSegments.delete(id);
          else mutedSegments.add(id);
          legendState = null;
          hover = anchor = -1;
          paint();
        };
      }
      key.append(el);
      if (id && focused === id) el.focus({preventScroll:true});
    }
    for (const id of parts)
      legend(labels[id], color(id), "", parts.length > 1 && !aiTimeline ? id : null);
    if (referralLine) legend(labels.referrals, color("referrals"), "line");
    if (showPrev) legend(priorLabel, ghost, "prior");
    if (typical) legend("Typical · same weekday", slate, "typical");
    const note = document.createElement("small");
    note.textContent =
      step / 3600 +
      "h intervals" +
      (n > 1 && end % 3600 === 0
        ? matchMedia("(pointer: coarse), (max-width: 600px)").matches
          ? " · Tap for values"
          : " · Drag to zoom"
        : "");
    note.title =
      "Typical shows the middle half of up to eight previous weeks at matching UTC hours. Only weeks with data for every selected source qualify. At least four nonzero samples are required. Shift + arrows selects an interval. Enter opens it.";
    if (typical) key.querySelector(".typical").title = note.title.split(" Shift")[0];
    key.append(note);
  }
  const logSeries = document.getElementById("log-series");
  if (logSeries) logSeries.onchange = () => select(logSeries.value);
  function select(m) {
    metric = m;
    mutedSegments.clear();
    legendState = null;
    if (resetTraffic) resetTraffic.hidden = reportTab !== "overview" || m === "traffic";
    if (reportTab === "ai") aiMetric = m;
    else overviewMetric = m;
    if (logSeries) logSeries.value = m;
    hover = anchor = -1;
    buttons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.metric === metric)));
    document.querySelectorAll("[data-breakdown]").forEach((link) => {
      link.hidden = link.dataset.breakdown !== (["assistants", "crawlers"].includes(m) ? "ai" : m);
    });
    title.textContent = labels[m] + " over time";
    paint();
  }
  buttons.forEach(
    (b) =>
      (b.onclick = () => {
        const reset = reportTab === "ai" && b.dataset.metric === metric && b.closest(".role-stats");
        const clear = resetTraffic && reportTab === "overview" && b.dataset.metric === metric;
        select(clear ? "traffic" : reset ? defaultAi : b.dataset.metric);
        if (!b.closest(".metric")) canvas.scrollIntoView({ block: "center" });
      }),
  );
  if (resetTraffic) resetTraffic.onclick = () => select("traffic");
  compare.onchange = paint;
  canvas.onpointermove = (e) => {
    hover = indexAt(e);
    paint();
  };
  canvas.onpointerdown = (e) => {
    if (e.button !== 0) return;
    canvas.setPointerCapture(e.pointerId);
    pointer = e.pointerId;
    anchor = hover = indexAt(e);
    paint();
  };
  function openSelection() {
    if (anchor !== hover && hover >= 0 && anchor >= 0 && end % 3600 === 0) {
      inspect(
        from + Math.min(hover, anchor) * step,
        Math.min(end, from + (Math.max(hover, anchor) + 1) * step),
      );
    }
    anchor = pointer = -1;
    paint();
  }
  canvas.onpointerup = (e) => {
    if (e.pointerId === pointer) {
      hover = indexAt(e);
      openSelection();
    }
  };
  canvas.onpointercancel = canvas.onblur = () => {
    pointer = anchor = hover = -1;
    paint();
  };
  canvas.onpointerleave = () => {
    if (pointer < 0) {
      hover = -1;
      paint();
    }
  };
  canvas.onkeydown = (e) => {
    if (e.key === "Enter") return openSelection();
    if (e.key === "Escape") return canvas.onblur();
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    if (hover < 0) hover = 0;
    if (!e.shiftKey) anchor = -1;
    else if (anchor < 0) anchor = hover;
    hover =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? n - 1
          : Math.max(0, Math.min(n - 1, hover + (e.key === "ArrowLeft" ? -1 : 1)));
    paint();
  };
  renderMainChart = paint;
  new ResizeObserver(paint).observe(canvas);
  let overviewMetric = metric;
  const defaultAi = document.querySelector('.metric [data-metric="ai"]:disabled') ? "referrals" : "ai";
  let aiMetric = defaultAi;
  onReportTab = () => {
    pointer = -1;
    if (logSeries) logSeries.hidden = reportTab === "ai";
    select(reportTab === "ai" ? aiMetric : overviewMetric);
  };
  if (tabs.length) onReportTab();
  else select(metric);
})();
