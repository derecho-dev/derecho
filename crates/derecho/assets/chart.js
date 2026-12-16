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
      el.textContent = new Date(+el.dataset.exact * 1000).toLocaleString();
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

  // 3b. In-place tab & pagination swap for Recent activity (zero scroll jump)
  const recentEl = document.getElementById("recent");
  if (recentEl) {
    recentEl.addEventListener("click", async (e) => {
      const link = e.target.closest(".segmented a, .pager a");
      if (!link || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      try {
        const res = await fetch(link.href, { credentials: "same-origin" });
        if (!res.ok) {
          window.location.href = link.href;
          return;
        }
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        const next = doc.getElementById("recent");
        if (next) {
          recentEl.innerHTML = next.innerHTML;
          formatTimestamps(recentEl);
          history.replaceState(null, "", link.href);
        }
      } catch (_) {
        window.location.href = link.href;
      }
    });
  }

  // 3b1. Cap breakdown tables to 8 visible rows with an inline Show all / Show top 8 toggle
  const TABLE_COLLAPSE_LIMIT = 8;
  document.querySelectorAll(".grid-2 .block .table-scroll").forEach((wrap) => {
    const tbody = wrap.querySelector("tbody");
    if (!tbody) return;
    const rows = tbody.rows;
    if (rows.length <= TABLE_COLLAPSE_LIMIT) return;
    let expanded = false;
    const apply = () => {
      Array.from(rows).forEach((tr, idx) => {
        tr.classList.toggle("row-collapsed", !expanded && idx >= TABLE_COLLAPSE_LIMIT);
      });
      btn.textContent = expanded ? `Show top ${TABLE_COLLAPSE_LIMIT}` : `Show all (${rows.length})`;
    };
    const bar = document.createElement("div");
    bar.className = "table-expand";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "expand-btn";
    btn.addEventListener("click", () => {
      expanded = !expanded;
      apply();
    });
    bar.appendChild(btn);
    wrap.addEventListener("ranked", apply);
    wrap.insertAdjacentElement("afterend", bar);
    apply();
  });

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
  const links = [...document.querySelectorAll(".report-nav a")];
  if (links.length) {
    const sections = links.map((link) => document.getElementById(link.hash.slice(1)));
    const activeSection = () => {
      const atBottom = scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
      const index = atBottom
        ? links.length - 1
        : Math.max(
            0,
            sections.findLastIndex((section) => section.getBoundingClientRect().top <= 125),
          );
      links.forEach((link, i) => {
        if (i === index) link.setAttribute("aria-current", "location");
        else link.removeAttribute("aria-current");
      });
    };
    window.addEventListener("scroll", activeSection, { passive: true });
    activeSection();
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
  // Scale each breakdown independently against its largest displayed count.
  for (const table of document.querySelectorAll("table:has([data-bar])")) {
    const cells = [...table.querySelectorAll("[data-bar]")];
    const peak = Math.max(1, ...cells.map((cell) => Number(cell.dataset.bar)));
    for (const cell of cells) cell.style.setProperty("--share", (100 * cell.dataset.bar) / peak + "%");
  }

  const signed = (n) => (n > 0 ? "+" : "") + n.toLocaleString();
  document.querySelectorAll("table.ranking").forEach((table) => {
    const body = table.tBodies[0],
      rows = Array.from(body.rows);
    const multi = table.classList.contains("providers");
    const cells = [...table.querySelectorAll("[data-value]")];
    for (const cell of cells) {
      if (!cell.hasAttribute("data-old")) continue;
      const old = +cell.dataset.old,
        delta = +cell.dataset.value - old;
      cell.textContent = delta === 0 ? "—" : signed(delta);
      cell.title =
        "Previous " +
        old.toLocaleString() +
        (old >= 20 ? " · " + signed(Math.round((delta * 100) / old)) + "%" : "");
      cell.setAttribute("aria-label", "Change " + cell.textContent + ", " + cell.title);
    }
    if (!cells.some((c) => c.hasAttribute("data-old"))) {
      table.querySelectorAll(".sort-change, .change").forEach((cell) => (cell.hidden = true));
      return;
    }
    const bar = document.createElement("div");
    bar.className = "sort-bar";
    const modes = document.createElement("div");
    modes.className = "sort-modes";
    const [top, btn] = ["Top", "Biggest changes"].map((text, i) => {
      const button = document.createElement("button");
      button.type = "button";
      button.setAttribute("aria-pressed", String(i === 0));
      button.textContent = text;
      modes.append(button);
      return button;
    });
    const select = document.createElement("select");
    select.setAttribute("aria-label", "Rank providers by");
    if (multi) {
      ["Assistants", "Crawlers", "Referrals"].forEach((name, i) => {
        if (rows.some((row) => row.cells[i + 1].querySelector(".change[data-old]")))
          select.add(new Option(name, i));
      });
      if (select.querySelector('option[value="1"]')) select.value = "1";
      if (select.length > 1) bar.append(select);
    }
    function sort() {
      const movers = btn.getAttribute("aria-pressed") === "true";
      const key = (row) => {
        const cell = multi
          ? row.cells[1 + Number(select.value)].querySelector(".change")
          : row.querySelector(".change");
        if (!cell || (movers && !cell.hasAttribute("data-old"))) return -1;
        return movers ? Math.abs(+cell.dataset.value - +cell.dataset.old) : +cell.dataset.value;
      };
      [...rows].sort((a, b) => key(b) - key(a)).forEach((row) => body.append(row));
      table.closest(".table-scroll").dispatchEvent(new Event("ranked"));
    }
    for (const mode of [top, btn])
      mode.onclick = () => {
        top.setAttribute("aria-pressed", String(mode === top));
        btn.setAttribute("aria-pressed", String(mode === btn));
        sort();
      };
    select.onchange = sort;
    bar.append(modes);
    const heading = table.closest(".block").querySelector("h2");
    const header = document.createElement("div");
    header.className = "ranking-head";
    heading.before(header);
    header.append(heading, bar);
    sort();
  });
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
    const humanColor = getVar("--human") || "#e04f00";
    const humanFill = getVar("--human-fill") || "rgba(224, 79, 0, 0.12)";
    const reqColor = getVar("--bot") || "#64748b";
    const reqFill = "rgba(100, 116, 139, 0.14)";
    const aiColor = getVar("--ai") || "#2563eb";
    const borderColor = getVar("--border") || "#c7cbd3";

    canvases.forEach((cv) => {
      const rawPts = JSON.parse(cv.dataset.series || "[]");
      const pts = densifySeries(rawPts, cv.dataset.hours);
      const isReq = cv.dataset.mode === "requests";
      const primaryColor = isReq ? reqColor : humanColor;
      const primaryFill = isReq ? reqFill : humanFill;
      const w = cv.clientWidth || 148;
      const h = cv.clientHeight || 92;
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      const ctx = cv.getContext("2d");
      ctx.scale(dpr, dpr);

      const pad = { top: 8, right: 4, bottom: 8, left: 4 };
      const cw = w - pad.left - pad.right;
      const ch = h - pad.top - pad.bottom;

      // Subtle baseline
      ctx.strokeStyle = borderColor;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(pad.left, pad.top + ch + 0.5);
      ctx.lineTo(pad.left + cw, pad.top + ch + 0.5);
      ctx.stroke();

      if (!pts.length) return;
      // Keep a single hit below a tenth of the sparkline, with room over peaks.
      const peak = Math.max(...pts.map((p) => Math.max(p.pageviews, p.ai_crawler_hits)));
      const maxVal = Math.max(12, peak * 1.15);

      const xPos = (i) =>
        pts.length === 1 ? pad.left + cw / 2 : pad.left + (cw * i) / (pts.length - 1);

      const draw = (key, stroke, fill) => {
        if (!pts.some((pt) => pt[key] > 0)) return;
        const coords = pts.map((pt, idx) => [xPos(idx), pad.top + ch - ((pt[key] || 0) / maxVal) * ch]);
        ctx.beginPath();
        traceMonotoneSpline(ctx, coords);
        ctx.strokeStyle = stroke;
        ctx.lineWidth = 1.75;
        ctx.lineJoin = "round";
        ctx.stroke();

        if (fill && pts.length > 1) {
          ctx.lineTo(xPos(pts.length - 1), pad.top + ch);
          ctx.lineTo(xPos(0), pad.top + ch);
          ctx.closePath();
          ctx.fillStyle = fill;
          ctx.fill();
        }
        if (pts.length === 1) {
          const x = xPos(0);
          const y = pad.top + ch - ((pts[0][key] || 0) / maxVal) * ch;
          ctx.beginPath();
          ctx.arc(x, y, 3, 0, Math.PI * 2);
          ctx.fillStyle = stroke;
          ctx.fill();
        }
      };

      draw("pageviews", primaryColor, primaryFill);
      draw("ai_crawler_hits", aiColor, null);
    });
  }

  renderSparklines();
  window.addEventListener("resize", renderSparklines);

  const canvas = document.getElementById("ts-chart");
  if (!canvas) return;
  const tooltip = document.getElementById("chart-tooltip");
  const labels = {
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
  const { current, previous, from, end, step, band } = plot;
  if (canvas.dataset.primaryLabel) labels[canvas.dataset.metricStart] = canvas.dataset.primaryLabel;
  const n = current.length;
  if (!n) return;
  const compare = document.getElementById("compare"),
    overlay = document.getElementById("overlay");
  const key = document.getElementById("plot-key");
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
  function paint() {
    const w = canvas.clientWidth,
      h = canvas.clientHeight;
    if (w < 80 || h < 60) return;
    const dpr = devicePixelRatio || 1;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    const second = metric === "views" ? overlay.value : "";
    buttons.forEach((b) => b.classList.toggle("alongside", b.dataset.metric === second));
    const hasPrev =
      previous &&
      (["ai", "requests", "assistants", "crawlers"].includes(metric) ? plot.server : plot.same) &&
      previous.some((b) => b[metric] != null);
    compare.parentNode.hidden = !hasPrev;
    overlay.parentNode.hidden = metric !== "views" || overlay.options.length === 1;
    const showPrev = hasPrev && compare.checked;
    const typical =
      metric === "views" && band.some((b, i) => b && b[1] > b[0] && (band[i - 1] || band[i + 1]));
    const max = Math.max(
      1,
      ...current.map((b) => b[metric] || 0),
      ...current.map((b) => b[second] || 0),
      ...(showPrev ? previous.map((b) => b[metric] || 0) : []),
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
    x = (i) => (n === 1 ? (left + right) / 2 : left + ((right - left) * i) / (n - 1));
    indexAt = (e) =>
      Math.max(
        0,
        Math.min(
          n - 1,
          Math.round(
            ((e.clientX - canvas.getBoundingClientRect().left - left) * (n - 1)) / (right - left),
          ),
        ),
      );
    const y = (v) => base - ((base - 14) * v) / (tick * count);
    const muted = getVar("--text-muted"),
      grid = getVar("--border");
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
    if (typical) {
      ctx.save();
      ctx.fillStyle = getVar("--human-fill");
      ctx.globalAlpha = 0.74;
      // Interpolate only between consecutive measured slots. Leave gaps empty.
      for (let i = 1; i < band.length; i++) {
        const a = band[i - 1],
          b = band[i];
        if (!a || !b) continue;
        ctx.beginPath();
        ctx.moveTo(x(i - 1), y(a[0]));
        ctx.lineTo(x(i), y(b[0]));
        ctx.lineTo(x(i), y(b[1]));
        ctx.lineTo(x(i - 1), y(a[1]));
        ctx.closePath();
        ctx.fill();
      }
      ctx.restore();
    }
    function line(data, m, stroke, dashed = false) {
      ctx.strokeStyle = ctx.fillStyle = stroke;
      ctx.lineWidth = dashed ? 1.6 : 2.3;
      ctx.lineJoin = "round";
      ctx.setLineDash(dashed ? [5, 5] : []);
      ctx.beginPath();
      data.forEach((b, i) => {
        if (b[m] == null) return;
        if (data[i - 1]?.[m] != null) ctx.lineTo(x(i), y(b[m]));
        else ctx.moveTo(x(i), y(b[m]));
        if (data[i - 1]?.[m] == null && data[i + 1]?.[m] == null)
          ctx.fillRect(x(i) - 2, y(b[m]) - 2, 4, 4);
      });
      ctx.stroke();
      ctx.setLineDash([]);
      if (data[hover]?.[m] != null) {
        ctx.beginPath();
        ctx.arc(x(hover), y(data[hover][m]), 4, 0, 2 * Math.PI);
        ctx.fill();
      }
    }
    if (showPrev) line(previous, metric, muted, true);
    if (second) line(current, second, color(second));
    line(current, metric, color(metric));
    if (anchor >= 0 && hover >= 0) {
      ctx.fillStyle = getVar("--ai-fill");
      ctx.fillRect(x(anchor), 10, x(hover) - x(anchor), base - 10);
    }
    if (hover >= 0) {
      ctx.fillStyle = muted;
      ctx.fillRect(x(hover), 12, 1, base - 12);
      const t = from + hover * step;
      const lines = [
        stamp(t) + " – " + stamp(Math.min(t + step, end)),
        labels[metric] + "  " + value(current[hover][metric], metric),
      ];
      if (showPrev)
        lines.push(
          "Previous · " +
            stamp(t - Math.max(86400, end - from)) +
            "  " +
            value(previous[hover][metric], metric),
        );
      if (typical && band[hover]) lines.push("Typical  " + band[hover].join(" – "));
      if (second) lines.push(labels[second] + "  " + value(current[hover][second], second));
      tooltip.textContent = lines.join("\n");
      const tw = tooltip.offsetWidth;
      tooltip.style.left =
        Math.max(0, Math.min(w - tw, x(hover) + tw + 14 > w ? x(hover) - tw - 12 : x(hover) + 12)) +
        "px";
    }
    tooltip.classList.toggle("visible", hover >= 0);
    key.replaceChildren();
    function legend(text, tone, style = "") {
      const span = document.createElement("span");
      span.textContent = text;
      span.className = style;
      span.style.setProperty("--tone", tone);
      key.append(span);
    }
    legend(labels[metric], color(metric));
    if (second) legend(labels[second], color(second));
    if (showPrev) legend("Previous " + labels[metric].toLowerCase(), muted, "prior");
    if (typical) legend("Typical · same weekday", getVar("--human-fill"), "typical");
    const note = document.createElement("small");
    note.textContent =
      step / 3600 +
      "h intervals" +
      (n > 1 && end % 3600 === 0
        ? matchMedia("(pointer: coarse), (max-width: 600px)").matches
          ? " · Tap for values"
          : " · Drag to inspect"
        : "");
    note.title =
      "Typical shows the middle half of up to eight earlier weeks at matching UTC hours, with at least four active samples. Shift + arrows selects an interval. Enter opens it.";
    key.append(note);
  }
  function select(m) {
    metric = m;
    hover = anchor = -1;
    buttons.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.metric === metric)));
    document.querySelectorAll("[data-breakdown]").forEach((link) => {
      link.hidden = link.dataset.breakdown !== (["assistants", "crawlers"].includes(m) ? "ai" : m);
    });
    title.textContent = labels[m] + " over time";
    if (m === "requests" && document.querySelector(".log-only"))
      document.querySelector(".log-only").scrollLeft = 0;
    paint();
  }
  buttons.forEach(
    (b) =>
      (b.onclick = () => {
        select(b.dataset.metric);
        if (!b.closest(".metric")) canvas.scrollIntoView({ block: "center" });
      }),
  );
  compare.onchange = overlay.onchange = paint;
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
  select(metric);
})();
