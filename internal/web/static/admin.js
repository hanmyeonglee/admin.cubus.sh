(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";
  const THEME_KEY = "admin_theme";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
  const page = document.body ? (document.body.getAttribute("data-page") || "") : "";
  const activeService = document.body ? (document.body.getAttribute("data-service") || "") : "";

  function getBS() {
    return (window.tabler && window.tabler.bootstrap) || window.bootstrap || window.tabler || null;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function makeSvgIcon(pathDefs, size, cls) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("xmlns", SVG_NS);
    svg.setAttribute("width", String(size || 16));
    svg.setAttribute("height", String(size || 16));
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (cls) svg.setAttribute("class", cls);
    pathDefs.forEach((d) => {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    });
    return svg;
  }

  // ==================== THEME MANAGEMENT ====================
  const SUN_PATHS = [
    "M12 12m-4 0a4 4 0 1 0 8 0a4 4 0 1 0 -8 0",
    "M3 12h1m8 -9v1m8 8h1m-9 8v1m-6.4 -15.4l.7 .7m12.1 -.7l-.7 .7m0 11.4l.7 .7m-12.1 -.7l-.7 .7"
  ];
  const MOON_PATHS = [
    "M12 3c.132 0 .263 0 .393 0a7.5 7.5 0 0 0 7.92 12.446a9 9 0 1 1 -8.313 -12.454z"
  ];

  const themeListeners = [];

  function readStoredTheme() {
    try {
      const v = window.localStorage.getItem(THEME_KEY);
      if (v === "dark" || v === "light") return v;
    } catch {}
    return null;
  }

  function saveTheme(theme) {
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {}
  }

  function resolveInitialTheme() {
    const stored = readStoredTheme();
    if (stored) return stored;
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function updateThemeToggleButtons(theme) {
    const isDark = theme === "dark";
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.setAttribute("aria-pressed", isDark ? "true" : "false");
      btn.setAttribute("title", isDark ? "Switch to light mode" : "Switch to dark mode");
      const iconSlot = btn.querySelector(".theme-toggle-icon");
      if (iconSlot) {
        clear(iconSlot);
        iconSlot.appendChild(makeSvgIcon(isDark ? SUN_PATHS : MOON_PATHS, 16, "icon m-0"));
      }
      const labelSlot = btn.querySelector(".theme-toggle-label");
      if (labelSlot) {
        labelSlot.textContent = isDark ? "Light mode" : "Dark mode";
      }
    });
  }

  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-bs-theme", next);
    updateThemeToggleButtons(next);
    themeListeners.forEach((fn) => {
      try { fn(next); } catch {}
    });
  }

  function initTheme() {
    applyTheme(resolveInitialTheme());
    document.querySelectorAll("[data-theme-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const current = document.documentElement.getAttribute("data-bs-theme") === "dark" ? "dark" : "light";
        const next = current === "dark" ? "light" : "dark";
        saveTheme(next);
        applyTheme(next);
      });
    });
    if (window.matchMedia) {
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      if (typeof mq.addEventListener === "function") {
        mq.addEventListener("change", (e) => {
          if (!readStoredTheme()) {
            applyTheme(e.matches ? "dark" : "light");
          }
        });
      }
    }
  }

  // ==================== TOASTS & CONFIRM MODAL ====================
  function showToast(msg, isError) {
    const toastEl = document.getElementById("toast");
    const bodyEl = document.getElementById("toast-body");
    const titleEl = document.getElementById("toast-title");
    const dotEl = document.getElementById("toast-dot");
    if (!toastEl || !bodyEl) return;

    bodyEl.textContent = msg;
    if (titleEl) titleEl.textContent = isError ? "Error" : "Success";
    if (dotEl) {
      dotEl.className = "status-dot me-2 " + (isError ? "status-red" : "status-green");
    }
    toastEl.classList.toggle("border-danger", Boolean(isError));

    const bs = getBS();
    if (bs && bs.Toast) {
      bs.Toast.getOrCreateInstance(toastEl, { delay: 4000 }).show();
    } else {
      toastEl.classList.add("show");
    }
  }

  let confirmPending = false;

  function confirmAction(opts) {
    const bs = getBS();
    const modalEl = document.getElementById("confirm-modal");
    const titleEl = document.getElementById("confirm-modal-title");
    const bodyEl = document.getElementById("confirm-modal-body");
    const okBtn = document.getElementById("confirm-modal-ok");
    const statusEl = document.getElementById("confirm-modal-status");
    const iconEl = modalEl ? modalEl.querySelector("svg.icon-lg") : null;

    if (!modalEl || !okBtn || !bs || !bs.Modal) {
      return Promise.resolve(window.confirm(opts.message || "Are you sure?"));
    }
    if (confirmPending) {
      return Promise.resolve(false);
    }

    confirmPending = true;
    const variant = opts.variant === "warning" ? "warning" : "danger";
    if (titleEl) titleEl.textContent = opts.title || "Confirm action";
    if (bodyEl) bodyEl.textContent = opts.message || "";
    okBtn.textContent = opts.confirmLabel || "Confirm";
    okBtn.className = "btn w-100 btn-" + variant;
    okBtn.disabled = false;
    if (statusEl) statusEl.className = "modal-status bg-" + variant;
    if (iconEl) iconEl.setAttribute("class", "icon mb-2 icon-lg text-" + variant);

    const prevFocus = document.activeElement;
    const modal = bs.Modal.getOrCreateInstance(modalEl);
    return new Promise((resolve) => {
      let confirmed = false;
      let decided = false;
      let settled = false;
      let isShownDone = false;
      let hideAfterShown = false;

      function decide(val) {
        if (decided) return;
        decided = true;
        confirmed = val;
        okBtn.disabled = true;
        if (isShownDone) {
          modal.hide();
        } else {
          hideAfterShown = true;
        }
      }

      function settle() {
        if (settled) return;
        settled = true;
        confirmPending = false;
        okBtn.disabled = false;
        okBtn.removeEventListener("click", onConfirm);
        modalEl.removeEventListener("click", onDismissClick);
        document.removeEventListener("keydown", onEscKey);
        modalEl.removeEventListener("shown.bs.modal", onShown);
        modalEl.removeEventListener("hidden.bs.modal", onHidden);
        resolve(confirmed);
      }

      function onConfirm() {
        decide(true);
      }

      function onDismissClick(e) {
        if (e.target === modalEl || (e.target && e.target.closest && e.target.closest('[data-bs-dismiss="modal"]'))) {
          decide(false);
        }
      }

      function onEscKey(e) {
        if (e.key === "Escape") {
          decide(false);
        }
      }

      function onShown() {
        isShownDone = true;
        if (hideAfterShown) {
          modal.hide();
        }
      }

      function onHidden() {
        settle();
      }

      okBtn.addEventListener("click", onConfirm);
      modalEl.addEventListener("click", onDismissClick);
      document.addEventListener("keydown", onEscKey);
      modalEl.addEventListener("shown.bs.modal", onShown, { once: true });
      modalEl.addEventListener("hidden.bs.modal", onHidden, { once: true });
      modal.show(prevFocus);
    });
  }

  let secretModalCleanup = null;

  function showOneTimeSecretModal(opts) {
    const bs = getBS();
    const modalEl = document.getElementById("secret-modal");
    const titleEl = document.getElementById("secret-modal-title");
    const warnEl = document.getElementById("secret-modal-warning");
    const labelEl = document.getElementById("secret-modal-label");
    const inputEl = document.getElementById("secret-modal-input");
    const copyBtn = document.getElementById("secret-modal-copy");
    const metaEl = document.getElementById("secret-modal-meta");

    const secretVal = String((opts && opts.secret) || "");
    if (!modalEl || !inputEl || !copyBtn) {
      if (secretVal && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(secretVal).catch(() => {});
      }
      showToast((opts && opts.title) || "Secret created", false);
      return;
    }

    if (typeof secretModalCleanup === "function") {
      secretModalCleanup();
      secretModalCleanup = null;
    }

    if (titleEl) titleEl.textContent = (opts && opts.title) || "One-Time Secret";
    if (warnEl) {
      warnEl.textContent = (opts && opts.warning) || "Copy this secret now. For security reasons, it will not be shown again after you close this dialog.";
    }
    if (labelEl) labelEl.textContent = (opts && opts.label) || "Secret";
    inputEl.value = secretVal;
    if (metaEl) metaEl.textContent = (opts && opts.meta) || "";
    copyBtn.textContent = "Copy";
    copyBtn.disabled = false;

    let copyResetTimer = null;

    async function onCopyClick() {
      const val = inputEl.value;
      if (!val) return;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          await navigator.clipboard.writeText(val);
        } else {
          inputEl.focus();
          inputEl.select();
          const copied = document.execCommand("copy");
          if (!copied) throw new Error("copy command failed");
        }
        copyBtn.textContent = "Copied";
        showToast("Copied to clipboard");
        if (copyResetTimer) clearTimeout(copyResetTimer);
        copyResetTimer = setTimeout(() => {
          copyResetTimer = null;
          copyBtn.textContent = "Copy";
        }, 2000);
      } catch {
        inputEl.focus();
        inputEl.select();
        showToast("Press Ctrl+C / Cmd+C to copy", true);
      }
    }

    function onFallbackDismissClick(e) {
      if (e.target === modalEl || (e.target && e.target.closest && e.target.closest('[data-bs-dismiss="modal"]'))) {
        modalEl.classList.remove("show");
        cleanupSecretState();
      }
    }

    function onFallbackEscKey(e) {
      if (e.key === "Escape") {
        modalEl.classList.remove("show");
        cleanupSecretState();
      }
    }

    function onPageHide() {
      cleanupSecretState();
    }

    function cleanupSecretState() {
      if (copyResetTimer) {
        clearTimeout(copyResetTimer);
        copyResetTimer = null;
      }
      inputEl.value = "";
      if (metaEl) metaEl.textContent = "";
      copyBtn.textContent = "Copy";
      copyBtn.removeEventListener("click", onCopyClick);
      modalEl.removeEventListener("hidden.bs.modal", onHidden);
      modalEl.removeEventListener("click", onFallbackDismissClick);
      document.removeEventListener("keydown", onFallbackEscKey);
      window.removeEventListener("pagehide", onPageHide);
      secretModalCleanup = null;
    }

    function onHidden() {
      cleanupSecretState();
    }

    secretModalCleanup = cleanupSecretState;
    copyBtn.addEventListener("click", onCopyClick);
    window.addEventListener("pagehide", onPageHide, { once: true });

    if (bs && bs.Modal) {
      modalEl.addEventListener("hidden.bs.modal", onHidden, { once: true });
      bs.Modal.getOrCreateInstance(modalEl).show();
    } else {
      modalEl.addEventListener("click", onFallbackDismissClick);
      document.addEventListener("keydown", onFallbackEscKey);
      modalEl.classList.add("show");
    }
  }

  // ==================== FORMATTERS & API ====================
  function fmtBytes(n) {
    if (n === undefined || n === null || Number.isNaN(Number(n))) return "—";
    const num = Number(n);
    if (num >= 1024 ** 3) return (num / 1024 ** 3).toFixed(2) + " GiB";
    if (num >= 1024 ** 2) return (num / 1024 ** 2).toFixed(1) + " MiB";
    if (num >= 1024) return (num / 1024).toFixed(1) + " KiB";
    return num + " B";
  }

  function fmtUptime(sec) {
    if (!sec || sec < 0) return "—";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + "d " + h + "h " + m + "m";
    if (h > 0) return h + "h " + m + "m";
    return m + "m";
  }

  function fmtTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function fmtShortHHMM(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toISOString().slice(11, 16) + "Z";
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    if (opts.method && opts.method !== "GET" && opts.method !== "HEAD") {
      opts.headers["X-CSRF-Token"] = csrfToken;
    }
    const resp = await fetch(url, opts);
    let data = null;
    try { data = await resp.json(); } catch {}
    if (!resp.ok) {
      const msg = (data && data.error) ? data.error : ("HTTP " + resp.status);
      throw new Error(msg);
    }
    return data;
  }

  function progressColorClass(pct) {
    if (pct >= 90) return "bg-red";
    if (pct >= 75) return "bg-yellow";
    return "bg-primary";
  }

  function makeProgress(pct, label, valueText) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const wrap = el("div", "progress progress-sm");
    const bar = el("div", "progress-bar " + progressColorClass(clamped));
    bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-valuenow", String(Math.round(clamped)));
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-valuemax", "100");
    if (label) bar.setAttribute("aria-label", label);
    if (valueText) bar.setAttribute("aria-valuetext", valueText);
    bar.style.width = clamped.toFixed(1) + "%";
    wrap.appendChild(bar);
    return wrap;
  }

  function makeEmptyRow(colSpan, title, subtitle) {
    const tr = el("tr");
    const td = el("td", "p-0 border-0");
    td.colSpan = colSpan;
    const empty = el("div", "empty py-4");
    empty.appendChild(el("p", "empty-title h4 mb-1", title));
    if (subtitle) empty.appendChild(el("p", "empty-subtitle text-secondary small mb-0", subtitle));
    td.appendChild(empty);
    tr.appendChild(td);
    return tr;
  }

  function setStatusPill(statusBox, cls, text, animated) {
    if (!statusBox) return;
    clear(statusBox);
    const pill = el("span", "status " + cls);
    const dot = el("span", "status-dot" + (animated ? " status-dot-animated" : ""));
    pill.appendChild(dot);
    pill.appendChild(document.createTextNode(" " + text));
    statusBox.appendChild(pill);
  }

  // ==================== CHART.JS TELEMETRY HISTORY ====================
  const chartRegistry = new Map();

  function chartPalette() {
    const isDark = document.documentElement.getAttribute("data-bs-theme") === "dark";
    return {
      tickColor: isDark ? "#9aa7b8" : "#6c7a91",
      gridColor: isDark ? "rgba(255, 255, 255, 0.08)" : "rgba(108, 122, 145, 0.16)",
      tooltipBg: isDark ? "#182433" : "#ffffff",
      tooltipText: isDark ? "#f8fafc" : "#182433",
      tooltipBorder: isDark ? "#2c3c50" : "#e6e7e9"
    };
  }

  function createChartCard(spec) {
    const col = el("div", "col-md-6");
    const card = el("div", "card card-sm");

    const hdr = el("div", "card-header py-2");
    const titleWrap = el("div", "d-flex align-items-center gap-2");
    titleWrap.appendChild(el("span", "status-dot " + (spec.dotClass || "status-blue")));
    titleWrap.appendChild(el("span", "fw-medium", spec.title));
    hdr.appendChild(titleWrap);

    const meta = el("div", "card-actions text-secondary small tabular-nums");
    const curValEl = el("strong", "text-reset me-2", "—");
    const statsEl = el("span", "text-secondary", "");
    meta.appendChild(curValEl);
    meta.appendChild(statsEl);
    hdr.appendChild(meta);
    card.appendChild(hdr);

    const body = el("div", "card-body");
    const box = el("div", "chart-box");
    const canvas = el("canvas");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", spec.title + " 1-hour history chart");
    box.appendChild(canvas);
    body.appendChild(box);
    card.appendChild(body);
    col.appendChild(card);

    let timestamps = [];
    let chart = null;

    if (typeof window.Chart === "function") {
      const pal = chartPalette();
      chart = new window.Chart(canvas.getContext("2d"), {
        type: "line",
        data: {
          labels: [],
          datasets: [{
            label: spec.title,
            data: [],
            borderColor: spec.strokeColor,
            backgroundColor: spec.fillColor,
            fill: true,
            tension: 0.25,
            borderWidth: 2,
            pointRadius: 0,
            pointHoverRadius: 4,
            pointHitRadius: 10,
            spanGaps: false
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          interaction: {
            mode: "index",
            intersect: false
          },
          plugins: {
            legend: { display: false },
            tooltip: {
              backgroundColor: pal.tooltipBg,
              titleColor: pal.tooltipText,
              bodyColor: pal.tooltipText,
              borderColor: pal.tooltipBorder,
              borderWidth: 1,
              displayColors: false,
              callbacks: {
                title: (items) => {
                  if (!items || !items.length) return "";
                  const idx = items[0].dataIndex;
                  return timestamps[idx] ? fmtTime(timestamps[idx]) : (items[0].label || "");
                },
                label: (ctx) => {
                  if (ctx.parsed.y === null || ctx.parsed.y === undefined) return "No sample";
                  return spec.title + ": " + ctx.parsed.y.toFixed(1) + spec.unit;
                }
              }
            }
          },
          scales: {
            x: {
              grid: { display: false },
              ticks: {
                maxTicksLimit: 6,
                autoSkip: true,
                color: pal.tickColor,
                font: { size: 11 }
              }
            },
            y: {
              min: 0,
              max: spec.maxVal || undefined,
              suggestedMax: spec.suggestedMax || undefined,
              border: { display: false },
              grid: { color: pal.gridColor },
              ticks: {
                maxTicksLimit: 5,
                color: pal.tickColor,
                font: { size: 11 },
                callback: (v) => v + spec.unit
              }
            }
          }
        }
      });
    }

    function applyChartTheme() {
      if (!chart) return;
      const pal = chartPalette();
      chart.options.scales.x.ticks.color = pal.tickColor;
      chart.options.scales.y.ticks.color = pal.tickColor;
      chart.options.scales.y.grid.color = pal.gridColor;
      chart.options.plugins.tooltip.backgroundColor = pal.tooltipBg;
      chart.options.plugins.tooltip.titleColor = pal.tooltipText;
      chart.options.plugins.tooltip.bodyColor = pal.tooltipText;
      chart.options.plugins.tooltip.borderColor = pal.tooltipBorder;
      chart.update("none");
    }

    function update(latestText, rawPoints, valueFn) {
      const labels = [];
      const values = [];
      const tsList = [];
      const valid = [];

      (rawPoints || []).forEach((pt) => {
        const ts = pt.ts || "";
        tsList.push(ts);
        labels.push(fmtShortHHMM(ts));
        const raw = valueFn(pt);
        const isNum = raw !== null && raw !== undefined && !Number.isNaN(Number(raw));
        if (isNum) {
          const num = Number(raw);
          values.push(num);
          valid.push(num);
        } else {
          values.push(null);
        }
      });

      timestamps = tsList;
      curValEl.textContent = latestText;
      if (valid.length > 0) {
        const sum = valid.reduce((a, b) => a + b, 0);
        const avg = sum / valid.length;
        const max = Math.max(...valid);
        statsEl.textContent = "avg " + avg.toFixed(1) + spec.unit + " · max " + max.toFixed(1) + spec.unit;
      } else {
        statsEl.textContent = "waiting for samples";
      }

      if (chart) {
        chart.data.labels = labels;
        chart.data.datasets[0].data = values;
        chart.update("none");
      }
    }

    function destroy() {
      if (chart) {
        chart.destroy();
        chart = null;
      }
    }

    return {
      col,
      update,
      applyTheme: applyChartTheme,
      destroy
    };
  }

  themeListeners.push(() => {
    chartRegistry.forEach((c) => c.applyTheme());
  });

  // ==================== OVERVIEW PAGE ====================
  function makeKPICard(label, value, badgeText, sub, pct, valueText) {
    const col = el("div", "col-sm-6 col-xl");
    const card = el("div", "card");
    const body = el("div", "card-body");

    const topRow = el("div", "d-flex align-items-center justify-content-between gap-2 mb-1");
    topRow.appendChild(el("div", "subheader", label));
    if (badgeText) topRow.appendChild(el("span", "badge bg-secondary-lt tabular-nums", badgeText));
    body.appendChild(topRow);

    body.appendChild(el("div", "h1 mb-2 tabular-nums", value));
    body.appendChild(el("div", "text-secondary small mb-2", sub));
    if (pct !== null && pct !== undefined) {
      body.appendChild(makeProgress(pct, label, valueText));
    }

    card.appendChild(body);
    col.appendChild(card);
    return col;
  }

  function makeDatagridItem(title, contentNodeOrText) {
    const item = el("div", "datagrid-item");
    item.appendChild(el("div", "datagrid-title", title));
    const content = el("div", "datagrid-content");
    if (typeof contentNodeOrText === "string") content.textContent = contentNodeOrText;
    else if (contentNodeOrText) content.appendChild(contentNodeOrText);
    item.appendChild(content);
    return item;
  }

  function isFiniteNum(v) {
    return (typeof v === "number" && Number.isFinite(v)) ||
      (typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v)));
  }

  function isValidTimestamp(iso) {
    if (typeof iso !== "string" || iso.trim() === "") return false;
    const d = new Date(iso);
    return !Number.isNaN(d.getTime()) && d.getUTCFullYear() >= 2000;
  }

  function fmtThroughput(bps) {
    if (!isFiniteNum(bps)) return "—";
    const num = Math.max(0, Number(bps));
    if (num >= 1000 * 1000) return (num / (1000 * 1000)).toFixed(2) + " MB/s";
    if (num >= 1000) return (num / 1000).toFixed(1) + " KB/s";
    return Math.round(num) + " B/s";
  }

  function fmtWatts(w, decimals) {
    if (!isFiniteNum(w)) return "—";
    const num = Number(w);
    if (decimals === 0) return num.toFixed(0) + " W";
    return num.toFixed(1) + " W";
  }

  function fmtPowerLimit(w) {
    if (!isFiniteNum(w)) return "";
    const num = Number(w);
    return (Math.abs(num - Math.round(num)) < 0.05 ? Math.round(num).toFixed(0) : num.toFixed(1)) + " W";
  }

  function formatCPUFreqGov(cpu) {
    if (!cpu || typeof cpu !== "object") return "";
    const parts = [];
    if (isFiniteNum(cpu.freq_mhz) && Number(cpu.freq_mhz) > 0) {
      parts.push(Math.round(Number(cpu.freq_mhz)) + " MHz");
    }
    if (typeof cpu.governor === "string" && cpu.governor.trim() !== "") {
      parts.push(cpu.governor.trim());
    }
    return parts.join(" · ");
  }

  function fanModeBadgeClass(mode) {
    switch (String(mode || "").trim().toLowerCase()) {
      case "auto": return "bg-green-lt";
      case "manual": return "bg-yellow-lt";
      case "full": return "bg-red-lt";
      case "off": return "bg-secondary-lt";
      default: return "bg-secondary-lt";
    }
  }

  function gpuFanBadgeClass(pct) {
    if (pct >= 85) return "bg-red-lt";
    if (pct >= 65) return "bg-yellow-lt";
    if (pct <= 0) return "bg-secondary-lt";
    return "bg-teal-lt";
  }

  function gpuPStateBadgeClass(pstate) {
    const s = String(pstate || "").trim().toUpperCase();
    if (s === "P0" || s === "P1" || s === "P2") return "bg-purple-lt";
    if (s === "P8" || s === "P10" || s === "P12") return "bg-secondary-lt";
    return "bg-azure-lt";
  }

  function wifiBandFromFreq(freqMhz) {
    const f = Number(freqMhz);
    if (f >= 5925 && f <= 7125) return "6 GHz";
    if (f >= 4900 && f < 5925) return "5 GHz";
    if (f >= 2400 && f <= 2500) return "2.4 GHz";
    return "";
  }

  function wifiSignalQuality(dbm) {
    const v = Number(dbm);
    if (v >= -55) return { label: "Excellent", cls: "bg-green-lt" };
    if (v >= -67) return { label: "Good", cls: "bg-teal-lt" };
    if (v >= -75) return { label: "Fair", cls: "bg-yellow-lt" };
    return { label: "Weak", cls: "bg-red-lt" };
  }

  function ifaceStateClasses(state) {
    switch (String(state || "").trim().toLowerCase()) {
      case "up": return { badge: "bg-green-lt", dot: "status-green" };
      case "down": return { badge: "bg-secondary-lt", dot: "" };
      default: return { badge: "bg-yellow-lt", dot: "status-yellow" };
    }
  }

  function buildFansCard(fans, gpuDevices) {
    const validFans = (Array.isArray(fans) ? fans : []).filter((f) =>
      f && typeof f === "object" && !Array.isArray(f) && (isFiniteNum(f.rpm) || isFiniteNum(f.pwm_pct))
    );
    const gpuFanDevs = (Array.isArray(gpuDevices) ? gpuDevices : []).filter((d) =>
      d && typeof d === "object" && !Array.isArray(d) && isFiniteNum(d.fan_speed_pct)
    );
    const totalCount = validFans.length + gpuFanDevs.length;
    if (totalCount === 0) return null;

    const card = el("div", "card");
    const hdr = el("div", "card-header");
    hdr.appendChild(el("h3", "card-title", "Fans & Cooling"));
    const actions = el("div", "card-actions");
    actions.appendChild(el("span", "badge bg-secondary-lt tabular-nums", totalCount + (totalCount === 1 ? " fan" : " fans")));
    hdr.appendChild(actions);
    card.appendChild(hdr);

    const list = el("div", "list-group list-group-flush");

    validFans.forEach((f) => {
      const item = el("div", "list-group-item py-2");
      const row = el("div", "d-flex align-items-center justify-content-between gap-2 flex-wrap");

      const left = el("div", "overflow-hidden mw-100");
      const labelStr = (typeof f.label === "string" && f.label.trim()) ? f.label.trim() : "";
      const nameStr = (typeof f.name === "string" && f.name.trim()) ? f.name.trim() : "";
      const chipStr = (typeof f.chip === "string" && f.chip.trim()) ? f.chip.trim() : "";
      const displayName = labelStr || nameStr || "Fan";
      const titleEl = el("div", "fw-medium text-truncate", displayName);
      titleEl.title = displayName;
      left.appendChild(titleEl);

      const subParts = [];
      if (chipStr) subParts.push(chipStr);
      if (labelStr && nameStr && labelStr !== nameStr) subParts.push(nameStr);
      if (subParts.length > 0) {
        const subText = subParts.join(" · ");
        const subEl = el("div", "text-secondary small font-monospace text-truncate", subText);
        subEl.title = subText;
        left.appendChild(subEl);
      }
      row.appendChild(left);

      const right = el("div", "d-flex align-items-center gap-2 flex-wrap ms-auto");
      if (isFiniteNum(f.rpm)) {
        const rpm = Math.max(0, Math.round(Number(f.rpm)));
        right.appendChild(el("span", "fw-medium tabular-nums" + (rpm === 0 ? " text-secondary" : ""), rpm + " RPM"));
      }
      if (isFiniteNum(f.pwm_pct)) {
        const pwm = Math.max(0, Math.min(100, Math.round(Number(f.pwm_pct))));
        right.appendChild(el("span", "badge bg-azure-lt tabular-nums", "PWM " + pwm + "%"));
      }
      if (typeof f.mode === "string" && f.mode.trim() !== "") {
        const modeStr = f.mode.trim();
        right.appendChild(el("span", "badge " + fanModeBadgeClass(modeStr), modeStr));
      }
      row.appendChild(right);
      item.appendChild(row);
      list.appendChild(item);
    });

    gpuFanDevs.forEach((dev) => {
      const item = el("div", "list-group-item py-2");
      const row = el("div", "d-flex align-items-center justify-content-between gap-2 flex-wrap");

      const left = el("div", "overflow-hidden mw-100");
      const label = (Array.isArray(gpuDevices) && gpuDevices.length > 1) ? ("GPU " + (dev.index ?? 0) + " Fan") : "GPU Fan";
      left.appendChild(el("div", "fw-medium text-truncate", label));
      if (typeof dev.name === "string" && dev.name.trim() !== "") {
        const nameEl = el("div", "text-secondary small text-truncate", dev.name.trim());
        nameEl.title = dev.name.trim();
        left.appendChild(nameEl);
      }
      row.appendChild(left);

      const pct = Math.max(0, Math.min(100, Math.round(Number(dev.fan_speed_pct))));
      const right = el("div", "d-flex align-items-center gap-2 ms-auto");
      right.appendChild(el("span", "badge tabular-nums " + gpuFanBadgeClass(pct), pct + "%"));
      row.appendChild(right);
      item.appendChild(row);
      list.appendChild(item);
    });

    card.appendChild(list);
    return card;
  }

  function buildPowerClocksCard(cpu, power, gpuDevices) {
    const pwr = (power && typeof power === "object" && !Array.isArray(power)) ? power : null;
    const hasGPUPower = Boolean(pwr && isFiniteNum(pwr.gpu_draw_w));
    const hasCPUPower = Boolean(pwr && isFiniteNum(pwr.cpu_draw_w));
    const cpuFreqGov = formatCPUFreqGov(cpu);
    const gpuClockDevs = (Array.isArray(gpuDevices) ? gpuDevices : []).filter((d) =>
      d && typeof d === "object" && !Array.isArray(d) && (
        (typeof d.pstate === "string" && d.pstate.trim() !== "") ||
        (isFiniteNum(d.clock_gpu_mhz) && Number(d.clock_gpu_mhz) >= 0) ||
        (isFiniteNum(d.clock_mem_mhz) && Number(d.clock_mem_mhz) >= 0)
      )
    );

    if (!hasGPUPower && !hasCPUPower && !cpuFreqGov && gpuClockDevs.length === 0) {
      return null;
    }

    const card = el("div", "card");
    const hdr = el("div", "card-header");
    hdr.appendChild(el("h3", "card-title", "Power & Clocks"));
    if (hasGPUPower || hasCPUPower) {
      const totalDraw = (hasGPUPower ? Math.max(0, Number(pwr.gpu_draw_w)) : 0) +
        (hasCPUPower ? Math.max(0, Number(pwr.cpu_draw_w)) : 0);
      const actions = el("div", "card-actions");
      actions.appendChild(el("span", "badge bg-secondary-lt tabular-nums", totalDraw.toFixed(1) + " W"));
      hdr.appendChild(actions);
    }
    card.appendChild(hdr);

    const body = el("div", "card-body");
    const dg = el("div", "datagrid");

    if (hasGPUPower) {
      const draw = Math.max(0, Number(pwr.gpu_draw_w));
      const hasLimit = isFiniteNum(pwr.gpu_limit_w) && Number(pwr.gpu_limit_w) > 0;
      const pwrText = draw.toFixed(1) + " W" + (hasLimit ? (" / " + fmtPowerLimit(pwr.gpu_limit_w)) : "");
      const wrap = el("div");
      wrap.appendChild(el("div", "fw-medium tabular-nums" + (hasLimit ? " mb-1" : ""), pwrText));
      if (hasLimit) {
        const pct = (draw / Number(pwr.gpu_limit_w)) * 100;
        wrap.appendChild(makeProgress(pct, "GPU power draw", pwrText));
      }
      dg.appendChild(makeDatagridItem("GPU Power", wrap));
    }

    if (hasCPUPower) {
      const cpuDraw = Math.max(0, Number(pwr.cpu_draw_w));
      dg.appendChild(makeDatagridItem("CPU Power", el("span", "fw-medium tabular-nums", fmtWatts(cpuDraw, 1))));
    }

    if (cpuFreqGov) {
      dg.appendChild(makeDatagridItem("CPU Clock & Governor", el("span", "fw-medium tabular-nums", cpuFreqGov)));
    }

    if (gpuClockDevs.length > 0) {
      const wrap = el("div", "d-flex flex-column gap-1");
      const showGPUIndex = Array.isArray(gpuDevices) && gpuDevices.length > 1;
      gpuClockDevs.forEach((dev) => {
        const line = el("div", "d-flex align-items-center gap-2 flex-wrap tabular-nums");
        if (showGPUIndex) {
          line.appendChild(el("span", "text-secondary small", "GPU " + (dev.index ?? 0)));
        }
        const pstate = (typeof dev.pstate === "string" && dev.pstate.trim()) ? dev.pstate.trim() : "";
        if (pstate) {
          const psBadge = el("span", "badge " + gpuPStateBadgeClass(pstate), pstate);
          psBadge.title = "Performance State";
          line.appendChild(psBadge);
        }
        const hasCore = isFiniteNum(dev.clock_gpu_mhz) && Number(dev.clock_gpu_mhz) >= 0;
        const hasMem = isFiniteNum(dev.clock_mem_mhz) && Number(dev.clock_mem_mhz) >= 0;
        let clkText = "";
        if (hasCore && hasMem) {
          clkText = Math.round(Number(dev.clock_gpu_mhz)) + " / " + Math.round(Number(dev.clock_mem_mhz)) + " MHz";
        } else if (hasCore) {
          clkText = "GPU " + Math.round(Number(dev.clock_gpu_mhz)) + " MHz";
        } else if (hasMem) {
          clkText = "Mem " + Math.round(Number(dev.clock_mem_mhz)) + " MHz";
        }
        if (clkText) {
          if (pstate) line.appendChild(el("span", "text-secondary", "·"));
          const clkSpan = el("span", "fw-medium", clkText);
          if (hasCore && hasMem) clkSpan.title = "GPU Core / Memory clock";
          line.appendChild(clkSpan);
        }
        wrap.appendChild(line);
      });
      dg.appendChild(makeDatagridItem("GPU P-State & Clocks", wrap));
    }

    body.appendChild(dg);
    card.appendChild(body);
    return card;
  }

  function buildNetworkCard(net) {
    if (!net || typeof net !== "object" || Array.isArray(net)) return null;
    const wifi = (net.wifi && typeof net.wifi === "object" && !Array.isArray(net.wifi)) ? net.wifi : null;
    const ifaces = Array.isArray(net.interfaces)
      ? net.interfaces.filter((i) => i && typeof i === "object" && !Array.isArray(i) && typeof i.name === "string" && i.name.trim() !== "")
      : [];
    const isStale = Boolean(net.stale);
    const hasValidUpdatedAt = isValidTimestamp(net.updated_at);
    if (!wifi && ifaces.length === 0 && !isStale) return null;

    const card = el("div", "card");
    const hdr = el("div", "card-header");
    hdr.appendChild(el("h3", "card-title", "Host Network & Wi-Fi"));

    const actions = el("div", "card-actions d-flex align-items-center gap-1 flex-wrap");
    if (wifi) {
      actions.appendChild(el("span", "badge " + (wifi.connected ? "bg-green-lt" : "bg-red-lt"), wifi.connected ? "Connected" : "Disconnected"));
    }
    if (isStale) {
      const staleBadge = el("span", "badge bg-yellow-lt", "Stale");
      if (hasValidUpdatedAt) staleBadge.title = "Last updated " + fmtTime(net.updated_at);
      actions.appendChild(staleBadge);
    }
    if (actions.childNodes.length > 0) hdr.appendChild(actions);
    card.appendChild(hdr);

    const body = el("div", "card-body");

    if (wifi) {
      if (wifi.connected) {
        const dg = el("div", "datagrid");

        const ssidWrap = el("div", "d-flex align-items-center gap-2 flex-wrap overflow-hidden mw-100");
        const ssidText = (typeof wifi.ssid === "string" && wifi.ssid.length > 0) ? wifi.ssid : "Hidden / unknown";
        const ssidEl = el("span", "fw-medium text-truncate mw-100", ssidText);
        ssidEl.title = ssidText;
        ssidWrap.appendChild(ssidEl);
        if (typeof wifi.interface === "string" && wifi.interface.trim() !== "") {
          ssidWrap.appendChild(el("span", "badge bg-secondary-lt font-monospace", wifi.interface.trim()));
        }
        dg.appendChild(makeDatagridItem("SSID", ssidWrap));

        if (isFiniteNum(wifi.freq_mhz) && Number(wifi.freq_mhz) > 0) {
          const freq = Math.round(Number(wifi.freq_mhz));
          const band = wifiBandFromFreq(freq);
          dg.appendChild(makeDatagridItem("Band / Frequency", el("span", "tabular-nums", freq + " MHz" + (band ? (" · " + band) : ""))));
        }

        if (isFiniteNum(wifi.signal_dbm)) {
          const dbm = Math.round(Number(wifi.signal_dbm));
          const qual = wifiSignalQuality(dbm);
          const sigWrap = el("div", "d-flex align-items-center gap-2 flex-wrap tabular-nums");
          sigWrap.appendChild(el("span", "fw-medium", dbm + " dBm"));
          sigWrap.appendChild(el("span", "badge " + qual.cls, qual.label));
          dg.appendChild(makeDatagridItem("Signal", sigWrap));
        }

        const hasRxRate = isFiniteNum(wifi.rx_bitrate_mbps) && Number(wifi.rx_bitrate_mbps) >= 0;
        const hasTxRate = isFiniteNum(wifi.tx_bitrate_mbps) && Number(wifi.tx_bitrate_mbps) >= 0;
        if (hasRxRate || hasTxRate) {
          let rateText = "";
          if (hasRxRate && hasTxRate) {
            rateText = "RX " + Number(wifi.rx_bitrate_mbps).toFixed(1) + " / TX " + Number(wifi.tx_bitrate_mbps).toFixed(1) + " Mbps";
          } else if (hasRxRate) {
            rateText = "RX " + Number(wifi.rx_bitrate_mbps).toFixed(1) + " Mbps";
          } else {
            rateText = "TX " + Number(wifi.tx_bitrate_mbps).toFixed(1) + " Mbps";
          }
          dg.appendChild(makeDatagridItem("Link Rate", el("span", "tabular-nums", rateText)));
        }

        if (typeof wifi.ipv4 === "string" && wifi.ipv4.trim() !== "") {
          dg.appendChild(makeDatagridItem("IPv4", el("span", "font-monospace tabular-nums", wifi.ipv4.trim())));
        }

        const hasRxBps = isFiniteNum(wifi.rx_bytes_per_sec) && Number(wifi.rx_bytes_per_sec) >= 0;
        const hasTxBps = isFiniteNum(wifi.tx_bytes_per_sec) && Number(wifi.tx_bytes_per_sec) >= 0;
        if (hasRxBps || hasTxBps) {
          const tpParts = [];
          if (hasRxBps) tpParts.push("RX " + fmtThroughput(wifi.rx_bytes_per_sec));
          if (hasTxBps) tpParts.push("TX " + fmtThroughput(wifi.tx_bytes_per_sec));
          dg.appendChild(makeDatagridItem("Throughput", el("span", "tabular-nums", tpParts.join(" · "))));
        }

        body.appendChild(dg);
      } else {
        const ifaceLabel = (typeof wifi.interface === "string" && wifi.interface.trim() !== "") ? (" (" + wifi.interface.trim() + ")") : "";
        body.appendChild(el("div", "text-secondary small", "Wi-Fi" + ifaceLabel + " is currently disconnected."));
      }
    } else if (isStale) {
      body.appendChild(el("div", "text-secondary small", "Host network telemetry is stale."));
    }

    if (isStale && hasValidUpdatedAt) {
      body.appendChild(el("div", "text-secondary small mt-2 tabular-nums", "Last updated " + fmtTime(net.updated_at)));
    }

    if (ifaces.length > 0) {
      const ifaceSection = el("div", body.childNodes.length > 0 ? "mt-3 pt-3 border-top" : "");
      ifaceSection.appendChild(el("div", "subheader mb-2", "Interfaces"));
      const pillWrap = el("div", "d-flex flex-wrap gap-2");
      ifaces.forEach((iface) => {
        const name = iface.name.trim();
        const stCls = ifaceStateClasses(iface.state);
        const pill = el("span", "badge d-inline-flex align-items-center gap-1 font-monospace " + stCls.badge);
        pill.appendChild(el("span", "status-dot" + (stCls.dot ? (" " + stCls.dot) : "")));
        pill.appendChild(document.createTextNode(name));

        const tipParts = [name];
        if (typeof iface.type === "string" && iface.type.trim()) tipParts.push(iface.type.trim());
        if (typeof iface.state === "string" && iface.state.trim()) tipParts.push(iface.state.trim());
        if (typeof iface.ipv4 === "string" && iface.ipv4.trim()) tipParts.push(iface.ipv4.trim());
        const hasIfaceRxBps = isFiniteNum(iface.rx_bytes_per_sec) && Number(iface.rx_bytes_per_sec) >= 0;
        const hasIfaceTxBps = isFiniteNum(iface.tx_bytes_per_sec) && Number(iface.tx_bytes_per_sec) >= 0;
        const hasIfaceRxBytes = isFiniteNum(iface.rx_bytes) && Number(iface.rx_bytes) >= 0;
        const hasIfaceTxBytes = isFiniteNum(iface.tx_bytes) && Number(iface.tx_bytes) >= 0;
        if (hasIfaceRxBps || hasIfaceTxBps) {
          tipParts.push("RX " + (hasIfaceRxBps ? fmtThroughput(iface.rx_bytes_per_sec) : "—") + " / TX " + (hasIfaceTxBps ? fmtThroughput(iface.tx_bytes_per_sec) : "—"));
        } else if (hasIfaceRxBytes || hasIfaceTxBytes) {
          tipParts.push("RX " + (hasIfaceRxBytes ? fmtBytes(iface.rx_bytes) : "—") + " / TX " + (hasIfaceTxBytes ? fmtBytes(iface.tx_bytes) : "—"));
        }
        pill.title = tipParts.join(" · ");
        pillWrap.appendChild(pill);
      });
      ifaceSection.appendChild(pillWrap);
      body.appendChild(ifaceSection);
    }

    card.appendChild(body);
    return card;
  }

  function renderSystem(sys) {
    const hwGrid = document.getElementById("hw-grid");
    const subtitle = document.getElementById("page-subtitle");
    if (!hwGrid || !sys) return;

    if (subtitle && sys.host) {
      subtitle.textContent = [
        sys.host.hostname,
        sys.host.os,
        sys.host.kernel ? ("kernel " + sys.host.kernel) : "",
        "up " + fmtUptime(sys.host.uptime_seconds)
      ].filter(Boolean).join(" · ");
    }

    clear(hwGrid);
    const cpu = sys.cpu || {};
    const mem = sys.memory || {};
    const disk = sys.disk || {};

    const cpuFreqGov = formatCPUFreqGov(cpu);
    const cpuSub = "Load " + (cpu.load_1 ?? 0).toFixed(2) + " / " + (cpu.load_5 ?? 0).toFixed(2) + " / " + (cpu.load_15 ?? 0).toFixed(2) +
      (cpuFreqGov ? (" · " + cpuFreqGov) : "");

    hwGrid.appendChild(makeKPICard(
      "CPU Usage",
      (cpu.usage_pct ?? 0).toFixed(1) + "%",
      (cpu.cores || 0) + " cores",
      cpuSub,
      cpu.usage_pct ?? 0
    ));

    hwGrid.appendChild(makeKPICard(
      "Memory",
      (mem.usage_pct ?? 0).toFixed(1) + "%",
      fmtBytes(mem.total_bytes),
      fmtBytes(mem.used_bytes) + " used" + (mem.swap_total_bytes ? (" · swap " + fmtBytes(mem.swap_used_bytes)) : ""),
      mem.usage_pct ?? 0
    ));

    hwGrid.appendChild(makeKPICard(
      "Host Disk",
      (disk.usage_pct ?? 0).toFixed(1) + "%",
      disk.mount_hint || fmtBytes(disk.total_bytes),
      fmtBytes(disk.used_bytes) + " / " + fmtBytes(disk.total_bytes) + " (" + fmtBytes(disk.available_bytes) + " free)",
      disk.usage_pct ?? 0
    ));

    if (sys.docker_df) {
      hwGrid.appendChild(makeKPICard(
        "Docker Disk",
        fmtBytes(sys.docker_df.total_bytes),
        "images + vols",
        "img " + fmtBytes(sys.docker_df.images_bytes) + " · vol " + fmtBytes(sys.docker_df.volumes_bytes) + " · cache " + fmtBytes(sys.docker_df.build_cache_bytes),
        null
      ));
    }

    if (sys.thermals && sys.thermals.length > 0) {
      const top = sys.thermals[0];
      const topTemp = Number(top.temp_c ?? 0);
      hwGrid.appendChild(makeKPICard(
        "Thermals",
        topTemp.toFixed(1) + " °C",
        top.name,
        sys.thermals.slice(0, 3).map((t) => t.name + ": " + Number(t.temp_c ?? 0).toFixed(1) + "°C").join(" · "),
        topTemp,
        topTemp.toFixed(1) + " °C"
      ));
    }

    // NVIDIA GPU card using Tabler .datagrid + .progress
    const gpuSection = document.getElementById("gpu-section");
    const gpuBody = document.getElementById("gpu-body");
    const gpuDriver = document.getElementById("gpu-driver");
    const gpuDevices = (sys.gpu && sys.gpu.available && Array.isArray(sys.gpu.devices))
      ? sys.gpu.devices.filter((d) => d && typeof d === "object" && !Array.isArray(d))
      : [];
    if (gpuSection && gpuBody) {
      if (gpuDevices.length > 0) {
        gpuSection.classList.remove("d-none");
        clear(gpuBody);
        const row = el("div", "row row-cards");
        if (gpuDriver) gpuDriver.textContent = "Driver " + (gpuDevices[0].driver_version || "N/A");

        gpuDevices.forEach((dev) => {
          const col = el("div", gpuDevices.length > 1 ? "col-lg-6" : "col-12");
          const card = el("div", "card card-sm");
          const cardHdr = el("div", "card-header py-2");
          cardHdr.appendChild(el("div", "card-title h4 mb-0", "GPU " + (dev.index ?? 0) + " · " + (dev.name || "Unknown")));
          const actions = el("div", "card-actions btn-list");
          if (isFiniteNum(dev.temp_c)) {
            const tempC = Number(dev.temp_c);
            const tempCls = tempC >= 85 ? "bg-red-lt" : (tempC >= 75 ? "bg-yellow-lt" : "bg-azure-lt");
            actions.appendChild(el("span", "badge tabular-nums " + tempCls, tempC.toFixed(0) + " °C"));
          }
          if (isFiniteNum(dev.power_draw_w)) {
            const pwrDraw = Math.max(0, Number(dev.power_draw_w));
            const hasLim = isFiniteNum(dev.power_limit_w) && Number(dev.power_limit_w) > 0;
            const pwr = pwrDraw.toFixed(0) + "W" + (hasLim ? (" / " + Number(dev.power_limit_w).toFixed(0) + "W") : "");
            actions.appendChild(el("span", "badge bg-secondary-lt tabular-nums", pwr));
          }
          if (isFiniteNum(dev.fan_speed_pct)) {
            const fanPct = Math.max(0, Math.min(100, Math.round(Number(dev.fan_speed_pct))));
            actions.appendChild(el("span", "badge tabular-nums " + gpuFanBadgeClass(fanPct), "Fan " + fanPct + "%"));
          }
          if (typeof dev.pstate === "string" && dev.pstate.trim() !== "") {
            const ps = dev.pstate.trim();
            const psEl = el("span", "badge tabular-nums " + gpuPStateBadgeClass(ps), ps);
            psEl.title = "Performance State";
            actions.appendChild(psEl);
          }
          if (isFiniteNum(dev.clock_gpu_mhz) && Number(dev.clock_gpu_mhz) >= 0) {
            actions.appendChild(el("span", "badge bg-secondary-lt tabular-nums", "GPU " + Math.round(Number(dev.clock_gpu_mhz)) + " MHz"));
          }
          if (isFiniteNum(dev.clock_mem_mhz) && Number(dev.clock_mem_mhz) >= 0) {
            actions.appendChild(el("span", "badge bg-secondary-lt tabular-nums", "Mem " + Math.round(Number(dev.clock_mem_mhz)) + " MHz"));
          }
          cardHdr.appendChild(actions);
          card.appendChild(cardHdr);

          const body = el("div", "card-body");
          const dg = el("div", "datagrid");

          const utilWrap = el("div");
          utilWrap.appendChild(el("div", "fw-medium tabular-nums mb-1", isFiniteNum(dev.util_pct) ? (Number(dev.util_pct).toFixed(0) + "%") : "N/A"));
          utilWrap.appendChild(makeProgress(isFiniteNum(dev.util_pct) ? Number(dev.util_pct) : 0, "GPU core utilization"));
          dg.appendChild(makeDatagridItem("Core Utilization", utilWrap));

          const vramPct = (isFiniteNum(dev.mem_used_mib) && isFiniteNum(dev.mem_total_mib) && Number(dev.mem_total_mib) > 0)
            ? ((Number(dev.mem_used_mib) / Number(dev.mem_total_mib)) * 100)
            : 0;
          const vramStr = (isFiniteNum(dev.mem_used_mib) && isFiniteNum(dev.mem_total_mib))
            ? (Math.round(Number(dev.mem_used_mib)) + " / " + Math.round(Number(dev.mem_total_mib)) + " MiB")
            : "N/A";
          const vramWrap = el("div");
          vramWrap.appendChild(el("div", "fw-medium tabular-nums mb-1", vramStr));
          vramWrap.appendChild(makeProgress(vramPct, "GPU VRAM usage"));
          dg.appendChild(makeDatagridItem("VRAM Usage", vramWrap));

          if (dev.uuid) {
            dg.appendChild(makeDatagridItem("Device UUID", el("span", "font-monospace small text-secondary", dev.uuid)));
          }

          body.appendChild(dg);
          card.appendChild(body);
          col.appendChild(card);
          row.appendChild(col);
        });
        gpuBody.appendChild(row);
      } else {
        gpuSection.classList.add("d-none");
      }
    }

    // Hardware Details row: Fans & Cooling, Power & Clocks, Host Network & Wi-Fi
    const hwDetailsRow = document.getElementById("hw-details-row");
    if (hwDetailsRow) {
      clear(hwDetailsRow);
      const detailCards = [
        buildFansCard(sys.fans, gpuDevices),
        buildPowerClocksCard(cpu, sys.power, gpuDevices),
        buildNetworkCard(sys.network)
      ].filter(Boolean);

      if (detailCards.length > 0) {
        const colCls = detailCards.length === 1
          ? "col-12"
          : (detailCards.length === 2 ? "col-12 col-lg-6" : "col-12 col-lg-4");
        detailCards.forEach((card) => {
          const col = el("div", colCls);
          col.appendChild(card);
          hwDetailsRow.appendChild(col);
        });
        hwDetailsRow.classList.remove("d-none");
      } else {
        hwDetailsRow.classList.add("d-none");
      }
    }

    // 1-Hour Telemetry History via Chart.js
    const charts = document.getElementById("charts-grid");
    const histMeta = document.getElementById("hist-meta");
    if (charts && Array.isArray(sys.history)) {
      if (histMeta) histMeta.textContent = sys.history.length + " samples · 1h rolling window";

      const hasGPUUtilHist = sys.history.some((p) => p.gpu_util_pct !== undefined && p.gpu_util_pct !== null);
      const hasGPUTempHist = sys.history.some((p) => p.gpu_temp_c !== undefined && p.gpu_temp_c !== null);
      const latestOf = (fn) => {
        for (let i = sys.history.length - 1; i >= 0; i--) {
          const v = fn(sys.history[i]);
          if (v !== undefined && v !== null) return Number(v);
        }
        return null;
      };

      const specs = [
        {
          id: "cpu",
          title: "CPU Utilization",
          unit: "%",
          maxVal: 100,
          dotClass: "status-blue",
          strokeColor: "#066fd1",
          fillColor: "rgba(6, 111, 209, 0.14)",
          latest: (cpu.usage_pct ?? 0).toFixed(1) + "%",
          valueFn: (p) => p.cpu_pct
        },
        {
          id: "mem",
          title: "Memory Utilization",
          unit: "%",
          maxVal: 100,
          dotClass: "status-green",
          strokeColor: "#2fb344",
          fillColor: "rgba(47, 179, 68, 0.14)",
          latest: (mem.usage_pct ?? 0).toFixed(1) + "%",
          valueFn: (p) => p.mem_pct
        }
      ];

      if (hasGPUUtilHist) {
        const lastUtil = latestOf((p) => p.gpu_util_pct);
        specs.push({
          id: "gpu_util",
          title: "GPU Utilization",
          unit: "%",
          maxVal: 100,
          dotClass: "status-yellow",
          strokeColor: "#f59f00",
          fillColor: "rgba(245, 159, 0, 0.14)",
          latest: lastUtil !== null ? (lastUtil.toFixed(0) + "%") : "—",
          valueFn: (p) => p.gpu_util_pct
        });
      }
      if (hasGPUTempHist) {
        const lastTemp = latestOf((p) => p.gpu_temp_c);
        specs.push({
          id: "gpu_temp",
          title: "GPU Temperature",
          unit: "°C",
          suggestedMax: 100,
          dotClass: "status-red",
          strokeColor: "#d63939",
          fillColor: "rgba(214, 57, 57, 0.14)",
          latest: lastTemp !== null ? (lastTemp.toFixed(0) + "°C") : "—",
          valueFn: (p) => p.gpu_temp_c
        });
      }

      const desiredIds = new Set(specs.map((s) => s.id));
      Array.from(chartRegistry.keys()).forEach((id) => {
        if (!desiredIds.has(id)) {
          const stale = chartRegistry.get(id);
          if (stale) {
            stale.destroy();
            if (stale.col.parentNode) stale.col.parentNode.removeChild(stale.col);
          }
          chartRegistry.delete(id);
        }
      });

      specs.forEach((spec) => {
        let chart = chartRegistry.get(spec.id);
        if (!chart) {
          chart = createChartCard(spec);
          chartRegistry.set(spec.id, chart);
          charts.appendChild(chart.col);
        }
        chart.update(spec.latest, sys.history, spec.valueFn);
      });
    }
  }

  function renderContainers(payload) {
    const tbl = document.getElementById("containers-table");
    const meta = document.getElementById("containers-meta");
    if (!tbl || !payload || !Array.isArray(payload.containers)) return;
    clear(tbl);
    if (meta) meta.textContent = payload.containers.length + " containers";

    const thead = el("thead");
    const hr = el("tr");
    ["Service", "State / Health", "CPU", "Memory", "Restarts", "Image", "Logs"].forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    if (payload.containers.length === 0) {
      tbody.appendChild(makeEmptyRow(7, "No containers reported", "Verify ops-agent connectivity on the admin network."));
    } else {
      payload.containers.forEach((c) => {
        const tr = el("tr");
        const svcTd = el("td");
        svcTd.appendChild(el("div", "fw-medium", c.service || c.name));
        if (c.name && c.service && c.name !== c.service) {
          svcTd.appendChild(el("div", "text-secondary small font-monospace", c.name));
        }
        tr.appendChild(svcTd);

        const stTd = el("td");
        const badgeCls = (c.state === "running" && (!c.health || c.health === "healthy"))
          ? "badge bg-green-lt"
          : (c.state === "running" ? "badge bg-yellow-lt" : "badge bg-red-lt");
        stTd.appendChild(el("span", badgeCls, c.health ? (c.state + " · " + c.health) : c.state));
        tr.appendChild(stTd);

        tr.appendChild(el("td", "tabular-nums", (c.cpu_pct ?? 0).toFixed(1) + "%"));
        tr.appendChild(el("td", "tabular-nums", fmtBytes(c.mem_usage_bytes) + (c.mem_pct ? (" (" + c.mem_pct.toFixed(1) + "%)") : "")));
        tr.appendChild(el("td", "tabular-nums", String(c.restart_count ?? 0)));

        const imgTd = el("td", "text-secondary col-image text-truncate font-monospace small", c.image || "");
        if (c.image) imgTd.title = c.image;
        tr.appendChild(imgTd);

        const logTd = el("td");
        const link = el("a", "btn btn-sm btn-outline-primary", "Logs");
        link.href = "/logs?service=" + encodeURIComponent(c.service || "");
        logTd.appendChild(link);
        tr.appendChild(logTd);

        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
  }

  function renderDBStats(db) {
    const tbl = document.getElementById("db-table");
    const meta = document.getElementById("db-meta");
    if (!tbl) return;
    clear(tbl);

    const thead = el("thead");
    const hr = el("tr");
    ["Database", "Service", "Size", "Connections", "Created"].forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    if (!db || !Array.isArray(db.databases)) {
      if (meta) meta.textContent = "PostgreSQL stats unavailable";
      tbody.appendChild(makeEmptyRow(5, "PostgreSQL stats unavailable", "db-broker stats endpoint not configured or unreachable."));
      tbl.appendChild(tbody);
      return;
    }

    if (meta) {
      meta.textContent = "PostgreSQL " + db.server_version + " · " + db.client_connections + "/" + db.max_connections + " conns · total " + fmtBytes(db.total_size_bytes);
    }

    if (db.databases.length === 0) {
      tbody.appendChild(makeEmptyRow(5, "No databases found", ""));
    } else {
      db.databases.forEach((d) => {
        const tr = el("tr");
        tr.appendChild(el("td", "font-monospace fw-medium", d.name));
        const svcTd = el("td");
        svcTd.appendChild(d.service_name ? el("span", "badge bg-blue-lt", d.service_name) : el("span", "badge bg-secondary-lt", "system"));
        tr.appendChild(svcTd);
        tr.appendChild(el("td", "tabular-nums", fmtBytes(d.size_bytes)));
        tr.appendChild(el("td", "tabular-nums", String(d.connections ?? 0)));
        tr.appendChild(el("td", "text-secondary tabular-nums", d.created_at ? fmtTime(d.created_at) : "—"));
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
  }

  async function initOverview() {
    const statusBox = document.getElementById("header-status");
    let metricsES = null;

    async function loadOverview() {
      try {
        const data = await apiFetch("/api/overview");
        if (data.system) renderSystem(data.system);
        else if (data.system_error) showToast("System metrics unavailable: " + data.system_error, true);
        if (data.containers) renderContainers(data.containers);
        else if (data.containers_error) showToast("Container list unavailable: " + data.containers_error, true);
        renderDBStats(data.db_stats);
      } catch (err) {
        showToast("Overview load failed: " + err.message, true);
      }
    }

    function connectMetricsStream() {
      if (metricsES) {
        metricsES.close();
        metricsES = null;
      }
      const es = new EventSource("/api/stream/metrics");
      metricsES = es;
      es.onopen = () => {
        if (metricsES !== es) return;
        setStatusPill(statusBox, "status-green", "Live · 5s", true);
      };
      es.onmessage = (ev) => {
        if (metricsES !== es) return;
        try {
          const msg = JSON.parse(ev.data);
          if (msg.system) renderSystem(msg.system);
          if (msg.containers) renderContainers(msg.containers);
        } catch {}
      };
      es.onerror = () => {
        if (metricsES !== es) return;
        if (es.readyState === EventSource.CLOSED) {
          setStatusPill(statusBox, "status-red", "Stream closed (reload to reconnect)", false);
        } else {
          setStatusPill(statusBox, "status-yellow", "Reconnecting…", false);
        }
      };
    }

    window.addEventListener("pagehide", () => {
      if (metricsES) {
        metricsES.close();
        metricsES = null;
      }
    });
    window.addEventListener("pageshow", (e) => {
      if (e.persisted) {
        loadOverview();
        connectMetricsStream();
      }
    });

    await loadOverview();
    connectMetricsStream();
  }

  // ==================== LOG EXPLORER PAGE ====================
  function httpStatusBadgeClass(code) {
    const n = Number(code);
    if (n >= 500) return "badge bg-red-lt tabular-nums";
    if (n >= 400) return "badge bg-yellow-lt tabular-nums";
    if (n >= 300) return "badge bg-azure-lt tabular-nums";
    if (n >= 200) return "badge bg-green-lt tabular-nums";
    return "badge bg-secondary-lt tabular-nums";
  }

  function logLevelBadgeClass(level) {
    switch ((level || "").toLowerCase()) {
      case "error": return "badge bg-red-lt";
      case "warn": return "badge bg-yellow-lt";
      case "info": return "badge bg-green-lt";
      default: return "badge bg-secondary-lt";
    }
  }

  function ruleVerdictBadgeClass(verdict) {
    switch ((verdict || "").toLowerCase()) {
      case "critical": return "badge bg-red-lt";
      case "high": return "badge bg-orange-lt";
      case "medium": return "badge bg-yellow-lt";
      case "low": return "badge bg-azure-lt";
      default: return "badge bg-secondary-lt text-secondary";
    }
  }

  function amberChoiceBadgeClass(choice) {
    switch ((choice || "").toLowerCase()) {
      case "malicious_attack": return "badge bg-red-lt";
      case "suspicious_recon": return "badge bg-orange-lt";
      case "operational_error": return "badge bg-yellow-lt";
      case "normal": return "badge bg-green-lt";
      default: return "badge bg-secondary-lt text-secondary";
    }
  }

  function formatRuleCategory(cat) {
    switch (cat) {
      case "sqli": return "SQLi";
      case "xss": return "XSS";
      case "lfi_traversal": return "LFI/Traversal";
      case "rce_injection": return "RCE/Injection";
      case "scanner_recon": return "Scanner/Recon";
      case "auth_abuse": return "Auth Abuse";
      case "db_security": return "DB Security";
      case "service_error": return "Service Error";
      case "protocol_anomaly": return "Protocol Anomaly";
      case "burst_abuse": return "Burst Abuse";
      case "clean": return "Clean";
      default: return cat || "Unknown";
    }
  }

  function formatAmberChoice(choice) {
    switch (choice) {
      case "malicious_attack": return "Attack";
      case "suspicious_recon": return "Recon";
      case "operational_error": return "Error";
      case "normal": return "Normal";
      default: return choice || "Unknown";
    }
  }

  function formatEngineName(eng) {
    switch (eng) {
      case "owasp_crs": return "OWASP CRS v4";
      case "sigma": return "Sigma";
      case "burst": return "Burst";
      default: return eng || "Rule";
    }
  }

  function renderRuleCell(rec) {
    clear(rec.ruleBtn);
    const r = rec.ruleResult;
    if (!r) {
      rec.ruleBtn.appendChild(el("span", "badge bg-secondary-lt text-secondary", "—"));
      rec.ruleBtn.title = "Inspect log entry";
      return;
    }
    if (r.verdict === "clean") {
      rec.ruleBtn.appendChild(el("span", "badge bg-secondary-lt text-secondary", "clean"));
      rec.ruleBtn.title = "No rules matched (click for details)";
      return;
    }
    const label = r.verdict.toUpperCase() + " · " + formatRuleCategory(r.category);
    rec.ruleBtn.appendChild(el("span", ruleVerdictBadgeClass(r.verdict), label));
    rec.ruleBtn.title = "Score " + (r.score || 0) + " · " + ((r.matches && r.matches.length) || 0) + " match(es) — click for details";
  }

  function renderAmberCell(rec) {
    clear(rec.amberBtn);
    const a = rec.amberResult;
    if (!a) {
      rec.amberBtn.appendChild(el("span", "badge bg-secondary-lt text-secondary", "—"));
      rec.amberBtn.title = "Not evaluated by Amber-150M";
      return;
    }
    if (a.error) {
      rec.amberBtn.appendChild(el("span", "badge bg-yellow-lt", "error"));
      rec.amberBtn.title = a.error;
      return;
    }
    if (!a.evaluated || !a.choice) {
      rec.amberBtn.appendChild(el("span", "badge bg-secondary-lt text-secondary", "skipped"));
      rec.amberBtn.title = "Skipped (batch capped at 50 entries)";
      return;
    }
    const pct = Math.round((Number(a.confidence) || 0) * 100);
    rec.amberBtn.appendChild(el("span", amberChoiceBadgeClass(a.choice) + " tabular-nums", formatAmberChoice(a.choice) + " " + pct + "%"));
    rec.amberBtn.title = "Amber-150M: " + a.choice + " (" + pct + "%) — click for details";
  }

  function makeLogRow(entry, onInspect) {
    const tr = el("tr");
    tr.appendChild(el("td", "text-secondary text-nowrap small tabular-nums", fmtTime(entry.ts)));

    const svcTd = el("td", "text-nowrap");
    svcTd.appendChild(el("span", "badge bg-azure-lt", entry.service || "unknown"));
    tr.appendChild(svcTd);

    const lvlTd = el("td", "text-nowrap");
    lvlTd.appendChild(el("span", logLevelBadgeClass(entry.level), (entry.level || "info").toUpperCase()));
    tr.appendChild(lvlTd);

    const ruleTd = el("td", "text-nowrap");
    const ruleBtn = el("button", "btn btn-link p-0 border-0 text-decoration-none");
    ruleBtn.type = "button";
    ruleTd.appendChild(ruleBtn);
    tr.appendChild(ruleTd);

    const amberTd = el("td", "text-nowrap");
    const amberBtn = el("button", "btn btn-link p-0 border-0 text-decoration-none");
    amberBtn.type = "button";
    amberTd.appendChild(amberBtn);
    tr.appendChild(amberTd);

    const msgTd = el("td", "text-break small");
    if (entry.structured && entry.structured.request) {
      const st = entry.structured;
      const wrap = el("div", "d-flex flex-wrap align-items-center gap-1");
      if (st.status) wrap.appendChild(el("span", httpStatusBadgeClass(st.status), String(st.status)));
      if (st.host) wrap.appendChild(el("span", "badge bg-secondary-lt", st.host));
      wrap.appendChild(el("span", "fw-medium", st.request));
      if (st.request_time !== undefined && st.request_time !== null) {
        wrap.appendChild(el("span", "badge bg-secondary-lt tabular-nums", Number(st.request_time).toFixed(3) + "s"));
      }
      if (st.client_ip) wrap.appendChild(el("span", "badge bg-secondary-lt tabular-nums", "ip=" + st.client_ip));
      if (st.cf_ray) wrap.appendChild(el("span", "badge bg-secondary-lt", "ray=" + st.cf_ray));
      msgTd.appendChild(wrap);
    } else {
      msgTd.textContent = entry.message || "";
    }
    tr.appendChild(msgTd);

    const rec = {
      entry: entry,
      tr: tr,
      ruleBtn: ruleBtn,
      amberBtn: amberBtn,
      ruleResult: null,
      amberResult: null
    };
    renderRuleCell(rec);
    renderAmberCell(rec);
    ruleBtn.addEventListener("click", () => onInspect(rec));
    amberBtn.addEventListener("click", () => onInspect(rec));
    return rec;
  }

  function openLogDetailModal(rec) {
    const modalEl = document.getElementById("log-detail-modal");
    const bodyEl = document.getElementById("log-detail-modal-body");
    const titleEl = document.getElementById("log-detail-modal-title");
    if (!modalEl || !bodyEl) return;

    const e = rec.entry || {};
    const st = e.structured || null;
    if (titleEl) {
      titleEl.textContent = "Log Classification · " + (e.service || "unknown");
    }
    clear(bodyEl);

    const dg = el("div", "datagrid mb-3");
    dg.appendChild(makeDatagridItem("Service", el("span", "badge bg-azure-lt", e.service || "unknown")));
    dg.appendChild(makeDatagridItem("Timestamp", el("span", "font-monospace small tabular-nums", fmtTime(e.ts) || "—")));
    dg.appendChild(makeDatagridItem("Level", el("span", logLevelBadgeClass(e.level), (e.level || "info").toUpperCase())));
    if (st) {
      if (st.client_ip) dg.appendChild(makeDatagridItem("Client IP", el("span", "font-monospace small tabular-nums", st.client_ip)));
      if (st.host) dg.appendChild(makeDatagridItem("Host", el("span", "font-monospace small", st.host)));
      if (st.status) dg.appendChild(makeDatagridItem("HTTP Status", el("span", httpStatusBadgeClass(st.status), String(st.status))));
      if (st.request) dg.appendChild(makeDatagridItem("Request", el("span", "font-monospace small text-break", st.request)));
      if (st.user_agent) dg.appendChild(makeDatagridItem("User-Agent", el("span", "font-monospace small text-break", st.user_agent)));
      if (st.referer) dg.appendChild(makeDatagridItem("Referer", el("span", "font-monospace small text-break", st.referer)));
      if (st.cf_ray) dg.appendChild(makeDatagridItem("CF Ray", el("span", "font-monospace small", st.cf_ray)));
    }
    bodyEl.appendChild(dg);

    const msgCard = el("div", "card card-sm mb-3");
    const msgHdr = el("div", "card-header py-2");
    msgHdr.appendChild(el("h4", "card-title mb-0", "Log Message"));
    msgCard.appendChild(msgHdr);
    const msgBody = el("div", "card-body py-2");
    msgBody.appendChild(el("pre", "audit-json mb-0 font-monospace small", e.message || (st && st.request) || ""));
    msgCard.appendChild(msgBody);
    bodyEl.appendChild(msgCard);

    const ruleCard = el("div", "card card-sm mb-3");
    const ruleHdr = el("div", "card-header py-2");
    ruleHdr.appendChild(el("h4", "card-title mb-0", "Rule-Based Detection (OWASP CRS v4 + Sigma + Burst)"));
    const ruleMeta = el("div", "card-actions d-flex flex-wrap gap-1");
    if (rec.ruleResult) {
      ruleMeta.appendChild(el("span", ruleVerdictBadgeClass(rec.ruleResult.verdict), rec.ruleResult.verdict.toUpperCase()));
      ruleMeta.appendChild(el("span", "badge bg-secondary-lt", formatRuleCategory(rec.ruleResult.category)));
      ruleMeta.appendChild(el("span", "badge bg-secondary-lt tabular-nums", "Score " + (rec.ruleResult.score || 0)));
    }
    ruleHdr.appendChild(ruleMeta);
    ruleCard.appendChild(ruleHdr);

    if (!rec.ruleResult) {
      ruleCard.appendChild(el("div", "card-body py-2 text-secondary small", "Not yet evaluated by rule engine."));
    } else if (!rec.ruleResult.matches || rec.ruleResult.matches.length === 0) {
      ruleCard.appendChild(el("div", "card-body py-2 text-secondary small", "No OWASP CRS v4, Sigma, or burst rules triggered."));
    } else {
      const wrap = el("div", "table-responsive");
      const tbl = el("table", "table table-sm table-vcenter card-table mb-0");
      const thead = el("thead");
      const hr = el("tr");
      ["Engine", "Rule ID", "Severity", "Rule / Description", "Tags", "Matched"].forEach((h) => hr.appendChild(el("th", "", h)));
      thead.appendChild(hr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      rec.ruleResult.matches.forEach((m) => {
        const tr = el("tr");
        tr.appendChild(el("td", "text-nowrap", formatEngineName(m.engine)));
        tr.appendChild(el("td", "font-monospace small text-nowrap", m.rule_id || ""));
        const sevTd = el("td", "text-nowrap");
        sevTd.appendChild(el("span", ruleVerdictBadgeClass(m.severity), (m.severity || "").toUpperCase()));
        tr.appendChild(sevTd);
        tr.appendChild(el("td", "small text-break", m.title || ""));
        const tagTd = el("td", "small");
        const tagWrap = el("div", "d-flex flex-wrap gap-1");
        (m.tags || []).forEach((t) => tagWrap.appendChild(el("span", "badge bg-secondary-lt", t)));
        tagTd.appendChild(tagWrap);
        tr.appendChild(tagTd);
        tr.appendChild(el("td", "font-monospace small text-break", m.matched_data || "—"));
        tbody.appendChild(tr);
      });
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      ruleCard.appendChild(wrap);
    }
    bodyEl.appendChild(ruleCard);

    const amberCard = el("div", "card card-sm mb-0");
    const amberHdr = el("div", "card-header py-2");
    amberHdr.appendChild(el("h4", "card-title mb-0", "Amber-150M AI Classification"));
    if (rec.amberResult && rec.amberResult.evaluated && rec.amberResult.choice) {
      const acts = el("div", "card-actions");
      const confPct = ((Number(rec.amberResult.confidence) || 0) * 100).toFixed(1) + "%";
      acts.appendChild(el("span", amberChoiceBadgeClass(rec.amberResult.choice) + " tabular-nums", formatAmberChoice(rec.amberResult.choice) + " · " + confPct));
      amberHdr.appendChild(acts);
    }
    amberCard.appendChild(amberHdr);

    const amberBody = el("div", "card-body py-2");
    if (!rec.amberResult) {
      amberBody.appendChild(el("div", "text-secondary small", "Not yet evaluated by Amber-150M (click Amber AI or Scan Both)."));
    } else if (rec.amberResult.error) {
      amberBody.appendChild(el("div", "alert alert-warning mb-0 py-2 small", rec.amberResult.error));
    } else if (!rec.amberResult.evaluated) {
      amberBody.appendChild(el("div", "text-secondary small", "Entry was outside the top 50 priority Amber-150M batch."));
    } else {
      const probs = rec.amberResult.probabilities || {};
      const ordered = ["malicious_attack", "suspicious_recon", "operational_error", "normal"];
      ordered.forEach((lbl) => {
        if (probs[lbl] === undefined && lbl !== rec.amberResult.choice) return;
        const pctVal = Math.max(0, Math.min(100, (Number(probs[lbl]) || 0) * 100));
        const row = el("div", "mb-2");
        const top = el("div", "d-flex justify-content-between align-items-center small mb-1");
        top.appendChild(el("span", lbl === rec.amberResult.choice ? "fw-semibold" : "text-secondary", lbl));
        top.appendChild(el("span", "tabular-nums font-monospace", pctVal.toFixed(1) + "%"));
        row.appendChild(top);
        const prog = document.createElement("progress");
        prog.className = "progress progress-sm";
        prog.max = 100;
        prog.value = Math.round(pctVal);
        row.appendChild(prog);
        amberBody.appendChild(row);
      });
    }
    amberCard.appendChild(amberBody);
    bodyEl.appendChild(amberCard);

    const bs = getBS();
    if (bs && bs.Modal) {
      bs.Modal.getOrCreateInstance(modalEl).show();
    }
  }

  async function initLogs() {
    const svcSelect = document.getElementById("log-service");
    const form = document.getElementById("log-filter-form");
    const scrollBox = document.getElementById("log-scroll");
    const out = document.getElementById("log-output");
    const meta = document.getElementById("log-meta");
    const tailBadge = document.getElementById("log-tail-badge");
    const tailBtn = document.getElementById("log-tail-btn");
    const olderBtn = document.getElementById("log-older-btn");
    const clearBtn = document.getElementById("log-clear-btn");
    const copyBtn = document.getElementById("log-copy-btn");
    const ruleStatusBadge = document.getElementById("log-rule-status");
    const amberStatusBadge = document.getElementById("log-amber-status");
    const autoRulesCheck = document.getElementById("log-auto-rules");
    const classFilterSel = document.getElementById("log-class-filter");
    const scanRulesBtn = document.getElementById("log-scan-rules-btn");
    const scanAmberBtn = document.getElementById("log-scan-amber-btn");
    const scanBothBtn = document.getElementById("log-scan-both-btn");
    const summaryBar = document.getElementById("log-classify-summary");

    const CLASSIFY_MAX_ENTRIES = 200;
    const CLASSIFY_MAX_BYTES = 400 * 1024;
    const utf8Encoder = typeof TextEncoder === "function" ? new TextEncoder() : null;

    let nextUntil = "";
    let tailES = null;
    let visibleRecords = [];
    let searchSeq = 0;
    let searchAbort = null;
    let ovAbort = null;
    let classifySeq = 0;
    let classifyAbort = null;
    let infoAbort = null;
    let manualScanRunning = false;
    let autoTailScanRunning = false;
    let tailClassifyPending = false;
    let tailClassifyTimer = null;
    let tailReconnecting = false;
    let tailReconnectTimer = null;
    const tailSeenOrder = [];
    const tailSeenSet = new Set();

    function utf8ByteLength(str) {
      if (typeof str !== "string" || str.length === 0) return 0;
      if (utf8Encoder) return utf8Encoder.encode(str).length;
      let bytes = 0;
      for (let i = 0; i < str.length;) {
        const cp = str.codePointAt(i);
        i += cp > 0xffff ? 2 : 1;
        bytes += cp <= 0x7f ? 1 : (cp <= 0x7ff ? 2 : (cp <= 0xffff ? 3 : 4));
      }
      return bytes;
    }

    function clampUTF8String(str, maxBytes) {
      if (typeof str !== "string" || str.length === 0 || maxBytes <= 0) return "";
      if (utf8ByteLength(str) <= maxBytes) return str;
      let bytes = 0;
      let idx = 0;
      while (idx < str.length) {
        const cp = str.codePointAt(idx);
        const step = cp > 0xffff ? 2 : 1;
        const add = cp <= 0x7f ? 1 : (cp <= 0x7ff ? 2 : (cp <= 0xffff ? 3 : 4));
        if (bytes + add > maxBytes) break;
        bytes += add;
        idx += step;
      }
      return str.slice(0, idx);
    }

    function sanitizeEntryForClassify(entry, scale) {
      const e = entry || {};
      const s = scale || 1;
      const cap = (n) => Math.max(128, Math.floor(n * s));
      const hasStructuredReq = Boolean(e.structured && e.structured.request);
      const out = {
        ts: clampUTF8String(e.ts || "", 64),
        service: clampUTF8String(e.service || "", 128),
        stream: clampUTF8String(e.stream || "", 32),
        level: clampUTF8String(e.level || "", 32),
        message: clampUTF8String(e.message || "", cap(hasStructuredReq ? 4096 : 8192))
      };
      if (e.structured && typeof e.structured === "object") {
        const st = e.structured;
        const cleanSt = {};
        if (st.host) cleanSt.host = clampUTF8String(st.host, Math.min(512, cap(512)));
        if (st.status) cleanSt.status = Number(st.status) || 0;
        if (st.request) cleanSt.request = clampUTF8String(st.request, cap(8192));
        if (st.request_time !== undefined && st.request_time !== null) cleanSt.request_time = Number(st.request_time);
        if (st.client_ip) cleanSt.client_ip = clampUTF8String(st.client_ip, 128);
        if (st.upstream) cleanSt.upstream = clampUTF8String(st.upstream, 256);
        if (st.cf_ray) cleanSt.cf_ray = clampUTF8String(st.cf_ray, 128);
        if (st.user_agent) cleanSt.user_agent = clampUTF8String(st.user_agent, cap(4096));
        if (st.referer) cleanSt.referer = clampUTF8String(st.referer, cap(4096));
        out.structured = cleanSt;
      }
      return out;
    }

    function packClassifyBatches(records, mode) {
      const wrapperOverhead = utf8ByteLength(JSON.stringify({ mode: mode, entries: [] }));
      const maxSingleEntryBytes = Math.max(512, CLASSIFY_MAX_BYTES - wrapperOverhead);
      const batches = [];
      let curBatch = [];
      let curBytes = wrapperOverhead;

      for (const rec of records) {
        let scale = 1;
        let sanitized = sanitizeEntryForClassify(rec.entry, scale);
        let entryBytes = utf8ByteLength(JSON.stringify(sanitized));
        while (entryBytes > maxSingleEntryBytes && scale > 0.02) {
          scale *= 0.5;
          sanitized = sanitizeEntryForClassify(rec.entry, scale);
          entryBytes = utf8ByteLength(JSON.stringify(sanitized));
        }
        const sep = curBatch.length > 0 ? 1 : 0;
        if (curBatch.length >= CLASSIFY_MAX_ENTRIES || (curBatch.length > 0 && curBytes + sep + entryBytes > CLASSIFY_MAX_BYTES)) {
          batches.push(curBatch);
          curBatch = [];
          curBytes = wrapperOverhead;
        }
        const addSep = curBatch.length > 0 ? 1 : 0;
        curBatch.push({ rec: rec, entry: sanitized });
        curBytes += addSep + entryBytes;
      }
      if (curBatch.length > 0) batches.push(curBatch);
      return batches;
    }

    function clearTailReconnectTimer() {
      if (tailReconnectTimer) {
        clearTimeout(tailReconnectTimer);
        tailReconnectTimer = null;
      }
    }

    function setScanButtonsDisabled(disabled) {
      if (scanRulesBtn) scanRulesBtn.disabled = disabled;
      if (scanAmberBtn) scanAmberBtn.disabled = disabled;
      if (scanBothBtn) scanBothBtn.disabled = disabled;
    }

    function cancelClassify(clearSummary) {
      classifySeq++;
      if (tailClassifyTimer) {
        clearTimeout(tailClassifyTimer);
        tailClassifyTimer = null;
      }
      if (classifyAbort) {
        classifyAbort.abort();
        classifyAbort = null;
      }
      manualScanRunning = false;
      autoTailScanRunning = false;
      tailClassifyPending = false;
      setScanButtonsDisabled(false);
      if (clearSummary && summaryBar) {
        summaryBar.classList.add("d-none");
        clear(summaryBar);
      }
    }

    function isRuleFlagged(rec) {
      return Boolean(rec.ruleResult && rec.ruleResult.verdict && rec.ruleResult.verdict !== "clean");
    }

    function isAmberFlagged(rec) {
      return Boolean(
        rec.amberResult &&
        rec.amberResult.evaluated &&
        !rec.amberResult.error &&
        rec.amberResult.choice &&
        rec.amberResult.choice !== "normal"
      );
    }

    function matchesClassFilter(rec, filterVal) {
      switch (filterVal) {
        case "suspicious":
          return isRuleFlagged(rec) || isAmberFlagged(rec);
        case "rule":
          return isRuleFlagged(rec);
        case "amber":
          return isAmberFlagged(rec);
        case "clean":
          return !isRuleFlagged(rec) && !isAmberFlagged(rec);
        default:
          return true;
      }
    }

    function applyClassFilter() {
      const existingEmpty = document.getElementById("log-filter-empty-row");
      if (existingEmpty) existingEmpty.remove();

      const filterVal = classFilterSel ? classFilterSel.value : "all";
      let shown = 0;
      visibleRecords.forEach((rec) => {
        const show = matchesClassFilter(rec, filterVal);
        rec.tr.classList.toggle("d-none", !show);
        if (show) shown++;
      });

      if (visibleRecords.length > 0 && shown === 0) {
        const emptyTr = makeEmptyRow(6, "No matching logs for selected filter", "Switch filter to All logs or run another classification scan.");
        emptyTr.id = "log-filter-empty-row";
        out.appendChild(emptyTr);
      }
    }

    function renderSummary(mode, summaryData, evaluatedCount, amberEvaluated, amberError, durationMs) {
      if (!summaryBar || !summaryData) return;
      clear(summaryBar);
      summaryBar.classList.remove("d-none");

      summaryBar.appendChild(el("span", "badge bg-secondary-lt tabular-nums", "Scanned " + evaluatedCount + (visibleRecords.length > evaluatedCount ? (" / " + visibleRecords.length + " visible") : "")));

      if (mode === "rules" || mode === "both") {
        const ruleCls = summaryData.rule_flagged > 0 ? "badge bg-red-lt tabular-nums" : "badge bg-green-lt tabular-nums";
        summaryBar.appendChild(el("span", ruleCls, "Rule Flagged: " + (summaryData.rule_flagged || 0)));
        ["critical", "high", "medium", "low"].forEach((sev) => {
          const cnt = summaryData.by_verdict ? (summaryData.by_verdict[sev] || 0) : 0;
          if (cnt > 0) {
            summaryBar.appendChild(el("span", ruleVerdictBadgeClass(sev) + " tabular-nums", sev + ": " + cnt));
          }
        });
      }

      if (mode === "amber" || mode === "both") {
        if (amberEvaluated > 0) {
          summaryBar.appendChild(el("span", "badge bg-azure-lt tabular-nums", "Amber AI: " + amberEvaluated + "/" + evaluatedCount));
          ["malicious_attack", "suspicious_recon", "operational_error", "normal"].forEach((lbl) => {
            const cnt = summaryData.by_amber ? (summaryData.by_amber[lbl] || 0) : 0;
            if (cnt > 0) {
              summaryBar.appendChild(el("span", amberChoiceBadgeClass(lbl) + " tabular-nums", formatAmberChoice(lbl) + ": " + cnt));
            }
          });
        }
        if (amberError) {
          summaryBar.appendChild(el("span", "badge bg-yellow-lt text-break", "Amber note: " + amberError));
        }
      }

      if (durationMs !== undefined && durationMs !== null) {
        summaryBar.appendChild(el("span", "badge bg-secondary-lt tabular-nums ms-auto", durationMs + " ms"));
      }
    }

    function buildAggregateSummary(records) {
      const agg = { rule_flagged: 0, by_verdict: {}, by_amber: {} };
      records.forEach((rec) => {
        if (rec.ruleResult) {
          const v = rec.ruleResult.verdict || "clean";
          agg.by_verdict[v] = (agg.by_verdict[v] || 0) + 1;
          if (v !== "clean") agg.rule_flagged++;
        }
        if (rec.amberResult && rec.amberResult.evaluated && !rec.amberResult.error && rec.amberResult.choice) {
          const c = rec.amberResult.choice;
          agg.by_amber[c] = (agg.by_amber[c] || 0) + 1;
        }
      });
      return agg;
    }

    async function runClassify(mode, isAuto, explicitSubset) {
      const isAutoTail = Boolean(isAuto && tailES);
      if (isAutoTail) {
        if (manualScanRunning) return;
        if (autoTailScanRunning) {
          tailClassifyPending = true;
          return;
        }
      }

      const sourceRecords = Array.isArray(explicitSubset) ? explicitSubset : visibleRecords;
      if (sourceRecords.length === 0) {
        if (!isAuto) showToast("No visible log entries to classify", true);
        return;
      }

      // Pack batches strictly within <= 400 KiB UTF-8 serialized JSON and <= 200 entries.
      const list = mode === "rules"
        ? (Array.isArray(explicitSubset) ? sourceRecords : (tailES ? sourceRecords.slice(-CLASSIFY_MAX_ENTRIES) : sourceRecords))
        : (tailES ? sourceRecords.slice(-CLASSIFY_MAX_ENTRIES) : sourceRecords.slice(0, CLASSIFY_MAX_ENTRIES));
      const batches = packClassifyBatches(list, mode);
      if (batches.length === 0) return;

      const seq = ++classifySeq;
      const sSeq = searchSeq;
      const activeTail = tailES;
      if (!isAutoTail && classifyAbort) {
        classifyAbort.abort();
        classifyAbort = null;
      }
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      classifyAbort = ctrl;

      if (isAutoTail) {
        autoTailScanRunning = true;
      }
      if (!isAuto) {
        autoTailScanRunning = false;
        tailClassifyPending = false;
        manualScanRunning = true;
        setScanButtonsDisabled(true);
      }

      let totalDur = 0;
      let lastResp = null;
      let totalEvaluated = 0;
      let totalAmberEvaluated = 0;
      let lastAmberError = "";
      const allUpdatedSet = new Set();

      try {
        for (const chunk of batches) {
          const resp = await apiFetch("/api/logs/classify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              mode: mode,
              entries: chunk.map((item) => item.entry)
            }),
            signal: ctrl ? ctrl.signal : undefined
          });
          if (seq !== classifySeq || sSeq !== searchSeq || (isAuto && tailES !== activeTail)) return;

          (resp.results || []).forEach((res) => {
            const item = chunk[res.index];
            if (!item || !item.rec) return;
            const rec = item.rec;
            allUpdatedSet.add(rec);
            if (res.rule) {
              rec.ruleResult = res.rule;
              renderRuleCell(rec);
            }
            if (res.amber) {
              rec.amberResult = res.amber;
              renderAmberCell(rec);
            }
          });
          totalDur += Number(resp.duration_ms) || 0;
          totalEvaluated += chunk.length;
          totalAmberEvaluated += Number(resp.amber_evaluated) || 0;
          if (resp.amber_error) lastAmberError = resp.amber_error;
          lastResp = resp;
        }

        if (mode === "amber" || mode === "both") {
          visibleRecords.forEach((rec) => {
            if (!allUpdatedSet.has(rec) && rec.amberResult) {
              rec.amberResult = null;
              renderAmberCell(rec);
            }
          });
        }

        applyClassFilter();
        if (lastResp) {
          if (batches.length > 1 || Array.isArray(explicitSubset)) {
            const agg = buildAggregateSummary(visibleRecords);
            const evaluatedAll = mode === "amber"
              ? totalEvaluated
              : visibleRecords.filter((r) => Boolean(r.ruleResult)).length;
            renderSummary(mode, agg, evaluatedAll, totalAmberEvaluated, lastAmberError, totalDur);
          } else {
            renderSummary(lastResp.mode, lastResp.summary, totalEvaluated, totalAmberEvaluated, lastAmberError, totalDur);
          }
          if (!isAuto && lastAmberError && mode === "both") {
            showToast("Rules completed; Amber AI note: " + lastAmberError, true);
          }
        }
      } catch (err) {
        if ((err && err.name === "AbortError") || seq !== classifySeq || sSeq !== searchSeq) return;
        if (totalEvaluated > 0) {
          applyClassFilter();
          const agg = buildAggregateSummary(visibleRecords);
          const evaluatedAll = mode === "amber"
            ? totalEvaluated
            : visibleRecords.filter((r) => Boolean(r.ruleResult)).length;
          renderSummary(mode, agg, evaluatedAll, totalAmberEvaluated, lastAmberError, totalDur);
        }
        if (!isAuto) {
          showToast("Log classification failed: " + err.message, true);
        }
      } finally {
        if (classifyAbort === ctrl) classifyAbort = null;
        if (isAutoTail && seq === classifySeq) {
          autoTailScanRunning = false;
          if (tailClassifyPending && tailES && autoRulesCheck && autoRulesCheck.checked && !manualScanRunning) {
            tailClassifyPending = false;
            scheduleTailRuleScan();
          }
        }
        if (!isAuto && seq === classifySeq) {
          manualScanRunning = false;
          setScanButtonsDisabled(false);
          if (tailES && autoRulesCheck && autoRulesCheck.checked) {
            scheduleTailRuleScan();
          }
        }
      }
    }

    function scheduleTailRuleScan() {
      if (!tailES || !autoRulesCheck || !autoRulesCheck.checked || manualScanRunning) return;
      if (autoTailScanRunning) {
        tailClassifyPending = true;
        return;
      }
      if (tailClassifyTimer) return;
      tailClassifyTimer = setTimeout(() => {
        tailClassifyTimer = null;
        if (!tailES || !autoRulesCheck.checked || manualScanRunning) return;
        if (autoTailScanRunning) {
          tailClassifyPending = true;
          return;
        }
        const pending = visibleRecords.filter((r) => !r.ruleResult);
        if (pending.length === 0) return;
        runClassify("rules", true, pending);
      }, 450);
    }

    async function loadClassifierInfo() {
      if (infoAbort) infoAbort.abort();
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      infoAbort = ctrl;
      try {
        const info = await apiFetch("/api/logs/classifier-info", ctrl ? { signal: ctrl.signal } : undefined);
        if (ruleStatusBadge && info.rule_engine) {
          ruleStatusBadge.textContent = "OWASP CRS v4 + " + (info.rule_engine.sigma_rules || 0) + " Sigma rules";
        }
        if (amberStatusBadge && info.amber) {
          if (info.amber.available) {
            amberStatusBadge.className = "badge bg-green-lt";
            amberStatusBadge.textContent = "Amber-150M: ready (" + (info.amber.service || "choice") + ")";
            amberStatusBadge.title = "Model " + (info.amber.model || "amber-150m") + " reachable";
          } else {
            amberStatusBadge.className = "badge bg-yellow-lt";
            amberStatusBadge.textContent = "Amber-150M: unavailable";
            amberStatusBadge.title = info.amber.error || "No classify service reachable";
          }
        }
      } catch (err) {
        if (err && err.name === "AbortError") return;
        if (amberStatusBadge) {
          amberStatusBadge.className = "badge bg-yellow-lt";
          amberStatusBadge.textContent = "Amber-150M: status unknown";
        }
      } finally {
        if (infoAbort === ctrl) infoAbort = null;
      }
    }

    function resetTailDedup() {
      tailSeenOrder.length = 0;
      tailSeenSet.clear();
    }

    function recordTailKey(entry) {
      const key = [
        entry.ts || "",
        entry.service || "",
        entry.level || "",
        entry.message || "",
        entry.structured ? (entry.structured.request || "") : ""
      ].join("\x00");
      if (tailSeenSet.has(key)) return false;
      tailSeenSet.add(key);
      tailSeenOrder.push(key);
      if (tailSeenOrder.length > 300) {
        tailSeenSet.delete(tailSeenOrder.shift());
      }
      return true;
    }

    const urlParams = new URLSearchParams(window.location.search);
    const initialService = urlParams.get("service") || "all";

    async function loadContainerDropdown() {
      if (ovAbort) ovAbort.abort();
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      ovAbort = ctrl;
      let matchedInitial = initialService === "all";
      try {
        const ov = await apiFetch("/api/overview", ctrl ? { signal: ctrl.signal } : undefined);
        if (ov.containers && Array.isArray(ov.containers.containers)) {
          const seen = new Set();
          ov.containers.containers.forEach((c) => {
            const val = c.service || c.name;
            if (!val || seen.has(val)) return;
            seen.add(val);
            if (Array.from(svcSelect.options).some((o) => o.value === val)) {
              if (val === initialService) matchedInitial = true;
              return;
            }
            const opt = el("option", "", val);
            opt.value = val;
            if (val === initialService) {
              opt.selected = true;
              matchedInitial = true;
            }
            svcSelect.appendChild(opt);
          });
        }
      } catch {} finally {
        if (ovAbort === ctrl) ovAbort = null;
      }
      if (!matchedInitial && initialService && !Array.from(svcSelect.options).some((o) => o.value === initialService)) {
        const opt = el("option", "", initialService);
        opt.value = initialService;
        opt.selected = true;
        svcSelect.appendChild(opt);
      }
    }

    function setTailBadge(state, label) {
      if (!tailBadge) return;
      if (!state) {
        tailBadge.classList.add("d-none");
        clear(tailBadge);
        return;
      }
      tailBadge.classList.remove("d-none");
      setStatusPill(tailBadge, state, label, state === "status-green");
    }

    function formatEntryLine(entry) {
      if (entry.structured && entry.structured.request) {
        const st = entry.structured;
        return [
          fmtTime(entry.ts),
          entry.service || "",
          (entry.level || "info").toUpperCase(),
          st.status || "",
          st.host || "",
          st.request || ""
        ].filter(Boolean).join(" ");
      }
      return [fmtTime(entry.ts), entry.service || "", (entry.level || "info").toUpperCase(), entry.message || ""].filter(Boolean).join(" ");
    }

    function stopTail() {
      if (tailES) {
        tailES.close();
        tailES = null;
      }
      if (tailClassifyTimer) {
        clearTimeout(tailClassifyTimer);
        tailClassifyTimer = null;
      }
      tailClassifyPending = false;
      if (autoTailScanRunning && !manualScanRunning) {
        cancelClassify(false);
      }
      clearTailReconnectTimer();
      tailReconnecting = false;
      resetTailDedup();
      tailBtn.textContent = "Live Tail";
      tailBtn.className = "btn btn-outline-secondary btn-sm";
      setTailBadge(null, "");
    }

    async function runSearch(appendOlder) {
      stopTail();
      cancelClassify(!appendOlder);
      const seq = ++searchSeq;
      if (searchAbort) {
        searchAbort.abort();
        searchAbort = null;
      }
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      searchAbort = ctrl;

      const params = new URLSearchParams();
      params.set("service", svcSelect.value || "all");
      const q = document.getElementById("log-query").value.trim();
      if (q) params.set("q", q);
      if (document.getElementById("log-regex").checked) params.set("regex", "1");
      params.set("since", document.getElementById("log-since").value);
      params.set("level", document.getElementById("log-level").value);
      const nh = document.getElementById("log-nginx-host").value.trim();
      if (nh) params.set("nginx_host", nh);
      const ns = document.getElementById("log-nginx-status").value;
      if (ns) params.set("nginx_status", ns);
      if (appendOlder && nextUntil) params.set("until", nextUntil);

      try {
        const res = await apiFetch("/api/logs/search?" + params.toString(), ctrl ? { signal: ctrl.signal } : undefined);
        if (seq !== searchSeq || tailES) return;
        if (!appendOlder) {
          clear(out);
          visibleRecords = [];
        } else {
          const existingEmpty = document.getElementById("log-filter-empty-row");
          if (existingEmpty) existingEmpty.remove();
        }
        const entries = res.entries || [];
        const addedRecords = [];
        if (!appendOlder && entries.length === 0) {
          out.appendChild(makeEmptyRow(6, "No log lines matched", "Adjust your container, time window, or filter query and run Search."));
        } else {
          entries.forEach((entry) => {
            const rec = makeLogRow(entry, openLogDetailModal);
            out.appendChild(rec.tr);
            visibleRecords.push(rec);
            addedRecords.push(rec);
          });
        }
        applyClassFilter();
        nextUntil = res.next_until || "";
        olderBtn.classList.toggle("d-none", !res.truncated || !nextUntil);
        const truncNote = res.truncated ? " (truncated; use Load Older or narrow filters)" : "";
        meta.textContent = (appendOlder ? visibleRecords.length + " lines displayed" : (res.count || 0) + " matching lines") + truncNote;

        if (addedRecords.length > 0 && autoRulesCheck && autoRulesCheck.checked) {
          runClassify("rules", true, appendOlder ? addedRecords : null);
        }
      } catch (err) {
        if ((err && err.name === "AbortError") || seq !== searchSeq) return;
        showToast("Log search failed: " + err.message, true);
      } finally {
        if (searchAbort === ctrl) searchAbort = null;
      }
    }

    // Register all DOM event listeners synchronously before starting async requests.
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      runSearch(false);
    });
    olderBtn.addEventListener("click", () => runSearch(true));
    if (classFilterSel) {
      classFilterSel.addEventListener("change", applyClassFilter);
    }
    if (scanRulesBtn) {
      scanRulesBtn.addEventListener("click", () => runClassify("rules", false));
    }
    if (scanAmberBtn) {
      scanAmberBtn.addEventListener("click", () => runClassify("amber", false));
    }
    if (scanBothBtn) {
      scanBothBtn.addEventListener("click", () => runClassify("both", false));
    }
    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        cancelClassify(true);
        clearTailReconnectTimer();
        tailReconnecting = false;
        resetTailDedup();
        visibleRecords = [];
        nextUntil = "";
        olderBtn.classList.add("d-none");
        clear(out);
        if (tailES) {
          meta.textContent = "Streaming live logs (console cleared)…";
        } else {
          out.appendChild(makeEmptyRow(6, "Console cleared", "Run Search or start Live Tail to view log entries."));
          meta.textContent = "0 lines displayed";
        }
      });
    }
    if (copyBtn) {
      copyBtn.addEventListener("click", async () => {
        const lines = visibleRecords
          .filter((r) => !r.tr.classList.contains("d-none"))
          .map((r) => formatEntryLine(r.entry));
        if (lines.length === 0) {
          showToast("No visible log lines to copy", true);
          return;
        }
        try {
          await navigator.clipboard.writeText(lines.join("\n"));
          showToast("Copied " + lines.length + " log lines");
        } catch {
          showToast("Clipboard permission unavailable", true);
        }
      });
    }

    tailBtn.addEventListener("click", () => {
      if (tailES) {
        stopTail();
        return;
      }
      const svc = svcSelect.value;
      if (!svc || svc === "all") {
        showToast("Select a specific container to start Live Tail", true);
        return;
      }
      searchSeq++;
      if (searchAbort) {
        searchAbort.abort();
        searchAbort = null;
      }
      cancelClassify(true);
      resetTailDedup();
      clear(out);
      visibleRecords = [];
      nextUntil = "";
      olderBtn.classList.add("d-none");
      meta.textContent = "Streaming live logs from " + svc + "…";
      tailBtn.textContent = "Stop Tail";
      tailBtn.className = "btn btn-danger btn-sm";
      setTailBadge("status-yellow", "Connecting…");

      clearTailReconnectTimer();
      tailReconnecting = false;
      const es = new EventSource("/api/logs/stream?service=" + encodeURIComponent(svc) + "&tail=100");
      tailES = es;
      es.onopen = () => {
        if (tailES !== es) return;
        meta.textContent = "Streaming live logs from " + svc + "…";
        setTailBadge("status-green", "Streaming · " + svc);
        if (tailReconnecting) {
          clearTailReconnectTimer();
          tailReconnectTimer = setTimeout(() => {
            tailReconnectTimer = null;
            if (tailES === es) tailReconnecting = false;
          }, 1500);
        }
      };
      es.onmessage = (ev) => {
        if (tailES !== es) return;
        try {
          const entry = JSON.parse(ev.data);
          const isNew = recordTailKey(entry);
          if (tailReconnecting) {
            if (!isNew) return;
            tailReconnecting = false;
            clearTailReconnectTimer();
          }
          const emptyRow = out.querySelector(".empty");
          if (emptyRow && emptyRow.closest("tr")) emptyRow.closest("tr").remove();
          const rec = makeLogRow(entry, openLogDetailModal);
          out.appendChild(rec.tr);
          visibleRecords.push(rec);
          while (visibleRecords.length > 1000) {
            const oldest = visibleRecords.shift();
            if (oldest && oldest.tr && oldest.tr.parentNode) oldest.tr.remove();
          }
          applyClassFilter();
          scheduleTailRuleScan();
          if (scrollBox) scrollBox.scrollTop = scrollBox.scrollHeight;
        } catch {}
      };
      es.onerror = () => {
        if (tailES !== es) return;
        if (es.readyState === EventSource.CLOSED) {
          stopTail();
          meta.textContent = "Stream closed (session expired or concurrency limit reached).";
          setTailBadge("status-red", "Closed");
        } else {
          clearTailReconnectTimer();
          tailReconnecting = true;
          meta.textContent = "Stream interrupted; reconnecting…";
          setTailBadge("status-yellow", "Reconnecting…");
        }
      };
    });

    window.addEventListener("pagehide", () => {
      if (searchAbort) {
        searchAbort.abort();
        searchAbort = null;
      }
      if (ovAbort) {
        ovAbort.abort();
        ovAbort = null;
      }
      if (infoAbort) {
        infoAbort.abort();
        infoAbort = null;
      }
      cancelClassify(false);
      stopTail();
    });

    if (initialService && initialService !== "all" && !Array.from(svcSelect.options).some((o) => o.value === initialService)) {
      const opt = el("option", "", initialService);
      opt.value = initialService;
      opt.selected = true;
      svcSelect.appendChild(opt);
    }

    loadContainerDropdown();
    loadClassifierInfo();
    runSearch(false);
  }

  // ==================== SHARED ACCESS CONTROL HELPERS ====================
  function resolveUserCapabilities(spec) {
    if (spec && spec.user_capabilities && typeof spec.user_capabilities === "object") {
      return spec.user_capabilities;
    }
    // Backward-compatible fallback for legacy manifests (e.g. artifact) without user_capabilities.
    return { approve: true, deny: true };
  }

  function resolveUserColumns(spec) {
    if (spec && Array.isArray(spec.user_columns)) {
      return spec.user_columns;
    }
    if (spec && spec.user_capabilities && typeof spec.user_capabilities === "object") {
      // Modern manifest with explicit user_capabilities and no extra columns.
      return [];
    }
    // Backward-compatible fallback for legacy manifests (e.g. artifact) without user_capabilities or user_columns.
    return [
      { key: "role", label: "Role", format: "badge" },
      { key: "artifact_count", label: "Artifacts", format: "number" },
      { key: "storage_bytes", label: "Storage", format: "bytes" }
    ];
  }

  function accessStatusBadgeClass(status) {
    switch (String(status || "").toLowerCase()) {
      case "active":
      case "used":
        return "badge bg-green-lt";
      case "pending":
        return "badge bg-yellow-lt";
      case "disabled":
      case "denied":
      case "revoked":
        return "badge bg-red-lt";
      case "expired":
      default:
        return "badge bg-secondary-lt";
    }
  }

  function formatCapLabel(cap) {
    switch (String(cap || "")) {
      case "users": return "Users";
      case "invites": return "Invites";
      case "api_keys": return "API Keys";
      case "settings": return "Settings";
      case "stats": return "Stats";
      case "artifacts": return "Artifacts";
      case "playlist": return "Playlist";
      case "playlist_sync": return "Sync";
      case "classify": return "Classify";
      default: return String(cap || "").replace(/_/g, " ").toUpperCase();
    }
  }

  function userPrincipalLabel(u) {
    return (u && (u.display_name || u.username || u.id)) || "—";
  }

  function formatUserColumnCell(u, col) {
    const val = u ? u[col.key] : undefined;
    const fmt = String(col.format || "").toLowerCase();
    if (fmt === "badge") {
      const td = el("td");
      td.appendChild(el("span", "badge bg-secondary-lt", val || "user"));
      return td;
    }
    if (fmt === "bytes") {
      return el("td", "tabular-nums", fmtBytes(val ?? 0));
    }
    if (fmt === "datetime") {
      return el("td", "text-secondary tabular-nums", val ? fmtTime(val) : "Never");
    }
    if (fmt === "number" || typeof val === "number") {
      return el("td", "tabular-nums", String(val ?? 0));
    }
    return el("td", "", (val !== undefined && val !== null && val !== "") ? String(val) : "—");
  }

  function formatUserSummaryDetails(u, cols) {
    const parts = [];
    (cols || []).forEach((col) => {
      const val = u ? u[col.key] : undefined;
      const fmt = String(col.format || "").toLowerCase();
      let rendered;
      if (fmt === "bytes") rendered = fmtBytes(val ?? 0);
      else if (fmt === "datetime") rendered = val ? fmtTime(val) : "Never";
      else if (fmt === "number" || typeof val === "number") rendered = String(val ?? 0);
      else if (val !== undefined && val !== null && val !== "") rendered = String(val);
      else return;
      parts.push((col.label || col.key) + ": " + rendered);
    });
    return parts.length > 0 ? parts.join(" · ") : "—";
  }

  function buildUserActionButtons(serviceName, u, userCaps, onMutated) {
    const btns = el("div", "btn-list");
    const rowBtns = [];
    const setRowBusy = (busy) => {
      rowBtns.forEach((b) => { b.disabled = busy; });
    };
    const label = userPrincipalLabel(u);
    const svcEncoded = encodeURIComponent(serviceName);
    const idEncoded = encodeURIComponent(u.id);

    const canApprove = Boolean(userCaps && userCaps.approve);
    const canDeny = Boolean(userCaps && (userCaps.deny !== undefined ? userCaps.deny : userCaps.approve));
    const canToggle = Boolean(userCaps && userCaps.toggle_status);
    const canSessions = Boolean(userCaps && userCaps.sessions);
    const canDelete = Boolean(userCaps && userCaps.delete);

    if (canApprove && u.status !== "active") {
      const ap = el("button", "btn btn-sm btn-primary", "Approve");
      ap.type = "button";
      rowBtns.push(ap);
      ap.addEventListener("click", async () => {
        setRowBusy(true);
        try {
          await apiFetch("/api/services/" + svcEncoded + "/users/" + idEncoded + "/approve", { method: "POST" });
          showToast("Approved " + label);
          await Promise.resolve(onMutated());
        } catch (err) {
          showToast(err.message, true);
        } finally {
          if (ap.isConnected) setRowBusy(false);
        }
      });
      btns.appendChild(ap);
    }

    if (canDeny && u.status !== "denied") {
      const dn = el("button", "btn btn-sm btn-outline-danger", "Deny");
      dn.type = "button";
      rowBtns.push(dn);
      dn.addEventListener("click", async () => {
        const ok = await confirmAction({
          title: "Deny user account?",
          message: "Deny account '" + label + "' on " + serviceName + " and revoke active sessions/tokens?",
          confirmLabel: "Deny account",
          variant: "danger"
        });
        if (!ok) return;
        setRowBusy(true);
        try {
          await apiFetch("/api/services/" + svcEncoded + "/users/" + idEncoded + "/deny", { method: "POST" });
          showToast("Denied " + label);
          await Promise.resolve(onMutated());
        } catch (err) {
          showToast(err.message, true);
        } finally {
          if (dn.isConnected) setRowBusy(false);
        }
      });
      btns.appendChild(dn);
    }

    if (canToggle) {
      const isActive = u.status === "active";
      const nextStatus = isActive ? "disabled" : "active";
      const tog = el("button", isActive ? "btn btn-sm btn-outline-warning" : "btn btn-sm btn-outline-success", isActive ? "Disable" : "Enable");
      tog.type = "button";
      rowBtns.push(tog);
      tog.addEventListener("click", async () => {
        if (isActive) {
          const ok = await confirmAction({
            title: "Disable user?",
            message: "Disable '" + label + "' on " + serviceName + " and terminate active sessions?",
            confirmLabel: "Disable user",
            variant: "warning"
          });
          if (!ok) return;
        }
        setRowBusy(true);
        try {
          await apiFetch("/api/services/" + svcEncoded + "/users/" + idEncoded, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: nextStatus })
          });
          showToast((isActive ? "Disabled " : "Enabled ") + label);
          await Promise.resolve(onMutated());
        } catch (err) {
          showToast(err.message, true);
        } finally {
          if (tog.isConnected) setRowBusy(false);
        }
      });
      btns.appendChild(tog);
    }

    if (canSessions) {
      const lo = el("button", "btn btn-sm btn-outline-secondary", "Force Logout");
      lo.type = "button";
      rowBtns.push(lo);
      lo.addEventListener("click", async () => {
        const ok = await confirmAction({
          title: "Force logout user?",
          message: "Revoke all active sessions for '" + label + "' on " + serviceName + "?",
          confirmLabel: "Revoke sessions",
          variant: "warning"
        });
        if (!ok) return;
        setRowBusy(true);
        try {
          const res = await apiFetch("/api/services/" + svcEncoded + "/users/" + idEncoded + "/sessions", { method: "DELETE" });
          const revoked = res && res.revoked !== undefined ? res.revoked : 0;
          showToast("Revoked " + revoked + " session(s) for " + label);
          await Promise.resolve(onMutated());
        } catch (err) {
          showToast(err.message, true);
        } finally {
          if (lo.isConnected) setRowBusy(false);
        }
      });
      btns.appendChild(lo);
    }

    if (canDelete) {
      const del = el("button", "btn btn-sm btn-outline-danger", "Delete");
      del.type = "button";
      rowBtns.push(del);
      del.addEventListener("click", async () => {
        const ok = await confirmAction({
          title: "Delete user?",
          message: "Permanently delete '" + label + "' and all passkeys/sessions from " + serviceName + "?",
          confirmLabel: "Delete user",
          variant: "danger"
        });
        if (!ok) return;
        setRowBusy(true);
        try {
          await apiFetch("/api/services/" + svcEncoded + "/users/" + idEncoded, { method: "DELETE" });
          showToast("Deleted " + label);
          await Promise.resolve(onMutated());
        } catch (err) {
          showToast(err.message, true);
        } finally {
          if (del.isConnected) setRowBusy(false);
        }
      });
      btns.appendChild(del);
    }

    if (rowBtns.length === 0) {
      btns.appendChild(el("span", "text-secondary small", "—"));
    }
    return btns;
  }

  function buildCreateInviteForm(serviceNames, idPrefix, onCreated) {
    const wrap = el("div", "card-body border-bottom py-3");
    const form = el("form", "row g-2 align-items-end");
    let svcSel = null;

    if (serviceNames.length > 1) {
      const svcCol = el("div", "col-12 col-sm-4 col-lg-2");
      const svcLbl = el("label", "form-label small text-secondary mb-1", "Service");
      svcLbl.setAttribute("for", idPrefix + "-inv-svc");
      svcSel = el("select", "form-select form-select-sm");
      svcSel.id = idPrefix + "-inv-svc";
      serviceNames.forEach((s) => {
        const o = el("option", "", s);
        o.value = s;
        svcSel.appendChild(o);
      });
      svcCol.appendChild(svcLbl);
      svcCol.appendChild(svcSel);
      form.appendChild(svcCol);
    }

    const nameCol = el("div", serviceNames.length > 1 ? "col-12 col-sm-8 col-lg-4" : "col-12 col-sm-6 col-lg-5");
    const nameLbl = el("label", "form-label small text-secondary mb-1", "Display Name");
    nameLbl.setAttribute("for", idPrefix + "-inv-name");
    const nameInp = el("input", "form-control form-control-sm");
    nameInp.id = idPrefix + "-inv-name";
    nameInp.type = "text";
    nameInp.required = true;
    nameInp.maxLength = 64;
    nameInp.placeholder = "Recipient name (e.g. Alice)";
    nameCol.appendChild(nameLbl);
    nameCol.appendChild(nameInp);
    form.appendChild(nameCol);

    const ttlCol = el("div", "col-6 col-sm-4 col-lg-3");
    const ttlLbl = el("label", "form-label small text-secondary mb-1", "Invite TTL");
    ttlLbl.setAttribute("for", idPrefix + "-inv-ttl");
    const ttlSel = el("select", "form-select form-select-sm");
    ttlSel.id = idPrefix + "-inv-ttl";
    [
      { val: "24", label: "24h" },
      { val: "168", label: "7d (default)", selected: true },
      { val: "720", label: "30d" }
    ].forEach((opt) => {
      const o = el("option", "", opt.label);
      o.value = opt.val;
      if (opt.selected) o.selected = true;
      ttlSel.appendChild(o);
    });
    ttlCol.appendChild(ttlLbl);
    ttlCol.appendChild(ttlSel);
    form.appendChild(ttlCol);

    const btnCol = el("div", "col-6 col-sm-4 col-lg-3 d-flex align-items-end gap-2");
    const submitBtn = el("button", "btn btn-primary btn-sm", "Create Invite");
    submitBtn.type = "submit";
    btnCol.appendChild(submitBtn);
    if (serviceNames.length === 1) {
      btnCol.appendChild(el("span", "badge bg-azure-lt", serviceNames[0]));
    }
    form.appendChild(btnCol);

    let submitting = false;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (submitting) return;
      const targetSvc = svcSel ? svcSel.value : serviceNames[0];
      const displayName = nameInp.value.trim();
      const ttlHours = Number(ttlSel.value);
      if (!targetSvc || !displayName) {
        showToast("Display name is required", true);
        return;
      }
      submitting = true;
      submitBtn.disabled = true;
      submitBtn.textContent = "Creating…";
      try {
        const res = await apiFetch("/api/services/" + encodeURIComponent(targetSvc) + "/invites", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ display_name: displayName, ttl_hours: ttlHours })
        });
        nameInp.value = "";
        showOneTimeSecretModal({
          title: "Enrollment Invite Created",
          label: "One-time Invite URL (" + targetSvc + ")",
          secret: res.invite_url || "",
          warning: "Share this single-use Passkey enrollment link securely. It will not be shown again once closed.",
          meta: "Recipient: " + displayName + (res.invite && res.invite.expires_at ? (" · Expires: " + fmtTime(res.invite.expires_at)) : "")
        });
        await Promise.resolve(onCreated());
      } catch (err) {
        showToast("Failed to create invite: " + err.message, true);
      } finally {
        submitting = false;
        if (submitBtn.isConnected) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Create Invite";
        }
      }
    });

    wrap.appendChild(form);
    return wrap;
  }

  function buildInvitesTable(entries, showServiceCol, onMutated) {
    const wrap = el("div", "table-responsive");
    const tbl = el("table", "table table-vcenter card-table table-hover");
    const thead = el("thead");
    const hr = el("tr");
    const headers = showServiceCol
      ? ["Service", "Display Name", "Status", "Created By", "Expires", "Created", "Actions"]
      : ["Display Name", "Status", "Created By", "Expires", "Created", "Actions"];
    headers.forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    if (!entries || entries.length === 0) {
      tbody.appendChild(makeEmptyRow(headers.length, "No enrollment invites", "Create an invite above to enroll a new Passkey user."));
    } else {
      entries.forEach((item) => {
        const inv = item.invite;
        const svcName = item.service;
        const tr = el("tr");
        if (showServiceCol) {
          const svcTd = el("td");
          const link = el("a", "badge bg-blue-lt text-decoration-none", svcName);
          link.href = "/services/" + encodeURIComponent(svcName);
          svcTd.appendChild(link);
          tr.appendChild(svcTd);
        }
        tr.appendChild(el("td", "fw-medium", inv.display_name || "—"));

        const stTd = el("td");
        stTd.appendChild(el("span", accessStatusBadgeClass(inv.status), inv.status || "unknown"));
        tr.appendChild(stTd);

        tr.appendChild(el("td", "text-secondary small", inv.created_by || "—"));
        tr.appendChild(el("td", "text-secondary tabular-nums small", fmtTime(inv.expires_at)));
        tr.appendChild(el("td", "text-secondary tabular-nums small", fmtTime(inv.created_at)));

        const actTd = el("td");
        if (inv.status === "pending" || (inv.status === "expired" && !inv.used_at)) {
          const isPending = inv.status === "pending";
          const cancelBtn = el("button", "btn btn-sm btn-outline-danger", isPending ? "Cancel" : "Delete");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", async () => {
            const ok = await confirmAction({
              title: isPending ? "Cancel enrollment invite?" : "Delete expired invite?",
              message: (isPending ? "Revoke the unused invite" : "Remove the expired invite") + " for '" + (inv.display_name || inv.id) + "' on " + svcName + "?",
              confirmLabel: isPending ? "Cancel invite" : "Delete invite",
              variant: "danger"
            });
            if (!ok) return;
            cancelBtn.disabled = true;
            try {
              await apiFetch("/api/services/" + encodeURIComponent(svcName) + "/invites/" + encodeURIComponent(inv.id), { method: "DELETE" });
              showToast((isPending ? "Canceled invite for " : "Deleted expired invite for ") + (inv.display_name || inv.id));
              await Promise.resolve(onMutated());
            } catch (err) {
              showToast(err.message, true);
            } finally {
              if (cancelBtn.isConnected) cancelBtn.disabled = false;
            }
          });
          actTd.appendChild(cancelBtn);
        } else {
          actTd.appendChild(el("span", "text-secondary small", inv.used_at ? ("Used " + fmtTime(inv.used_at)) : "—"));
        }
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    return wrap;
  }

  function buildCreateAPIKeyForm(serviceNames, idPrefix, onCreated) {
    const wrap = el("div", "card-body border-bottom py-3");
    const form = el("form", "row g-2 align-items-end");
    let svcSel = null;

    if (serviceNames.length > 1) {
      const svcCol = el("div", "col-12 col-sm-4 col-lg-2");
      const svcLbl = el("label", "form-label small text-secondary mb-1", "Service");
      svcLbl.setAttribute("for", idPrefix + "-key-svc");
      svcSel = el("select", "form-select form-select-sm");
      svcSel.id = idPrefix + "-key-svc";
      serviceNames.forEach((s) => {
        const o = el("option", "", s);
        o.value = s;
        svcSel.appendChild(o);
      });
      svcCol.appendChild(svcLbl);
      svcCol.appendChild(svcSel);
      form.appendChild(svcCol);
    }

    const nameCol = el("div", serviceNames.length > 1 ? "col-12 col-sm-8 col-lg-3" : "col-12 col-sm-6 col-lg-4");
    const nameLbl = el("label", "form-label small text-secondary mb-1", "Key Name");
    nameLbl.setAttribute("for", idPrefix + "-key-name");
    const nameInp = el("input", "form-control form-control-sm");
    nameInp.id = idPrefix + "-key-name";
    nameInp.type = "text";
    nameInp.required = true;
    nameInp.maxLength = 120;
    nameInp.placeholder = "e.g. CI Pipeline";
    nameCol.appendChild(nameLbl);
    nameCol.appendChild(nameInp);
    form.appendChild(nameCol);

    const ownerCol = el("div", "col-12 col-sm-6 col-lg-3");
    const ownerLbl = el("label", "form-label small text-secondary mb-1", "Owner");
    ownerLbl.setAttribute("for", idPrefix + "-key-owner");
    const ownerInp = el("input", "form-control form-control-sm");
    ownerInp.id = idPrefix + "-key-owner";
    ownerInp.type = "text";
    ownerInp.maxLength = 120;
    ownerInp.placeholder = "Team or app (optional)";
    ownerCol.appendChild(ownerLbl);
    ownerCol.appendChild(ownerInp);
    form.appendChild(ownerCol);

    const expCol = el("div", "col-6 col-sm-3 col-lg-2");
    const expLbl = el("label", "form-label small text-secondary mb-1", "Expiry");
    expLbl.setAttribute("for", idPrefix + "-key-exp");
    const expSel = el("select", "form-select form-select-sm");
    expSel.id = idPrefix + "-key-exp";
    [
      { val: "", label: "Never" },
      { val: "30", label: "30d" },
      { val: "90", label: "90d" },
      { val: "365", label: "1y" }
    ].forEach((opt) => {
      const o = el("option", "", opt.label);
      o.value = opt.val;
      expSel.appendChild(o);
    });
    expCol.appendChild(expLbl);
    expCol.appendChild(expSel);
    form.appendChild(expCol);

    const btnCol = el("div", serviceNames.length > 1 ? "col-6 col-sm-3 col-lg-2" : "col-6 col-sm-3 col-lg-3 d-flex align-items-end gap-2");
    const submitBtn = el("button", "btn btn-primary btn-sm", "Create API Key");
    submitBtn.type = "submit";
    btnCol.appendChild(submitBtn);
    if (serviceNames.length === 1) {
      btnCol.appendChild(el("span", "badge bg-azure-lt", serviceNames[0]));
    }
    form.appendChild(btnCol);

    let submitting = false;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (submitting) return;
      const targetSvc = svcSel ? svcSel.value : serviceNames[0];
      const name = nameInp.value.trim();
      const owner = ownerInp.value.trim();
      const expRaw = expSel.value;
      if (!targetSvc || !name) {
        showToast("Key name is required", true);
        return;
      }
      const payload = { name, owner };
      if (expRaw) {
        payload.expires_in_days = Number(expRaw);
      }
      submitting = true;
      submitBtn.disabled = true;
      submitBtn.textContent = "Creating…";
      try {
        const res = await apiFetch("/api/services/" + encodeURIComponent(targetSvc) + "/api-keys", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        nameInp.value = "";
        ownerInp.value = "";
        expSel.value = "";
        const rec = res.record || {};
        showOneTimeSecretModal({
          title: "API Key Created",
          label: "Bearer API Key (" + targetSvc + ")",
          secret: res.api_key || "",
          warning: "Copy this API key now. Only its SHA-256 hash is stored and it cannot be retrieved again.",
          meta: "Name: " + (rec.name || name) + (rec.key_prefix ? (" · Prefix: " + rec.key_prefix) : "") + (rec.expires_at ? (" · Expires: " + fmtTime(rec.expires_at)) : " · Expires: Never")
        });
        await Promise.resolve(onCreated());
      } catch (err) {
        showToast("Failed to create API key: " + err.message, true);
      } finally {
        submitting = false;
        if (submitBtn.isConnected) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Create API Key";
        }
      }
    });

    wrap.appendChild(form);
    return wrap;
  }

  function buildAPIKeysTable(entries, showServiceCol, onMutated) {
    const wrap = el("div", "table-responsive");
    const tbl = el("table", "table table-vcenter card-table table-hover");
    const thead = el("thead");
    const hr = el("tr");
    const headers = showServiceCol
      ? ["Service", "Name", "Prefix", "Owner", "Status", "Requests", "Last Used", "Expires", "Actions"]
      : ["Name", "Prefix", "Owner", "Status", "Requests", "Last Used", "Expires", "Actions"];
    headers.forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    if (!entries || entries.length === 0) {
      tbody.appendChild(makeEmptyRow(headers.length, "No API keys configured", "Create an API key above to authorize machine clients."));
    } else {
      entries.forEach((item) => {
        const key = item.key;
        const svcName = item.service;
        const tr = el("tr");
        if (showServiceCol) {
          const svcTd = el("td");
          const link = el("a", "badge bg-blue-lt text-decoration-none", svcName);
          link.href = "/services/" + encodeURIComponent(svcName);
          svcTd.appendChild(link);
          tr.appendChild(svcTd);
        }
        tr.appendChild(el("td", "fw-medium", key.name || "—"));
        tr.appendChild(el("td", "font-monospace small text-secondary", key.key_prefix || "—"));
        tr.appendChild(el("td", "text-secondary", key.owner || "—"));

        const stTd = el("td");
        stTd.appendChild(el("span", accessStatusBadgeClass(key.status), key.status || "unknown"));
        tr.appendChild(stTd);

        tr.appendChild(el("td", "tabular-nums", String(key.request_count ?? 0)));
        tr.appendChild(el("td", "text-secondary tabular-nums small", key.last_used_at ? fmtTime(key.last_used_at) : "Never"));
        tr.appendChild(el("td", "text-secondary tabular-nums small", key.expires_at ? fmtTime(key.expires_at) : "Never"));

        const actTd = el("td");
        const btns = el("div", "btn-list");
        let revBtn = null;
        let delBtn = null;
        const setRowBusy = (busy) => {
          if (revBtn) revBtn.disabled = busy;
          if (delBtn) delBtn.disabled = busy;
        };

        if (key.status === "active") {
          revBtn = el("button", "btn btn-sm btn-outline-warning", "Revoke");
          revBtn.type = "button";
          revBtn.addEventListener("click", async () => {
            const ok = await confirmAction({
              title: "Revoke API key?",
              message: "Immediately revoke '" + (key.name || key.key_prefix) + "' on " + svcName + "? Clients using it will be rejected.",
              confirmLabel: "Revoke key",
              variant: "warning"
            });
            if (!ok) return;
            setRowBusy(true);
            try {
              await apiFetch("/api/services/" + encodeURIComponent(svcName) + "/api-keys/" + encodeURIComponent(key.id) + "/revoke", { method: "POST" });
              showToast("Revoked API key " + (key.name || key.key_prefix));
              await Promise.resolve(onMutated());
            } catch (err) {
              showToast(err.message, true);
            } finally {
              if (revBtn.isConnected) setRowBusy(false);
            }
          });
          btns.appendChild(revBtn);
        }

        delBtn = el("button", "btn btn-sm btn-outline-danger", "Delete");
        delBtn.type = "button";
        delBtn.addEventListener("click", async () => {
          const ok = await confirmAction({
            title: "Delete API key?",
            message: "Permanently delete API key '" + (key.name || key.key_prefix) + "' from " + svcName + "?",
            confirmLabel: "Delete key",
            variant: "danger"
          });
          if (!ok) return;
          setRowBusy(true);
          try {
            await apiFetch("/api/services/" + encodeURIComponent(svcName) + "/api-keys/" + encodeURIComponent(key.id), { method: "DELETE" });
            showToast("Deleted API key " + (key.name || key.key_prefix));
            await Promise.resolve(onMutated());
          } catch (err) {
            showToast(err.message, true);
          } finally {
            if (delBtn.isConnected) setRowBusy(false);
          }
        });
        btns.appendChild(delBtn);
        actTd.appendChild(btns);
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    return wrap;
  }

  // ==================== USERS & ACCESS HUB PAGE ====================
  async function initAccess() {
    const bannerEl = document.getElementById("access-banner");
    const kpiGrid = document.getElementById("access-kpi-grid");
    const filterSel = document.getElementById("access-service-filter");
    const usersPane = document.getElementById("access-pane-users");
    const invitesPane = document.getElementById("access-pane-invites");
    const keysPane = document.getElementById("access-pane-api-keys");
    const usersBadge = document.getElementById("access-badge-users");
    const invitesBadge = document.getElementById("access-badge-invites");
    const keysBadge = document.getElementById("access-badge-api-keys");
    const headerStatus = document.getElementById("header-status");
    const subtitle = document.getElementById("page-subtitle");
    const tabsEl = document.getElementById("access-tabs");
    const bs = getBS();

    if (subtitle) {
      subtitle.textContent = "Unified Control Plane for service users, Passkey enrollment invites, and API keys";
    }

    if (tabsEl) {
      const tabBtns = Array.from(tabsEl.querySelectorAll('button[role="tab"]'));
      tabBtns.forEach((btn) => {
        if (bs && bs.Tab) {
          bs.Tab.getOrCreateInstance(btn);
        } else {
          btn.addEventListener("click", () => {
            tabBtns.forEach((b) => {
              b.classList.remove("active");
              b.setAttribute("aria-selected", "false");
            });
            [usersPane, invitesPane, keysPane].forEach((p) => p && p.classList.remove("active", "show"));
            btn.classList.add("active");
            btn.setAttribute("aria-selected", "true");
            const targetSel = btn.getAttribute("data-bs-target");
            const targetPane = targetSel ? document.querySelector(targetSel) : null;
            if (targetPane) targetPane.classList.add("active", "show");
          });
        }
      });
    }

    let overviewData = null;
    let selectedService = "all";
    let loadSeq = 0;
    let loadAbort = null;

    function makeSmallKPICard(label, value, badgeText, badgeCls, subtext) {
      const col = el("div", "col-sm-6 col-xl-3");
      const card = el("div", "card card-sm");
      const body = el("div", "card-body");
      const topRow = el("div", "d-flex align-items-center justify-content-between gap-2 mb-1");
      topRow.appendChild(el("div", "subheader", label));
      if (badgeText) topRow.appendChild(el("span", "badge tabular-nums " + (badgeCls || "bg-secondary-lt"), badgeText));
      body.appendChild(topRow);
      body.appendChild(el("div", "h1 mb-1 tabular-nums", String(value)));
      body.appendChild(el("div", "text-secondary small", subtext));
      card.appendChild(body);
      col.appendChild(card);
      return col;
    }

    function renderHeaderControls(services, degradedCount, initialError) {
      if (!headerStatus) return;
      clear(headerStatus);
      const pillCls = initialError ? "status-red" : (degradedCount > 0 ? "status-yellow" : "status-green");
      const pill = el("span", "status " + pillCls);
      pill.appendChild(el("span", "status-dot" + (!initialError && degradedCount === 0 ? " status-dot-animated" : "")));
      const pillText = initialError
        ? " Overview error"
        : (" " + services.length + " service(s)" + (degradedCount > 0 ? (" · " + degradedCount + " degraded") : ""));
      pill.appendChild(document.createTextNode(pillText));
      headerStatus.appendChild(pill);

      const refreshBtn = el("button", "btn btn-sm btn-outline-secondary", "Refresh");
      refreshBtn.type = "button";
      refreshBtn.addEventListener("click", () => loadOverview());
      headerStatus.appendChild(refreshBtn);
    }

    function renderOverview() {
      if (!overviewData) return;
      const summary = overviewData.summary || {};
      const services = Array.isArray(overviewData.services) ? overviewData.services : [];
      const discoveryErr = overviewData.discovery_error || "";

      renderHeaderControls(services, summary.degraded_services || (discoveryErr ? 1 : 0), false);

      // Degraded service / discovery error banner
      if (bannerEl) {
        const notices = [];
        if (discoveryErr) notices.push(discoveryErr);
        services.filter((s) => !s.reachable || s.error).forEach((s) => {
          notices.push(s.service + " (" + (s.error || "unreachable") + ")");
        });
        if (notices.length > 0) {
          clear(bannerEl);
          bannerEl.appendChild(el("strong", "me-1", "Partial degradation:"));
          bannerEl.appendChild(document.createTextNode(notices.join(" · ")));
          bannerEl.classList.remove("d-none");
        } else {
          bannerEl.classList.add("d-none");
          clear(bannerEl);
        }
      }

      // KPI cards
      if (kpiGrid) {
        clear(kpiGrid);
        kpiGrid.appendChild(makeSmallKPICard(
          "Total Users",
          summary.total_users || 0,
          (summary.active_users || 0) + " active",
          "bg-green-lt",
          (summary.disabled_users || 0) + " disabled or denied"
        ));
        kpiGrid.appendChild(makeSmallKPICard(
          "Pending Approvals",
          summary.pending_approvals || 0,
          (summary.pending_approvals || 0) > 0 ? "Action needed" : "Clear",
          (summary.pending_approvals || 0) > 0 ? "bg-yellow-lt" : "bg-green-lt",
          "Account requests awaiting operator review"
        ));
        kpiGrid.appendChild(makeSmallKPICard(
          "Pending Invites",
          summary.pending_invites || 0,
          (summary.total_invites || 0) + " total",
          "bg-azure-lt",
          "Unused single-use Passkey enrollment links"
        ));
        kpiGrid.appendChild(makeSmallKPICard(
          "Active API Keys",
          summary.active_api_keys || 0,
          (summary.total_api_keys || 0) + " total",
          "bg-blue-lt",
          "Active machine credentials across services"
        ));
      }

      // Service filter options
      if (filterSel) {
        const prev = selectedService;
        clear(filterSel);
        const allOpt = el("option", "", "All services");
        allOpt.value = "all";
        filterSel.appendChild(allOpt);
        services.forEach((s) => {
          const opt = el("option", "", s.name || s.service);
          opt.value = s.service;
          filterSel.appendChild(opt);
        });
        if (prev !== "all" && services.some((s) => s.service === prev)) {
          filterSel.value = prev;
        } else {
          selectedService = "all";
          filterSel.value = "all";
        }
      }

      const visibleServices = selectedService === "all"
        ? services
        : services.filter((s) => s.service === selectedService);

      // Aggregate Users
      const userRows = [];
      visibleServices.forEach((svc) => {
        if (Array.isArray(svc.users)) {
          svc.users.forEach((u) => userRows.push({ service: svc, user: u }));
        }
      });
      if (usersBadge) usersBadge.textContent = String(userRows.length);

      if (usersPane) {
        clear(usersPane);
        const userErrors = visibleServices.filter((s) => s.users_error);
        if (userErrors.length > 0) {
          const errWrap = el("div", "card-body border-bottom py-2");
          errWrap.appendChild(el("div", "alert alert-warning mb-0 py-2 small", userErrors.map((s) => s.service + ": " + s.users_error).join(" · ")));
          usersPane.appendChild(errWrap);
        }
        const wrap = el("div", "table-responsive");
        const tbl = el("table", "table table-vcenter card-table table-hover");
        const thead = el("thead");
        const hr = el("tr");
        ["Service", "Principal", "Status", "Details", "Created", "Actions"].forEach((h) => hr.appendChild(el("th", "", h)));
        thead.appendChild(hr);
        tbl.appendChild(thead);

        const tbody = el("tbody");
        if (userRows.length === 0) {
          tbody.appendChild(makeEmptyRow(6, "No users found", "Discovered user-capable services currently have no accounts matching this filter."));
        } else {
          userRows.forEach((row) => {
            const svc = row.service;
            const u = row.user;
            const userCaps = resolveUserCapabilities(svc);
            const userCols = resolveUserColumns(svc);
            const tr = el("tr");

            const svcTd = el("td");
            const svcLink = el("a", "badge bg-blue-lt text-decoration-none", svc.service);
            svcLink.href = "/services/" + encodeURIComponent(svc.service);
            svcTd.appendChild(svcLink);
            tr.appendChild(svcTd);

            const nameTd = el("td");
            nameTd.appendChild(el("span", "fw-medium", userPrincipalLabel(u)));
            if (u.role) {
              nameTd.appendChild(el("span", "badge bg-secondary-lt ms-2", u.role));
            }
            tr.appendChild(nameTd);

            const stTd = el("td");
            stTd.appendChild(el("span", accessStatusBadgeClass(u.status), u.status || "unknown"));
            tr.appendChild(stTd);

            const detailCols = u.role ? userCols.filter((c) => c.key !== "role") : userCols;
            tr.appendChild(el("td", "text-secondary small tabular-nums", formatUserSummaryDetails(u, detailCols)));
            tr.appendChild(el("td", "text-secondary small tabular-nums", fmtTime(u.created_at)));

            const actTd = el("td");
            actTd.appendChild(buildUserActionButtons(svc.service, u, userCaps, () => loadOverview()));
            tr.appendChild(actTd);
            tbody.appendChild(tr);
          });
        }
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        usersPane.appendChild(wrap);
      }

      // Aggregate Invites
      const inviteCapServices = visibleServices
        .filter((s) => s.reachable && Array.isArray(s.capabilities) && s.capabilities.includes("invites"))
        .map((s) => s.service);
      const inviteRows = [];
      visibleServices.forEach((svc) => {
        if (Array.isArray(svc.invites)) {
          svc.invites.forEach((inv) => inviteRows.push({ service: svc.service, invite: inv }));
        }
      });
      const pendingInvCount = inviteRows.filter((r) => r.invite && r.invite.status === "pending").length;
      if (invitesBadge) invitesBadge.textContent = String(pendingInvCount);

      if (invitesPane) {
        clear(invitesPane);
        const invErrors = visibleServices.filter((s) => s.invites_error);
        if (invErrors.length > 0) {
          const errWrap = el("div", "card-body border-bottom py-2");
          errWrap.appendChild(el("div", "alert alert-warning mb-0 py-2 small", invErrors.map((s) => s.service + ": " + s.invites_error).join(" · ")));
          invitesPane.appendChild(errWrap);
        }
        if (inviteCapServices.length > 0) {
          invitesPane.appendChild(buildCreateInviteForm(inviteCapServices, "hub", () => loadOverview()));
        }
        invitesPane.appendChild(buildInvitesTable(inviteRows, true, () => loadOverview()));
      }

      // Aggregate API Keys
      const keyCapServices = visibleServices
        .filter((s) => s.reachable && Array.isArray(s.capabilities) && s.capabilities.includes("api_keys"))
        .map((s) => s.service);
      const keyRows = [];
      visibleServices.forEach((svc) => {
        if (Array.isArray(svc.api_keys)) {
          svc.api_keys.forEach((k) => keyRows.push({ service: svc.service, key: k }));
        }
      });
      const activeKeyCount = keyRows.filter((r) => r.key && r.key.status === "active").length;
      if (keysBadge) keysBadge.textContent = String(activeKeyCount);

      if (keysPane) {
        clear(keysPane);
        const keyErrors = visibleServices.filter((s) => s.api_keys_error);
        if (keyErrors.length > 0) {
          const errWrap = el("div", "card-body border-bottom py-2");
          errWrap.appendChild(el("div", "alert alert-warning mb-0 py-2 small", keyErrors.map((s) => s.service + ": " + s.api_keys_error).join(" · ")));
          keysPane.appendChild(errWrap);
        }
        if (keyCapServices.length > 0) {
          keysPane.appendChild(buildCreateAPIKeyForm(keyCapServices, "hub", () => loadOverview()));
        }
        keysPane.appendChild(buildAPIKeysTable(keyRows, true, () => loadOverview()));
      }
    }

    async function loadOverview() {
      const seq = ++loadSeq;
      if (loadAbort) {
        loadAbort.abort();
        loadAbort = null;
      }
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      loadAbort = ctrl;

      try {
        const data = await apiFetch("/api/access/overview", ctrl ? { signal: ctrl.signal } : undefined);
        if (seq !== loadSeq) return;
        overviewData = data;
        renderOverview();
      } catch (err) {
        if ((err && err.name === "AbortError") || seq !== loadSeq) return;
        if (bannerEl) {
          bannerEl.textContent = "Failed to load access overview: " + err.message;
          bannerEl.classList.remove("d-none");
        }
        if (!overviewData) {
          renderHeaderControls([], 1, true);
          [usersPane, invitesPane, keysPane].forEach((pane) => {
            if (!pane) return;
            clear(pane);
            pane.appendChild(el("div", "card-body text-secondary", "Unable to load data. Use Refresh to retry."));
          });
        }
        showToast("Failed to load access overview: " + err.message, true);
      } finally {
        if (loadAbort === ctrl) loadAbort = null;
      }
    }

    if (filterSel) {
      filterSel.addEventListener("change", () => {
        selectedService = filterSel.value || "all";
        renderOverview();
      });
    }

    window.addEventListener("pagehide", () => {
      if (loadAbort) {
        loadAbort.abort();
        loadAbort = null;
      }
    });

    renderHeaderControls([], 0, false);
    loadOverview();
  }

  // ==================== MANAGED SERVICE PAGE ====================
  async function initService() {
    const banner = document.getElementById("service-banner");
    const tabsEl = document.getElementById("service-tabs");
    const panelEl = document.getElementById("service-panel");
    const sub = document.getElementById("page-subtitle");
    const bs = getBS();

    let manifest;
    try {
      manifest = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/manifest");
    } catch (err) {
      if (banner) {
        banner.textContent = "Unable to load service manifest: " + err.message;
        banner.classList.remove("d-none");
      }
      return;
    }

    if (sub) {
      sub.textContent = "Service v" + (manifest.version || "1") + " · capabilities: " + (manifest.capabilities || []).join(", ");
    }

    const rawCaps = Array.isArray(manifest.capabilities) ? manifest.capabilities : [];
    const caps = [];
    rawCaps.forEach((c) => {
      caps.push(c);
      if (c === "playlist" && !rawCaps.includes("playlist_sync")) {
        caps.push("playlist_sync");
      }
    });
    if (caps.length === 0) {
      clear(panelEl);
      const emptyPane = el("div", "tab-pane active show card-body text-secondary", "This service exposes no interactive capabilities.");
      emptyPane.setAttribute("role", "tabpanel");
      panelEl.appendChild(emptyPane);
      return;
    }

    const paneSeqs = new WeakMap();
    const STATS_POLL_MS = 5000;
    const statsState = {
      active: false,
      autoRefresh: true,
      timer: null,
      abort: null,
      seq: 0,
      pane: null,
      refreshFn: null,
    };
    const syncStudio = {
      trackId: null,
      player: null,
      pollTimer: null,
      tabBtn: null,
      tabPane: null,
    };

    function clearStatsTimer() {
      if (statsState.timer !== null) {
        clearTimeout(statsState.timer);
        statsState.timer = null;
      }
    }

    function abortStatsRequest() {
      if (statsState.abort) {
        try { statsState.abort.abort(); } catch {}
        statsState.abort = null;
      }
    }

    function cleanupStatsTab() {
      statsState.active = false;
      statsState.seq += 1;
      statsState.refreshFn = null;
      clearStatsTimer();
      abortStatsRequest();
    }

    document.addEventListener("visibilitychange", () => {
      if (!statsState.active) return;
      if (document.hidden) {
        clearStatsTimer();
        abortStatsRequest();
      } else if (statsState.autoRefresh && typeof statsState.refreshFn === "function") {
        statsState.refreshFn();
      }
    });

    window.addEventListener("pagehide", () => {
      cleanupSyncStudio();
      cleanupStatsTab();
    });

    window.addEventListener("pageshow", (e) => {
      if (e.persisted && statsState.pane && statsState.pane.classList.contains("active")) {
        loadTab("stats", statsState.pane);
      }
    });

    function cleanupSyncStudio() {
      if (syncStudio.pollTimer) {
        clearInterval(syncStudio.pollTimer);
        syncStudio.pollTimer = null;
      }
      if (syncStudio.player) {
        try {
          if (typeof syncStudio.player.destroy === "function") syncStudio.player.destroy();
        } catch {}
        syncStudio.player = null;
      }
    }

    function openSyncTab(trackId) {
      syncStudio.trackId = trackId || null;
      if (!syncStudio.tabBtn) return;
      if (bs && bs.Tab) {
        bs.Tab.getOrCreateInstance(syncStudio.tabBtn).show();
      } else {
        syncStudio.tabBtn.click();
      }
    }

    function bumpPaneSeq(pane) {
      const next = (paneSeqs.get(pane) || 0) + 1;
      paneSeqs.set(pane, next);
      return next;
    }

    function isPaneStale(pane, seq) {
      return paneSeqs.get(pane) !== seq;
    }

    async function loadTab(cap, pane) {
      if (cap !== "playlist_sync") {
        cleanupSyncStudio();
      }
      cleanupStatsTab();
      const seq = bumpPaneSeq(pane);
      const isStale = () => isPaneStale(pane, seq);
      clear(pane);
      pane.appendChild(el("div", "card-body text-secondary", "Loading " + formatCapLabel(cap) + "…"));
      try {
        if (cap === "users") await renderUsersTab(pane, isStale);
        else if (cap === "invites") await renderInvitesTab(pane, isStale);
        else if (cap === "api_keys") await renderAPIKeysTab(pane, isStale);
        else if (cap === "settings") await renderSettingsTab(pane, manifest.settings_schema || [], isStale);
        else if (cap === "stats") await renderStatsTab(pane, isStale);
        else if (cap === "artifacts") await renderArtifactsTab(pane, "", isStale, true);
        else if (cap === "playlist") await renderPlaylistTab(pane, isStale);
        else if (cap === "playlist_sync") await renderPlaylistSyncTab(pane, isStale);
        else if (cap === "classify") {
          if (isStale()) return;
          clear(pane);
          const body = el("div", "card-body");
          body.appendChild(el("p", "mb-2", "This service provides internal Amber AI batch log classification (" + (manifest.model || "amber-150m") + ") for the Control Plane."));
          const link = el("a", "btn btn-sm btn-outline-primary", "Open Log Explorer");
          link.href = "/logs";
          body.appendChild(link);
          pane.appendChild(body);
        } else {
          if (isStale()) return;
          clear(pane);
          pane.appendChild(el("div", "card-body text-secondary", "Unsupported capability: " + cap));
        }
      } catch (err) {
        if (isStale()) return;
        clear(pane);
        const body = el("div", "card-body");
        body.appendChild(el("div", "alert alert-danger mb-0", "Failed to load " + formatCapLabel(cap) + ": " + err.message));
        pane.appendChild(body);
      }
    }

    clear(tabsEl);
    clear(panelEl);

    let firstPane = null;
    caps.forEach((cap, idx) => {
      const safeId = idx + "-" + String(cap).replace(/[^A-Za-z0-9_-]/g, "_");
      const tabId = "tab-" + safeId;
      const paneId = "pane-" + safeId;
      const isFirst = idx === 0;

      const li = el("li", "nav-item");
      li.setAttribute("role", "presentation");
      const btn = el("button", "nav-link" + (isFirst ? " active" : ""), formatCapLabel(cap));
      btn.id = tabId;
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("data-bs-toggle", "tab");
      btn.setAttribute("data-bs-target", "#" + paneId);
      btn.setAttribute("aria-controls", paneId);
      btn.setAttribute("aria-selected", isFirst ? "true" : "false");
      if (!isFirst) btn.tabIndex = -1;

      li.appendChild(btn);
      tabsEl.appendChild(li);

      const pane = el("div", "tab-pane" + (isFirst ? " active show" : ""));
      pane.id = paneId;
      pane.setAttribute("role", "tabpanel");
      pane.setAttribute("aria-labelledby", tabId);
      panelEl.appendChild(pane);
      if (isFirst) firstPane = pane;
      if (cap === "playlist_sync") {
        syncStudio.tabBtn = btn;
        syncStudio.tabPane = pane;
      }
      if (cap === "stats") {
        btn.addEventListener("hide.bs.tab", cleanupStatsTab);
      }

      btn.addEventListener("shown.bs.tab", () => {
        loadTab(cap, pane);
      });
      if (bs && bs.Tab) {
        bs.Tab.getOrCreateInstance(btn);
      } else {
        btn.addEventListener("click", () => {
          tabsEl.querySelectorAll(".nav-link").forEach((n) => {
            n.classList.remove("active");
            n.setAttribute("aria-selected", "false");
          });
          panelEl.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active", "show"));
          btn.classList.add("active");
          btn.setAttribute("aria-selected", "true");
          pane.classList.add("active", "show");
          loadTab(cap, pane);
        });
      }
    });

    if (firstPane) {
      loadTab(caps[0], firstPane);
    }

    async function renderUsersTab(container, isStale) {
      const data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/users");
      if (isStale && isStale()) return;
      clear(container);

      const userCaps = resolveUserCapabilities(manifest);
      const userCols = resolveUserColumns(manifest);

      const wrap = el("div", "table-responsive");
      const tbl = el("table", "table table-vcenter card-table table-hover");
      const thead = el("thead");
      const hr = el("tr");
      hr.appendChild(el("th", "", "User"));
      hr.appendChild(el("th", "", "Status"));
      userCols.forEach((col) => hr.appendChild(el("th", "", col.label || col.key)));
      hr.appendChild(el("th", "", "Created"));
      hr.appendChild(el("th", "", "Actions"));
      thead.appendChild(hr);
      tbl.appendChild(thead);

      const totalCols = 4 + userCols.length;
      const tbody = el("tbody");
      const users = data.users || [];
      if (users.length === 0) {
        tbody.appendChild(makeEmptyRow(totalCols, "No users found", ""));
      } else {
        users.forEach((u) => {
          const tr = el("tr");
          tr.appendChild(el("td", "fw-medium", userPrincipalLabel(u)));

          const stTd = el("td");
          stTd.appendChild(el("span", accessStatusBadgeClass(u.status), u.status || "unknown"));
          tr.appendChild(stTd);

          userCols.forEach((col) => {
            tr.appendChild(formatUserColumnCell(u, col));
          });

          tr.appendChild(el("td", "text-secondary tabular-nums", fmtTime(u.created_at)));

          const actTd = el("td");
          actTd.appendChild(buildUserActionButtons(activeService, u, userCaps, () => {
            if (container.classList.contains("active")) return loadTab("users", container);
          }));
          tr.appendChild(actTd);
          tbody.appendChild(tr);
        });
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      container.appendChild(wrap);
    }

    async function renderInvitesTab(container, isStale) {
      const data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/invites");
      if (isStale && isStale()) return;
      clear(container);
      const reload = () => {
        if (container.classList.contains("active")) return loadTab("invites", container);
      };
      container.appendChild(buildCreateInviteForm([activeService], "svc", reload));
      const rows = (data.invites || []).map((inv) => ({ service: activeService, invite: inv }));
      container.appendChild(buildInvitesTable(rows, false, reload));
    }

    async function renderAPIKeysTab(container, isStale) {
      const data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/api-keys");
      if (isStale && isStale()) return;
      clear(container);
      const reload = () => {
        if (container.classList.contains("active")) return loadTab("api_keys", container);
      };
      container.appendChild(buildCreateAPIKeyForm([activeService], "svc", reload));
      const rows = (data.api_keys || []).map((k) => ({ service: activeService, key: k }));
      container.appendChild(buildAPIKeysTable(rows, false, reload));
    }

    async function renderSettingsTab(container, schema, isStale) {
      const current = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/settings");
      if (isStale && isStale()) return;
      clear(container);
      const form = el("form");
      const body = el("div", "card-body");
      const row = el("div", "row");
      const col = el("div", "col-lg-8");
      const inputs = {};

      const fields = schema.length > 0 ? schema : Object.keys(current).map((k) => ({
        key: k,
        label: k,
        type: Array.isArray(current[k]) ? "string_list"
          : (typeof current[k] === "boolean" ? "bool"
          : (typeof current[k] === "number" ? (Number.isInteger(current[k]) ? "int" : "float") : "string"))
      }));

      fields.forEach((f, idx) => {
        const grp = el("div", idx === fields.length - 1 ? "mb-0" : "mb-3");
        const val = current[f.key];
        const fieldType = f.type || "string";
        const inputID = "setting-" + String(f.key).replace(/[^A-Za-z0-9_-]/g, "_");

        if (fieldType === "bool") {
          const lbl = el("label", "form-check form-switch");
          lbl.setAttribute("for", inputID);
          const cb = el("input", "form-check-input");
          cb.id = inputID;
          cb.type = "checkbox";
          cb.setAttribute("role", "switch");
          cb.checked = Boolean(val);
          lbl.appendChild(cb);
          lbl.appendChild(el("span", "form-check-label fw-medium", f.label || f.key));
          grp.appendChild(lbl);
          inputs[f.key] = { type: "bool", node: cb };
        } else if (fieldType === "string_list") {
          const lbl = el("label", "form-label", f.label || f.key);
          lbl.setAttribute("for", inputID);
          grp.appendChild(lbl);
          const ta = el("textarea", "form-control font-monospace");
          ta.id = inputID;
          ta.rows = 4;
          ta.value = Array.isArray(val) ? val.join("\n") : "";
          grp.appendChild(ta);
          inputs[f.key] = { type: "string_list", node: ta };
        } else if (fieldType === "int" || fieldType === "float") {
          const lblRow = el("div", "d-flex align-items-center justify-content-between gap-2 mb-1");
          const lbl = el("label", "form-label mb-0", f.label || f.key);
          lbl.setAttribute("for", inputID);
          lblRow.appendChild(lbl);
          const hasMin = f.min !== undefined && f.min !== null;
          const hasMax = f.max !== undefined && f.max !== null;
          if (hasMin || hasMax) {
            const rangeText = (hasMin ? String(f.min) : "—") + " – " + (hasMax ? String(f.max) : "—");
            lblRow.appendChild(el("span", "badge bg-secondary-lt tabular-nums", rangeText));
          }
          grp.appendChild(lblRow);
          const inp = el("input", "form-control tabular-nums");
          inp.id = inputID;
          inp.type = "number";
          inp.required = true;
          inp.step = fieldType === "int" ? "1" : "any";
          if (hasMin) inp.min = String(f.min);
          if (hasMax) inp.max = String(f.max);
          inp.value = (val !== undefined && val !== null) ? String(val) : "";
          grp.appendChild(inp);
          inputs[f.key] = { type: fieldType, node: inp };
        } else if (Array.isArray(f.options) && f.options.length > 0) {
          const lbl = el("label", "form-label", f.label || f.key);
          lbl.setAttribute("for", inputID);
          grp.appendChild(lbl);
          const sel = el("select", "form-select");
          sel.id = inputID;
          f.options.forEach((optVal) => {
            const opt = el("option", "", String(optVal));
            opt.value = String(optVal);
            if (String(val) === String(optVal)) opt.selected = true;
            sel.appendChild(opt);
          });
          grp.appendChild(sel);
          inputs[f.key] = { type: "string", node: sel };
        } else {
          const lbl = el("label", "form-label", f.label || f.key);
          lbl.setAttribute("for", inputID);
          grp.appendChild(lbl);
          const inp = el("input", "form-control");
          inp.id = inputID;
          inp.type = "text";
          inp.value = (val !== undefined && val !== null) ? String(val) : "";
          grp.appendChild(inp);
          inputs[f.key] = { type: "string", node: inp };
        }

        if (f.help) grp.appendChild(el("div", "form-hint", f.help));
        col.appendChild(grp);
      });

      row.appendChild(col);
      body.appendChild(row);
      form.appendChild(body);

      const footer = el("div", "card-footer d-flex flex-wrap align-items-center justify-content-between gap-2");
      footer.appendChild(el("span", "text-secondary small", "Changes take effect immediately and are recorded in the audit log."));
      const saveBtn = el("button", "btn btn-primary", "Save Settings");
      saveBtn.type = "submit";
      footer.appendChild(saveBtn);
      form.appendChild(footer);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const patch = {};
        for (const k of Object.keys(inputs)) {
          const it = inputs[k];
          if (it.type === "bool") {
            patch[k] = it.node.checked;
          } else if (it.type === "int" || it.type === "float") {
            const raw = it.node.value.trim();
            const num = Number(raw);
            if (raw === "" || Number.isNaN(num) || (it.type === "int" && !Number.isInteger(num))) {
              showToast("Invalid numeric value for " + k, true);
              return;
            }
            patch[k] = num;
          } else if (it.type === "string_list") {
            patch[k] = it.node.value.split("\n").map((s) => s.trim()).filter(Boolean);
          } else {
            patch[k] = it.node.value;
          }
        }

        saveBtn.disabled = true;
        saveBtn.textContent = "Saving…";
        try {
          await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/settings", {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(patch)
          });
          showToast("Settings saved");
          if (container.classList.contains("active")) {
            loadTab("settings", container);
          } else {
            saveBtn.disabled = false;
            saveBtn.textContent = "Save Settings";
          }
        } catch (err) {
          showToast("Save failed: " + err.message, true);
          saveBtn.disabled = false;
          saveBtn.textContent = "Save Settings";
        }
      });

      container.appendChild(form);
    }

    function formatStatNumber(n) {
      if (!Number.isFinite(n)) return "—";
      if (Number.isInteger(n)) {
        try { return n.toLocaleString("en-US"); } catch { return String(n); }
      }
      try {
        return n.toLocaleString("en-US", { maximumFractionDigits: 2 });
      } catch {
        return String(n);
      }
    }

    function formatStatValue(val) {
      if (val === null || val === undefined) return "—";
      if (typeof val === "boolean") return val ? "true" : "false";
      if (typeof val === "number") return formatStatNumber(val);
      if (typeof val === "string") return val !== "" ? val : "—";
      try {
        return JSON.stringify(val);
      } catch {
        return String(val);
      }
    }

    function buildStatsContent(data) {
      const frag = document.createDocumentFragment();
      const obj = (data && typeof data === "object" && !Array.isArray(data)) ? data : {};

      const summary = typeof obj.summary === "string" ? obj.summary.trim() : "";
      if (summary) {
        const bannerEl = el("div", "alert alert-info mb-3", summary);
        bannerEl.setAttribute("role", "status");
        frag.appendChild(bannerEl);
      }

      const progressItems = Array.isArray(obj.progress)
        ? obj.progress.filter((it) => it && typeof it === "object" && !Array.isArray(it))
        : [];
      const metricItems = Array.isArray(obj.metrics)
        ? obj.metrics.filter((it) => it && typeof it === "object" && !Array.isArray(it))
        : [];

      if (progressItems.length > 0) {
        const sec = el("div", metricItems.length > 0 ? "mb-4" : "mb-0");
        sec.appendChild(el("h3", "subheader mb-2", "Progress"));
        const list = el("div", "stats-progress-list");

        progressItems.forEach((item) => {
          const card = el("div", "stats-progress-item");
          const label = (typeof item.label === "string" && item.label.trim() !== "")
            ? item.label.trim()
            : "Progress";
          const hasCurrent = isFiniteNum(item.current);
          const hasTotal = isFiniteNum(item.total);
          const curNum = hasCurrent ? Number(item.current) : 0;
          const totNum = hasTotal ? Number(item.total) : 0;

          const topRow = el("div", "d-flex flex-wrap align-items-baseline justify-content-between gap-2 mb-2");
          topRow.appendChild(el("span", "fw-medium", label));

          const prog = el("progress", "stats-progress");
          prog.setAttribute("aria-label", label);

          let ratioText = "";
          if (hasCurrent && hasTotal && totNum > 0) {
            const clampedCur = Math.max(0, Math.min(curNum, totNum));
            const pct = (clampedCur / totNum) * 100;
            ratioText = formatStatNumber(curNum) + " / " + formatStatNumber(totNum) + " (" + pct.toFixed(1) + "%)";
            prog.max = totNum;
            prog.value = clampedCur;
          } else if (hasCurrent && hasTotal && totNum === 0 && curNum === 0) {
            ratioText = "0 / 0 (0.0%)";
            prog.max = 1;
            prog.value = 0;
          } else if (hasCurrent) {
            ratioText = formatStatNumber(curNum);
          } else if (hasTotal && totNum >= 0) {
            ratioText = "— / " + formatStatNumber(totNum);
          } else {
            ratioText = "—";
          }

          topRow.appendChild(el("span", "text-secondary small tabular-nums", ratioText));
          card.appendChild(topRow);
          card.appendChild(prog);

          const detail = typeof item.detail === "string" ? item.detail.trim() : "";
          if (detail) {
            card.appendChild(el("div", "text-secondary small mt-1 stats-detail", detail));
          }
          list.appendChild(card);
        });

        sec.appendChild(list);
        frag.appendChild(sec);
      }

      if (metricItems.length > 0) {
        const sec = el("div", "mb-0");
        sec.appendChild(el("h3", "subheader mb-2", "Metrics"));
        const grid = el("div", "stats-metrics-grid");

        metricItems.forEach((item) => {
          const card = el("div", "stats-metric-card");
          const label = ((typeof item.label === "string" || typeof item.label === "number") && String(item.label).trim() !== "")
            ? String(item.label).trim()
            : "Metric";
          card.appendChild(el("div", "stats-metric-label", label));
          card.appendChild(el("div", "stats-metric-value tabular-nums", formatStatValue(item.value)));
          const detail = typeof item.detail === "string" ? item.detail.trim() : "";
          if (detail) {
            card.appendChild(el("div", "text-secondary small mt-1 stats-detail", detail));
          }
          grid.appendChild(card);
        });

        sec.appendChild(grid);
        frag.appendChild(sec);
      }

      if (progressItems.length === 0 && metricItems.length === 0) {
        const reserved = new Set(["summary", "progress", "metrics"]);
        const fallbackEntries = [];
        Object.keys(obj).forEach((k) => {
          if (reserved.has(k)) return;
          const v = obj[k];
          if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
            fallbackEntries.push([k, v]);
          }
        });
        if (fallbackEntries.length > 0) {
          const sec = el("div", "mb-0");
          sec.appendChild(el("h3", "subheader mb-2", "Status"));
          const grid = el("div", "stats-metrics-grid");
          fallbackEntries.forEach(([k, v]) => {
            const card = el("div", "stats-metric-card");
            card.appendChild(el("div", "stats-metric-label", k));
            card.appendChild(el("div", "stats-metric-value tabular-nums", formatStatValue(v)));
            grid.appendChild(card);
          });
          sec.appendChild(grid);
          frag.appendChild(sec);
        } else if (!summary) {
          const empty = el("div", "empty py-4");
          empty.appendChild(el("p", "empty-title h4 mb-1", "No stats reported"));
          empty.appendChild(el("p", "empty-subtitle text-secondary small mb-0", "This service returned no progress or metrics yet."));
          frag.appendChild(empty);
        }
      }

      return frag;
    }

    async function renderStatsTab(container, isStale) {
      if (isStale && isStale()) return;

      statsState.active = true;
      statsState.pane = container;
      const mountSeq = ++statsState.seq;
      const isActiveMount = () => statsState.active && statsState.seq === mountSeq && (!isStale || !isStale());

      clear(container);

      const toolbar = el("div", "card-body border-bottom py-2 d-flex flex-wrap align-items-center justify-content-between gap-2");
      const metaWrap = el("div", "d-flex flex-wrap align-items-center gap-2");
      const updatedEl = el("span", "text-secondary small tabular-nums", "Loading stats…");
      metaWrap.appendChild(updatedEl);
      toolbar.appendChild(metaWrap);

      const controls = el("div", "d-flex flex-wrap align-items-center gap-3");
      const autoId = "stats-auto-refresh-" + mountSeq;
      const autoLbl = el("label", "form-check form-switch mb-0");
      autoLbl.setAttribute("for", autoId);
      const autoCb = el("input", "form-check-input");
      autoCb.id = autoId;
      autoCb.type = "checkbox";
      autoCb.setAttribute("role", "switch");
      autoCb.checked = statsState.autoRefresh;
      autoLbl.appendChild(autoCb);
      autoLbl.appendChild(el("span", "form-check-label small", "Auto-refresh (5s)"));
      controls.appendChild(autoLbl);

      const refreshBtn = el("button", "btn btn-sm btn-outline-primary", "Refresh");
      refreshBtn.type = "button";
      controls.appendChild(refreshBtn);
      toolbar.appendChild(controls);

      const errorSlot = el("div", "card-body pb-0 d-none");
      const contentBody = el("div", "card-body");
      contentBody.appendChild(el("div", "text-secondary", "Loading stats…"));

      container.appendChild(toolbar);
      container.appendChild(errorSlot);
      container.appendChild(contentBody);

      let hasRenderedData = false;
      let fetchSeq = 0;

      function scheduleNextPoll() {
        clearStatsTimer();
        if (!isActiveMount() || !statsState.autoRefresh || document.hidden) return;
        statsState.timer = setTimeout(() => {
          statsState.timer = null;
          if (!isActiveMount() || !statsState.autoRefresh || document.hidden) return;
          fetchStatsOnce();
        }, STATS_POLL_MS);
      }

      async function fetchStatsOnce() {
        if (!isActiveMount()) return;
        clearStatsTimer();
        abortStatsRequest();

        const reqSeq = ++fetchSeq;
        const ctrl = typeof AbortController === "function" ? new AbortController() : null;
        statsState.abort = ctrl;
        refreshBtn.disabled = true;

        try {
          const data = await apiFetch(
            "/api/services/" + encodeURIComponent(activeService) + "/stats",
            ctrl ? { signal: ctrl.signal } : undefined
          );
          if (!isActiveMount() || reqSeq !== fetchSeq) return;

          hasRenderedData = true;
          clear(errorSlot);
          errorSlot.classList.add("d-none");

          clear(contentBody);
          contentBody.appendChild(buildStatsContent(data));
          updatedEl.textContent = "Updated " + fmtTime(new Date().toISOString());
        } catch (err) {
          if ((err && err.name === "AbortError") || !isActiveMount() || reqSeq !== fetchSeq) return;
          const errMsg = "Failed to load stats: " + (err && err.message ? err.message : "unknown error");
          if (hasRenderedData) {
            clear(errorSlot);
            const alertEl = el("div", "alert alert-warning mb-0", errMsg + " (showing last snapshot)");
            alertEl.setAttribute("role", "alert");
            errorSlot.appendChild(alertEl);
            errorSlot.classList.remove("d-none");
          } else {
            clear(contentBody);
            const alertEl = el("div", "alert alert-danger mb-0", errMsg);
            alertEl.setAttribute("role", "alert");
            contentBody.appendChild(alertEl);
            updatedEl.textContent = "Load failed";
          }
        } finally {
          if (statsState.abort === ctrl) {
            statsState.abort = null;
          }
          if (isActiveMount() && reqSeq === fetchSeq) {
            refreshBtn.disabled = false;
            scheduleNextPoll();
          }
        }
      }

      statsState.refreshFn = fetchStatsOnce;

      refreshBtn.addEventListener("click", () => {
        fetchStatsOnce();
      });

      autoCb.addEventListener("change", () => {
        statsState.autoRefresh = autoCb.checked;
        if (statsState.autoRefresh) {
          if (!document.hidden && !statsState.abort) {
            fetchStatsOnce();
          }
        } else {
          clearStatsTimer();
        }
      });

      await fetchStatsOnce();
    }

    async function renderArtifactsTab(container, queryStr, isStale, throwOnError) {
      const prevParams = new URLSearchParams(queryStr || "");
      const qs = queryStr ? ("?" + queryStr) : "";
      let data;
      try {
        data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/artifacts" + qs);
      } catch (err) {
        if (isStale && isStale()) return;
        if (throwOnError) throw err;
        showToast("Failed to load artifacts: " + err.message, true);
        return;
      }
      if (isStale && isStale()) return;
      clear(container);

      const filterWrap = el("div", "card-body border-bottom py-3");
      const bar = el("form", "row g-2 align-items-end");

      const qCol = el("div", "col-12 col-sm-4 col-lg-3");
      const qLbl = el("label", "form-label small text-secondary mb-1", "Title");
      qLbl.setAttribute("for", "art-filter-q");
      const qInp = el("input", "form-control form-control-sm");
      qInp.id = "art-filter-q";
      qInp.type = "text";
      qInp.placeholder = "Search title…";
      qInp.value = prevParams.get("q") || "";
      qCol.appendChild(qLbl);
      qCol.appendChild(qInp);

      const oCol = el("div", "col-12 col-sm-4 col-lg-3");
      const oLbl = el("label", "form-label small text-secondary mb-1", "Owner");
      oLbl.setAttribute("for", "art-filter-owner");
      const ownerInp = el("input", "form-control form-control-sm");
      ownerInp.id = "art-filter-owner";
      ownerInp.type = "text";
      ownerInp.placeholder = "Owner username…";
      ownerInp.value = prevParams.get("owner") || "";
      oCol.appendChild(oLbl);
      oCol.appendChild(ownerInp);

      const vCol = el("div", "col-6 col-sm-4 col-lg-2");
      const vLbl = el("label", "form-label small text-secondary mb-1", "Visibility");
      vLbl.setAttribute("for", "art-filter-vis");
      const visSel = el("select", "form-select form-select-sm");
      visSel.id = "art-filter-vis";
      [["", "All"], ["private", "Private"], ["public", "Public"]].forEach(([v, label]) => {
        const o = el("option", "", label);
        o.value = v;
        if (v === (prevParams.get("visibility") || "")) o.selected = true;
        visSel.appendChild(o);
      });
      vCol.appendChild(vLbl);
      vCol.appendChild(visSel);

      const actCol = el("div", "col-6 col-sm-12 col-lg-4 d-flex flex-wrap align-items-center justify-content-lg-between gap-2");
      const btnGroup = el("div", "btn-list");
      const goBtn = el("button", "btn btn-primary btn-sm", "Filter");
      goBtn.type = "submit";
      const resetBtn = el("button", "btn btn-outline-secondary btn-sm", "Reset");
      resetBtn.type = "button";
      resetBtn.addEventListener("click", () => {
        const seq = bumpPaneSeq(container);
        renderArtifactsTab(container, "", () => isPaneStale(container, seq), false);
      });
      btnGroup.appendChild(goBtn);
      btnGroup.appendChild(resetBtn);
      actCol.appendChild(btnGroup);
      actCol.appendChild(el("span", "text-secondary small tabular-nums", (data.total_count || 0) + " artifacts · " + fmtBytes(data.total_bytes || 0)));

      bar.appendChild(qCol);
      bar.appendChild(oCol);
      bar.appendChild(vCol);
      bar.appendChild(actCol);
      bar.addEventListener("submit", (e) => {
        e.preventDefault();
        const p = new URLSearchParams();
        if (qInp.value.trim()) p.set("q", qInp.value.trim());
        if (ownerInp.value.trim()) p.set("owner", ownerInp.value.trim());
        if (visSel.value) p.set("visibility", visSel.value);
        const seq = bumpPaneSeq(container);
        renderArtifactsTab(container, p.toString(), () => isPaneStale(container, seq), false);
      });
      filterWrap.appendChild(bar);
      container.appendChild(filterWrap);

      function safeViewerURL(raw) {
        if (!raw || typeof raw !== "string") return "";
        const s = raw.trim();
        if (!s) return "";
        if (s.startsWith("/") && !s.startsWith("//") && !s.startsWith("/\\")) {
          return s;
        }
        try {
          const u = new URL(s);
          if (u.protocol === "https:" || u.protocol === "http:") {
            return u.href;
          }
        } catch {}
        return "";
      }

      const wrap = el("div", "table-responsive");
      const tbl = el("table", "table table-vcenter card-table table-hover");
      const thead = el("thead");
      const hr = el("tr");
      ["Title", "Owner", "Visibility", "Type", "Size", "Updated", "Actions"].forEach((h) => hr.appendChild(el("th", "", h)));
      thead.appendChild(hr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      const artifacts = data.artifacts || [];
      if (artifacts.length === 0) {
        tbody.appendChild(makeEmptyRow(7, "No artifacts matched", ""));
      } else {
        artifacts.forEach((a) => {
          const tr = el("tr");
          const tTd = el("td", "fw-medium");
          const safeHref = safeViewerURL(a.viewer_url);
          if (safeHref) {
            const link = el("a", "", a.title);
            link.href = safeHref;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            tTd.appendChild(link);
          } else {
            tTd.textContent = a.title;
          }
          tr.appendChild(tTd);
          tr.appendChild(el("td", "", a.owner_username || a.owner_id));

          const vTd = el("td");
          vTd.appendChild(el("span", a.visibility === "public" ? "badge bg-green-lt" : "badge bg-secondary-lt", a.visibility));
          tr.appendChild(vTd);

          tr.appendChild(el("td", "text-secondary font-monospace small", a.content_type));
          tr.appendChild(el("td", "tabular-nums", fmtBytes(a.size_bytes)));
          tr.appendChild(el("td", "text-secondary tabular-nums", fmtTime(a.updated_at)));

          const actTd = el("td");
          const del = el("button", "btn btn-sm btn-outline-danger", "Delete");
          del.type = "button";
          del.addEventListener("click", async () => {
            const ok = await confirmAction({
              title: "Delete artifact?",
              message: "Permanently delete artifact '" + a.title + "'?",
              confirmLabel: "Delete permanently",
              variant: "danger"
            });
            if (!ok) return;
            del.disabled = true;
            try {
              await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/artifacts/" + encodeURIComponent(a.id), { method: "DELETE" });
              showToast("Deleted artifact " + a.id);
              if (container.classList.contains("active")) {
                const seq = bumpPaneSeq(container);
                renderArtifactsTab(container, queryStr, () => isPaneStale(container, seq), false);
              }
            } catch (err) {
              showToast(err.message, true);
              del.disabled = false;
            }
          });
          actTd.appendChild(del);
          tr.appendChild(actTd);
          tbody.appendChild(tr);
        });
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      container.appendChild(wrap);
    }

    async function renderPlaylistTab(container, isStale) {
      const data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks");
      if (isStale()) return;
      clear(container);

      const tracks = (data && Array.isArray(data.tracks)) ? data.tracks : [];
      const reload = () => {
        if (!container.classList.contains("active")) return;
        const seq = bumpPaneSeq(container);
        renderPlaylistTab(container, () => isPaneStale(container, seq)).catch((e) => showToast(e.message, true));
      };

      // Add YouTube track bar
      const header = el("div", "card-body border-bottom py-3");
      const form = el("form", "row g-2 align-items-center");
      const urlCol = el("div", "col-md-7");
      const urlInput = el("input", "form-control form-control-sm");
      urlInput.type = "url";
      urlInput.required = true;
      urlInput.placeholder = "https://www.youtube.com/watch?v=... (Official Audio / Topic preferred)";
      urlCol.appendChild(urlInput);

      const btnCol = el("div", "col-auto d-flex gap-2");
      const addBtn = el("button", "btn btn-sm btn-primary", "Add Track");
      addBtn.type = "submit";
      const refreshBtn = el("button", "btn btn-sm btn-outline-secondary", "Refresh");
      refreshBtn.type = "button";
      refreshBtn.addEventListener("click", reload);
      btnCol.append(addBtn, refreshBtn);

      const countCol = el("div", "col-auto ms-auto text-secondary small tabular-nums", tracks.length + " tracks");
      form.append(urlCol, btnCol, countCol);

      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const urlVal = urlInput.value.trim();
        if (!urlVal) return;
        addBtn.disabled = true;
        try {
          await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks", {
            method: "POST",
            body: JSON.stringify({ url: urlVal }),
          });
          urlInput.value = "";
          showToast("Track queued for analysis");
          reload();
        } catch (err) {
          showToast(err.message, true);
        } finally {
          addBtn.disabled = false;
        }
      });

      header.appendChild(form);
      container.appendChild(header);

      const wrap = el("div", "table-responsive");
      const tbl = el("table", "table table-vcenter card-table table-striped");
      const thead = el("thead");
      const htr = el("tr");
      ["#", "Track", "Status", "Visualizer", "Lyrics / Sync", "Actions"].forEach((h) => htr.appendChild(el("th", "", h)));
      thead.appendChild(htr);
      tbl.appendChild(thead);

      const tbody = el("tbody");
      if (tracks.length === 0) {
        tbody.appendChild(makeEmptyRow(6, "No tracks in playlist", "Paste a YouTube URL above to add the first track."));
      } else {
        tracks.forEach((t, idx) => {
          const tr = el("tr");
          tr.appendChild(el("td", "text-secondary tabular-nums", String(idx + 1)));

          const infoTd = el("td");
          infoTd.appendChild(el("div", "fw-medium", t.title || t.youtube_id));
          infoTd.appendChild(el("div", "text-secondary small", (t.artist || "Unknown") + " · " + t.youtube_id + (t.bpm ? " · " + Math.round(t.bpm) + " BPM" : "")));
          if (t.error_message) {
            infoTd.appendChild(el("div", "text-danger small mt-1", t.error_message));
          }
          tr.appendChild(infoTd);

          const stTd = el("td");
          const stCls = t.status === "ready" ? "badge bg-green-lt" : t.status === "failed" ? "badge bg-red-lt" : "badge bg-yellow-lt";
          stTd.appendChild(el("span", stCls, t.status || "pending"));
          if (t.lyrics_sync_status === "needs_review") {
            const warn = el("span", "badge bg-orange-lt ms-1", "Sync Review");
            warn.title = "YouTube duration differs from LRCLIB — verify lyrics offset";
            stTd.appendChild(warn);
          }
          tr.appendChild(stTd);

          const vizTd = el("td");
          const vizSelect = el("select", "form-select form-select-sm");
          ["orb", "drums", "beat", "wave", "spectrum"].forEach((m) => {
            const opt = el("option", "", m);
            opt.value = m;
            if (m === t.visualizer_mode) opt.selected = true;
            vizSelect.appendChild(opt);
          });
          vizSelect.addEventListener("change", async () => {
            try {
              await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/" + encodeURIComponent(t.id), {
                method: "PATCH",
                body: JSON.stringify({ visualizer_mode: vizSelect.value }),
              });
              showToast("Updated visualizer mode");
            } catch (err) {
              showToast(err.message, true);
              reload();
            }
          });
          vizTd.appendChild(vizSelect);
          tr.appendChild(vizTd);

          const lyrTd = el("td", "small");
          const currentOffsetMs = Number(t.lyrics_offset_ms) || 0;
          const offSec = (currentOffsetMs / 1000).toFixed(1);
          lyrTd.appendChild(el("div", "", (t.lyrics_type || "none") + " (" + (currentOffsetMs >= 0 ? "+" : "") + offSec + "s)"));
          const syncBtn = el("button", "btn btn-sm btn-ghost-primary mt-1", "Sync");
          syncBtn.type = "button";
          syncBtn.addEventListener("click", () => openSyncTab(t.id));
          lyrTd.appendChild(syncBtn);
          tr.appendChild(lyrTd);

          const actTd = el("td", "text-nowrap");
          const group = el("div", "btn-list flex-nowrap");

          const move = async (delta) => {
            const target = idx + delta;
            if (target < 0 || target >= tracks.length) return;
            const ids = tracks.map((x) => x.id);
            const tmp = ids[idx];
            ids[idx] = ids[target];
            ids[target] = tmp;
            try {
              await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/reorder", {
                method: "POST",
                body: JSON.stringify({ track_ids: ids }),
              });
              reload();
            } catch (err) {
              showToast(err.message, true);
            }
          };

          const upBtn = el("button", "btn btn-sm btn-outline-secondary", "↑");
          upBtn.type = "button";
          upBtn.disabled = idx === 0;
          upBtn.addEventListener("click", () => move(-1));

          const dnBtn = el("button", "btn btn-sm btn-outline-secondary", "↓");
          dnBtn.type = "button";
          dnBtn.disabled = idx === tracks.length - 1;
          dnBtn.addEventListener("click", () => move(1));

          const editBtn = el("button", "btn btn-sm btn-outline-secondary", "Edit");
          editBtn.type = "button";

          const candidates = Array.isArray(t.backdrop_candidates) ? t.backdrop_candidates : [];
          const bdBtn = el("button", "btn btn-sm btn-outline-secondary", candidates.length > 0 ? "Backdrop (" + candidates.length + ")" : "Backdrop");
          bdBtn.type = "button";

          const delBtn = el("button", "btn btn-sm btn-outline-danger", "Delete");
          delBtn.type = "button";
          delBtn.addEventListener("click", async () => {
            if (!window.confirm("Delete track \"" + (t.title || t.id) + "\"?")) return;
            delBtn.disabled = true;
            try {
              await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/" + encodeURIComponent(t.id), { method: "DELETE" });
              showToast("Deleted track");
              reload();
            } catch (err) {
              showToast(err.message, true);
              delBtn.disabled = false;
            }
          });

          group.append(upBtn, dnBtn, editBtn, bdBtn, delBtn);
          actTd.appendChild(group);
          tr.appendChild(actTd);
          tbody.appendChild(tr);

          // Collapsible inline edit row for Title / Artist / Lyrics Type
          const editTr = el("tr", "d-none");
          const editTd = el("td");
          editTd.colSpan = 6;
          const editForm = el("form", "row g-2 align-items-end py-2");

          const titleCol = el("div", "col-md-4");
          titleCol.appendChild(el("label", "form-label form-label-sm mb-1", "Title"));
          const titleInp = el("input", "form-control form-control-sm");
          titleInp.type = "text";
          titleInp.value = t.title || "";
          titleCol.appendChild(titleInp);

          const artistCol = el("div", "col-md-4");
          artistCol.appendChild(el("label", "form-label form-label-sm mb-1", "Artist"));
          const artistInp = el("input", "form-control form-control-sm");
          artistInp.type = "text";
          artistInp.value = t.artist || "";
          artistCol.appendChild(artistInp);

          const ltCol = el("div", "col-md-2");
          ltCol.appendChild(el("label", "form-label form-label-sm mb-1", "Lyrics"));
          const ltSel = el("select", "form-select form-select-sm");
          ["synced", "plain", "none"].forEach((v) => {
            const o = el("option", "", v);
            o.value = v;
            if (v === t.lyrics_type) o.selected = true;
            ltSel.appendChild(o);
          });
          ltCol.appendChild(ltSel);

          const saveCol = el("div", "col-md-2 d-flex gap-1");
          const saveBtn = el("button", "btn btn-sm btn-primary", "Save");
          saveBtn.type = "submit";
          const cancelBtn = el("button", "btn btn-sm btn-outline-secondary", "Cancel");
          cancelBtn.type = "button";
          cancelBtn.addEventListener("click", () => editTr.classList.add("d-none"));
          saveCol.append(saveBtn, cancelBtn);

          editForm.append(titleCol, artistCol, ltCol, saveCol);
          editForm.addEventListener("submit", async (ev) => {
            ev.preventDefault();
            saveBtn.disabled = true;
            try {
              await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/" + encodeURIComponent(t.id), {
                method: "PATCH",
                body: JSON.stringify({
                  title: titleInp.value.trim(),
                  artist: artistInp.value.trim(),
                  lyrics_type: ltSel.value,
                }),
              });
              showToast("Saved track metadata");
              reload();
            } catch (err) {
              showToast(err.message, true);
              saveBtn.disabled = false;
            }
          });

          editTd.appendChild(editForm);
          editTr.appendChild(editTd);
          tbody.appendChild(editTr);

          // Collapsible inline Backdrop Candidate Picker row
          const backdropTr = el("tr", "d-none");
          const backdropTd = el("td");
          backdropTd.colSpan = 6;
          const bdWrap = el("div", "py-2");
          if (candidates.length === 0) {
            bdWrap.appendChild(el("div", "small text-secondary", "No backdrop candidates stored for this track."));
          } else {
            const hasFullUrls = candidates.some((c) => Boolean(c && c.full_url));
            if (!hasFullUrls) {
              bdWrap.appendChild(el("div", "small text-secondary mb-2", "Older track candidates do not include full-resolution URLs."));
            }
            const grid = el("div", "backdrop-grid");
            const cardBtns = [];
            candidates.forEach((c) => {
              if (!c || !c.id || !c.thumb_url) return;
              const cardBtn = el("button", "backdrop-card");
              cardBtn.type = "button";
              cardBtn.disabled = !c.full_url;
              const img = el("img", "backdrop-thumb");
              img.src = c.thumb_url;
              img.alt = c.id;
              img.loading = "lazy";
              const meta = el("div", "backdrop-meta");
              meta.appendChild(el("span", "", c.style || "photo"));
              meta.appendChild(el("span", "", c.source || ""));
              cardBtn.append(img, meta);
              cardBtn.addEventListener("click", async () => {
                cardBtns.forEach((b) => { b.disabled = true; });
                showToast("Applying backdrop (re-baking depth blur & layout)...");
                try {
                  await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/" + encodeURIComponent(t.id) + "/backdrop", {
                    method: "POST",
                    body: JSON.stringify({ candidate_id: c.id }),
                  });
                  showToast("Backdrop updated");
                  reload();
                } catch (err) {
                  showToast(err.message, true);
                  cardBtns.forEach((b) => { b.disabled = false; });
                }
              });
              cardBtns.push(cardBtn);
              grid.appendChild(cardBtn);
            });
            bdWrap.appendChild(grid);
          }
          backdropTd.appendChild(bdWrap);
          backdropTr.appendChild(backdropTd);
          tbody.appendChild(backdropTr);

          // Toggle handlers (mutually exclusive per track row)
          editBtn.addEventListener("click", () => {
            const wasHidden = editTr.classList.contains("d-none");
            backdropTr.classList.add("d-none");
            editTr.classList.toggle("d-none", !wasHidden);
          });
          bdBtn.addEventListener("click", () => {
            const wasHidden = backdropTr.classList.contains("d-none");
            editTr.classList.add("d-none");
            backdropTr.classList.toggle("d-none", !wasHidden);
          });
        });
      }

      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      container.appendChild(wrap);
    }

    function ensureYouTubeAPI() {
      return new Promise((resolve) => {
        if (window.YT && window.YT.Player) {
          resolve(window.YT);
          return;
        }
        const prevReady = window.onYouTubeIframeAPIReady;
        window.onYouTubeIframeAPIReady = () => {
          if (typeof prevReady === "function") {
            try { prevReady(); } catch {}
          }
          resolve(window.YT);
        };
        if (!document.getElementById("yt-iframe-api-script")) {
          const s = document.createElement("script");
          s.id = "yt-iframe-api-script";
          s.src = "https://www.youtube.com/iframe_api";
          document.head.appendChild(s);
        }
      });
    }

    function parseLrcAll(lrc) {
      const out = [];
      if (typeof lrc !== "string" || !lrc) return out;
      const re = /\[(\d{1,2}):(\d{2})(?:\.(\d{1,3}))?\]\s*(.*)/;
      lrc.split(/\r?\n/).forEach((line) => {
        const m = re.exec(line.trim());
        if (!m) return;
        const text = (m[4] || "").trim();
        if (!text) return;
        const min = parseInt(m[1], 10);
        const sec = parseInt(m[2], 10);
        const frac = m[3] ? parseInt(m[3].padEnd(3, "0"), 10) : 0;
        out.push({ ms: (min * 60 + sec) * 1000 + frac, text });
      });
      out.sort((a, b) => a.ms - b.ms);
      return out;
    }

    function fmtSyncMs(ms) {
      const neg = ms < 0;
      const abs = Math.abs(Math.round(ms));
      const totalSec = Math.floor(abs / 1000);
      const min = Math.floor(totalSec / 60);
      const sec = totalSec % 60;
      const tenth = Math.floor((abs % 1000) / 100);
      return (neg ? "-" : "") + min + ":" + String(sec).padStart(2, "0") + "." + tenth;
    }

    async function renderPlaylistSyncTab(container, isStale) {
      cleanupSyncStudio();
      const data = await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks");
      if (isStale && isStale()) return;
      clear(container);

      const tracks = Array.isArray(data.tracks) ? data.tracks : [];
      const body = el("div", "card-body");

      if (tracks.length === 0) {
        body.appendChild(el("div", "text-secondary", "No tracks in playlist yet. Add a track in the Playlist tab first."));
        container.appendChild(body);
        return;
      }

      let selected = tracks.find((t) => t.id === syncStudio.trackId)
        || tracks.find((t) => t.lyrics_type === "synced")
        || tracks[0];
      syncStudio.trackId = selected.id;

      // Top bar: Track selector + Save/Reset
      const topBar = el("div", "d-flex flex-wrap align-items-center justify-content-between gap-2 pb-3 mb-3 border-bottom");

      const selGroup = el("div", "d-flex align-items-center gap-2 flex-grow-1");
      selGroup.appendChild(el("label", "form-label mb-0 text-nowrap", "Track"));
      const trackSel = el("select", "form-select form-select-sm");
      tracks.forEach((t) => {
        const opt = el("option", "", (t.title || t.youtube_id) + (t.artist ? " — " + t.artist : "") + " (" + (t.lyrics_type || "none") + ")");
        opt.value = t.id;
        if (t.id === selected.id) opt.selected = true;
        trackSel.appendChild(opt);
      });
      trackSel.addEventListener("change", () => {
        syncStudio.trackId = trackSel.value;
        const seq = bumpPaneSeq(container);
        renderPlaylistSyncTab(container, () => isPaneStale(container, seq)).catch((e) => showToast(e.message, true));
      });
      selGroup.appendChild(trackSel);

      const actionGroup = el("div", "d-flex align-items-center gap-2");
      const dirtyBadge = el("span", "badge bg-yellow-lt d-none", "Unsaved");
      const resetBtn = el("button", "btn btn-sm btn-outline-secondary", "Reset");
      resetBtn.type = "button";
      const saveBtn = el("button", "btn btn-sm btn-primary", "Save Offset");
      saveBtn.type = "button";
      actionGroup.append(dirtyBadge, resetBtn, saveBtn);

      topBar.append(selGroup, actionGroup);
      body.appendChild(topBar);

      // State for current track
      let savedOffsetMs = Number(selected.lyrics_offset_ms) || 0;
      let draftOffsetMs = savedOffsetMs;
      let currentYtMs = 0;
      let lastActiveIdx = -1;

      const lines = parseLrcAll(selected.lyrics_lrc);

      // 2-column studio layout
      const gridRow = el("div", "row g-3");

      // Left column: YouTube Player + live readout + nudge controls
      const leftCol = el("div", "col-lg-5 d-flex flex-column gap-3");

      const playerWrap = el("div", "sync-player-wrap");
      const playerMount = el("div");
      const playerMountId = "yt-sync-player-" + Date.now();
      playerMount.id = playerMountId;
      playerWrap.appendChild(playerMount);
      leftCol.appendChild(playerWrap);

      // Readout boxes
      const readoutGrid = el("div", "sync-readout-grid");
      const ytBox = el("div", "sync-readout-box");
      ytBox.appendChild(el("div", "sync-readout-label", "YouTube"));
      const ytVal = el("div", "sync-readout-val tabular-nums", "0:00.0");
      ytBox.appendChild(ytVal);

      const lrcBox = el("div", "sync-readout-box");
      lrcBox.appendChild(el("div", "sync-readout-label", "Synced LRC"));
      const lrcVal = el("div", "sync-readout-val tabular-nums", "0:00.0");
      lrcBox.appendChild(lrcVal);

      const offBox = el("div", "sync-readout-box");
      offBox.appendChild(el("div", "sync-readout-label", "Offset"));
      const offVal = el("div", "sync-readout-val tabular-nums", (draftOffsetMs >= 0 ? "+" : "") + (draftOffsetMs / 1000).toFixed(2) + "s");
      offBox.appendChild(offVal);

      readoutGrid.append(ytBox, lrcBox, offBox);
      leftCol.appendChild(readoutGrid);

      // Fine-tune nudges
      const nudgeCard = el("div", "d-flex flex-column gap-2");
      nudgeCard.appendChild(el("div", "small text-secondary fw-medium", "Fine-tune offset (live preview)"));
      const nudgeRow = el("div", "d-flex flex-wrap gap-1");
      const directForm = el("form", "d-flex align-items-center gap-2 mt-1");
      const directInp = el("input", "form-control form-control-sm tabular-nums");
      directInp.type = "number";
      directInp.step = "50";
      directInp.value = String(draftOffsetMs);
      const directBtn = el("button", "btn btn-sm btn-outline-primary text-nowrap", "Apply ms");
      directBtn.type = "submit";
      directForm.append(directInp, directBtn);

      const rowEls = [];

      function updateReadoutAndHighlight(forceScroll) {
        ytVal.textContent = fmtSyncMs(currentYtMs);
        const syncedMs = currentYtMs - draftOffsetMs;
        lrcVal.textContent = fmtSyncMs(syncedMs);
        offVal.textContent = (draftOffsetMs >= 0 ? "+" : "") + (draftOffsetMs / 1000).toFixed(2) + "s";
        directInp.value = String(draftOffsetMs);
        dirtyBadge.classList.toggle("d-none", draftOffsetMs === savedOffsetMs);

        if (lines.length === 0) return;
        let activeIdx = -1;
        for (let i = 0; i < lines.length; i += 1) {
          if (lines[i].ms <= syncedMs) activeIdx = i;
          else break;
        }
        if (activeIdx !== lastActiveIdx || forceScroll) {
          if (lastActiveIdx >= 0 && rowEls[lastActiveIdx]) {
            rowEls[lastActiveIdx].classList.remove("is-active");
          }
          if (activeIdx >= 0 && rowEls[activeIdx]) {
            rowEls[activeIdx].classList.add("is-active");
            rowEls[activeIdx].scrollIntoView({ block: "center", behavior: "smooth" });
          }
          lastActiveIdx = activeIdx;
        }
      }

      function setDraftOffset(nextMs) {
        draftOffsetMs = Math.round(nextMs);
        updateReadoutAndHighlight(true);
      }

      [
        { label: "-1.0s", delta: -1000 },
        { label: "-0.5s", delta: -500 },
        { label: "-0.2s", delta: -200 },
        { label: "-0.1s", delta: -100 },
        { label: "+0.1s", delta: 100 },
        { label: "+0.2s", delta: 200 },
        { label: "+0.5s", delta: 500 },
        { label: "+1.0s", delta: 1000 },
      ].forEach((n) => {
        const nb = el("button", "btn btn-sm btn-outline-secondary", n.label);
        nb.type = "button";
        nb.addEventListener("click", () => setDraftOffset(draftOffsetMs + n.delta));
        nudgeRow.appendChild(nb);
      });

      directForm.addEventListener("submit", (ev) => {
        ev.preventDefault();
        const v = parseInt(directInp.value, 10);
        if (Number.isFinite(v)) setDraftOffset(v);
      });

      nudgeCard.append(nudgeRow, directForm);
      leftCol.appendChild(nudgeCard);

      const hint = el("div", "small text-secondary", "Tip: 재생하면서 가사가 들리는 순간 오른쪽 해당 줄의 Sync here를 누르면 오프셋이 즉시 계산됩니다. 가사 텍스트를 클릭하면 그 위치로 이동합니다.");
      leftCol.appendChild(hint);

      // Right column: Live Synced Lyrics list
      const rightCol = el("div", "col-lg-7");
      if (lines.length === 0) {
        rightCol.appendChild(el("div", "alert alert-info mb-0", "이 곡은 타임스탬프(LRC) 가사가 없습니다."));
      } else {
        const listEl = el("div", "sync-lyrics-list");
        lines.forEach((ln) => {
          const row = el("div", "sync-lyric-row");
          const timeEl = el("span", "sync-lyric-time tabular-nums", fmtSyncMs(ln.ms));

          const txtBtn = el("button", "sync-lyric-text", ln.text);
          txtBtn.type = "button";
          txtBtn.title = "Click to seek YouTube to this lyric line";
          txtBtn.addEventListener("click", () => {
            const targetSec = Math.max(0, (ln.ms + draftOffsetMs) / 1000);
            if (syncStudio.player && typeof syncStudio.player.seekTo === "function") {
              syncStudio.player.seekTo(targetSec, true);
              if (typeof syncStudio.player.playVideo === "function") syncStudio.player.playVideo();
            }
          });

          const snapBtn = el("button", "btn btn-sm btn-ghost-primary text-nowrap", "Sync here");
          snapBtn.type = "button";
          snapBtn.title = "Align this lyric line to the current YouTube playback time";
          snapBtn.addEventListener("click", () => {
            if (syncStudio.player && typeof syncStudio.player.getCurrentTime === "function") {
              const nowMs = Math.round(syncStudio.player.getCurrentTime() * 1000);
              currentYtMs = nowMs;
              setDraftOffset(nowMs - ln.ms);
              showToast("Aligned to " + fmtSyncMs(nowMs) + " (" + (draftOffsetMs >= 0 ? "+" : "") + draftOffsetMs + "ms)");
            } else {
              showToast("Start the video first to capture current time", true);
            }
          });

          row.append(timeEl, txtBtn, snapBtn);
          listEl.appendChild(row);
          rowEls.push(row);
        });
        rightCol.appendChild(listEl);
      }

      gridRow.append(leftCol, rightCol);
      body.appendChild(gridRow);
      container.appendChild(body);

      resetBtn.addEventListener("click", () => setDraftOffset(savedOffsetMs));
      saveBtn.addEventListener("click", async () => {
        saveBtn.disabled = true;
        try {
          await apiFetch("/api/services/" + encodeURIComponent(activeService) + "/tracks/" + encodeURIComponent(selected.id), {
            method: "PATCH",
            body: JSON.stringify({ lyrics_offset_ms: draftOffsetMs, lyrics_sync_status: "aligned" }),
          });
          savedOffsetMs = draftOffsetMs;
          dirtyBadge.classList.add("d-none");
          showToast("Saved lyrics offset (" + (savedOffsetMs >= 0 ? "+" : "") + savedOffsetMs + "ms)");
        } catch (err) {
          showToast(err.message, true);
        } finally {
          saveBtn.disabled = false;
        }
      });

      updateReadoutAndHighlight(false);

      // Initialize YouTube IFrame Player
      if (selected.youtube_id) {
        const YT = await ensureYouTubeAPI();
        if (isStale && isStale()) return;
        syncStudio.player = new YT.Player(playerMountId, {
          videoId: selected.youtube_id,
          playerVars: {
            rel: 0,
            modestbranding: 1,
            playsinline: 1,
          },
        });
        syncStudio.pollTimer = setInterval(() => {
          if (isStale && isStale()) {
            cleanupSyncStudio();
            return;
          }
          if (syncStudio.player && typeof syncStudio.player.getCurrentTime === "function") {
            const tSec = syncStudio.player.getCurrentTime();
            if (Number.isFinite(tSec)) {
              currentYtMs = Math.round(tSec * 1000);
              updateReadoutAndHighlight(false);
            }
          }
        }, 80);
      }
    }
  }

  // ==================== AUDIT LOG PAGE ====================
  function auditActionBadgeClass(action) {
    switch (action) {
      case "user_approve":
      case "user.approve":
      case "invite.create":
      case "api_key.create":
      case "track_create":
        return "badge bg-green-lt";
      case "user_deny":
      case "user.deny":
      case "user.delete":
      case "invite.delete":
      case "api_key.delete":
      case "artifact_delete":
      case "track_delete":
        return "badge bg-red-lt";
      case "settings_update":
      case "user.status_update":
      case "user.sessions_revoke":
      case "api_key.revoke":
      case "track_update":
      case "track_reorder":
      case "track_reanalyze":
      case "track_backdrop":
        return "badge bg-yellow-lt";
      case "login":
        return "badge bg-azure-lt";
      default:
        return "badge bg-secondary-lt";
    }
  }

  async function initAudit() {
    const form = document.getElementById("audit-filter-form");
    const resetBtn = document.getElementById("audit-reset-btn");
    const svcInput = document.getElementById("audit-service");
    const actInput = document.getElementById("audit-action");
    const tbl = document.getElementById("audit-table");
    const countEl = document.getElementById("audit-count");
    const footerEl = document.getElementById("audit-footer");
    const footerMetaEl = document.getElementById("audit-footer-meta");
    const olderBtn = document.getElementById("audit-older-btn");

    const PAGE_SIZE = 50;
    let auditSeq = 0;
    let auditAbort = null;
    let currentOffset = 0;
    let totalShown = 0;
    let tbodyRef = null;

    function buildAuditRow(row) {
      const tr = el("tr");
      tr.appendChild(el("td", "text-secondary tabular-nums small", fmtTime(row.created_at)));
      tr.appendChild(el("td", "fw-medium", row.actor_email));

      const authTd = el("td");
      authTd.appendChild(el("span", "badge bg-blue-lt", row.auth_method));
      tr.appendChild(authTd);

      const actTd = el("td");
      actTd.appendChild(el("span", auditActionBadgeClass(row.action), row.action));
      tr.appendChild(actTd);

      const svcTd = el("td");
      svcTd.appendChild(el("span", "badge bg-secondary-lt", row.target_service));
      tr.appendChild(svcTd);

      tr.appendChild(el("td", "text-secondary font-monospace small", row.target_id || "—"));
      tr.appendChild(el("td", "text-secondary font-monospace small tabular-nums", row.client_ip || "—"));

      const detTd = el("td", "text-secondary small");
      const hasDetails = row.details && typeof row.details === "object" && Object.keys(row.details).length > 0;
      if (hasDetails) {
        const det = el("details");
        const summary = el("summary", "text-primary small", Object.keys(row.details).length + " field(s)");
        const pre = el("pre", "audit-json bg-body-tertiary border rounded p-2 mt-1 mb-0 font-monospace small", JSON.stringify(row.details, null, 2));
        det.appendChild(summary);
        det.appendChild(pre);
        detTd.appendChild(det);
      } else {
        detTd.textContent = "—";
      }
      tr.appendChild(detTd);
      return tr;
    }

    async function load(append) {
      const seq = ++auditSeq;
      if (auditAbort) {
        auditAbort.abort();
        auditAbort = null;
      }
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      auditAbort = ctrl;

      if (!append) {
        currentOffset = 0;
      }
      const p = new URLSearchParams();
      const s = svcInput.value.trim();
      const a = actInput.value.trim();
      if (s) p.set("service", s);
      if (a) p.set("action", a);
      p.set("limit", String(PAGE_SIZE));
      p.set("offset", String(currentOffset));

      if (olderBtn) olderBtn.disabled = true;
      try {
        const res = await apiFetch("/api/audit?" + p.toString(), ctrl ? { signal: ctrl.signal } : undefined);
        if (seq !== auditSeq) return;
        const rows = res.audit_logs || [];

        if (!append || !tbodyRef) {
          clear(tbl);
          const thead = el("thead");
          const hr = el("tr");
          ["Time", "Actor", "Auth", "Action", "Service", "Target", "IP", "Details"].forEach((h) => hr.appendChild(el("th", "", h)));
          thead.appendChild(hr);
          tbl.appendChild(thead);
          tbodyRef = el("tbody");
          tbl.appendChild(tbodyRef);
          totalShown = 0;
        }

        if (!append && rows.length === 0) {
          tbodyRef.appendChild(makeEmptyRow(8, "No audit records matched", ""));
        } else {
          rows.forEach((row) => {
            tbodyRef.appendChild(buildAuditRow(row));
          });
          totalShown += rows.length;
          currentOffset += rows.length;
        }

        if (countEl) countEl.textContent = totalShown + " events";
        const hasMore = rows.length === PAGE_SIZE;
        if (footerEl) {
          footerEl.classList.toggle("d-none", !hasMore && totalShown <= PAGE_SIZE);
        }
        if (footerMetaEl) {
          footerMetaEl.textContent = "Showing " + totalShown + " event(s)";
        }
        if (olderBtn) {
          olderBtn.classList.toggle("d-none", !hasMore);
          olderBtn.disabled = false;
        }
      } catch (err) {
        if ((err && err.name === "AbortError") || seq !== auditSeq) return;
        if (olderBtn) olderBtn.disabled = false;
        showToast("Failed to load audit logs: " + err.message, true);
      } finally {
        if (auditAbort === ctrl) auditAbort = null;
      }
    }

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      load(false);
    });
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        svcInput.value = "";
        actInput.value = "";
        load(false);
      });
    }
    if (olderBtn) {
      olderBtn.addEventListener("click", () => load(true));
    }
    window.addEventListener("pagehide", () => {
      if (auditAbort) {
        auditAbort.abort();
        auditAbort = null;
      }
    });
    load(false);
  }

  initTheme();

  if (page === "overview" && window.location.hash === "#access") {
    window.location.replace("/access");
  } else if (page === "overview") initOverview();
  else if (page === "access") initAccess();
  else if (page === "logs") initLogs();
  else if (page === "service") initService();
  else if (page === "audit") initAudit();
})();
