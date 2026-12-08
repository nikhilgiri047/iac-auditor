/* IaC Intelligence Auditor — offline dashboard (no external assets, no CDN). */
(() => {
  "use strict";

  const state = {
    meta: null,
    scans: [],
    scan: null,
    findings: [],
    graph: null,
    compliance: null,
    rules: [],
    staged: new Map(),
    filters: { severity: "", category: "", search: "" },
  };

  const $ = (sel) => document.querySelector(sel);
  const el = (tag, attrs = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === "class") node.className = value;
      else if (key === "html") node.innerHTML = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (value !== null && value !== undefined) node.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  };

  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const COLORS = {
    critical: "#ff5d5d",
    high: "#ff9f45",
    medium: "#ffd93d",
    low: "#4fc3f7",
    info: "#90a4ae",
  };

  // ---------------------------------------------------------------- api
  function apiKey() {
    return localStorage.getItem("iac.apiKey") || "";
  }

  async function api(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    const key = apiKey();
    if (key) headers["X-API-Key"] = key;
    if (options.body) headers["Content-Type"] = "application/json";
    const response = await fetch(path, { ...options, headers });
    if (response.status === 204) return null;
    const text = await response.text();
    let payload = null;
    try {
      payload = text ? JSON.parse(text) : null;
    } catch {
      payload = { detail: text };
    }
    if (!response.ok) {
      const detail = payload && payload.detail ? payload.detail : `HTTP ${response.status}`;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
    }
    return payload;
  }

  function banner(message, kind = "ok") {
    const node = $("#banner");
    node.textContent = message;
    node.className = `banner ${kind}`;
    if (!message) node.classList.add("hidden");
    window.clearTimeout(banner._timer);
    banner._timer = window.setTimeout(() => node.classList.add("hidden"), 6000);
  }

  // ------------------------------------------------------------ helpers
  const pct = (value) => Math.max(0, Math.min(100, Number(value) || 0));

  function gradeColor(grade) {
    return { A: "#7ee787", B: "#b7f77e", C: "#ffd93d", D: "#ff9f45", E: "#ff5d5d", F: "#ff5d5d" }[grade] || "#8aa0b8";
  }

  function timeAgo(iso) {
    if (!iso) return "—";
    const then = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z").getTime();
    const seconds = Math.round((Date.now() - then) / 1000);
    const steps = [
      [60, "s", 1],
      [3600, "m", 60],
      [86400, "h", 3600],
      [2592000, "d", 86400],
    ];
    if (seconds < 60) return `${Math.max(1, seconds)}s ago`;
    for (const [limit, suffix, divisor] of steps) {
      if (seconds < limit) return `${Math.floor(seconds / divisor)}${suffix} ago`;
    }
    return new Date(then).toLocaleDateString();
  }

  // ------------------------------------------------------------- views
  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      tab.classList.add("active");
      $(`#view-${tab.dataset.view}`).classList.add("active");
      if (tab.dataset.view === "graph") drawGraph();
    });
  });

  function renderAuth() {
    const pill = $("#authState");
    const key = apiKey();
    if (key) {
      pill.textContent = "api key set";
      pill.className = "pill pill-ok";
    } else if (state.meta && state.meta.auth_mode === "open-dev") {
      pill.textContent = "open dev mode";
      pill.className = "pill pill-warn";
    } else {
      pill.textContent = "read-only";
      pill.className = "pill pill-muted";
    }
  }

  // --------------------------------------------------------- overview
  function renderOverview() {
    const scan = state.scan;
    const gauge = $("#gauge");
    const score = scan ? scan.score : 0;
    const color = score >= 90 ? "#7ee787" : score >= 75 ? "#3fb6ff" : score >= 55 ? "#ffd93d" : "#ff5d5d";
    gauge.style.background = `conic-gradient(${color} ${(pct(score) / 100).toFixed(3)}turn, #1b2632 0turn)`;
    $("#gaugeScore").textContent = scan ? Number(score).toFixed(1) : "—";

    const grade = $("#gradeBadge");
    grade.textContent = scan ? scan.grade : "—";
    grade.className = "grade " + (scan ? scan.grade : "");
    grade.style.color = scan ? gradeColor(scan.grade) : "";
    $("#scoreCaption").textContent = scan
      ? `${scan.project} · ${scan.resources_count} resources · ${scan.findings_count} findings`
      : "No scan selected";

    const bySeverity = (scan && scan.summary && scan.summary.by_severity) || {};
    const max = Math.max(1, ...SEVERITIES.map((s) => bySeverity[s] || 0));
    const bars = $("#severityBars");
    bars.replaceChildren(
      ...SEVERITIES.map((severity) =>
        el(
          "div",
          { class: `sev-row sev-${severity}` },
          el("span", { class: "muted" }, severity),
          el("div", { class: "sev-track" }, el("div", { class: "sev-fill", style: `width:${((bySeverity[severity] || 0) / max) * 100}%` })),
          el("span", { class: "count" }, String(bySeverity[severity] || 0))
        )
      )
    );

    const categories = (scan && scan.category_risk) || {};
    $("#categoryGrid").replaceChildren(
      ...["security", "compliance", "reliability", "cost"].map((category) =>
        el(
          "div",
          { class: "category" },
          el("div", { class: "label" }, category),
          el("div", { class: "value", style: `color:${categories[category] >= 80 ? "#7ee787" : categories[category] >= 60 ? "#ffd93d" : "#ff9f45"}` }, categories[category] !== undefined ? String(Math.round(categories[category])) : "—")
        )
      )
    );

    const top = ((scan && scan.summary && scan.summary.top_rules) || []).slice(0, 6);
    $("#topRules").replaceChildren(
      ...(top.length
        ? top.map((item) =>
            el(
              "li",
              {},
              el("span", { class: "rule-id" }, item.rule_id),
              el("span", { class: "count" }, `${item.count}×`)
            )
          )
        : [el("li", {}, el("span", { class: "muted" }, "No findings"))])
    );

    const inventory = (scan && scan.graph && scan.graph.nodes) || [];
    const counts = new Map();
    for (const node of inventory) counts.set(node.kind, (counts.get(node.kind) || 0) + 1);
    const items = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 18);
    $("#inventory").replaceChildren(
      ...(items.length
        ? items.map(([kind, count]) => el("div", { class: "item" }, el("span", { title: kind }, kind), el("strong", {}, String(count))))
        : [el("div", { class: "empty" }, "No resources in this scan.")])
    );
  }

  // --------------------------------------------------------- findings
  function filteredFindings() {
    const { severity, category, search } = state.filters;
    const needle = search.trim().toLowerCase();
    return state.findings.filter((finding) => {
      if (severity && finding.severity !== severity) return false;
      if (category && finding.category !== category) return false;
      if (needle) {
        const haystack = `${finding.rule_id} ${finding.title} ${finding.message} ${finding.resource_id} ${finding.source}`.toLowerCase();
        if (!haystack.includes(needle)) return false;
      }
      return true;
    });
  }

  function renderFindings() {
    const list = filteredFindings();
    const container = $("#findingsList");
    if (!state.scan) {
      container.replaceChildren(el("div", { class: "empty" }, "Run a scan to see findings."));
      return;
    }
    if (!list.length) {
      container.replaceChildren(el("div", { class: "empty" }, "No findings match the current filters."));
      return;
    }
    container.replaceChildren(
      ...list.map((finding) =>
        el(
          "article",
          { class: `finding ${finding.severity}` },
          el(
            "div",
            { class: "finding-head" },
            el("span", { class: `sev-tag ${finding.severity}` }, finding.severity),
            el("span", { class: "rule-id" }, finding.rule_id),
            el("h3", {}, finding.title)
          ),
          el("div", { class: "meta" }, `${finding.resource_id} · ${finding.source}:${finding.line} · ${finding.category}`),
          el("p", { class: "detail" }, finding.message),
          el("p", { class: "fix" }, el("strong", {}, "Fix: "), finding.remediation),
          el("div", { class: "controls" }, ...(finding.controls || []).map((control) => el("span", { class: "control-chip" }, control)))
        )
      )
    );
  }

  $("#severityFilter").addEventListener("change", (event) => {
    state.filters.severity = event.target.value;
    renderFindings();
  });
  $("#categoryFilter").addEventListener("change", (event) => {
    state.filters.category = event.target.value;
    renderFindings();
  });
  let searchTimer;
  $("#searchBox").addEventListener("input", (event) => {
    window.clearTimeout(searchTimer);
    const value = event.target.value;
    searchTimer = window.setTimeout(() => {
      state.filters.search = value;
      renderFindings();
    }, 120);
  });

  // ------------------------------------------------------------ graph
  function layoutGraph(nodes, edges, width, height) {
    const positions = new Map();
    const index = new Map();
    nodes.forEach((node, i) => {
      const angle = (i / Math.max(1, nodes.length)) * Math.PI * 2;
      const radius = Math.min(width, height) * 0.40;
      positions.set(node.id, { x: width / 2 + Math.cos(angle) * radius, y: height / 2 + Math.sin(angle) * radius, vx: 0, vy: 0 });
      index.set(node.id, i);
    });
    const links = edges.filter((e) => positions.has(e.source) && positions.has(e.target));
    const iterations = 380;
    for (let step = 0; step < iterations; step++) {
      const cooling = 1 - step / iterations;
      // repulsion
      const ids = [...positions.keys()];
      for (let i = 0; i < ids.length; i++) {
        for (let j = i + 1; j < ids.length; j++) {
          const a = positions.get(ids[i]);
          const b = positions.get(ids[j]);
          let dx = b.x - a.x;
          let dy = b.y - a.y;
          const dist2 = dx * dx + dy * dy + 0.01;
          if (dist2 > 260000) continue;
          const force = 9000 / dist2;
          const dist = Math.sqrt(dist2);
          dx /= dist;
          dy /= dist;
          a.vx -= dx * force * cooling;
          a.vy -= dy * force * cooling;
          b.vx += dx * force * cooling;
          b.vy += dy * force * cooling;
        }
      }
      // attraction along edges
      for (const link of links) {
        const a = positions.get(link.source);
        const b = positions.get(link.target);
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const force = (dist - 150) * 0.008 * cooling;
        a.vx += (dx / dist) * force;
        a.vy += (dy / dist) * force;
        b.vx -= (dx / dist) * force;
        b.vy -= (dy / dist) * force;
      }
      // center gravity + integration
      for (const point of positions.values()) {
        point.vx += (width / 2 - point.x) * 0.0006;
        point.vy += (height / 2 - point.y) * 0.0006;
        point.x += point.vx;
        point.y += point.vy;
        point.vx *= 0.82;
        point.vy *= 0.82;
        point.x = Math.max(24, Math.min(width - 24, point.x));
        point.y = Math.max(24, Math.min(height - 24, point.y));
      }
    }
    return { positions, links };
  }

  function drawGraph() {
    const svg = $("#graphSvg");
    svg.replaceChildren();
    const graph = state.graph;
    if (!graph || !graph.nodes || !graph.nodes.length) {
      $("#graphStats").replaceChildren(el("div", { class: "empty" }, "No graph data in this scan."));
      $("#exposurePaths").replaceChildren();
      return;
    }

    const width = 900;
    const height = 520;
    const severityByResource = new Map();
    for (const finding of state.findings) {
      const current = severityByResource.get(finding.resource_id);
      const rank = SEVERITIES.indexOf(finding.severity);
      if (current === undefined || rank < SEVERITIES.indexOf(current)) {
        severityByResource.set(finding.resource_id, finding.severity);
      }
    }

    // Cap rendering for readability: highest-degree nodes first.
    const sorted = [...graph.nodes].sort((a, b) => b.dependents + b.dependencies - (a.dependents + a.dependencies));
    const nodes = sorted.slice(0, 70);
    const keep = new Set(nodes.map((n) => n.id));
    const edges = (graph.edges || []).filter((e) => keep.has(e.source) && keep.has(e.target));
    const { positions, links } = layoutGraph(nodes, edges, width, height);

    const ns = "http://www.w3.org/2000/svg";
    const make = (tag, attrs) => {
      const node = document.createElementNS(ns, tag);
      for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
      return node;
    };

    const viewport = make("g", { id: "graphViewport" });
    const edgeLayer = make("g", { stroke: "#2b3f57", "stroke-width": "1.2" });
    for (const link of links) {
      const a = positions.get(link.source);
      const b = positions.get(link.target);
      if (!a || !b) continue;
      edgeLayer.append(make("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, opacity: "0.8" }));
    }
    viewport.append(edgeLayer);

    const nodeLayer = make("g", {});
    const showLabels = nodes.length <= 28;
    nodes.forEach((node, nodeIndex) => {
      const point = positions.get(node.id);
      if (!point) return;
      const severity = severityByResource.get(node.id);
      const fill = severity ? COLORS[severity] : "#2f4a63";
      const circle = make("circle", {
        cx: point.x,
        cy: point.y,
        r: String(5 + Math.min(9, node.dependents * 1.6)),
        fill,
        stroke: "#0a1219",
        "stroke-width": "1.5",
        opacity: "0.95",
      });
      const title = make("title", {});
      title.textContent = `${node.id}\nkind: ${node.kind}\ndependents: ${node.dependents}\ndependencies: ${node.dependencies}${severity ? `\nseverity: ${severity}` : ""}`;
      circle.append(title);
      nodeLayer.append(circle);
      if (showLabels) {
        const label = make("text", {
          x: point.x,
          y: point.y + (nodeIndex % 2 === 0 ? -12 : 17),
          fill: "#b6c9dd",
          "font-size": "9.5",
          "text-anchor": "middle",
          stroke: "#0a1219",
          "stroke-width": "3",
          "paint-order": "stroke",
          "stroke-linejoin": "round",
        });
        label.textContent = node.id.length > 26 ? node.id.slice(0, 24) + "…" : node.id;
        nodeLayer.append(label);
      }
    });
    viewport.append(nodeLayer);
    svg.append(viewport);

    // Pan (drag) and zoom (wheel) by transforming the viewport group.
    const view = { x: 0, y: 0, k: 1 };
    const applyView = () => viewport.setAttribute("transform", `translate(${view.x} ${view.y}) scale(${view.k})`);
    applyView();
    let drag = null;
    svg.onpointerdown = (event) => {
      drag = { x: event.clientX, y: event.clientY, startX: view.x, startY: view.y };
      svg.setPointerCapture(event.pointerId);
    };
    svg.onpointermove = (event) => {
      if (!drag) return;
      const scale = width / svg.clientWidth;
      view.x = drag.startX + (event.clientX - drag.x) * scale;
      view.y = drag.startY + (event.clientY - drag.y) * scale;
      applyView();
    };
    svg.onpointerup = () => {
      drag = null;
    };
    svg.onwheel = (event) => {
      event.preventDefault();
      const next = Math.min(4, Math.max(0.4, view.k * (event.deltaY < 0 ? 1.12 : 0.89)));
      view.k = next;
      applyView();
    };

    const stats = graph.stats || {};
    const unresolved = stats.unresolved_edges ?? (graph.unresolved_edges || []).length;
    $("#graphStats").replaceChildren(
      el("div", { class: "item" }, el("span", {}, "nodes"), el("strong", {}, String(stats.nodes ?? nodes.length))),
      el("div", { class: "item" }, el("span", {}, "edges"), el("strong", {}, String(stats.edges ?? links.length))),
      el("div", { class: "item" }, el("span", {}, "unresolved refs"), el("strong", {}, String(unresolved))),
      el("div", { class: "item" }, el("span", {}, "cycles"), el("strong", {}, String((graph.cycles || []).length)))
    );

    const paths = (graph.exposure_paths || []).slice(0, 6);
    $("#exposurePaths").replaceChildren(
      ...(paths.length
        ? paths.map((path) => {
            const first = path.reachable.map((entry) => entry[0]).slice(0, 2).join(", ");
            return el(
              "li",
              {},
              el("span", {}, `${path.origin} → ${path.count} reachable`),
              el("span", { class: "count", title: path.reachable.map((entry) => entry[0]).join("\n") }, first.length > 52 ? first.slice(0, 50) + "…" : first)
            );
          })
        : [el("li", {}, el("span", { class: "muted" }, "No exposure paths detected"))])
    );
  }

  // ------------------------------------------------------- compliance
  function renderCompliance() {
    const container = $("#complianceGrid");
    const report = state.compliance || {};
    const entries = Object.values(report).filter((entry) => entry.controls && entry.controls.length);
    if (!entries.length) {
      container.replaceChildren(el("div", { class: "empty" }, "No failing controls in this scan."));
      return;
    }
    container.replaceChildren(
      ...entries.map((entry) =>
        el(
          "article",
          { class: "card" },
          el("h2", {}, entry.framework),
          el("p", { class: "muted small" }, entry.name || ""),
          el("p", { class: "small" }, `${entry.failing_controls} failing control(s)`),
          el(
            "ul",
            { class: "list" },
            ...entry.controls.map((control) =>
              el(
                "li",
                {},
                el("span", {}, el("span", { class: `sev-tag ${control.max_severity}` }, control.max_severity), " ", control.control),
                el("span", { class: "count" }, `${control.findings} finding(s)`)
              )
            )
          )
        )
      )
    );
  }

  // ------------------------------------------------------------ rules
  function renderRules() {
    const needle = ($("#ruleSearch").value || "").trim().toLowerCase();
    const rules = state.rules.filter((rule) => {
      if (!needle) return true;
      return `${rule.id} ${rule.title} ${rule.description} ${rule.tags.join(" ")} ${rule.formats.join(" ")} ${rule.category}`
        .toLowerCase()
        .includes(needle);
    });
    $("#ruleCount").textContent = `${rules.length} of ${state.rules.length} rules`;
    $("#rulesList").replaceChildren(
      ...rules.map((rule) =>
        el(
          "article",
          { class: "rule-card" },
          el(
            "div",
            { class: "finding-head" },
            el("span", { class: `sev-tag ${rule.severity}` }, rule.severity),
            el("span", { class: "rule-id" }, rule.id),
            el("span", { class: "muted small" }, rule.formats.join(" / "))
          ),
          el("h3", {}, rule.title),
          el("p", {}, rule.description),
          el("p", { class: "remediation" }, el("strong", {}, "Fix: "), rule.remediation),
          el("div", { class: "controls" }, ...rule.controls.map((control) => el("span", { class: "control-chip" }, control)))
        )
      )
    );
  }
  $("#ruleSearch").addEventListener("input", renderRules);

  // ------------------------------------------------------------ scans
  function renderScans() {
    const body = $("#scansTable");
    if (!state.scans.length) {
      body.replaceChildren(el("tr", {}, el("td", { colspan: "7" }, el("div", { class: "empty" }, "No scans yet."))));
      return;
    }
    body.replaceChildren(
      ...state.scans.map((scan) =>
        el(
          "tr",
          {},
          el("td", {}, scan.project),
          el("td", {}, String(scan.score)),
          el("td", { style: `color:${gradeColor(scan.grade)};font-weight:700` }, scan.grade),
          el("td", {}, String(scan.findings_count)),
          el("td", {}, String(scan.resources_count)),
          el("td", { class: "muted" }, timeAgo(scan.created_at)),
          el(
            "td",
            {},
            el(
              "button",
              {
                class: "btn btn-ghost",
                onclick: () => {
                  selectScan(scan.id);
                  document.querySelector('.tab[data-view="overview"]').click();
                },
              },
              "Open"
            )
          )
        )
      )
    );
  }

  // ------------------------------------------------------- scan flows
  async function selectScan(scanId) {
    try {
      const [detail, findings, graph, compliance] = await Promise.all([
        api(`/api/v1/scans/${scanId}`),
        api(`/api/v1/scans/${scanId}/findings?limit=1000`),
        api(`/api/v1/scans/${scanId}/graph`),
        api(`/api/v1/scans/${scanId}/compliance`),
      ]);
      state.scan = detail;
      state.findings = findings.items || [];
      state.graph = graph || detail.graph;
      state.compliance = compliance || detail.compliance;
      const base = `/api/v1/scans/${scanId}/`;
      $("#downloadSarif").href = base + "report.sarif";
      $("#downloadMd").href = base + "report.md";
      $("#downloadJson").href = base + "report.json";
      renderOverview();
      renderFindings();
      renderCompliance();
      drawGraph();
      localStorage.setItem("iac.lastScan", scanId);
    } catch (error) {
      banner(`Could not load scan: ${error.message}`, "error");
    }
  }

  async function refreshScans(preferredId) {
    state.scans = (await api("/api/v1/scans?limit=50")) || [];
    renderScans();
    const target = preferredId || (state.scans[0] && state.scans[0].id);
    if (target) await selectScan(target);
  }

  async function submitScan(project, files) {
    const button = $("#scanButton");
    button.disabled = true;
    button.textContent = "Scanning…";
    try {
      const result = await api("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({ project, source: "dashboard-upload", files }),
      });
      banner(
        `Scan complete: score ${Number(result.score).toFixed(1)} (${result.grade}) with ${result.findings_count} findings.`,
        "ok"
      );
      state.staged.clear();
      renderStaged();
      await refreshScans(result.id);
    } catch (error) {
      banner(`Scan failed: ${error.message}`, "error");
    } finally {
      button.disabled = state.staged.size === 0;
      button.textContent = "Scan files";
    }
  }

  function renderStaged() {
    const list = $("#stagedList");
    if (!state.staged.size) {
      list.textContent = "No files staged.";
    } else {
      const names = [...state.staged.keys()];
      list.textContent = `${names.length} file(s) staged: ${names.slice(0, 4).join(", ")}${names.length > 4 ? "…" : ""}`;
    }
    $("#scanButton").disabled = state.staged.size === 0;
  }

  const SUPPORTED = /\.(tf|tfvars|yaml|yml|dockerfile)$/i;

  async function stageFiles(fileList) {
    const accepted = [];
    for (const file of fileList) {
      const name = file.name || "unnamed";
      const relative = file.webkitRelativePath || name;
      if (!(SUPPORTED.test(name) || /^dockerfile$/i.test(name))) continue;
      if (file.size > 1000000) {
        banner(`Skipped ${name}: larger than 1 MB.`, "error");
        continue;
      }
      const content = await file.text();
      state.staged.set(relative, content);
      accepted.push(name);
    }
    renderStaged();
    if (accepted.length) banner(`Staged ${accepted.length} file(s).`, "ok");
  }

  const dropzone = $("#dropzone");
  dropzone.addEventListener("click", () => $("#fileInput").click());
  dropzone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") $("#fileInput").click();
  });
  $("#fileInput").addEventListener("change", (event) => stageFiles(event.target.files));
  ["dragenter", "dragover"].forEach((type) =>
    dropzone.addEventListener(type, (event) => {
      event.preventDefault();
      dropzone.classList.add("drag");
    })
  );
  ["dragleave", "drop"].forEach((type) =>
    dropzone.addEventListener(type, (event) => {
      event.preventDefault();
      dropzone.classList.remove("drag");
    })
  );
  dropzone.addEventListener("drop", (event) => stageFiles(event.dataTransfer.files));

  $("#scanButton").addEventListener("click", () => {
    const files = [...state.staged.entries()].map(([path, content]) => ({ path, content }));
    submitScan($("#projectName").value.trim() || "unnamed", files);
  });

  $("#sampleButton").addEventListener("click", async () => {
    $("#sampleButton").disabled = true;
    try {
      const result = await api("/api/v1/scans/sample", { method: "POST" });
      banner(`Demo corpus scanned: score ${Number(result.score).toFixed(1)} (${result.grade}).`, "ok");
      await refreshScans(result.id);
    } catch (error) {
      banner(`Demo scan failed: ${error.message}`, "error");
    } finally {
      $("#sampleButton").disabled = false;
    }
  });

  // -------------------------------------------------------- key modal
  $("#keyButton").addEventListener("click", () => {
    $("#keyInput").value = apiKey();
    $("#keyModal").classList.remove("hidden");
  });
  $("#keyCancel").addEventListener("click", () => $("#keyModal").classList.add("hidden"));
  $("#keyForm").addEventListener("submit", (event) => {
    event.preventDefault();
    const value = $("#keyInput").value.trim();
    if (value) localStorage.setItem("iac.apiKey", value);
    else localStorage.removeItem("iac.apiKey");
    $("#keyModal").classList.add("hidden");
    renderAuth();
    refreshScans(state.scan && state.scan.id).catch(() => {});
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") $("#keyModal").classList.add("hidden");
  });

  // -------------------------------------------------------------- boot
  async function boot() {
    renderStaged();
    try {
      state.meta = await api("/api/v1/meta");
      $("#footerMeta").textContent = `${state.meta.name} v${state.meta.version} · ${state.meta.rule_count} rules · auth: ${state.meta.auth_mode}`;
    } catch (error) {
      banner(`Backend unavailable: ${error.message}`, "error");
    }
    renderAuth();
    try {
      state.rules = (await api("/api/v1/rules")) || [];
      renderRules();
    } catch (error) {
      /* read-only deployments may deny rule listing */
    }
    try {
      await refreshScans(localStorage.getItem("iac.lastScan"));
    } catch (error) {
      banner(`Could not load scans: ${error.message}`, "error");
    }
    renderOverview();
    renderFindings();
  }

  boot();
})();
