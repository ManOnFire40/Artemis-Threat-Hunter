/* Artemis Threat Hunter UI. Vanilla JS, no frameworks, no network.
   Every payload string reaches the DOM through textContent, never innerHTML:
   imported Sigma rule titles are untrusted input. */
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var ICONS = {
    copy: "M5 5V3.5A1.5 1.5 0 0 1 6.5 2h6A1.5 1.5 0 0 1 14 3.5v6a1.5 1.5 0 0 1-1.5 1.5H11M3.5 5h6A1.5 1.5 0 0 1 11 6.5v6A1.5 1.5 0 0 1 9.5 14h-6A1.5 1.5 0 0 1 2 12.5v-6A1.5 1.5 0 0 1 3.5 5z",
    check: "M3 8.5l3.2 3L13 4.5",
    blank: "",
    palette: "M8 2a6 6 0 1 0 0 12c.9 0 1.3-.6 1.1-1.3-.3-.8.2-1.7 1.1-1.7H12a2 2 0 0 0 2-2A6 6 0 0 0 8 2zM5 7.2h.01M6.8 4.8h.01M9.6 4.8h.01M11.2 7.2h.01",
    download: "M8 2.5v8m0 0L4.8 7.3M8 10.5l3.2-3.2M3 13.5h10",
    folder: "M2 4.5A1.5 1.5 0 0 1 3.5 3h2.8l1.5 1.5h4.7A1.5 1.5 0 0 1 14 6v5.5a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 11.5z",
    close: "M4 4l8 8M12 4l-8 8",
    chevron: "M6 4l4 4-4 4",
    info: "M8 1.75a6.25 6.25 0 1 0 0 12.5 6.25 6.25 0 0 0 0-12.5zM8 7.4v3.6M8 5v.1",
    alert: "M8 2.5l6 10.5H2zM8 6.5v3M8 11.2v.1",
    target: "M8 1.8v2.4M8 11.8v2.4M1.8 8h2.4M11.8 8h2.4M8 4.2a3.8 3.8 0 1 0 0 7.6 3.8 3.8 0 0 0 0-7.6z",
    block: "M3.8 3.8l8.4 8.4M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z",
    retry: "M13 3.5v3.2H9.8M12.6 6.4A5 5 0 1 0 13 9.5",
    plus: "M8 3.2v9.6M3.2 8h9.6",
    minus: "M3.2 8h9.6",
    zoom: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9zM10.3 10.3L14 14M5 7h4M7 5v4",
    more: "M3 8a1 1 0 1 0 2 0a1 1 0 1 0-2 0M7 8a1 1 0 1 0 2 0a1 1 0 1 0-2 0M11 8a1 1 0 1 0 2 0a1 1 0 1 0-2 0",
    edit: "M10.4 2.6l3 3L6 13H3v-3zM8.9 4.1l3 3",
    trash: "M3 4.5h10M6.4 4.5V2.8h3.2v1.7M4.6 4.5l.6 8.7h5.6l.6-8.7",
    upload: "M8 12.5V3.5m0 0L4.8 6.7M8 3.5l3.2 3.2M3 13.5h10",
    file: "M4 1.8h5l3 3v9.4H4zM9 1.8v3h3",
    filter: "M2.5 3.5h11l-4.3 5.1v4.1l-2.4 1.3V8.6z",
    scan: "M2 5V3.5A1.5 1.5 0 0 1 3.5 2H5M11 2h1.5A1.5 1.5 0 0 1 14 3.5V5M14 11v1.5a1.5 1.5 0 0 1-1.5 1.5H11M5 14H3.5A1.5 1.5 0 0 1 2 12.5V11M4.5 8h7",
    play: "M5 3.2v9.6a.6.6 0 0 0 .9.5l7.4-4.8a.6.6 0 0 0 0-1L5.9 2.7a.6.6 0 0 0-.9.5z",
    swap: "M3 5.5h9.5L10 3M13 10.5H3.5L6 13",
    grid: "M2.5 2.5h4.5v4.5H2.5zM9 2.5h4.5v4.5H9zM2.5 9h4.5v4.5H2.5zM9 9h4.5v4.5H9z",
    person: "M8 7.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5zM3 13.5c.6-2.6 2.6-4 5-4s4.4 1.4 5 4",
    steps: "M6 4h7.5M6 8h7.5M6 12h7.5M2.5 4h.5M2.5 8h.5M2.5 12h.5",
    briefcase: "M2.5 5.5h11v7.5h-11zM6 5.5V3.5h4v2M2.5 9h11",
    heat: "M2.5 13.5v-4M6 13.5V6M9.5 13.5V8.5M13 13.5v-11",
    plug: "M6 1.5v3M10 1.5v3M4.5 4.5h7v2.5a3.5 3.5 0 0 1-7 0V4.5zM8 10.5v4",
    gear: "M2.5 4h11M2.5 8h11M2.5 12h11M6 2.5v3M10.5 6.5v3M5 10.5v3",
    send: "M2.5 8h7m-7 0L2 3.2a.5.5 0 0 1 .7-.5l10.8 4.9a.5.5 0 0 1 0 .9L2.7 13.3a.5.5 0 0 1-.7-.5z",
    clock: "M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2zM8 4.8V8l2.2 1.4",
    flask: "M6.2 2h3.6M6.8 2v4.2L3 12.6a.9.9 0 0 0 .8 1.4h8.4a.9.9 0 0 0 .8-1.4L9.2 6.2V2M4.6 10h6.8",
    users: "M6 7.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4zM1.8 13.2c.5-2.3 2.2-3.6 4.2-3.6s3.7 1.3 4.2 3.6M10.6 3a2.1 2.1 0 0 1 0 4M11.8 9.8c1.2.4 2.1 1.6 2.4 3.4",
    branch: "M4.5 2.5v11M4.5 13.5M11.5 6.5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM4.5 13.5a2 2 0 1 0 0-.01M11.5 6.5c0 3-7 2.5-7 5"
  };

  var TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
    "Collection", "Command and Control", "Exfiltration", "Impact"];
  var GROUPS = [{ id: "kaspersky", label: "Kaspersky EDR", short: "Kaspersky" }, { id: "siem", label: "SIEM", short: "SIEM" },
    { id: "edr", label: "EDR / XDR", short: "EDR/XDR" }];
  var FILTERS = [
    { id: "all", label: "All" },
    { id: "has", label: "Has queries" },
    { id: "curated", label: "Curated" },
    { id: "mine", label: "Mine" },
    { id: "yara", label: "Has YARA" },
    { id: "sigma", label: "Has Sigma" },
    { id: "none", label: "No queries" }
  ];
  // The platform menu's Rules group: views that show one rule kind under each technique instead of queries.
  // They are not query targets: state.versionId stays the last real platform for everything else.
  var RULES_GROUP = { id: "rules", label: "Rules" };
  var RULE_VIEWS = {
    sigma: { id: "sigma", label: "Sigma", badge: "SIGMA", sub: " with Sigma rules", noun: "Sigma rule",
             filters: [{ id: "all", label: "All" }, { id: "has", label: "Has Sigma", dot: "rule" },
                       { id: "sigmahq", label: "SigmaHQ", dot: "rule-src" }, { id: "generated", label: "Generated", dot: "rule-src" },
                       { id: "mine", label: "Mine", dot: "mine" }, { id: "none", label: "No Sigma", dot: "none" }] },
    yara: { id: "yara", label: "YARA", badge: "YARA", sub: " with YARA rules", noun: "YARA rule",
            filters: [{ id: "all", label: "All" }, { id: "has", label: "Has YARA", dot: "rule" },
                      { id: "curated", label: "Curated", dot: "rule-src" }, { id: "yara-forge", label: "YARA Forge", dot: "rule-src" },
                      { id: "mine", label: "Mine", dot: "mine" }, { id: "none", label: "No YARA", dot: "none" }] }
  };
  var VIEW_STORAGE_KEY = "artemis.view";   // exported page: remembered per browser (desktop: settings.json)
  var RAW_NOTE = "Your query — not checked by Artemis";
  var YARA_RUN_WITH = "Run with: KATA YARA scan task · yara CLI · Velociraptor · THOR";
  var YARA_NA_TEXT = "YARA doesn't apply: this technique leaves no file or memory artifact to match";
  var YARA_EMPTY_TEXT = "No YARA rules yet";
  var YARA_SOURCES = { curated: "curated", "yara-forge": "yara-forge", mine: "mine" };
  var SIGMA_SOURCES = { sigmahq: "sigmahq", generated: "generated", mine: "mine" };
  var SIGMA_RANK = { mine: 0, sigmahq: 1, generated: 2 };
  var SIGMA_EMPTY_TEXT = "No Sigma rules yet";
  var SIGMA_NO_WINDOWS_TEXT = "No Sigma rule yet for this technique's platforms (Linux, macOS or cloud)";
  var SIGMA_NA_PREFIX = "Sigma doesn't apply: ";
  var SIGMA_TEXT_MISSING = "Rule text not included in this export";
  var SIGMA_PICK_TECHNIQUE = "Pick at least one technique: add its ID here, or tag the rule with attack.tNNNN.";
  var SESSION_IMPORT_LABEL = "Preview a Sigma folder (this session only)";
  // One line under the tab bar, under the open tab: what the tab is for.
  var VIEW_INTROS = {
    techniques: "Pick an ATT&CK technique to get ready-to-copy hunt queries, YARA and Sigma rules for your platform.",
    rules: "Browse, search and export every YARA and Sigma rule in Artemis, your own included.",
    coverage: "See which ATT&CK techniques each platform can hunt, compare platforms and find detection gaps.",
    campaigns: "Group techniques into a hunt campaign and track what you hunted and when.",
    actors: "Look up well-known threat actors and their TTPs, then build a hunt plan against one.",
    plans: "Turn a hypothesis or a threat actor into a plan: data sources to check and queries in order.",
    cases: "Keep an investigation's evidence, verdicts, notes and timeline, then export the hunt report.",
    iocs: "Paste hashes, IPs, domains or URLs and get hunt queries for them on your platform.",
    convert: "Paste a query written for one platform and get the same query for every other platform.",
    vendor: "Your saved queries for each platform next to the built-in ones: search, add, import, export and convert them.",
    intel: "New CVEs, exploited vulnerabilities, campaigns and news, ranked for your environment, each one a hunt plan away.",
    news: "Read security news and research, then build the hunt plan for what an article describes.",
    schedule: "Saved hunts that run every night on your connected platform, and a morning summary of the new hits.",
    simulate: "Prove a hunt catches its technique with Atomic Red Team tests, then see which techniques are validated.",
    playbooks: "Several hunts chained into one guided flow: run each stage, record what you found, save the report.",
    malware: "Malware analysis reports from your sandbox, public research and Group-IB, each with its IOCs, artifacts and a hunt plan.",
    docs: "How every feature works, with screenshots and keyboard shortcuts.",
    home: "Start here: pick what you want to do, or press Ctrl+K to find any feature by name."
  };
  var TECHNIQUE_ID = /^T\d{4}(?:\.\d{3})?$/;
  var CATALOG_FALLBACK_TEXT = "Full ATT&CK catalog not bundled — showing techniques that have queries";
  var NO_BUNDLE_TEXT = "SigmaHQ rules not bundled — curated queries only";
  var ATTACK_URL = "https://attack.mitre.org/techniques/";
  // Zoom multiplies the CSS scale unit (--zoom in style.css): 80-150 % in 10 % steps.
  var ZOOM_MIN = 0.8, ZOOM_MAX = 1.5, ZOOM_STEP = 0.1;
  var ZOOM_STORAGE_KEY = "artemis.zoom";   // exported page: remembered per browser
  var THEME_STORAGE_KEY = "artemis.theme";
  // Colour themes (style.css: html[data-theme]). Swatches: background, panel, accent, text.
  var THEMES = [
    { id: "dark", label: "Artemis dark", sub: "Deep blue console, the default", sw: ["#0a0f1c", "#131d33", "#3b82f6", "#e5e9f0"] },
    { id: "light", label: "Light", sub: "White panels for bright rooms and screen sharing", sw: ["#f4f6fb", "#ffffff", "#2563eb", "#0f172a"] },
    { id: "terminal", label: "Terminal green", sub: "Black and green, monospace headings", sw: ["#030604", "#0b1a0f", "#22c55e", "#d5ffe0"] },
    { id: "crimson", label: "Black and red", sub: "Black panels with red highlights", sw: ["#050203", "#160a0c", "#e11d2e", "#f5e9ea"] },
    { id: "navy", label: "SOC navy", sub: "Navy and cyan, easy on a wall display", sw: ["#061326", "#0f2443", "#06b6d4", "#e6f1ff"] },
    { id: "contrast", label: "High contrast", sub: "Pure black, white text and yellow highlights", sw: ["#000000", "#141414", "#ffd400", "#ffffff"] }
  ];
  // Layout breakpoints in zoom-adjusted CSS px (window width / zoom): html.narrow and html.stack.
  var NARROW_BELOW = 1100, STACK_BELOW = 900;

  var BOOL_WORDS = { and: 1, or: 1, not: 1 };
  var KEYWORDS = {
    select: 1, from: 1, where: 1, as: 1, ilike: 1, like: 1, "in": 1, keep: 1, limit: 1, table: 1, is: 1,
    "null": 1, "true": 1, "false": 1, any: 1, process: 1, registry: 1, file: 1, network: 1, library: 1,
    sequence: 1, by: 1, contains: 1, ends: 1, starts: 1, matches: 1, equals: 1, startswith: 1, endswith: 1,
    project: 1, extend: 1, take: 1, summarize: 1
  };
  var LEVELS = { critical: 1, high: 1, medium: 1, low: 1, informational: 1 };
  var OPERATOR_AHEAD = /^\s*(?:==|!=|<=|>=|=|:|<|>|(?:i?like|in|contains)\b)/i;

  var state = {
    payload: null,
    api: null,
    versionId: null,
    techniqueId: null,
    cursor: null,
    query: "",
    filter: "all",
    collapsed: {},
    errorsDismissed: false,
    bundleDismissed: false,
    importReport: null,
    cache: {},
    generation: 0,
    detailToken: 0,
    menuIndex: -1,
    lastRenderMs: 0,
    yaraCache: {},
    sigmaCache: {},
    importing: false,
    zoom: 1,
    zoomReady: false,
    ruleView: null,          // null (queries for state.versionId) | "sigma" | "yara": the platform menu's Rules views
    ruleViewReady: false,
    drawerOpen: false,
    view: "techniques",
    gAt: 0
  };

  var els = {};
  var EXTRA_VIEWS = {};   // id -> extra view (IOCs, Campaigns, Coverage): see extraViewsNotify
  var list = { rows: [], sections: [], byId: {} };

  /* ---------- DOM helpers ---------- */

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function icon(name) {
    var svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "icon icon-" + name);
    var path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", ICONS[name]);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "1.5");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    return svg;
  }

  function setButtonContent(btn, iconName, label) {
    btn.textContent = "";
    btn.appendChild(icon(iconName));
    btn.appendChild(el("span", "button-label", label));
  }

  function button(cls, iconName, label, onClick) {
    var btn = el("button", "button" + (cls ? " " + cls : ""));
    btn.type = "button";
    setButtonContent(btn, iconName, label);
    btn.addEventListener("click", onClick);
    return btn;
  }

  function iconButton(iconName, label, onClick) {
    var btn = el("button", "icon-button");
    btn.type = "button";
    btn.setAttribute("aria-label", label);
    btn.title = label;
    btn.appendChild(icon(iconName));
    btn.addEventListener("click", onClick);
    return btn;
  }

  function plural(n, word, many) { return n + " " + (n === 1 ? word : (many || word + "s")); }

  /* ---------- Data access ---------- */

  function versions() { return (state.payload && state.payload.versions) || []; }
  function techniques() { return list.all || (state.payload && state.payload.techniques) || []; }

  function withStubs(payload) {
    // Coverage ids missing from payload.techniques still get a row, so no query is unreachable.
    var base = (payload && payload.techniques) || [];
    var known = {}, out = base.slice();
    base.forEach(function (t) { if (t && t.id) known[t.id] = 1; });
    var cov = (payload && payload.coverage) || {};
    Object.keys(cov).forEach(function (target) {
      Object.keys(cov[target] || {}).forEach(function (id) {
        if (known[id]) return;
        known[id] = 1;
        var sub = id.indexOf(".") !== -1;
        out.push({ id: id, name: id, tactics: ["Other"], platforms: [], is_subtechnique: sub,
                   parent_id: sub ? id.split(".")[0] : null, stub: true });
      });
    });
    return out;
  }

  function findVersion(id) {
    var vs = versions();
    for (var i = 0; i < vs.length; i++) if (vs[i].id === id) return vs[i];
    return null;
  }

  function currentVersion() { return findVersion(state.versionId); }

  function findTechnique(id) { return (id && list.byId[id]) || null; }

  function groupOf(v) { return v && (v.group === "siem" || v.group === "edr") ? v.group : "kaspersky"; }

  function groupInfo(id) { return GROUPS.filter(function (g) { return g.id === id; })[0] || GROUPS[0]; }

  function langOf(v) {
    if (!v) return "";
    if (groupOf(v) !== "kaspersky") {
      var m = /\(([^()]+)\)\s*$/.exec(v.label || "");
      if (m) return m[1];
      var id = v.id || "";
      if (id.indexOf("qradar") === 0) return "AQL";
      if (id.indexOf("splunk") === 0) return "SPL";
      return "SIEM";
    }
    return (v.id || "").indexOf("kedr") === 0 ? "KEDR" : "KATA";
  }

  function coverageOf(versionId, techniqueId) {
    var per = (state.payload && state.payload.coverage && state.payload.coverage[versionId]) || {};
    var c = per[techniqueId];
    // "mine" is omitted from the payload when 0.
    return { curated: (c && c.curated) || 0, auto: (c && c.auto) || 0, mine: (c && c.mine) || 0 };
  }

  function coverageTotal(c) { return c.curated + c.auto + c.mine; }

  // Dot colour: curated (blue) beats mine (green) beats Sigma (amber).
  function coverageKind(c) { return c.curated > 0 ? "curated" : c.mine > 0 ? "mine" : c.auto > 0 ? "auto" : "none"; }

  function yaraCount(techniqueId) {
    var yc = (state.payload && state.payload.yara_coverage) || {};
    return yc[techniqueId] || 0;
  }

  function sigmaCount(techniqueId) {
    var sc = (state.payload && state.payload.sigma_coverage) || {};
    return sc[techniqueId] || 0;
  }

  function ruleCount(kind, techniqueId) { return kind === "yara" ? yaraCount(techniqueId) : sigmaCount(techniqueId); }

  // {source: n} for one technique; the sources add up to ruleCount (payload sigma_sources / yara_sources).
  function ruleSources(kind, techniqueId) {
    var per = (state.payload && state.payload[kind + "_sources"]) || {};
    return per[techniqueId] || {};
  }

  function ruleCoveredCount(kind) {
    var n = 0;
    for (var tid in list.byId) if (Object.prototype.hasOwnProperty.call(list.byId, tid) && ruleCount(kind, tid)) n++;
    return n;
  }

  function hasApi(name) { return !!(state.api && typeof state.api[name] === "function"); }

  function versionCoveredCount(versionId) {
    var per = (state.payload && state.payload.coverage && state.payload.coverage[versionId]) || {};
    var n = 0;
    for (var tid in per) {
      if (Object.prototype.hasOwnProperty.call(per, tid) && list.byId[tid]) {
        var c = per[tid];
        if (((c && c.curated) || 0) + ((c && c.auto) || 0) + ((c && c.mine) || 0) > 0) n++;
      }
    }
    return n;
  }

  /* Cards: from the desktop API (a Promise in pywebview) or the export's payload.cards. */
  function loadCards(versionId, techniqueId) {
    var key = versionId + "\u0000" + techniqueId;
    var generation = state.generation;
    if (Object.prototype.hasOwnProperty.call(state.cache, key)) return Promise.resolve(state.cache[key]);
    var p;
    if (state.api && typeof state.api.get_cards === "function") {
      p = Promise.resolve().then(function () { return state.api.get_cards(versionId, techniqueId); })
        .then(function (res) {
          if (res && !Array.isArray(res) && res.error) throw new Error(res.error);
          if (!Array.isArray(res)) throw new Error("get_cards returned no list");
          return res;
        });
    } else if (!state.payload || !state.payload.cards) {
      // Desktop window before pywebview injects its API: keep "Loading" until re-init.
      return new Promise(function () {});
    } else {
      var byVersion = state.payload.cards[versionId] || {};
      p = Promise.resolve(Array.isArray(byVersion[techniqueId]) ? byVersion[techniqueId] : []);
    }
    // A rejection propagates and is never cached, so Retry calls the API again.
    // A result that arrives after setPayload (e.g. a Sigma import) belongs to the old payload: not cached.
    return p.then(function (cards) {
      if (generation === state.generation) state.cache[key] = cards;
      return cards;
    });
  }

  function attackUrl(id) { return ATTACK_URL + String(id).replace(".", "/") + "/"; }

  function isNotCollected(card) {
    return /not collected/i.test((card && card.unavailable_reason) || "");
  }

  function allNotCollected(cards) { return cards.every(isNotCollected); }

  function noneReason(version, technique, cards) {
    if (cards.length) {
      return allNotCollected(cards) ? "Not collected by " + version.label : "No runnable query on " + version.label;
    }
    var platforms = technique.platforms || [];
    if (groupOf(version) === "kaspersky" && platforms.indexOf("Windows") === -1) {
      return "Not collected by " + version.label + " (platforms: " + (platforms.length ? platforms.join(", ") : "none listed") + ")";
    }
    return "No queries yet";
  }

  /* ---------- Clipboard and saving ---------- */

  function copyText(text) {
    function fallback() {
      return new Promise(function (resolve, reject) {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        var ok = false;
        try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
        document.body.removeChild(area);
        if (ok) resolve(); else reject(new Error("copy failed"));
      });
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(fallback);
    }
    return fallback();
  }

  function copyWithFeedback(btn, text, iconName, label) {
    copyText(text).then(function () { flash(true); }, function () { flash(false); });
    function flash(ok) {
      clearTimeout(btn._flashTimer);
      btn.classList.remove("is-done", "is-failed");
      btn.classList.add(ok ? "is-done" : "is-failed");
      setButtonContent(btn, ok ? "check" : iconName, ok ? "Copied" : "Copy failed");
      btn._flashTimer = setTimeout(function () {
        btn.classList.remove("is-done", "is-failed");
        setButtonContent(btn, iconName, label);
      }, 1200);
    }
  }

  function showToast(message, isError) {
    var toast = els.toast;
    toast.textContent = message;
    toast.classList.toggle("is-error", !!isError);
    toast.hidden = false;
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(function () { toast.hidden = true; }, isError ? 5000 : 2600);
  }

  function downloadText(name, text, mime) {
    var blob = new Blob([text], { type: (mime || "text/markdown") + ";charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  /* ---------- Hunt sheet ---------- */

  function fence(text) {
    var longest = 2;
    var runs = text.match(/`+/g) || [];
    runs.forEach(function (r) { if (r.length > longest) longest = r.length; });
    return new Array(longest + 2).join("`");
  }

  function cardSourceLine(card) {
    if (card.source === "auto") {
      return "auto (Sigma " + (card.sigma_id || "unknown id") + ", " + (card.status || "unknown status") +
        ", level " + (card.level || "unknown") + ", by " + (card.author || "unknown") + ")";
    }
    if (card.source === "mine") {
      if (card.mode === "sigma") return "mine (" + (card.note || "from your Sigma rule") + ")";
      return card.mode === "raw" ? "mine (pasted query, not checked by Artemis)" : "mine (built by Artemis)";
    }
    return "curated";
  }

  function huntSheet(version, technique, cards, yaraRules, sigmaRules) {
    var lines = ["# " + technique.id + " " + technique.name, "",
                 "Tactic: " + ((technique.tactics || []).join(", ") || "none") + "  ",
                 "Platform: " + version.label + "  ", "Status: " + version.status + "  ",
                 "ATT&CK: " + attackUrl(technique.id), ""];
    cards.forEach(function (card) {
      lines.push("## " + card.title, "");
      if (card.query) {
        var f = fence(card.query);
        lines.push(f, card.query, f, "");     // the full query, template wrapper included
      } else {
        lines.push("Not available: " + (card.unavailable_reason || "no query"), "");
      }
      lines.push("Source: " + cardSourceLine(card) + "  ");
      (card.notes || []).forEach(function (n) { lines.push("Note: " + n + "  "); });
      if (card.false_positives) lines.push("FP: " + card.false_positives);
      lines.push("");
    });
    var mine = cards.filter(function (c) { return c.source === "mine"; }).length;
    if (mine) lines.push("My hunts in this sheet: " + mine, "");
    yaraSheet(lines, technique, yaraRules);
    sigmaSheet(lines, technique, sigmaRules);
    return lines.join("\n");
  }

  // Sigma or YARA view: the technique and that one section, with no platform or query in it.
  function ruleSheet(kind, technique, rules) {
    var lines = ["# " + technique.id + " " + technique.name, "",
                 "Tactic: " + ((technique.tactics || []).join(", ") || "none") + "  ",
                 "Rules: " + RULE_VIEWS[kind].label + "  ",
                 "ATT&CK: " + attackUrl(technique.id), ""];
    if (kind === "yara") yaraSheet(lines, technique, rules); else sigmaSheet(lines, technique, rules);
    return lines.join("\n");
  }

  function yaraSheet(lines, technique, yaraRules) {
    lines.push("## YARA", "");
    if (yaraRules && yaraRules.length) {
      lines.push(YARA_RUN_WITH, "");
      yaraRules.forEach(function (r) {
        lines.push("### " + r.name, "",
          "Source: " + (YARA_SOURCES[r.source] || r.source) + "  ",
          "Licence: " + (r.license || "unknown") + "  ",
          "Author: " + (r.author || "unknown") + "  ",
          "Mapping: " + (r.mapping || "unknown") + "  ");
        if (r.reference) lines.push("Reference: " + r.reference + "  ");
        var f = fence(r.text || "");
        lines.push("", f + "yara", r.text || "", f, "");
      });
    } else if (yaraRules === null) {
      lines.push("YARA rules couldn't be loaded for this sheet.", "");
    } else {
      lines.push(yaraNotApplicable(technique.id) !== null ? YARA_NA_TEXT : YARA_EMPTY_TEXT, "");
    }
  }

  function sigmaSheet(lines, technique, sigmaRules) {
    lines.push("## Sigma", "");
    if (sigmaRules && sigmaRules.length) {
      sigmaRules.forEach(function (r) {
        lines.push("### " + (r.title || r.rule_id), "",
          "Source: " + (SIGMA_SOURCES[r.source] || r.source) + "  ",
          "Level: " + (r.level || "not stated") + "  ",
          "Status: " + (r.status || "not stated") + "  ",
          "Author: " + (r.author || "not stated") + "  ",
          "Licence: " + (r.license || "not stated") + "  ",
          "Mapping: " + (sigmaMapping(r, technique.id) || "unknown") + "  ",
          "ID: " + (r.rule_id || "none") + "  ");
        if (r.reference) lines.push("Reference: " + r.reference + "  ");
        if (r.convert_error) lines.push("Conversion: no query conversion: " + r.convert_error + "  ");
        if (typeof r.text === "string") {
          var f = fence(r.text);
          lines.push("", f + "yaml", r.text, f, "");
        } else {
          lines.push("", SIGMA_TEXT_MISSING, "");
        }
      });
    } else if (sigmaRules === null) {
      lines.push("Sigma rules couldn't be loaded for this sheet.", "");
    } else {
      lines.push(sigmaEmptyText(technique), "");
    }
    var reasons = sigmaReasons(technique.id);
    if (reasons.length) {
      lines.push("Not written as Sigma:", "");
      reasons.forEach(function (r) { lines.push("- " + r); });
      lines.push("");
    }
  }

  function saveHuntSheet(name, text) {
    if (state.api && state.api.save_text) {
      Promise.resolve(state.api.save_text(name, text)).then(function (res) {
        if (res && res.cancelled) return;
        if (res && res.error) { showToast("Couldn't save the hunt sheet: " + res.error, true); return; }
        showToast("Hunt sheet saved" + (res && res.path ? " to " + res.path : ""));
      }, function (err) {
        showToast("Couldn't save the hunt sheet: " + (err && err.message ? err.message : err), true);
      });
    } else {
      downloadText(name, text);
    }
  }

  function exportHuntSheet() {
    var version = currentVersion();
    var technique = findTechnique(state.techniqueId);
    var kind = state.ruleView;
    if (kind && technique) {
      (kind === "yara" ? loadYara(technique.id) : loadSigma(technique.id)).then(function (rules) {
        saveHuntSheet("hunt-" + technique.id + "-" + kind + ".md", ruleSheet(kind, technique, rules));
      }, function () { showToast("Couldn't load " + RULE_VIEWS[kind].label + " rules for the hunt sheet. Try again.", true); });
      return;
    }
    if (!version || !technique) return;
    Promise.all([loadCards(version.id, technique.id),
                 loadYara(technique.id).then(null, function () { return null; }),
                 loadSigma(technique.id).then(null, function () { return null; })]).then(function (got) {
      var cards = got[0];
      var text = huntSheet(version, technique, cards, got[1], got[2]);
      saveHuntSheet("hunt-" + technique.id + "-" + version.id + ".md", text);
    }, function () { showToast("Couldn't load queries for the hunt sheet. Try again.", true); });
  }

  /* ---------- Sigma import ---------- */

  /* Session-only: converted rules show as cards until Artemis closes; nothing is saved. */
  function importSigma() {
    if (!hasApi("import_sigma") || state.importing) return;
    state.importing = true;
    Promise.resolve(state.api.import_sigma()).then(function (res) {
      state.importing = false;
      if (!res || res.cancelled) return;
      if (res.error) { showToast("Sigma import failed: " + res.error, true); return; }
      state.importReport = res.sigma || { converted: 0, skipped: [] };
      setPayload(res);
    }, function (err) {
      state.importing = false;
      showToast("Sigma import failed: " + (err && err.message ? err.message : err), true);
    });
  }

  /* ---------- Header: platform picker ---------- */

  function groupedVersions() {
    var out = GROUPS.map(function (g) { return { id: g.id, label: g.label, items: [] }; });
    versions().forEach(function (v) { out[GROUPS.indexOf(groupInfo(groupOf(v)))].items.push(v); });
    return out.filter(function (g) { return g.items.length; });
  }

  function renderVersions() {
    var select = els.version;
    select.textContent = "";
    groupedVersions().forEach(function (g) {
      var og = document.createElement("optgroup");
      og.label = g.label;
      g.items.forEach(function (v) {
        var opt = el("option", null, v.label);
        opt.value = v.id;
        og.appendChild(opt);
      });
      select.appendChild(og);
    });
    if (state.versionId) select.value = state.versionId;
    renderPlatformButton();
    renderStatus();
  }

  function renderPlatformButton() {
    var v = currentVersion();
    var rv = RULE_VIEWS[state.ruleView] || null;
    els.platformLang.className = "lang-badge" + (rv ? " rule-badge rule-badge-" + rv.id : "");
    els.platformLang.textContent = rv ? rv.badge : langOf(v);
    els.platformLang.hidden = !rv && !v;
    els.platformName.textContent = rv ? rv.label : v ? v.label : "No platforms";
    els.platformButton.classList.toggle("is-rule-view", !!rv);
    els.platformButton.title = rv ? rv.label + " rules under each technique. Queries, the hunt editor and the Rules " +
      "library keep using " + (v ? v.label : "the platform you picked last") + "." : "";
    els.platformButton.disabled = !versions().length;
  }

  function menuOptions() { return Array.prototype.slice.call(els.platformMenu.querySelectorAll("[role=option]")); }

  function buildMenu() {
    var menu = els.platformMenu;
    menu.textContent = "";
    groupedVersions().forEach(function (g) {
      var group = el("div", "menu-group");
      group.setAttribute("role", "group");
      var head = el("div", "menu-group-label", g.label);
      head.id = "platform-group-" + g.id;
      group.setAttribute("aria-labelledby", head.id);
      group.appendChild(head);
      g.items.forEach(function (v) {
        var opt = el("div", "menu-option");
        opt.id = "platform-opt-" + v.id;
        opt.setAttribute("role", "option");
        opt.setAttribute("aria-selected", v.id === state.versionId && !state.ruleView ? "true" : "false");
        opt.dataset.id = v.id;
        opt.appendChild(el("span", "lang-badge", langOf(v)));
        var text = el("span", "menu-option-text");
        text.appendChild(el("span", "menu-option-label", v.label));
        var sub = el("span", "menu-option-sub");
        if (v.supported) {
          var n = versionCoveredCount(v.id);
          sub.textContent = plural(n, "technique") + " with queries";
        } else {
          sub.textContent = "No queries in this version";
          opt.classList.add("is-unsupported");
        }
        text.appendChild(sub);
        opt.appendChild(text);
        var st = el("span", "menu-status status-" + statusKey(v), statusText(v));
        opt.appendChild(st);
        var tick = icon("check");
        tick.setAttribute("class", "icon menu-check");
        opt.appendChild(tick);
        group.appendChild(opt);
      });
      menu.appendChild(group);
    });
    menu.appendChild(rulesMenuGroup());
  }

  function rulesMenuGroup() {
    var group = el("div", "menu-group menu-group-rules");
    group.setAttribute("role", "group");
    var head = el("div", "menu-group-label", RULES_GROUP.label);
    head.id = "platform-group-" + RULES_GROUP.id;
    group.setAttribute("aria-labelledby", head.id);
    group.appendChild(head);
    ["sigma", "yara"].forEach(function (id) {
      var rv = RULE_VIEWS[id];
      var opt = el("div", "menu-option menu-option-rule");
      opt.id = "platform-opt-view-" + id;
      opt.setAttribute("role", "option");
      opt.setAttribute("aria-selected", state.ruleView === id ? "true" : "false");
      opt.dataset.view = id;
      opt.appendChild(el("span", "lang-badge rule-badge rule-badge-" + id, rv.badge));
      var text = el("span", "menu-option-text");
      text.appendChild(el("span", "menu-option-label", rv.label));
      text.appendChild(el("span", "menu-option-sub", plural(ruleCoveredCount(id), "technique") + rv.sub));
      opt.appendChild(text);
      opt.appendChild(el("span", "menu-status-blank"));
      var tick = icon("check");
      tick.setAttribute("class", "icon menu-check");
      opt.appendChild(tick);
      group.appendChild(opt);
    });
    return group;
  }

  function setMenuActive(i) {
    var opts = menuOptions();
    if (!opts.length) return;
    state.menuIndex = Math.max(0, Math.min(opts.length - 1, i));
    opts.forEach(function (o, k) { o.classList.toggle("is-active", k === state.menuIndex); });
    var active = opts[state.menuIndex];
    els.platformMenu.setAttribute("aria-activedescendant", active.id);
    active.scrollIntoView({ block: "nearest" });
  }

  function openMenu() {
    if (!versions().length) return;
    buildMenu();
    els.platformMenu.hidden = false;
    els.platformButton.setAttribute("aria-expanded", "true");
    var opts = menuOptions();
    var idx = 0;
    opts.forEach(function (o, k) {
      if (state.ruleView ? o.dataset.view === state.ruleView : o.dataset.id === state.versionId) idx = k;
    });
    els.platformMenu.focus();
    setMenuActive(idx);
  }

  function closeMenu(refocus) {
    if (els.platformMenu.hidden) return;
    els.platformMenu.hidden = true;
    els.platformButton.setAttribute("aria-expanded", "false");
    els.platformMenu.removeAttribute("aria-activedescendant");
    if (refocus) els.platformButton.focus();
  }

  function chooseOption(opt) {
    if (opt.dataset.view) chooseRuleView(opt.dataset.view); else chooseVersion(opt.dataset.id);
  }

  function chooseVersion(id) {
    closeMenu(true);
    if (!findVersion(id)) return;
    if (id === state.versionId) {
      if (state.ruleView) setVersion(id);   // the same platform, picked from a Rules view: back to its queries
      return;
    }
    els.version.value = id;
    els.version.dispatchEvent(new Event("change"));
  }

  function chooseRuleView(view) {
    closeMenu(true);
    if (!RULE_VIEWS[view] || view === state.ruleView) return;
    enterRuleView(view);
    renderPlatformButton();
    renderStatus();
    applyCoverage();
    syncSelection(false);
    renderDetail();
  }

  // Switches the view state only (callers re-render). Chips differ per view, so the filter goes back to All.
  function enterRuleView(view) {
    view = RULE_VIEWS[view] ? view : null;
    if (view === state.ruleView) return;
    state.ruleView = view;
    state.filter = "all";
    syncRuleViewClass();
    saveRuleView();
  }

  function syncRuleViewClass() {
    var root = document.documentElement;
    if (state.ruleView) root.dataset.ruleView = state.ruleView; else delete root.dataset.ruleView;
  }

  function storedRuleView(payload) {
    // Desktop: settings.json, sent in the payload. Exported page: this browser's localStorage.
    var v = null;
    if (payload && payload.settings && typeof payload.settings === "object") v = payload.settings.view;
    else {
      try { v = window.localStorage ? window.localStorage.getItem(VIEW_STORAGE_KEY) : null; } catch (e) { v = null; }
    }
    return typeof v === "string" && Object.prototype.hasOwnProperty.call(RULE_VIEWS, v) ? v : null;
  }

  function saveRuleView() {
    var v = state.ruleView || "platform";
    if (hasApi("save_setting")) {
      Promise.resolve().then(function () { return state.api.save_setting("view", v); }).then(function (res) {
        if (res && res.error) showToast("Couldn't remember the view: " + res.error, true);
      }, function () { showToast("Couldn't remember the view", true); });
      return;
    }
    try { if (window.localStorage) window.localStorage.setItem(VIEW_STORAGE_KEY, v); } catch (e) { /* private mode */ }
  }

  function statusKey(v) {
    if (!v.supported) return "unsupported";
    return v.status === "verified" ? "verified" : v.status === "environment" ? "environment" : "docs-only";
  }

  function statusText(v) { return !v.supported ? "not supported" : v.status === "environment" ? "your SIEM" : v.status; }

  function renderStatus() {
    var v = currentVersion();
    var pill = els.status;
    // A Rules view isn't a platform: no verified / docs-only state to show (the last platform's would mislead).
    if (!v || state.ruleView) { pill.hidden = true; return; }
    pill.hidden = false;
    pill.className = "pill pill-" + statusKey(v);
    pill.textContent = statusText(v);
    pill.title = !v.supported ? (v.unsupported_message || v.label + " isn't supported yet.")
      : v.status === "verified"
      ? "Queries on this platform have been checked in a real console."
      : v.status === "environment"
      ? "Built from the indexes, log sources and field names discovered in your SIEM (Settings > Connect SIEM)."
      : "Queries follow the vendor documentation and haven't been checked in a real console yet.";
  }

  /* ---------- Banners ---------- */

  function bannerRow(kind, title, items, onDismiss) {
    var row = el("div", "banner banner-" + kind);
    row.setAttribute("role", kind === "error" ? "alert" : "status");
    row.appendChild(icon(kind === "error" ? "alert" : "info"));
    var body = el("div", "banner-body");
    body.appendChild(el("p", "banner-title", title));
    if (items && items.length) {
      var ul = el("ul");
      items.forEach(function (e) { ul.appendChild(el("li", null, e)); });
      body.appendChild(ul);
    }
    row.appendChild(body);
    if (onDismiss) row.appendChild(iconButton("close", "Dismiss", onDismiss));
    return row;
  }

  function renderBanner() {
    var host = els.banner;
    host.textContent = "";
    var p = state.payload;
    if (!p) return;
    var errors = p.errors || [];
    if (errors.length && !state.errorsDismissed) {
      host.appendChild(bannerRow("error",
        errors.length === 1 ? "1 content file couldn't be loaded" : errors.length + " content files couldn't be loaded",
        errors, function () { state.errorsDismissed = true; renderBanner(); }));
    }
    if (p.catalog_source === "fallback") host.appendChild(bannerRow("info", CATALOG_FALLBACK_TEXT));
    if (p.bundle === null && !state.bundleDismissed) {
      host.appendChild(bannerRow("muted", NO_BUNDLE_TEXT, null,
        function () { state.bundleDismissed = true; renderBanner(); }));
    }
  }

  /* ---------- About ---------- */

  function aboutRow(dl, term, value) {
    var row = el("div", "about-row");
    row.appendChild(el("dt", null, term));
    var dd = el("dd");
    if (typeof value === "string") dd.textContent = value; else dd.appendChild(value);
    row.appendChild(dd);
    dl.appendChild(row);
  }

  function renderAbout() {
    var d = els.about;
    d.textContent = "";
    var p = state.payload || {};
    var app = p.app || {};
    var head = el("div", "about-head");
    var brand = els.brandMark.cloneNode(true);
    brand.setAttribute("class", "about-mark");
    head.appendChild(brand);
    var titles = el("div", "about-titles");
    titles.appendChild(el("h2", "about-title", app.name || "Artemis Threat Hunter")).id = "about-title";
    titles.appendChild(el("p", "about-version", app.version ? "Version " + app.version : "Version unknown"));
    head.appendChild(titles);
    head.appendChild(iconButton("close", "Close", closeAbout));
    d.appendChild(head);

    d.appendChild(el("p", "about-lede",
      "Turns MITRE ATT&CK techniques into hunting queries for Kaspersky EDR, SIEM and EDR/XDR platforms. Works offline."));

    var dl = el("dl", "about-list");
    var src = p.catalog_source || "unknown";
    aboutRow(dl, "MITRE ATT&CK®", src === "fallback"
      ? "Not bundled; techniques that have queries only" : "Enterprise catalog, " + src);
    var b = p.bundle;
    aboutRow(dl, "SigmaHQ rules", b
      ? "DRL 1.1, " + plural(b.rule_count, "rule") + ", generated " + String(b.generated).slice(0, 10)
      : "DRL 1.1, not bundled in this build");
    var yb = p.yara_bundle;
    aboutRow(dl, "YARA Forge", yb
      ? (yb.rule_count || 0).toLocaleString("en-US") + (yb.rule_count === 1 ? " rule" : " rules") + " (" + (yb.mapped_count || 0).toLocaleString("en-US") +
        " mapped to ATT&CK), generated " + String(yb.generated).slice(0, 10) + ", licences per rule"
      : "Not bundled in this build; curated YARA rules only");
    d.appendChild(dl);

    d.appendChild(el("h3", "about-subtitle", "Platforms"));
    var table = el("div", "about-targets");
    versions().forEach(function (v) {
      var row = el("div", "about-target");
      row.appendChild(el("span", "lang-badge", langOf(v)));
      row.appendChild(el("span", "about-target-name", v.label));
      row.appendChild(el("span", "about-target-group", groupInfo(groupOf(v)).label));
      row.appendChild(el("span", "menu-status status-" + statusKey(v), statusText(v)));
      table.appendChild(row);
    });
    d.appendChild(table);

    d.appendChild(el("p", "about-legal",
      "MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Sigma rules © SigmaHQ contributors, " +
      "used under the Detection Rule License (DRL) 1.1. YARA Forge rules (YARAHQ) keep their authors' licences, " +
      "shown on each rule. Verified means a platform's queries were checked in a real console; " +
      "docs-only means they follow vendor documentation."));
  }

  function openAbout() {
    closeMenu(false);
    renderAbout();
    var d = els.about;
    if (typeof d.showModal === "function") { if (!d.open) d.showModal(); }
    else d.setAttribute("open", "");
  }

  function closeAbout() {
    var d = els.about;
    if (typeof d.close === "function" && d.open) d.close(); else d.removeAttribute("open");
    els.aboutButton.focus();
  }

  /* ---------- Technique list: built once per payload ---------- */

  function tacticNames() {
    var seen = {}, extra = [];
    techniques().forEach(function (t) {
      var ts = (t.tactics && t.tactics.length) ? t.tactics : ["Other"];
      ts.forEach(function (n) { seen[n] = 1; });
    });
    for (var n in seen) if (TACTIC_ORDER.indexOf(n) === -1) extra.push(n);
    extra.sort(function (a, b) { return a === "Other" ? 1 : b === "Other" ? -1 : a < b ? -1 : 1; });
    return TACTIC_ORDER.filter(function (n) { return seen[n]; }).concat(extra);
  }

  function orderInTactic(items) {
    // Parents in id order, each followed by its own sub-techniques; orphans keep their id position.
    var byId = {};
    items.forEach(function (t) { byId[t.id] = t; });
    var kids = {}, top = [];
    items.forEach(function (t) {
      var parent = t.parent_id || (t.is_subtechnique ? t.id.split(".")[0] : null);
      if (parent && byId[parent] && parent !== t.id) (kids[parent] = kids[parent] || []).push(t);
      else top.push(t);
    });
    var cmp = function (a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; };
    top.sort(cmp);
    var out = [];
    top.forEach(function (t) {
      out.push({ t: t, sub: false });
      (kids[t.id] || []).sort(cmp).forEach(function (k) { out.push({ t: k, sub: true }); });
    });
    return out;
  }

  function buildList() {
    var t0 = performance.now();
    list.all = withStubs(state.payload);
    var host = els.techniques;
    host.textContent = "";
    list.rows = [];
    list.sections = [];
    list.byId = {};
    techniques().forEach(function (t) { if (t && t.id) list.byId[t.id] = t; });

    var byTactic = {};
    techniques().forEach(function (t) {
      if (!t || !t.id) return;
      var ts = (t.tactics && t.tactics.length) ? t.tactics : ["Other"];
      ts.forEach(function (n) { (byTactic[n] = byTactic[n] || []).push(t); });
    });

    var frag = document.createDocumentFragment();
    tacticNames().forEach(function (name) {
      var section = el("section", "tactic");
      var header = el("button", "tactic-head");
      header.type = "button";
      header.setAttribute("aria-expanded", state.collapsed[name] ? "false" : "true");
      header.dataset.tactic = name;
      var chev = icon("chevron");
      chev.setAttribute("class", "icon tactic-chevron");
      header.appendChild(chev);
      header.appendChild(el("span", "tactic-name", name));
      var count = el("span", "tactic-count");
      header.appendChild(count);
      var meter = el("span", "meter");
      meter.setAttribute("aria-hidden", "true");
      var fillCurated = el("span", "meter-fill meter-curated");
      var fillMine = el("span", "meter-fill meter-mine");
      var fillAuto = el("span", "meter-fill meter-auto");
      meter.appendChild(fillCurated);
      meter.appendChild(fillMine);
      meter.appendChild(fillAuto);
      header.appendChild(meter);
      section.appendChild(header);
      var body = el("div", "tactic-body");
      body.setAttribute("role", "group");
      body.setAttribute("aria-label", name);
      section.appendChild(body);
      var sec = { name: name, el: section, header: header, body: body, count: count,
                  fillCurated: fillCurated, fillMine: fillMine, fillAuto: fillAuto, rows: [] };

      orderInTactic(byTactic[name] || []).forEach(function (entry) {
        var t = entry.t;
        var row = el("button", "technique" + (entry.sub ? " is-sub" : ""));
        row.type = "button";
        row.dataset.id = t.id;
        row.dataset.row = String(list.rows.length);
        row.title = t.id + " " + t.name;
        row.appendChild(el("span", "dot"));
        var idEl = el("span", "technique-id", t.id);
        var nameEl = el("span", "technique-name", t.name);
        row.appendChild(idEl);
        row.appendChild(nameEl);
        var countEl = el("span", "technique-count");
        row.appendChild(countEl);
        body.appendChild(row);
        var r = { el: row, t: t, sec: sec, idEl: idEl, nameEl: nameEl, countEl: countEl,
                  hay: (t.id + "\u0000" + t.name).toLowerCase(), hl: "", kind: "none",
                  cov: { curated: 0, auto: 0, mine: 0 }, yara: 0, sigma: 0 };
        sec.rows.push(r);
        list.rows.push(r);
      });
      list.sections.push(sec);
      frag.appendChild(section);
    });
    els.empty = el("p", "list-empty");
    els.empty.hidden = true;
    frag.appendChild(els.empty);
    host.appendChild(frag);
    applyCoverage();
    state.lastRenderMs = performance.now() - t0;
    host.dataset.renderMs = state.lastRenderMs.toFixed(1);
  }

  function applyRuleCoverage(kind) {
    var rv = RULE_VIEWS[kind];
    var kinds = {};
    list.rows.forEach(function (r) {
      var src = ruleSources(kind, r.t.id);
      var n = ruleCount(kind, r.t.id);
      var k = !n ? "none" : src.mine ? "mine" : "rule";
      kinds[r.t.id] = k;
      r.rule = { n: n, src: src };
      r.yara = yaraCount(r.t.id);
      r.sigma = sigmaCount(r.t.id);
      if (r.kind !== k) { r.kind = k; r.el.dataset.cov = k; }
      r.el.classList.remove("has-mine");
      r.countEl.textContent = n ? String(n) : "";
      var parts = [];
      if (src.mine) parts.push(src.mine + " yours");
      rv.filters.forEach(function (f) { if (f.dot === "rule-src" && src[f.id]) parts.push(src[f.id] + " " + f.label); });
      r.el.setAttribute("aria-label", r.t.id + " " + r.t.name + ", " +
        (n ? plural(n, rv.noun) + " (" + parts.join(", ") + ")" : "no " + rv.noun + "s"));
    });
    list.sections.forEach(function (sec) {
      var seen = {}, total = 0, rule = 0, mine = 0;
      sec.rows.forEach(function (r) {
        if (seen[r.t.id]) return;
        seen[r.t.id] = 1;
        total++;
        if (r.kind === "rule") rule++; else if (r.kind === "mine") mine++;
      });
      sec.total = total;
      sec.covered = rule + mine;
      sec.count.textContent = sec.covered + "/" + total;
      sec.header.title = sec.covered + " of " + total + " techniques have " + rv.label + " rules";
      sec.fillCurated.style.width = total ? (100 * rule / total) + "%" : "0";
      sec.fillMine.style.width = total ? (100 * mine / total) + "%" : "0";
      sec.fillAuto.style.width = "0";
    });
    state.kinds = kinds;
    state.covs = null;
    renderSummary();
    applyFilter();
  }

  function applyCoverage() {
    if (state.ruleView) { applyRuleCoverage(state.ruleView); return; }
    var v = currentVersion();
    var vid = v ? v.id : null;
    var kinds = {};
    var covs = {};
    list.rows.forEach(function (r) {
      var c = vid ? coverageOf(vid, r.t.id) : { curated: 0, auto: 0, mine: 0 };
      var kind = coverageKind(c);
      kinds[r.t.id] = kind;
      covs[r.t.id] = c;
      r.cov = c;
      r.rule = null;
      r.yara = yaraCount(r.t.id);
      r.sigma = sigmaCount(r.t.id);
      if (r.kind !== kind) { r.kind = kind; r.el.dataset.cov = kind; }
      else if (!r.el.dataset.cov) r.el.dataset.cov = kind;
      r.el.classList.toggle("has-mine", c.mine > 0);
      var n = coverageTotal(c);
      r.countEl.textContent = n ? String(n) : "";
      var parts = [];
      if (c.curated) parts.push("curated queries");
      if (c.mine) parts.push(plural(c.mine, "hunt") + " of yours");
      if (c.auto) parts.push("Sigma queries");
      if (r.yara) parts.push(plural(r.yara, "YARA rule"));
      if (r.sigma) parts.push(plural(r.sigma, "Sigma rule"));
      r.el.setAttribute("aria-label", r.t.id + " " + r.t.name + ", " + (parts.length ? parts.join(", ") : "no queries"));
    });
    list.sections.forEach(function (sec) {
      var seen = {}, total = 0, curated = 0, mine = 0, auto = 0;
      sec.rows.forEach(function (r) {
        if (seen[r.t.id]) return;
        seen[r.t.id] = 1;
        total++;
        if (r.kind === "curated") curated++; else if (r.kind === "mine") mine++; else if (r.kind === "auto") auto++;
      });
      sec.total = total;
      sec.covered = curated + mine + auto;
      sec.count.textContent = sec.covered + "/" + total;
      sec.header.title = sec.covered + " of " + total + " techniques have queries" + (v ? " on " + v.label : "");
      sec.fillCurated.style.width = total ? (100 * curated / total) + "%" : "0";
      sec.fillMine.style.width = total ? (100 * mine / total) + "%" : "0";
      sec.fillAuto.style.width = total ? (100 * auto / total) + "%" : "0";
    });
    state.kinds = kinds;
    state.covs = covs;
    renderSummary();
    applyFilter();
  }

  function renderRuleSummary(kind) {
    var rv = RULE_VIEWS[kind];
    var host = els.summary;
    var ids = Object.keys(list.byId);
    var total = ids.length, covered = 0, mineKind = 0, mine = 0;
    ids.forEach(function (id) {
      var k = state.kinds ? state.kinds[id] : "none";
      if (k === "rule" || k === "mine") covered++;
      if (k === "mine") mineKind++;
      if (ruleSources(kind, id).mine) mine += ruleSources(kind, id).mine;
    });
    var top = el("div", "summary-top");
    var nums = el("p", "summary-nums");
    nums.appendChild(el("strong", null, covered.toLocaleString("en-US")));
    nums.appendChild(el("span", "summary-total", " / " + total.toLocaleString("en-US")));
    top.appendChild(nums);
    top.appendChild(el("span", "summary-pct", total ? Math.round(100 * covered / total) + "%" : "0%"));
    host.appendChild(top);
    var line = el("p", "summary-line");
    line.appendChild(document.createTextNode("techniques have "));
    line.appendChild(el("span", "summary-target", rv.label + " rules"));
    var extra = el("span", "summary-extra");
    extra.appendChild(document.createTextNode(" \u00b7 "));
    var mineItem = el("span", "summary-item summary-mine", mine.toLocaleString("en-US") + (mine === 1 ? " mine rule" : " mine rules"));
    mineItem.title = plural(mine, rv.noun) + " of yours";
    extra.appendChild(mineItem);
    line.appendChild(extra);
    host.appendChild(line);
    var bar = el("div", "summary-bar");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", covered + " with " + rv.label + " rules (" + mineKind + " with yours), " +
      (total - covered) + " without");
    bar.title = (covered - mineKind) + " " + rv.label + " \u00b7 " + mineKind + " with yours \u00b7 " + (total - covered) + " none";
    [["curated", covered - mineKind], ["mine", mineKind]].forEach(function (pair) {
      var f = el("span", "meter-fill meter-" + pair[0]);
      f.style.width = total ? (100 * pair[1] / total) + "%" : "0";
      bar.appendChild(f);
    });
    host.appendChild(bar);
    host.hidden = !total;
  }

  function renderSummary() {
    var host = els.summary;
    host.textContent = "";
    if (state.ruleView) { renderRuleSummary(state.ruleView); return; }
    var v = currentVersion();
    var ids = Object.keys(list.byId);
    var total = ids.length, curated = 0, mineKind = 0, auto = 0, mine = 0, withYara = 0, withSigma = 0;
    ids.forEach(function (id) {
      var k = state.kinds ? state.kinds[id] : "none";
      if (k === "curated") curated++; else if (k === "mine") mineKind++; else if (k === "auto") auto++;
      if (state.covs && state.covs[id] && state.covs[id].mine) mine++;
      if (yaraCount(id)) withYara++;
      if (sigmaCount(id)) withSigma++;
    });
    var covered = curated + mineKind + auto;
    var top = el("div", "summary-top");
    var nums = el("p", "summary-nums");
    nums.appendChild(el("strong", null, covered.toLocaleString("en-US")));
    nums.appendChild(el("span", "summary-total", " / " + total.toLocaleString("en-US")));
    top.appendChild(nums);
    top.appendChild(el("span", "summary-pct", total ? Math.round(100 * covered / total) + "%" : "0%"));
    host.appendChild(top);
    var line = el("p", "summary-line");
    line.appendChild(document.createTextNode("techniques have queries on "));
    var targetEl = el("span", "summary-target");
    var targetText = v ? v.label : "this platform";
    var paren = /^(.*\S\s+)(\([^()]*\))$/.exec(targetText);   // keep a trailing "(on-prem)" together
    if (paren) {
      targetEl.appendChild(document.createTextNode(paren[1]));
      targetEl.appendChild(el("span", "summary-paren", paren[2]));
    } else {
      targetEl.textContent = targetText;
    }
    line.appendChild(targetEl);
    var extra = el("span", "summary-extra");
    [[mine.toLocaleString("en-US") + " mine", "summary-mine"],
     [withYara.toLocaleString("en-US") + " with YARA", null],
     [withSigma.toLocaleString("en-US") + " with Sigma", null]].forEach(function (it) {
      extra.appendChild(document.createTextNode(" \u00b7 "));
      extra.appendChild(el("span", "summary-item" + (it[1] ? " " + it[1] : ""), it[0]));
    });
    line.appendChild(extra);
    host.appendChild(line);
    var bar = el("div", "summary-bar");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", curated + " with curated queries, " + mineKind + " with only your hunts, " +
      auto + " with Sigma queries only, " + (total - covered) + " without queries");
    bar.title = curated + " curated \u00b7 " + mineKind + " yours only \u00b7 " + auto + " Sigma only \u00b7 " +
      (total - covered) + " none";
    [["curated", curated], ["mine", mineKind], ["auto", auto]].forEach(function (pair) {
      var f = el("span", "meter-fill meter-" + pair[0]);
      f.style.width = total ? (100 * pair[1] / total) + "%" : "0";
      bar.appendChild(f);
    });
    host.appendChild(bar);
    host.hidden = !total;
  }

  function activeFilters() { return state.ruleView ? RULE_VIEWS[state.ruleView].filters : FILTERS; }

  function filterAccepts(filter, r) {
    if (r.rule) {
      if (filter === "has") return r.rule.n > 0;
      if (filter === "none") return r.rule.n === 0;
      if (filter === "all") return true;
      return (r.rule.src[filter] || 0) > 0;   // mine and the per-source chips
    }
    var n = coverageTotal(r.cov);
    if (filter === "has") return n > 0;
    if (filter === "curated") return r.cov.curated > 0;
    if (filter === "mine") return r.cov.mine > 0;
    if (filter === "yara") return r.yara > 0;
    if (filter === "sigma") return r.sigma > 0;
    if (filter === "none") return n === 0;
    return true;
  }

  function highlightInto(node, text, q) {
    node.textContent = "";
    var lower = text.toLowerCase();
    var at = q ? lower.indexOf(q) : -1;
    if (at === -1) { node.textContent = text; return; }
    if (at > 0) node.appendChild(document.createTextNode(text.slice(0, at)));
    node.appendChild(el("mark", "hl", text.slice(at, at + q.length)));
    if (at + q.length < text.length) node.appendChild(document.createTextNode(text.slice(at + q.length)));
  }

  function renderFilters(counts) {
    var host = els.filters;
    var set = state.ruleView || "platform";
    if (host.dataset.set !== set) {
      host.textContent = "";
      host.dataset.set = set;
      activeFilters().forEach(function (f) {
        var chip = el("button", "chip");
        chip.type = "button";
        chip.dataset.filter = f.id;
        var count = el("span", "chip-count");
        if (f.id !== "all") count.appendChild(el("span", "dot dot-" + (f.dot || f.id)));
        count.appendChild(el("span", "chip-num"));
        chip.appendChild(count);
        chip.appendChild(el("span", "chip-label", f.label));
        host.appendChild(chip);
      });
    }
    Array.prototype.forEach.call(host.children, function (chip) {
      var id = chip.dataset.filter;
      chip.setAttribute("aria-pressed", id === state.filter ? "true" : "false");
      chip.querySelector(".chip-num").textContent = (counts[id] || 0).toLocaleString("en-US");
      chip.setAttribute("aria-label", chip.querySelector(".chip-label").textContent + ", " + (counts[id] || 0));
    });
  }

  function applyFilter() {
    var q = state.query.trim().toLowerCase();
    var filters = activeFilters();
    var counts = {};
    filters.forEach(function (f) { counts[f.id] = 0; });
    var counted = {};
    var visible = 0;
    list.rows.forEach(function (r) {
      var match = !q || r.hay.indexOf(q) !== -1;
      if (match && !counted[r.t.id]) {
        counted[r.t.id] = 1;
        filters.forEach(function (f) { if (filterAccepts(f.id, r)) counts[f.id]++; });
      }
      var show = match && filterAccepts(state.filter, r);
      if (r.el.hidden === show) r.el.hidden = !show;
      if (show) visible++;
      var hl = show ? q : "";
      if (r.hl !== hl) {
        highlightInto(r.idEl, r.t.id, hl);
        highlightInto(r.nameEl, r.t.name, hl);
        r.hl = hl;
      }
    });
    list.sections.forEach(function (sec) {
      var any = false;
      for (var i = 0; i < sec.rows.length; i++) if (!sec.rows[i].el.hidden) { any = true; break; }
      sec.el.hidden = !any;
      var collapsed = !!state.collapsed[sec.name] && !q;
      sec.body.hidden = collapsed;
      sec.el.classList.toggle("is-collapsed", collapsed);
      sec.header.setAttribute("aria-expanded", collapsed ? "false" : "true");
    });
    els.techniques.classList.toggle("is-searching", !!q);
    renderFilters(counts);
    if (els.empty) {
      els.empty.hidden = visible > 0;
      if (!visible) {
        els.empty.textContent = !list.rows.length ? "No techniques loaded"
          : q ? "No techniques match “" + state.query.trim() + "”"
          : "No techniques in this view";
      }
    }
  }

  function toggleTactic(name) {
    state.collapsed[name] = !state.collapsed[name];
    applyFilter();
  }

  function rowVisible(r) { return !r.el.hidden && !r.sec.el.hidden && !r.sec.body.hidden; }

  function revealRow(row) {
    // Scroll only the list (never the page), keeping the row clear of the sticky tactic header.
    var host = els.techniques;
    var hostBox = host.getBoundingClientRect();
    var box = row.getBoundingClientRect();
    var head = 40, pad = 6;
    if (box.top < hostBox.top + head) host.scrollTop -= (hostBox.top + head) - box.top;
    else if (box.bottom > hostBox.bottom - pad) host.scrollTop += box.bottom - (hostBox.bottom - pad);
  }

  function syncSelection(scroll) {
    var cursor = state.cursor;
    if (cursor === null || !list.rows[cursor] || list.rows[cursor].t.id !== state.techniqueId || !rowVisible(list.rows[cursor])) {
      cursor = null;
      for (var i = 0; i < list.rows.length; i++) {
        if (list.rows[i].t.id === state.techniqueId && (cursor === null || rowVisible(list.rows[i]))) {
          cursor = i;
          if (rowVisible(list.rows[i])) break;
        }
      }
      state.cursor = cursor;
    }
    var prev = els.techniques.querySelectorAll(".technique.is-selected, .technique.is-twin");
    for (var k = 0; k < prev.length; k++) {
      prev[k].classList.remove("is-selected", "is-twin");
      prev[k].removeAttribute("aria-current");
    }
    list.rows.forEach(function (r, idx) {
      if (r.t.id !== state.techniqueId) return;
      if (idx === cursor) {
        r.el.classList.add("is-selected");
        r.el.setAttribute("aria-current", "true");
        if (scroll && rowVisible(r)) revealRow(r.el);
      } else {
        r.el.classList.add("is-twin");
      }
    });
  }

  /* ---------- Rendering: detail ---------- */

  function nextNonSpace(text, from) {
    var m = /\S/.exec(text.slice(from, from + 40));
    return m ? m[0] : "";
  }

  function highlightQuery(text, lang) {
    var code = document.createDocumentFragment();
    var aql = lang === "AQL";
    var re = /("""[\s\S]*?(?:"""|$))|('[^']*'?)|("(?:[^"\\]|\\.)*"?)|(\b\d+(?:\.\d+)?\b)|(==|!=|<=|>=|<|>|=|:)|(\|)|([()\[\],])|([A-Za-z_@][A-Za-z0-9_.@]*)|(\s+|[^\sA-Za-z0-9_@'"()\[\],=!<>:|]+|[!<>])/g;
    var m, last = 0;
    while ((m = re.exec(text)) !== null) {
      if (m[0] === "") { re.lastIndex++; continue; }
      // Never drop characters, even if a future dialect emits something unexpected.
      if (m.index > last) code.appendChild(document.createTextNode(text.slice(last, m.index)));
      last = re.lastIndex;
      var cls = null;
      if (m[1] || m[2]) cls = "tok-str";
      else if (m[3]) cls = aql ? "tok-field" : "tok-str";
      else if (m[4]) cls = "tok-num";
      else if (m[5]) cls = "tok-op";
      else if (m[6]) cls = "tok-pipe";
      else if (m[7]) cls = "tok-paren";
      else if (m[8]) {
        var word = m[8].toLowerCase();
        if (BOOL_WORDS[word]) cls = "tok-bool";
        else if (nextNonSpace(text, last) === "(") cls = "tok-fn";
        else if (OPERATOR_AHEAD.test(text.slice(last, last + 16))) cls = "tok-field";
        else if (KEYWORDS[word]) cls = "tok-kw";
      }
      code.appendChild(cls ? el("span", cls, m[0]) : document.createTextNode(m[0]));
    }
    if (last < text.length) code.appendChild(document.createTextNode(text.slice(last)));
    return code;
  }

  function sourcePill(card) {
    if (card.source === "auto") {
      var level = String(card.level || "").toLowerCase();
      var pill = el("span", "pill pill-auto" + (LEVELS[level] ? " level-" + level : ""),
        "auto · " + (card.level || "unknown"));
      pill.title = "Sigma rule " + (card.sigma_id || "unknown") + " · " + (card.status || "unknown") +
        " · by " + (card.author || "unknown");
      return pill;
    }
    if (card.source === "ioc") {
      var iocPill = el("span", "pill pill-ioc", "IOC \u00b7 " + (card.ioc_count || 0));
      iocPill.title = plural(card.ioc_count || 0, "indicator") + " in this query";
      return iocPill;
    }
    if (card.source === "convert") {
      var cv = el("span", "pill pill-mine", "converted");
      cv.title = "Converted by Artemis from the query you pasted";
      return cv;
    }
    if (card.source === "vendor") {
      var vp = el("span", "pill pill-mine", "yours");
      vp.title = "A rule you saved in the rule library";
      return vp;
    }
    if (card.source === "campaign") {
      var cp = el("span", "pill pill-mine", card.technique_id || "hunt");
      cp.title = "From technique " + (card.technique_id || "");
      return cp;
    }
    if (card.source === "mine") {
      var mine = el("span", "pill pill-mine", "mine");
      mine.title = card.mode === "raw" ? "Your hunt: a query you pasted"
        : card.mode === "sigma" ? "Your Sigma rule, converted by Artemis" : "Your hunt: built once, rendered by Artemis";
      return mine;
    }
    var cur = el("span", "pill pill-curated", "curated");
    cur.title = "Written and reviewed by hand";
    return cur;
  }

  function renderCard(card, version, caveats, technique) {
    var node = el("article", "card" + (card.query ? "" : " is-unavailable"));
    var isMine = card.source === "mine";
    var fromSigma = isMine && card.mode === "sigma";
    node.dataset.source = card.source === "auto" ? "auto" : isMine ? "mine" : card.source === "ioc" ? "ioc" : "curated";
    var head = el("header", "card-head");
    head.appendChild(el("h3", "card-title", card.title));
    head.appendChild(sourcePill(card));
    if (isMine && card.hunt_id && hasApi("save_hunt")) head.appendChild(huntMenu(card, node));
    else if (fromSigma && card.rule_id && hasApi("save_sigma")) {
      head.appendChild(sigmaMenu({ ruleId: card.rule_id, title: card.title, node: node, duplicate: false }));
    }
    node.appendChild(head);
    if (card.description) node.appendChild(el("p", "card-desc", card.description));

    if (card.query) {
      var wrap = el("div", "query-block");
      var bar = el("div", "query-bar");
      bar.appendChild(el("span", "lang-badge", langOf(version)));
      bar.appendChild(el("span", "query-meta", (isMine ? (card.mode === "raw" ? "pasted \u00b7 "
        : fromSigma ? "from Sigma \u00b7 " : "built \u00b7 ") : "") +
        card.query.length.toLocaleString("en-US") + " chars"));
      var copy = button("button-ghost copy-button", "copy", "Copy", function () {
        copyWithFeedback(copy, card.query, "copy", "Copy");
      });
      copy.setAttribute("aria-label", "Copy query: " + card.title);
      bar.appendChild(copy);
      liveButtons(bar, card, version, technique);
      aiExplainButton(bar, card, version);
      scheduleButton(bar, card, version, technique);
      simulateButton(bar, card, version, technique);
      wrap.appendChild(bar);
      var pre = el("pre", "query");
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", "Query: " + card.title);
      var code = el("code");
      code.appendChild(highlightQuery(card.query, langOf(version)));
      pre.appendChild(code);
      wrap.appendChild(pre);
      node.appendChild(wrap);
      if (isMine && card.mode === "raw") {
        var note = el("p", "raw-note");
        note.appendChild(icon("info"));
        note.appendChild(el("span", null, RAW_NOTE));
        node.appendChild(note);
      }
    } else {
      var un = el("div", "unavailable");
      un.appendChild(icon("block"));
      var p = el("p");
      p.appendChild(el("strong", null, "Not available on " + version.label + ". "));
      p.appendChild(document.createTextNode(card.unavailable_reason || "No equivalent query."));
      un.appendChild(p);
      node.appendChild(un);
    }

    if (fromSigma && card.note) {
      var sn = el("p", "raw-note sigma-note");
      sn.appendChild(icon("file"));
      sn.appendChild(el("span", null, card.note));
      node.appendChild(sn);
    }

    var own = (card.notes || []).filter(function (n) {
      return caveats.indexOf(n) === -1 && !(isMine && card.mode === "raw" && n === RAW_NOTE && card.query);
    });
    if (card.false_positives || own.length) {
      var more = el("details", "card-more");
      var sum = el("summary");
      sum.appendChild(icon("chevron"));
      sum.appendChild(el("span", null, card.false_positives
        ? (own.length ? "False positives and " + plural(own.length, "note") : "False positives")
        : plural(own.length, "note")));
      more.appendChild(sum);
      var inner = el("div", "card-more-body");
      if (card.false_positives) {
        var fp = el("div", "fp");
        if (own.length) fp.appendChild(el("h4", null, "False positives"));
        fp.appendChild(el("p", null, card.false_positives));
        inner.appendChild(fp);
      }
      if (own.length) {
        var notes = el("ul", "card-notes");
        own.forEach(function (n) { notes.appendChild(el("li", null, n)); });
        inner.appendChild(notes);
      }
      more.appendChild(inner);
      node.appendChild(more);
    }

    if (card.source === "auto") {
      var foot = el("footer", "card-foot");
      foot.appendChild(el("span", null, "Sigma rule "));
      foot.appendChild(el("span", "mono", card.sigma_id || "unknown"));
      foot.appendChild(el("span", null, " · " + (card.status || "unknown") + " · by " + (card.author || "unknown")));
      node.appendChild(foot);
    }
    if (card.source === "mine" && (card.author || card.modified || card.created)) {
      var mineFoot = el("footer", "card-foot mine-foot");
      var bits = [];
      if (card.author) bits.push("by " + card.author);
      var stamp = String(card.modified || card.created || "").slice(0, 10);
      if (/^\d{4}-\d{2}-\d{2}$/.test(stamp)) bits.push((card.modified ? "updated " : "created ") + stamp);
      mineFoot.appendChild(el("span", null, bits.join(" · ")));
      if (bits.length) node.appendChild(mineFoot);
    }
    return node;
  }

  function renderImportNotice(container) {
    var report = state.importReport;
    if (!report) return;
    var skipped = report.skipped || [];
    var notice = el("div", "notice");
    var head = el("div", "notice-head");
    head.appendChild(el("span", null,
      "Imported " + plural(report.converted, "rule") + ", skipped " + skipped.length));
    head.appendChild(iconButton("close", "Dismiss", function () { state.importReport = null; renderDetail(); }));
    notice.appendChild(head);
    if (skipped.length) {
      var details = el("details");
      details.appendChild(el("summary", null, "Show skipped files"));
      var ul = el("ul");
      skipped.forEach(function (pair) {
        var li = el("li");
        li.appendChild(el("span", "file", pair[0]));
        li.appendChild(document.createTextNode(" "));
        li.appendChild(el("span", "reason", pair[1]));
        ul.appendChild(li);
      });
      details.appendChild(ul);
      notice.appendChild(details);
    }
    container.appendChild(notice);
  }

  function stateBox(title, text, warning) {
    var box = el("div", "state" + (warning ? " is-warning" : ""));
    box.appendChild(el("p", "state-title", title));
    if (text) box.appendChild(el("p", "state-text", text));
    return box;
  }

  function caveatBox(version) {
    var caveats = version.caveats || [];
    if (!caveats.length) return null;
    var box = el("aside", "caveats");
    var head = el("p", "caveats-title");
    head.appendChild(icon("alert"));
    head.appendChild(el("span", null, caveats.length === 1
      ? "Before you run these on " + version.label
      : caveats.length + " things to check before you run these on " + version.label));
    box.appendChild(head);
    var ul = el("ul");
    caveats.forEach(function (c) { ul.appendChild(el("li", null, c)); });
    box.appendChild(ul);
    return box;
  }

  function otherPlatforms(technique) {
    return versions().filter(function (v) {
      if (v.id === state.versionId || !v.supported) return false;
      return coverageTotal(coverageOf(v.id, technique.id)) > 0;
    });
  }

  function emptyPanel(version, technique, cards) {
    var panel = el("div", "empty");
    var mark = el("div", "empty-mark");
    mark.appendChild(icon("target"));
    panel.appendChild(mark);
    var reason = noneReason(version, technique, cards);
    var title = el("h2", "empty-title", reason);
    title.dataset.noneReason = reason;
    panel.appendChild(title);
    var text;
    if (cards.length && allNotCollected(cards)) {
      text = plural(cards.length, "detection") + " exist for " + technique.id +
        ", but the data " + (cards.length === 1 ? "it needs isn't" : "they need isn't") + " collected on this platform.";
    } else if (cards.length) {
      text = plural(cards.length, "detection") + " exist for " + technique.id +
        ", but no query can be rendered for " + (cards.length === 1 ? "it" : "them") + " on this platform.";
    } else if (reason !== "No queries yet") {
      text = "Kaspersky EDR collects Windows endpoint telemetry; ATT&CK lists this technique for other platforms.";
    } else {
      text = "Artemis has no hunting query for " + technique.id + " on " + version.label + " yet.";
    }
    panel.appendChild(el("p", "empty-text", text));

    var others = otherPlatforms(technique);
    if (others.length) {
      var alt = el("div", "empty-alt");
      alt.appendChild(el("p", "empty-alt-label", "Queries exist on"));
      var chips = el("div", "empty-alt-list");
      others.forEach(function (v) {
        var b = el("button", "platform-chip");
        b.type = "button";
        b.appendChild(el("span", "lang-badge", langOf(v)));
        b.appendChild(document.createTextNode(v.label));
        b.addEventListener("click", function () { chooseVersion(v.id); });
        chips.appendChild(b);
      });
      alt.appendChild(chips);
      panel.appendChild(alt);
    }
    return panel;
  }

  function detailHeader(technique, version) {
    var head = el("header", "detail-head");
    var main = el("div", "detail-title");
    var kicker = el("p", "detail-kicker");
    kicker.appendChild(el("span", "detail-id", technique.id));
    var parent = technique.parent_id && findTechnique(technique.parent_id);
    if (technique.is_subtechnique && technique.parent_id) {
      var crumb = el("button", "crumb");
      crumb.type = "button";
      crumb.textContent = "Sub-technique of " + technique.parent_id + (parent ? " " + parent.name : "");
      crumb.disabled = !parent;
      crumb.addEventListener("click", function () { selectTechnique(technique.parent_id, true); });
      kicker.appendChild(crumb);
    }
    main.appendChild(kicker);
    main.appendChild(el("h1", "detail-name", technique.name));

    var meta = el("div", "detail-meta");
    var tactics = el("span", "meta-tactics");
    ((technique.tactics && technique.tactics.length) ? technique.tactics : ["No tactic"]).forEach(function (n) {
      tactics.appendChild(el("span", "tag", n));
    });
    meta.appendChild(tactics);
    if (technique.platforms && technique.platforms.length) {
      meta.appendChild(el("span", "meta-platforms", technique.platforms.join(", ")));
    }
    main.appendChild(meta);
    var url = el("p", "attack-url");
    var urlText = el("span", "attack-url-text", attackUrl(technique.id));
    urlText.title = "ATT&CK reference (plain text; the app is offline)";
    url.appendChild(urlText);
    var copyUrl = iconButton("copy", "Copy ATT&CK URL", function () {
      copyText(attackUrl(technique.id)).then(function () { showToast("ATT&CK URL copied"); },
        function () { showToast("Couldn't copy the URL", true); });
    });
    url.appendChild(copyUrl);
    main.appendChild(url);
    head.appendChild(main);

    var toolbar = el("div", "toolbar");
    if (hasApi("save_hunt")) {
      var addHunt = button("button-mine", "plus", "Add hunt", function () { openEditor({ technique: technique }); });
      addHunt.title = "Save your own query for " + technique.id;
      addHunt.classList.add("add-hunt");
      toolbar.appendChild(addHunt);
    }
    var copyAll = button("button-primary", "copy", "Copy all", function () {
      // _text is a string, or a function when the text is built at copy time (the .yar header's timestamp).
      copyWithFeedback(copyAll, (typeof copyAll._text === "function" ? copyAll._text() : copyAll._text) || "", "copy", "Copy all");
    });
    copyAll.disabled = true;
    toolbar.appendChild(copyAll);
    var exportBtn = button("", "download", "Export hunt sheet", exportHuntSheet);
    exportBtn.disabled = true;
    exportBtn.title = "Save these queries as a Markdown hunt sheet";
    toolbar.appendChild(exportBtn);
    head.appendChild(toolbar);
    return { node: head, copyAll: copyAll, exportBtn: exportBtn };
  }

  function renderCards(host, version, technique, cards, tools) {
    host.textContent = "";
    host.classList.remove("is-loading");
    var available = cards.filter(function (c) { return !!c.query; });
    tools.copyAll._text = available.map(function (c) { return c.query; }).join("\n\n");
    tools.copyAll.disabled = !available.length;
    tools.copyAll.title = available.length
      ? "Copy all " + plural(available.length, "query", "queries") + ", separated by blank lines" : "No queries to copy";
    tools.exportBtn.disabled = !cards.length;

    if (!available.length) {
      host.appendChild(emptyPanel(version, technique, cards));
      if (cards.length) {
        host.appendChild(el("h2", "section-title", "Detections that can't run here"));
        var listEl = el("div", "cards");
        cards.forEach(function (c) { listEl.appendChild(renderCard(c, version, version.caveats || [], technique)); });
        host.appendChild(listEl);
      }
      host.appendChild(yaraSection(technique));
      host.appendChild(sigmaSection(technique));
      return;
    }
    var bar = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode(plural(available.length, "query", "queries") + " for "));
    h.appendChild(el("span", "section-target", version.label));
    bar.appendChild(h);
    var curated = available.filter(function (c) { return c.source === "curated"; }).length;
    var mine = available.filter(function (c) { return c.source === "mine"; }).length;
    var auto = available.length - curated - mine;
    var parts = [];
    if (mine) parts.push(mine + " yours");
    if (curated) parts.push(curated + " curated");
    if (auto) parts.push(auto + " from Sigma");
    if (cards.length > available.length) parts.push((cards.length - available.length) + " not available");
    bar.appendChild(el("span", "cards-sub", parts.join(", ")));
    host.appendChild(bar);
    var cav = caveatBox(version);
    if (cav) host.appendChild(cav);
    var listNode = el("div", "cards");
    // Runnable queries first; yours, then curated, then Sigma; keep the authored order otherwise.
    var rank = { mine: 0, curated: 1, auto: 2 };
    var ordered = cards.map(function (c, i) { return { c: c, i: i }; }).sort(function (a, b) {
      var ra = (a.c.query ? 0 : 3) + (rank[a.c.source] === undefined ? 1 : rank[a.c.source]);
      var rb = (b.c.query ? 0 : 3) + (rank[b.c.source] === undefined ? 1 : rank[b.c.source]);
      return ra - rb || a.i - b.i;
    });
    ordered.forEach(function (o) { listNode.appendChild(renderCard(o.c, version, version.caveats || [], technique)); });
    host.appendChild(listNode);
    host.appendChild(yaraSection(technique));
    host.appendChild(sigmaSection(technique));
  }

  function renderDetail() {
    var detail = els.detail;
    if (state.popover && state.popover.menu !== els.settingsMenu) closePopover(false);  // its card is about to go
    detail.textContent = "";
    var token = ++state.detailToken;
    if (!state.payload) {
      detail.appendChild(stateBox("No data loaded",
        "Open Artemis with python -m artemis, or export a file with python -m artemis --export-html PATH."));
      return;
    }
    var version = currentVersion();
    var technique = findTechnique(state.techniqueId);
    if (!technique) {
      detail.appendChild(stateBox("Pick a technique", "Choose a technique on the left to see its hunting queries."));
      renderImportNotice(detail);
      return;
    }
    var tools = detailHeader(technique, version);
    detail.appendChild(tools.node);
    renderImportNotice(detail);
    if (state.ruleView) { renderRuleViewBody(detail, state.ruleView, technique, tools); return; }
    if (!version) return;
    if (!version.supported) {
      detail.appendChild(stateBox(version.unsupported_message || version.label + " isn't supported yet.",
        "Pick a KATA version, a SIEM or an EDR/XDR in the Platform menu to see queries.", true));
      var yb = el("div", "detail-body");
      yb.appendChild(yaraSection(technique));
      yb.appendChild(sigmaSection(technique));
      detail.appendChild(yb);
      return;
    }
    var host = el("div", "detail-body is-loading");
    host.appendChild(el("p", "loading", "Loading queries…"));
    detail.appendChild(host);
    loadInto(host, version, technique, tools, token);
  }

  // Sigma: YAML documents separated by ---, in section order, each document byte-exact in its own line ending; rules whose text isn't in this export are left out.
  function sigmaCopyText(rules) {
    return rules.filter(function (r) { return typeof r.text === "string"; }).map(function (r, i) {
      var eol = r.text.indexOf("\r\n") !== -1 ? "\r\n" : "\n";
      var body = /\n$/.test(r.text) ? r.text : r.text + eol;
      return (i ? "---" + eol : "") + body;
    }).join("");
  }

  // Sigma or YARA view: the technique header, then only that section; Copy all and the hunt sheet follow it.
  function renderRuleViewBody(detail, kind, technique, tools) {
    var rv = RULE_VIEWS[kind];
    var body = el("div", "detail-body rule-view-body");
    tools.exportBtn.title = "Save these " + rv.label + " rules as a Markdown hunt sheet";
    function loaded(rules) {
      if (!rules) {
        tools.copyAll.disabled = true;
        tools.exportBtn.disabled = true;
        return;
      }
      var withText = kind === "yara" ? rules : rules.filter(function (r) { return typeof r.text === "string"; });
      tools.copyAll._text = !withText.length ? "" : kind === "yara" ? function () { return yarFile(rules); } : sigmaCopyText(rules);
      tools.copyAll.disabled = !withText.length;
      var left = rules.length - withText.length;
      tools.copyAll.title = !withText.length ? "No " + rv.label + " rules to copy"
        : kind === "yara" ? "Copy all " + plural(rules.length, rv.noun) + " as one ruleset: imports and helper rules once"
        : "Copy all " + plural(withText.length, rv.noun) + " as one YAML file, rules separated by ---" +
          (left ? "; " + plural(left, "rule") + " without text in this export left out" : "");
      tools.exportBtn.disabled = !rules.length;
    }
    body.appendChild(kind === "yara" ? yaraSection(technique, loaded) : sigmaSection(technique, loaded));
    detail.appendChild(body);
  }

  function loadInto(host, version, technique, tools, token) {
    loadCards(version.id, technique.id).then(function (cards) {
      if (token !== state.detailToken) return;
      renderCards(host, version, technique, cards, tools);
    }, function (err) {
      if (token !== state.detailToken) return;
      // A failed lookup is not "no queries": say so and offer a retry (failures are never cached).
      host.textContent = "";
      host.classList.remove("is-loading");
      tools.copyAll.disabled = true;
      tools.exportBtn.disabled = true;
      var box = el("div", "load-error");
      box.setAttribute("role", "alert");
      box.appendChild(icon("alert"));
      var body = el("div", "load-error-body");
      body.appendChild(el("p", "load-error-title", "Couldn't load queries"));
      body.appendChild(el("p", "load-error-text", "Artemis couldn't read the queries for " + technique.id + " on " +
        version.label + (err && err.message ? " (" + err.message + ")" : "") + ". This doesn't mean there are none."));
      box.appendChild(body);
      var retry = button("", "retry", "Retry", function () {
        host.textContent = "";
        host.classList.add("is-loading");
        host.appendChild(el("p", "loading", "Loading queries\u2026"));
        loadInto(host, version, technique, tools, token);
      });
      retry.classList.add("retry-button");
      box.appendChild(retry);
      host.appendChild(box);
    });
  }

  /* ---------- Popover menus: card actions and settings ---------- */

  function popoverItems(menu) {
    return Array.prototype.slice.call(menu.querySelectorAll("[role=menuitem]:not([disabled])"));
  }

  function menuItem(iconName, label, onPick, cls) {
    var b = el("button", "popover-item" + (cls ? " " + cls : ""));
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.tabIndex = -1;
    b.appendChild(icon(iconName));
    b.appendChild(el("span", null, label));
    b.addEventListener("click", function (e) { e.stopPropagation(); onPick(b); });
    return b;
  }

  function openPopover(trigger, menu) {
    closePopover(false);
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    state.popover = { trigger: trigger, menu: menu };
    var items = popoverItems(menu);
    if (items[0]) items[0].focus();
  }

  function closePopover(refocus) {
    var p = state.popover;
    if (!p) return;
    state.popover = null;
    p.menu.hidden = true;
    p.trigger.setAttribute("aria-expanded", "false");
    if (refocus && document.body.contains(p.trigger)) p.trigger.focus();
    if (p.menu === els.settingsMenu) renderSettingsMenu();
  }

  function onPopoverKey(e) {
    var p = state.popover;
    if (!p) return;
    var items = popoverItems(p.menu);
    var at = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      var step = e.key === "ArrowDown" ? 1 : -1;
      if (items.length) items[(at + step + items.length) % items.length].focus();
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      if (items.length) items[e.key === "Home" ? 0 : items.length - 1].focus();
    } else if (e.key === "ArrowRight" && document.activeElement && document.activeElement.classList.contains("has-sub")) {
      e.preventDefault();
      document.activeElement.click();
    } else if (e.key === "ArrowLeft" && p.menu.querySelector(".is-back")) {
      e.preventDefault();
      p.menu.querySelector(".is-back").click();
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closePopover(true);
    } else if (e.key === "Tab") {
      closePopover(false);
    }
  }

  function wirePopover(trigger, menu) {
    trigger.addEventListener("click", function (e) {
      e.stopPropagation();
      if (state.popover && state.popover.menu === menu) closePopover(true); else openPopover(trigger, menu);
    });
    trigger.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { e.preventDefault(); openPopover(trigger, menu); }
    });
    menu.addEventListener("keydown", onPopoverKey);
  }

  /* ---------- My hunts: card actions ---------- */

  function huntMenu(card, node) {
    var wrap = el("div", "card-actions");
    var trigger = el("button", "icon-button card-menu-button");
    trigger.type = "button";
    trigger.setAttribute("aria-label", "Actions for " + card.title);
    trigger.setAttribute("aria-haspopup", "menu");
    trigger.setAttribute("aria-expanded", "false");
    trigger.title = "Edit, duplicate or delete";
    trigger.appendChild(icon("more"));
    var menu = el("div", "popover");
    menu.setAttribute("role", "menu");
    menu.hidden = true;
    menu.appendChild(menuItem("edit", "Edit", function () { closePopover(false); editHunt(card, false, trigger); }));
    menu.appendChild(menuItem("copy", "Duplicate", function () { closePopover(false); editHunt(card, true, trigger); }));
    menu.appendChild(el("div", "popover-sep"));
    menu.appendChild(menuItem("trash", "Delete", function () { closePopover(false); confirmDelete(node, {
      text: "Delete “" + card.title + "”? It goes from every platform.",
      action: "Delete hunt",
      run: function () { return state.api.delete_hunt(card.hunt_id); },
      done: function (res) {
        showToast(res.warnings && res.warnings.length ? "Hunt deleted. " + res.warnings.join(" ") : "Hunt deleted",
          !!(res.warnings && res.warnings.length));
      }
    }); }, "is-danger"));
    wirePopover(trigger, menu);
    wrap.appendChild(trigger);
    wrap.appendChild(menu);
    return wrap;
  }

  function editHunt(card, asCopy, trigger) {
    if (!hasApi("get_hunt")) { showToast("This window can't load hunts for editing", true); return; }
    var technique = findTechnique(state.techniqueId) || { id: card.technique_id, name: card.technique_id };
    Promise.resolve(state.api.get_hunt(card.hunt_id)).then(function (res) {
      if (!res || res.error || !res.hunt) {
        showToast("Couldn't open the hunt: " + ((res && res.error) || "no data"), true);
        return;
      }
      openEditor({ technique: technique, hunt: res.hunt, asCopy: asCopy, returnFocus: trigger });
    }, function (err) {
      showToast("Couldn't open the hunt: " + (err && err.message ? err.message : err), true);
    });
  }

  /* Delete, confirmed in place on the card (no browser dialogs). */
  function confirmDelete(node, opts) {
    var existing = node.querySelector(".confirm");
    if (existing) { existing.querySelector(".confirm-cancel").focus(); return; }
    var bar = el("div", "confirm");
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", opts.action);
    bar.appendChild(icon("trash"));
    var msg = el("p", "confirm-text", opts.text);
    bar.appendChild(msg);
    var cancel = button("button-ghost confirm-cancel", "close", "Cancel", function () {
      node.removeChild(bar);
      var t = node.querySelector(".card-menu-button, .yara-delete");
      if (t) t.focus();
    });
    var go = button("button-danger confirm-go", "trash", opts.action, function () {
      go.disabled = true;
      cancel.disabled = true;
      Promise.resolve(opts.run()).then(function (res) {
        if (!res || res.error) {
          go.disabled = false;
          cancel.disabled = false;
          msg.textContent = "Couldn't delete: " + ((res && res.error) || "no answer");
          msg.classList.add("is-error");
          return;
        }
        setPayload(res.payload);
        opts.done(res);
      }, function (err) {
        go.disabled = false;
        cancel.disabled = false;
        msg.textContent = "Couldn't delete: " + (err && err.message ? err.message : err);
        msg.classList.add("is-error");
      });
    });
    bar.addEventListener("keydown", function (e) {
      if (e.key === "Escape") { e.preventDefault(); cancel.click(); }
    });
    bar.appendChild(cancel);
    bar.appendChild(go);
    node.appendChild(bar);
    cancel.focus();
  }

  /* ---------- YARA ---------- */

  function yaraNotApplicable(techniqueId) {
    var na = (state.payload && state.payload.yara_not_applicable) || {};
    return Object.prototype.hasOwnProperty.call(na, techniqueId) ? (na[techniqueId] || "") : null;
  }

  function loadYara(techniqueId) {
    var generation = state.generation;
    if (Object.prototype.hasOwnProperty.call(state.yaraCache, techniqueId)) {
      return Promise.resolve(state.yaraCache[techniqueId]);
    }
    var p;
    if (hasApi("get_yara")) {
      p = Promise.resolve().then(function () { return state.api.get_yara(techniqueId); }).then(function (res) {
        if (res && !Array.isArray(res) && res.error) throw new Error(res.error);
        if (!Array.isArray(res)) throw new Error("get_yara returned no list");
        return res;
      });
    } else if (state.payload && state.payload.yara) {
      var rules = state.payload.yara[techniqueId];
      p = Promise.resolve(Array.isArray(rules) ? rules : []);
    } else if (!state.api && state.payload && !state.payload.cards) {
      return new Promise(function () {});  // desktop window before pywebview injects its API
    } else {
      p = Promise.resolve([]);
    }
    return p.then(function (rules) {
      if (generation === state.generation) state.yaraCache[techniqueId] = rules;
      return rules;
    });
  }

  var YARA_KW = { rule: 1, "private": 1, global: 1, meta: 1, strings: 1, condition: 1, "import": 1, include: 1,
    and: 1, or: 1, not: 1, any: 1, all: 1, none: 1, of: 1, them: 1, "for": 1, "in": 1, at: 1, filesize: 1,
    entrypoint: 1, "true": 1, "false": 1, defined: 1, matches: 1, contains: 1, icontains: 1, startswith: 1,
    istartswith: 1, endswith: 1, iendswith: 1, iequals: 1 };
  var YARA_MOD = { wide: 1, ascii: 1, nocase: 1, fullword: 1, xor: 1, base64: 1, base64wide: 1 };

  /* Rule text to spans and text nodes. Every character is emitted exactly once, in order. */
  function highlightYara(text) {
    var frag = document.createDocumentFragment();
    var i = 0, n = text.length, last = "", prevWord = "";
    function put(cls, j) {
      var part = text.slice(i, j);
      frag.appendChild(cls ? el("span", cls, part) : document.createTextNode(part));
      i = j;
    }
    function quoted(open, j) {
      while (j < n && text[j] !== open && text[j] !== "\n") j += text[j] === "\\" ? 2 : 1;
      return Math.min(n, text[j] === open ? j + 1 : j);
    }
    while (i < n) {
      var ch = text[i], nx = text[i + 1], j, m;
      if (ch === "/" && nx === "/") { j = text.indexOf("\n", i); put("tok-com", j === -1 ? n : j); continue; }
      if (ch === "/" && nx === "*") { j = text.indexOf("*/", i + 2); put("tok-com", j === -1 ? n : j + 2); continue; }
      if (ch === "\"") { put("tok-str", quoted("\"", i + 1)); last = "str"; continue; }
      if (ch === "{" && last === "=") { j = text.indexOf("}", i); put("tok-hex", j === -1 ? n : j + 1); last = "hex"; continue; }
      if (ch === "/" && (last === "=" || last === "matches")) {
        j = quoted("/", i + 1);
        while (j < n && /[is]/.test(text[j])) j++;
        put("tok-re", j);
        last = "re";
        continue;
      }
      var rest = text.slice(i, i + 256);
      if ((ch === "$" || ch === "#" || ch === "@" || (ch === "!" && /[A-Za-z_$]/.test(nx || ""))) &&
          (m = /^[$#@!][A-Za-z0-9_]*\*?/.exec(rest))) {
        put("tok-var", i + m[0].length);
        last = "var";
        continue;
      }
      if ((m = /^[A-Za-z_][A-Za-z0-9_.]*/.exec(rest))) {
        var w = m[0], cls = null;
        if (prevWord === "rule" && !YARA_KW[w]) cls = "tok-rule";
        else if (YARA_KW[w]) cls = "tok-kw";
        else if (YARA_MOD[w]) cls = "tok-mod";
        else if (/^\s*\(/.test(text.slice(i + w.length, i + w.length + 8))) cls = "tok-fn";
        else if (/^\s*=(?!=)/.test(text.slice(i + w.length, i + w.length + 8))) cls = "tok-field";
        put(cls, i + w.length);
        last = w;
        prevWord = w;
        continue;
      }
      if ((m = /^(?:0x[0-9A-Fa-f]+|\d+(?:\.\d+)?(?:KB|MB)?)/.exec(rest))) { put("tok-num", i + m[0].length); last = "num"; continue; }
      if ((m = /^\s+/.exec(rest))) { put(null, i + m[0].length); continue; }
      if ((m = /^(?:==|!=|<=|>=|\.\.|[=<>+\-*%&|^~\\:])/.exec(rest))) {
        put(m[0] === ":" ? "tok-paren" : "tok-op", i + m[0].length);
        last = m[0];
        if (m[0] !== ":") prevWord = "";
        continue;
      }
      put(/[(){}\[\],]/.test(ch) ? "tok-paren" : null, i + 1);
      last = ch;
      prevWord = "";
    }
    return frag;
  }

  function saveYarFile(rule) {
    var name = String(rule.name || "rule").replace(/[^A-Za-z0-9_.-]+/g, "_") + ".yar";
    if (hasApi("save_text")) {
      Promise.resolve(state.api.save_text(name, rule.text)).then(function (res) {
        if (res && res.cancelled) return;
        if (res && res.error) { showToast("Couldn't save the rule: " + res.error, true); return; }
        showToast("Rule saved" + (res && res.path ? " to " + res.path : ""));
      }, function (err) { showToast("Couldn't save the rule: " + (err && err.message ? err.message : err), true); });
    } else {
      downloadText(name, rule.text, "text/plain");
    }
  }

  function metaItem(host, label, value, cls) {
    var item = el("span", "yara-meta-item" + (cls ? " " + cls : ""));
    item.appendChild(el("span", "yara-meta-label", label));
    item.appendChild(el("span", "yara-meta-value", value));
    host.appendChild(item);
  }

  function renderYaraCard(rule, technique) {
    var src = YARA_SOURCES[rule.source] ? rule.source : "curated";
    var node = el("article", "card yara-card");
    node.dataset.source = src === "yara-forge" ? "forge" : src;
    var head = el("header", "card-head");
    head.appendChild(el("h3", "card-title yara-name", rule.name));
    var pill = el("span", "pill pill-yara-" + (src === "yara-forge" ? "forge" : src), YARA_SOURCES[src]);
    pill.title = src === "mine" ? "A rule you added" : src === "curated" ? "Written and reviewed for Artemis"
      : "From the YARA Forge core set";
    head.appendChild(pill);
    if (src === "mine" && hasApi("delete_yara")) {
      var del = iconButton("trash", "Delete rule " + rule.name, function () {
        confirmDelete(node, {
          text: "Delete your rule “" + rule.name + "”?",
          action: "Delete rule",
          run: function () { return state.api.delete_yara(technique.id, rule.name); },
          done: function () { showToast("Rule deleted"); }
        });
      });
      del.classList.add("yara-delete");
      head.appendChild(del);
    }
    node.appendChild(head);

    var meta = el("p", "yara-meta");
    var unset = src === "mine" ? "not set" : "unknown";
    metaItem(meta, "Licence", rule.license || unset);
    metaItem(meta, "Author", rule.author || unset);
    metaItem(meta, "Mapped by", rule.mapping || "unknown", "is-mapping");
    node.appendChild(meta);

    if (rule.compiled_ok === false) {
      var bad = el("div", "unavailable yara-bad");
      bad.appendChild(icon("alert"));
      bad.appendChild(el("p", null, "yara-python couldn't compile this rule. Check it before you run it."));
      node.appendChild(bad);
    }

    var text = rule.text || "";
    var wrap = el("div", "query-block");
    var bar = el("div", "query-bar");
    bar.appendChild(el("span", "lang-badge lang-yara", "YARA"));
    var lines = text ? text.split("\n").length : 0;
    bar.appendChild(el("span", "query-meta", plural(lines, "line")));
    var copy = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(copy, text, "copy", "Copy"); });
    copy.setAttribute("aria-label", "Copy rule " + rule.name);
    bar.appendChild(copy);
    var save = button("button-ghost", "download", "Save .yar", function () { saveYarFile(rule); });
    save.setAttribute("aria-label", "Save rule " + rule.name + " as a .yar file");
    bar.appendChild(save);
    wrap.appendChild(bar);
    var pre = el("pre", "query yara-code");
    pre.tabIndex = 0;
    pre.setAttribute("aria-label", "YARA rule " + rule.name);
    var code = el("code");
    code.appendChild(highlightYara(text));
    pre.appendChild(code);
    wrap.appendChild(pre);
    node.appendChild(wrap);

    var foot = el("footer", "card-foot yara-foot");
    foot.appendChild(icon("scan"));
    foot.appendChild(el("span", "yara-run", YARA_RUN_WITH));
    if (rule.reference) {
      var ref = el("span", "yara-ref mono", rule.reference);
      ref.title = "Reference (plain text; the app is offline)";
      foot.appendChild(ref);
    }
    node.appendChild(foot);
    return node;
  }

  function yaraEmpty(technique) {
    var reason = yaraNotApplicable(technique.id);
    var box = el("div", "yara-empty" + (reason !== null ? " is-na" : ""));
    box.appendChild(icon(reason !== null ? "block" : "scan"));
    var body = el("div", "yara-empty-body");
    body.appendChild(el("p", "yara-empty-title", reason !== null ? YARA_NA_TEXT : YARA_EMPTY_TEXT));
    if (reason) body.appendChild(el("p", "yara-empty-text", "For " + technique.id + ": " + reason + "."));
    else if (reason === null) {
      body.appendChild(el("p", "yara-empty-text", hasApi("save_yara")
        ? "Add a rule you trust for " + technique.id + " and it shows here on every platform."
        : "Nothing in the curated set or YARA Forge maps to " + technique.id + "."));
    }
    box.appendChild(body);
    return box;
  }

  function yaraSection(technique, onLoaded) {
    var section = el("section", "yara-section");
    section.setAttribute("aria-labelledby", "yara-title");
    var head = el("div", "yara-head");
    var h = el("h2", "section-title yara-title");
    h.id = "yara-title";
    h.appendChild(document.createTextNode("YARA"));
    var count = el("span", "yara-count", String(yaraCount(technique.id)));
    h.appendChild(count);
    head.appendChild(h);
    head.appendChild(el("span", "cards-sub", "File and memory rules · the same on every platform"));
    if (hasApi("save_yara")) {
      var add = button("button-mine add-yara", "plus", "Add YARA", function () { openYaraEditor(technique, add); });
      add.title = "Add your own YARA rule for " + technique.id;
      head.appendChild(add);
    }
    section.appendChild(head);
    var body = el("div", "yara-body");
    body.appendChild(el("p", "loading", "Loading YARA rules…"));
    section.appendChild(body);
    var token = state.detailToken;
    function fill() {
      loadYara(technique.id).then(function (rules) {
        if (token !== state.detailToken) return;
        body.textContent = "";
        count.textContent = String(rules.length);
        if (onLoaded) onLoaded(rules);
        if (!rules.length) { body.appendChild(yaraEmpty(technique)); return; }
        var listNode = el("div", "cards");
        rules.forEach(function (r) { listNode.appendChild(renderYaraCard(r, technique)); });
        body.appendChild(listNode);
      }, function (err) {
        if (token !== state.detailToken) return;
        body.textContent = "";
        var box = el("div", "load-error");
        box.setAttribute("role", "alert");
        box.appendChild(icon("alert"));
        var b = el("div", "load-error-body");
        if (onLoaded) onLoaded(null);
        b.appendChild(el("p", "load-error-title", "Couldn't load YARA rules"));
        b.appendChild(el("p", "load-error-text", (err && err.message ? err.message + ". " : "") + "This doesn't mean there are none."));
        box.appendChild(b);
        box.appendChild(button("", "retry", "Retry", function () {
          body.textContent = "";
          body.appendChild(el("p", "loading", "Loading YARA rules…"));
          fill();
        }));
        body.appendChild(box);
      });
    }
    fill();
    return section;
  }

  /* ---------- Sigma ---------- */

  function sigmaEmptyText(technique) {
    var p = state.payload || {};
    var empty = p.sigma_empty || {};
    if (Object.prototype.hasOwnProperty.call(empty, technique.id)) return empty[technique.id];
    var na = p.sigma_not_applicable || {};
    if (Object.prototype.hasOwnProperty.call(na, technique.id)) return SIGMA_NA_PREFIX + na[technique.id];
    var platforms = technique.platforms || [];
    return platforms.length && platforms.indexOf("Windows") === -1 ? SIGMA_NO_WINDOWS_TEXT : SIGMA_EMPTY_TEXT;
  }

  function sigmaReasons(techniqueId) {
    var r = (state.payload && state.payload.sigma_reasons) || {};
    return Array.isArray(r[techniqueId]) ? r[techniqueId] : [];
  }

  function sigmaMapping(rule, techniqueId) {
    var m = rule.mapping || {};
    if (m[techniqueId]) return m[techniqueId];
    var keys = Object.keys(m);
    return keys.length ? m[keys[0]] : "";
  }

  // A mine rule written by Artemis from a built-once hunt: change it through the hunt, not here.
  function fromHunt(rule) { return rule.from_hunt === true; }

  function sigmaEditable(rule) { return rule.source === "mine" && !fromHunt(rule) && hasApi("save_sigma"); }

  /* The exported page has no API: rules come from payload.rules_embedded, filed by catalog-resolved id. */
  function embeddedSigma(techniqueId) {
    var rows = (state.payload && state.payload.rules_embedded && state.payload.rules_embedded.sigma) || [];
    var out = rows.filter(function (r) {
      return ((r.resolved_techniques && r.resolved_techniques.length ? r.resolved_techniques : r.techniques) || [])
        .indexOf(techniqueId) !== -1;
    });
    return out.sort(function (a, b) {
      var ra = SIGMA_RANK[a.source] === undefined ? 3 : SIGMA_RANK[a.source];
      var rb = SIGMA_RANK[b.source] === undefined ? 3 : SIGMA_RANK[b.source];
      var ta = String(a.title || "").toLowerCase(), tb = String(b.title || "").toLowerCase();
      return ra - rb || (ta < tb ? -1 : ta > tb ? 1 : 0);
    });
  }

  function loadSigma(techniqueId) {
    var generation = state.generation;
    if (Object.prototype.hasOwnProperty.call(state.sigmaCache, techniqueId)) {
      return Promise.resolve(state.sigmaCache[techniqueId]);
    }
    var p;
    if (hasApi("get_technique_sigma")) {
      p = Promise.resolve().then(function () { return state.api.get_technique_sigma(techniqueId); }).then(function (res) {
        if (res && !Array.isArray(res) && res.error) throw new Error(res.error);
        if (!Array.isArray(res)) throw new Error("get_technique_sigma returned no list");
        return res;
      });
    } else if (state.payload && state.payload.rules_embedded) {
      p = Promise.resolve(embeddedSigma(techniqueId));
    } else if (!state.api && state.payload && !state.payload.cards) {
      return new Promise(function () {});  // desktop window before pywebview injects its API
    } else {
      p = Promise.resolve([]);
    }
    return p.then(function (rules) {
      if (generation === state.generation) state.sigmaCache[techniqueId] = rules;
      return rules;
    });
  }

  var SIGMA_COND_WORDS = { and: 1, or: 1, not: 1, of: 1, all: 1, them: 1 };

  /* Sigma YAML to spans and text nodes, line by line: keys, |modifiers, strings, numbers, comments.
     Every character is emitted exactly once, in order (CR included), so the text stays byte-exact. */
  function highlightSigma(text) {
    var frag = document.createDocumentFragment();
    function put(cls, part) {
      if (!part) return;
      frag.appendChild(cls ? el("span", cls, part) : document.createTextNode(part));
    }
    function commentAt(s) {
      // '#' that starts a comment: at the start or after whitespace, outside quotes.
      var q = "";
      for (var k = 0; k < s.length; k++) {
        var c = s[k];
        if (q) { if (c === q) q = ""; continue; }
        if (c === "'" || c === "\"") { if (k === 0 || /[\s\[,{:-]/.test(s[k - 1])) q = c; continue; }
        if (c === "#" && (k === 0 || /\s/.test(s[k - 1]))) return k;
      }
      return -1;
    }
    function value(v, key) {
      var m = /^(\s*)([\s\S]*?)(\s*)$/.exec(v);
      put(null, m[1]);
      var core = m[2];
      if (!core) { put(null, m[3]); return; }
      if (/^(['"]).*\1$/.test(core) && core.length > 1) put("tok-str", core);
      else if (/^-?\d+(?:\.\d+)?$/.test(core)) put("tok-num", core);
      else if (/^(?:true|false|null|~)$/i.test(core)) put("tok-kw", core);
      else if (/^[|>][+-]?$/.test(core) || /^[\[\]{}]$/.test(core)) put("tok-paren", core);
      else if (key === "condition") {
        core.split(/(\s+|[()])/).forEach(function (w) {
          if (!w) return;
          put(SIGMA_COND_WORDS[w.toLowerCase()] ? "tok-bool" : /^[()]$/.test(w) ? "tok-paren"
            : /^\s+$/.test(w) ? null : /^\d+$/.test(w) ? "tok-num" : "tok-field", w);
        });
      } else put("tok-val", core);
      put(null, m[3]);
    }
    var lines = text.split("\n");
    var lastKey = "";
    lines.forEach(function (raw, idx) {
      var line = raw, cr = "";
      if (line.charAt(line.length - 1) === "\r") { cr = "\r"; line = line.slice(0, -1); }
      var cAt = commentAt(line);
      var body = cAt === -1 ? line : line.slice(0, cAt);
      var comment = cAt === -1 ? "" : line.slice(cAt);
      var m = /^(\s*)((?:-\s+)*)/.exec(body);
      put(null, m[1]);
      if (m[2]) put("tok-op", m[2]);
      var rest = body.slice(m[0].length);
      var km = /^([^\s'"#{\[][^:]*?):(?=\s|$)/.exec(rest);
      if (km) {
        var parts = km[1].split("|");
        put("tok-field", parts[0]);
        for (var k = 1; k < parts.length; k++) put("tok-mod", "|" + parts[k]);
        put("tok-op", ":");
        lastKey = parts[0];
        value(rest.slice(km[0].length), parts[0]);
      } else {
        value(rest, m[2] ? lastKey + "-item" : lastKey);
      }
      put("tok-com", comment);
      put(null, cr + (idx < lines.length - 1 ? "\n" : ""));
    });
    return frag;
  }

  function sigmaFileName(rule) {
    var stem = String(rule.rule_id || rule.title || "sigma-rule").replace(/[^A-Za-z0-9_.-]+/g, "_").replace(/^[._]+/, "");
    if (/^(con|prn|aux|nul|com\d|lpt\d)$/i.test(stem.split(".")[0])) stem = "_" + stem;
    return (stem || "sigma-rule") + ".yml";
  }

  function saveYmlFile(rule) {
    var name = sigmaFileName(rule);
    if (hasApi("save_text")) {
      Promise.resolve(state.api.save_text(name, rule.text)).then(function (res) {
        if (res && res.cancelled) return;
        if (res && res.error) { showToast("Couldn't save the rule: " + res.error, true); return; }
        showToast("Rule saved" + (res && res.path ? " to " + res.path : ""));
      }, function (err) { showToast("Couldn't save the rule: " + (err && err.message ? err.message : err), true); });
    } else {
      downloadText(name, rule.text, "application/yaml");
    }
  }

  /* One dot per platform, grouped Kaspersky | SIEM | EDR/XDR; the header platform is ringed. */
  function sigmaStrip(conversion) {
    var conv = conversion || {};
    var strip = el("div", "sigma-strip");
    var dots = el("span", "strip-dots");
    var ok = 0, total = 0, yes = [], no = [];
    groupedVersions().forEach(function (g) {
      var grp = el("span", "strip-group");
      grp.appendChild(el("span", "strip-label", groupInfo(g.id).short));
      g.items.forEach(function (v) {
        var c = conv[v.id];
        var good = !!(c && c.ok);
        total++;
        if (good) { ok++; yes.push(v.label); } else no.push(v.label + " (" + ((c && c.reason) || "no query") + ")");
        var dot = el("span", "strip-dot " + (good ? "is-ok" : "is-no") + (v.id === state.versionId ? " is-current" : ""));
        dot.title = v.label + ": " + (good ? "converts" : ((c && c.reason) || "no query"));
        grp.appendChild(dot);
      });
      dots.appendChild(grp);
    });
    dots.setAttribute("role", "img");
    dots.setAttribute("aria-label", "Converts on " + ok + " of " + total + " platforms" +
      (yes.length ? ": " + yes.join(", ") : "") + (no.length ? ". Not on " + no.join("; ") : ""));
    strip.appendChild(dots);
    var sum = el("span", "strip-sum");
    sum.appendChild(el("strong", null, ok + "/" + total));
    sum.appendChild(document.createTextNode(" platforms"));
    strip.appendChild(sum);
    var cur = currentVersion();
    var here = cur && conv[cur.id];
    if (cur && !(here && here.ok)) {
      strip.appendChild(el("span", "strip-here", "Not on " + cur.label + ": " + ((here && here.reason) || "no query")));
    }
    return strip;
  }

  function sigmaMenu(opts) {
    var wrap = el("div", "card-actions");
    var trigger = el("button", "icon-button card-menu-button");
    trigger.type = "button";
    trigger.setAttribute("aria-label", "Actions for Sigma rule " + opts.title);
    trigger.setAttribute("aria-haspopup", "menu");
    trigger.setAttribute("aria-expanded", "false");
    trigger.title = opts.duplicate ? "Edit, duplicate or delete" : "Edit or delete your Sigma rule";
    trigger.appendChild(icon("more"));
    var menu = el("div", "popover");
    menu.setAttribute("role", "menu");
    menu.hidden = true;
    menu.appendChild(menuItem("edit", "Edit", function () { closePopover(false); editSigma(opts.ruleId, false, trigger); }));
    if (opts.duplicate) {
      menu.appendChild(menuItem("copy", "Duplicate", function () { closePopover(false); editSigma(opts.ruleId, true, trigger); }));
    }
    menu.appendChild(el("div", "popover-sep"));
    menu.appendChild(menuItem("trash", "Delete", function () { closePopover(false); confirmDelete(opts.node, {
      text: "Delete your Sigma rule “" + opts.title + "”? It goes from every technique and platform.",
      action: "Delete rule",
      run: function () { return state.api.delete_sigma(opts.ruleId); },
      done: function () { showToast("Sigma rule deleted"); }
    }); }, "is-danger"));
    wirePopover(trigger, menu);
    wrap.appendChild(trigger);
    wrap.appendChild(menu);
    return wrap;
  }

  function editSigma(ruleId, asCopy, trigger, onTechnique) {
    if (!hasApi("get_sigma")) { showToast("This window can't load Sigma rules for editing", true); return; }
    var technique = onTechnique || findTechnique(state.techniqueId);
    Promise.resolve(state.api.get_sigma(ruleId)).then(function (res) {
      if (!res || res.error || !res.rule) {
        showToast("Couldn't open the Sigma rule: " + ((res && res.error) || "no data"), true);
        return;
      }
      openSigmaEditor({ technique: technique, rule: res.rule, asCopy: asCopy, returnFocus: trigger });
    }, function (err) {
      showToast("Couldn't open the Sigma rule: " + (err && err.message ? err.message : err), true);
    });
  }

  function renderSigmaCard(rule, technique) {
    var src = SIGMA_SOURCES[rule.source] ? rule.source : "generated";
    var node = el("article", "card sigma-card");
    node.dataset.source = src;
    var head = el("header", "card-head");
    head.appendChild(el("h3", "card-title sigma-name", rule.title || rule.rule_id || "Untitled rule"));
    var pill = el("span", "pill pill-sigma-" + src, SIGMA_SOURCES[src]);
    pill.title = src === "mine" ? (fromHunt(rule) ? "Written by Artemis from your built-once hunt" : "A Sigma rule you added")
      : src === "sigmahq" ? "From the SigmaHQ rule set (DRL 1.1)" : "Written by Artemis from a curated detection";
    head.appendChild(pill);
    if (sigmaEditable(rule) && rule.rule_id) {
      head.appendChild(sigmaMenu({ ruleId: rule.rule_id, title: rule.title || rule.rule_id, node: node, duplicate: true }));
    }
    node.appendChild(head);

    var meta = el("p", "yara-meta sigma-meta");
    var unset = "not stated";
    var level = String(rule.level || "").toLowerCase();
    metaItem(meta, "Level", rule.level || unset, LEVELS[level] ? "level-" + level : "");
    metaItem(meta, "Status", rule.status || unset);
    metaItem(meta, "Author", rule.author || unset);
    metaItem(meta, "Licence", rule.license || unset);
    metaItem(meta, "Mapped by", sigmaMapping(rule, technique.id) || "unknown", "is-mapping");
    node.appendChild(meta);

    if (rule.convert_error) {
      var bad = el("div", "unavailable sigma-skip");
      bad.appendChild(icon("block"));
      var bp = el("p");
      bp.appendChild(el("strong", null, "No query conversion. "));
      bp.appendChild(document.createTextNode(rule.convert_error));
      bad.appendChild(bp);
      node.appendChild(bad);
    } else {
      node.appendChild(sigmaStrip(rule.conversion));
    }

    if (typeof rule.text === "string") {
      var text = rule.text;
      var wrap = el("div", "query-block");
      var bar = el("div", "query-bar");
      bar.appendChild(el("span", "lang-badge lang-sigma", "Sigma"));
      bar.appendChild(el("span", "query-meta", plural(text ? text.split("\n").length : 0, "line")));
      var copy = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(copy, text, "copy", "Copy"); });
      copy.setAttribute("aria-label", "Copy Sigma rule " + (rule.title || ""));
      bar.appendChild(copy);
      var save = button("button-ghost", "download", "Download .yml", function () { saveYmlFile(rule); });
      save.setAttribute("aria-label", "Download Sigma rule " + (rule.title || "") + " as a .yml file");
      bar.appendChild(save);
      wrap.appendChild(bar);
      var pre = el("pre", "query sigma-code");
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", "Sigma rule " + (rule.title || ""));
      var code = el("code");
      code.appendChild(highlightSigma(text));
      pre.appendChild(code);
      wrap.appendChild(pre);
      node.appendChild(wrap);
    } else {
      var miss = el("p", "sigma-missing");
      miss.appendChild(icon("file"));
      miss.appendChild(el("span", null, SIGMA_TEXT_MISSING));
      node.appendChild(miss);
    }

    // The id is in the YAML when the text is shown; without it (an export without rule text) say it here.
    var showId = typeof rule.text !== "string";
    if (showId || rule.reference) {
      var foot = el("footer", "card-foot sigma-foot");
      if (showId) {
        foot.appendChild(el("span", null, "id "));
        foot.appendChild(el("span", "mono sigma-id", rule.rule_id || "none"));
      }
      if (rule.reference) {
        var ref = el("span", "yara-ref mono", rule.reference);
        ref.title = "Reference (plain text; the app is offline)";
        foot.appendChild(ref);
      }
      node.appendChild(foot);
    }
    return node;
  }

  function sigmaEmpty(technique) {
    var text = sigmaEmptyText(technique);
    var na = text !== SIGMA_EMPTY_TEXT;
    var box = el("div", "yara-empty sigma-empty" + (na ? " is-na" : ""));
    box.appendChild(icon(na ? "block" : "file"));
    var body = el("div", "yara-empty-body");
    body.appendChild(el("p", "yara-empty-title", text));
    if (!na) {
      body.appendChild(el("p", "yara-empty-text", hasApi("save_sigma")
        ? "Add a Sigma rule you trust for " + technique.id + "; Artemis converts it for every platform it can."
        : "Nothing in SigmaHQ or the curated detections maps to " + technique.id + " in this file."));
    }
    box.appendChild(body);
    return box;
  }

  function sigmaSection(technique, onLoaded) {
    var section = el("section", "yara-section sigma-section");
    section.setAttribute("aria-labelledby", "sigma-title");
    var head = el("div", "yara-head");
    var h = el("h2", "section-title yara-title");
    h.id = "sigma-title";
    h.appendChild(document.createTextNode("Sigma"));
    var count = el("span", "yara-count sigma-count", String(sigmaCount(technique.id)));
    h.appendChild(count);
    head.appendChild(h);
    head.appendChild(el("span", "cards-sub", "Detection rules in Sigma YAML · the same on every platform"));
    if (hasApi("save_sigma")) {
      var add = button("button-mine add-sigma", "plus", "Add Sigma", function () {
        openSigmaEditor({ technique: technique, returnFocus: add });
      });
      add.title = "Add your own Sigma rule for " + technique.id;
      head.appendChild(add);
    }
    section.appendChild(head);
    var body = el("div", "yara-body");
    body.appendChild(el("p", "loading", "Loading Sigma rules…"));
    section.appendChild(body);
    var reasons = sigmaReasons(technique.id);
    if (reasons.length) {
      var rs = el("div", "sigma-reasons");
      rs.appendChild(el("p", "sigma-reasons-title", "Not written as Sigma"));
      var ul = el("ul");
      reasons.forEach(function (r) { ul.appendChild(el("li", null, r)); });
      rs.appendChild(ul);
      section.appendChild(rs);
    }
    var token = state.detailToken;
    function fill() {
      loadSigma(technique.id).then(function (rules) {
        if (token !== state.detailToken) return;
        body.textContent = "";
        count.textContent = String(rules.length);
        if (onLoaded) onLoaded(rules);
        if (!rules.length) { body.appendChild(sigmaEmpty(technique)); return; }
        var listNode = el("div", "cards");
        rules.forEach(function (r) { listNode.appendChild(renderSigmaCard(r, technique)); });
        body.appendChild(listNode);
      }, function (err) {
        if (token !== state.detailToken) return;
        body.textContent = "";
        var box = el("div", "load-error");
        box.setAttribute("role", "alert");
        box.appendChild(icon("alert"));
        var b = el("div", "load-error-body");
        if (onLoaded) onLoaded(null);
        b.appendChild(el("p", "load-error-title", "Couldn't load Sigma rules"));
        b.appendChild(el("p", "load-error-text", (err && err.message ? err.message + ". " : "") + "This doesn't mean there are none."));
        box.appendChild(b);
        box.appendChild(button("", "retry", "Retry", function () {
          body.textContent = "";
          body.appendChild(el("p", "loading", "Loading Sigma rules…"));
          fill();
        }));
        body.appendChild(box);
      });
    }
    fill();
    return section;
  }

  /* ---------- Modals: shared ---------- */

  function focusables(root) {
    return Array.prototype.slice.call(root.querySelectorAll(
      "button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])")).filter(function (n) {
      return !n.disabled && n.tabIndex !== -1 && n.getClientRects().length > 0 && !n.closest("[hidden]");
    });
  }

  function trapTab(dialog, e) {
    if (e.key !== "Tab") return;
    var f = focusables(dialog);
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !dialog.contains(document.activeElement))) {
      e.preventDefault();
      first.focus();
    }
  }

  function showDialog(d) {
    if (typeof d.showModal === "function") { if (!d.open) d.showModal(); }
    else d.setAttribute("open", "");
  }

  function hideDialog(d) {
    if (typeof d.close === "function" && d.open) d.close(); else d.removeAttribute("open");
  }

  function modalOpen() {
    return !!((els.editor && els.editor.open) || (els.yaraEditor && els.yaraEditor.open) ||
      (els.sigmaEditor && els.sigmaEditor.open) || (els.importWin && els.importWin.open) ||
      (els.siemWin && els.siemWin.open) || (els.docsZoom && els.docsZoom.open) ||
      (els.syncWin && els.syncWin.open) || (els.liveWin && els.liveWin.open) || (els.packWin && els.packWin.open) ||
      (els.yaraSyncWin && els.yaraSyncWin.open) || (els.gibWin && els.gibWin.open) || (els.intelWin && els.intelWin.open) ||
      (els.toolWin && els.toolWin.open));
  }

  function modalHead(idText, technique, titleText, onClose) {
    var head = el("header", "modal-head");
    var titles = el("div", "modal-titles");
    var kicker = el("p", "modal-kicker");
    if (typeof technique === "string") {
      kicker.appendChild(el("span", "modal-tech", technique));
    } else if (technique && technique.id) {
      kicker.appendChild(el("span", "detail-id", technique.id));
      kicker.appendChild(el("span", "modal-tech", technique.name));
    } else {
      kicker.appendChild(el("span", "modal-tech", "Rules library"));   // opened from the Rules view
    }
    titles.appendChild(kicker);
    var h = el("h2", "modal-title", titleText);
    h.id = idText;
    titles.appendChild(h);
    head.appendChild(titles);
    head.appendChild(iconButton("close", "Close", onClose));
    return head;
  }

  function field(labelText, control, hint) {
    var wrap = el("div", "field");
    var id = "f-" + Math.random().toString(36).slice(2, 9);
    control.id = id;
    var label = el("label", "field-label", labelText);
    label.htmlFor = id;
    wrap.appendChild(label);
    wrap.appendChild(control);
    if (hint) wrap.appendChild(el("p", "field-hint", hint));
    var err = el("p", "field-error");
    err.id = id + "-err";
    err.hidden = true;
    wrap.appendChild(err);
    control._err = err;
    return wrap;
  }

  function setFieldError(control, message) {
    var err = control._err;
    if (!err) return;
    err.textContent = message || "";
    err.hidden = !message;
    if (message) {
      control.setAttribute("aria-invalid", "true");
      control.setAttribute("aria-describedby", err.id);
    } else {
      control.removeAttribute("aria-invalid");
      control.removeAttribute("aria-describedby");
    }
  }

  /* ---------- Hunt editor ---------- */

  var OPS = [
    { id: "equals", label: "equals", mod: "" },
    { id: "contains", label: "contains", mod: "contains" },
    { id: "startswith", label: "starts with", mod: "startswith" },
    { id: "endswith", label: "ends with", mod: "endswith" }
  ];
  var OP_BY_MOD = { "": "equals", contains: "contains", startswith: "startswith", endswith: "endswith" };
  var ed = null;

  function vocabulary() {
    var v = (state.payload && state.payload.vocabulary) || {};
    return { fields: v.fields || [], kinds: v.event_kinds || [] };
  }

  function newRow() { return { field: "", op: "contains", values: [], pending: "" }; }

  function rowFilled(r) { return !!(r.field || r.values.length || r.pending); }

  function rowValues(r) {
    var vals = r.values.slice();
    if (r.pending && vals.indexOf(r.pending) === -1) vals.push(r.pending);
    return vals;
  }

  function buildDetection() {
    var det = {}, names = [], nots = [];
    function sel(r) {
      var o = {};
      var vals = rowValues(r);
      var op = OPS.filter(function (x) { return x.id === r.op; })[0] || OPS[0];
      o[r.field + (op.mod ? "|" + op.mod : "")] = vals.length === 1 ? vals[0] : vals;
      return o;
    }
    ed.conds.filter(rowFilled).forEach(function (r, k) { var n = "match" + (k + 1); det[n] = sel(r); names.push(n); });
    ed.excl.filter(rowFilled).forEach(function (r, k) { var n = "exclude" + (k + 1); det[n] = sel(r); nots.push(n); });
    det.condition = names.join(" and ") + nots.map(function (n) { return " and not " + n; }).join("");
    return det;
  }

  /* Detection block -> rows. `lossy` when the builder can't say it the same way (the block is kept unless rows change). */
  function parseDetection(block) {
    var out = { conds: [], excl: [], lossy: false };
    if (!block || typeof block !== "object") { out.lossy = true; return out; }
    var cond = String(block.condition || "");
    var toks = cond.split(/\s+/).filter(Boolean);
    var negated = {};
    for (var k = 0; k < toks.length; k++) if (toks[k] === "not" && toks[k + 1]) negated[toks[k + 1]] = 1;
    Object.keys(block).forEach(function (name) {
      if (name === "condition") return;
      var s = block[name];
      if (!s || typeof s !== "object" || Array.isArray(s)) { out.lossy = true; return; }
      var keys = Object.keys(s);
      if (negated[name] && keys.length > 1) out.lossy = true;
      keys.forEach(function (key) {
        var parts = key.split("|");
        var mod = parts.slice(1);
        if (mod.length > 1 || (mod.length === 1 && !Object.prototype.hasOwnProperty.call(OP_BY_MOD, mod[0]))) out.lossy = true;
        var v = s[key];
        var values = (Array.isArray(v) ? v : [v]).map(String);
        (negated[name] ? out.excl : out.conds).push({ field: parts[0], op: OP_BY_MOD[mod[0] || ""] || "equals",
          values: values, pending: "" });
      });
    });
    if (!out.lossy) {
      var saved = ed;
      ed = { conds: out.conds, excl: out.excl };
      var again = buildDetection();
      ed = saved;
      // Exact round trip only: anything the builder would rewrite is kept as stored until rows change.
      if (JSON.stringify(again) !== JSON.stringify(block)) out.lossy = true;
    }
    return out;
  }

  function editorVersions() {
    return groupedVersions();
  }

  function openEditor(opts) {
    var h = opts.hunt || null;
    var editing = !!(h && !opts.asCopy);
    ed = {
      technique: opts.technique, editing: editing, asCopy: !!opts.asCopy,
      huntId: editing ? h.hunt_id : null, modified: editing ? (h.modified || null) : null,
      // Duplicate clears author: the copy is the current user's (the server fills it in).
      created: editing ? (h.created || null) : null, author: editing ? (h.author || null) : null,
      mode: h && h.mode === "build" ? "build" : "raw",
      title: h ? (opts.asCopy ? h.title + " (copy)" : h.title) : "",
      description: h ? (h.description || "") : "", fp: h ? (h.false_positives || "") : "",
      raw: {}, checked: {}, event: "", conds: [], excl: [], orig: null, touched: false,
      dirty: !!opts.asCopy, seq: 0, timer: null, saving: false,
      returnFocus: opts.returnFocus || document.activeElement, dom: {}
    };
    if (h && h.mode === "raw") {
      Object.keys(h.raw_queries || {}).forEach(function (k) { ed.raw[k] = h.raw_queries[k]; ed.checked[k] = true; });
    } else if (!h && state.versionId) {
      ed.checked[state.versionId] = true;
    }
    if (h && h.mode === "build") {
      ed.event = h.event || "";
      var parsed = parseDetection(h.detection);
      ed.conds = parsed.conds;
      ed.excl = parsed.excl;
      if (parsed.lossy) ed.orig = { event: h.event, detection: h.detection };
    }
    if (!ed.conds.length) ed.conds.push(newRow());
    renderEditor();
    showDialog(els.editor);
    ed.dom.title.focus();
    if (ed.mode === "build") schedulePreview(0);
  }

  function markDirty() { if (ed) { ed.dirty = true; hideDiscard(); } }

  function renderEditor() {
    var d = els.editor;
    d.textContent = "";
    var titleText = ed.editing ? "Edit hunt" : ed.asCopy ? "Duplicate hunt" : "Add hunt";
    d.appendChild(modalHead("editor-title", ed.technique, titleText, function () { requestCloseEditor(); }));

    var tabs = el("div", "tabs");
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "How to write the hunt");
    [["raw", "Paste query", "One query per platform, saved exactly as you paste it"],
     ["build", "Build once", "Describe the logic once; Artemis writes it for every platform"]].forEach(function (t) {
      var b = el("button", "tab");
      b.type = "button";
      b.id = "editor-tab-" + t[0];
      b.setAttribute("role", "tab");
      b.setAttribute("aria-controls", "editor-panel-" + t[0]);
      b.dataset.mode = t[0];
      b.appendChild(el("span", "tab-label", t[1]));
      b.appendChild(el("span", "tab-sub", t[2]));
      b.addEventListener("click", function () { setEditorMode(t[0], true); });
      tabs.appendChild(b);
    });
    tabs.addEventListener("keydown", function (e) {
      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight" && e.key !== "Home" && e.key !== "End") return;
      e.preventDefault();
      var next = (e.key === "ArrowLeft" || e.key === "Home") ? "raw" : "build";
      setEditorMode(next, true);
    });
    d.appendChild(tabs);
    ed.dom.tabs = tabs;

    var body = el("div", "modal-body");
    var fields = el("div", "editor-fields");
    var title = el("input", "input");
    title.type = "text";
    title.value = ed.title;
    title.autocomplete = "off";
    title.spellcheck = false;
    title.placeholder = "What this hunt finds";
    title.addEventListener("input", function () { ed.title = title.value; setFieldError(title, ""); markDirty(); });
    fields.appendChild(field("Title", title));
    ed.dom.title = title;
    var pair = el("div", "field-pair");
    var desc = el("textarea", "input textarea-short");
    desc.rows = 2;
    desc.value = ed.description;
    desc.placeholder = "What the query looks for and why it matters";
    desc.addEventListener("input", function () { ed.description = desc.value; markDirty(); });
    pair.appendChild(field("Description", desc));
    var fp = el("textarea", "input textarea-short");
    fp.rows = 2;
    fp.value = ed.fp;
    fp.placeholder = "Admin tools, installers, known jobs";
    fp.addEventListener("input", function () { ed.fp = fp.value; markDirty(); });
    pair.appendChild(field("False positives", fp));
    fields.appendChild(pair);
    body.appendChild(fields);

    var rawPanel = el("section", "tab-panel raw-panel");
    rawPanel.id = "editor-panel-raw";
    rawPanel.setAttribute("role", "tabpanel");
    rawPanel.setAttribute("aria-labelledby", "editor-tab-raw");
    body.appendChild(rawPanel);
    ed.dom.rawPanel = rawPanel;
    renderRawPanel();

    var buildPanel = el("section", "tab-panel build-panel");
    buildPanel.id = "editor-panel-build";
    buildPanel.setAttribute("role", "tabpanel");
    buildPanel.setAttribute("aria-labelledby", "editor-tab-build");
    body.appendChild(buildPanel);
    ed.dom.buildPanel = buildPanel;
    renderBuildPanel();
    d.appendChild(body);

    var foot = el("footer", "modal-foot");
    var discard = el("div", "discard");
    discard.hidden = true;
    discard.appendChild(el("span", "discard-text", "Discard your changes?"));
    var keep = button("button-ghost", "edit", "Keep editing", function () { hideDiscard(); ed.dom.title.focus(); });
    discard.appendChild(keep);
    discard.appendChild(button("button-danger", "close", "Discard", function () { closeEditor(); }));
    foot.appendChild(discard);
    ed.dom.discard = discard;
    ed.dom.keep = keep;
    var formErr = el("p", "form-error");
    formErr.setAttribute("role", "alert");
    formErr.hidden = true;
    foot.appendChild(formErr);
    ed.dom.formErr = formErr;
    var actions = el("div", "modal-actions");
    actions.appendChild(button("", "close", "Cancel", function () { requestCloseEditor(); }));
    var save = button("button-primary editor-save", "check", ed.editing ? "Save changes" : "Save hunt", saveEditor);
    actions.appendChild(save);
    ed.dom.save = save;
    foot.appendChild(actions);
    d.appendChild(foot);
    setEditorMode(ed.mode, false);
  }

  function setEditorMode(mode, focusTab) {
    if (ed.mode !== mode) markDirty();
    ed.mode = mode;
    Array.prototype.forEach.call(ed.dom.tabs.children, function (t) {
      var on = t.dataset.mode === mode;
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
      if (on && focusTab) t.focus();
    });
    ed.dom.rawPanel.hidden = mode !== "raw";
    ed.dom.buildPanel.hidden = mode !== "build";
    els.editor.classList.toggle("is-build", mode === "build");
    if (mode === "build") schedulePreview(0);
  }

  function renderRawPanel() {
    var panel = ed.dom.rawPanel;
    panel.textContent = "";
    var picks = el("div", "platform-picks");
    picks.setAttribute("role", "group");
    picks.setAttribute("aria-label", "Platforms");
    editorVersions().forEach(function (g) {
      var grp = el("fieldset", "pick-group");
      grp.appendChild(el("legend", "pick-legend", g.label));
      var row = el("div", "pick-row");
      g.items.forEach(function (v) {
        var lab = el("label", "pick");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = !!ed.checked[v.id];
        cb.dataset.id = v.id;
        cb.addEventListener("change", function () {
          ed.checked[v.id] = cb.checked;
          markDirty();
          renderRawList();
          if (cb.checked) {
            var ta = ed.dom.rawList.querySelector("textarea[data-id='" + v.id + "']");
            if (ta && !ta.value) ta.focus();
          }
        });
        lab.appendChild(cb);
        lab.appendChild(el("span", "lang-badge", langOf(v)));
        lab.appendChild(el("span", "pick-name", v.label));
        row.appendChild(lab);
      });
      grp.appendChild(row);
      picks.appendChild(grp);
    });
    panel.appendChild(picks);
    var err = el("p", "field-error raw-error");
    err.hidden = true;
    panel.appendChild(err);
    ed.dom.rawErr = err;
    var listEl = el("div", "raw-list");
    panel.appendChild(listEl);
    ed.dom.rawList = listEl;
    renderRawList();
  }

  function renderRawList() {
    var listEl = ed.dom.rawList;
    var keepFocus = document.activeElement && listEl.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    listEl.textContent = "";
    var any = false;
    versions().forEach(function (v) {
      if (!ed.checked[v.id]) return;
      any = true;
      var item = el("div", "raw-item");
      var lab = el("label", "raw-label");
      var ta = el("textarea", "input query-input");
      ta.id = "raw-" + v.id;
      lab.htmlFor = ta.id;
      lab.appendChild(el("span", "lang-badge", langOf(v)));
      lab.appendChild(el("span", null, v.label));
      if (!v.supported) lab.appendChild(el("span", "raw-label-note", "no Artemis queries on this version"));
      item.appendChild(lab);
      ta.dataset.id = v.id;
      ta.rows = 5;
      ta.spellcheck = false;
      ta.setAttribute("autocapitalize", "off");
      ta.setAttribute("autocorrect", "off");
      ta.placeholder = "Paste your " + langOf(v) + " query for " + v.label;
      // The stored text stays untouched unless this box is edited (a textarea reports CRLF as LF).
      ta.value = ed.raw[v.id] || "";
      ta.addEventListener("input", function () { ed.raw[v.id] = ta.value; setFieldError(ta, ""); markDirty(); });
      item.appendChild(ta);
      var err = el("p", "field-error");
      err.id = ta.id + "-err";
      err.hidden = true;
      ta._err = err;
      item.appendChild(err);
      listEl.appendChild(item);
      if (keepFocus === v.id) ta.focus();
    });
    if (!any) listEl.appendChild(el("p", "raw-empty", "Check a platform above to paste its query."));
  }

  function fieldSelect(value) {
    var s = el("select", "input select field-select");
    var ph = el("option", null, "Choose a field");
    ph.value = "";
    s.appendChild(ph);
    var groups = {};
    var order = [];
    vocabulary().fields.forEach(function (f) {
      var g = f.split(".")[0];
      if (!groups[g]) { groups[g] = []; order.push(g); }
      groups[g].push(f);
    });
    order.forEach(function (g) {
      var og = document.createElement("optgroup");
      og.label = g;
      groups[g].forEach(function (f) { var o = el("option", null, f); o.value = f; og.appendChild(o); });
      s.appendChild(og);
    });
    if (value && vocabulary().fields.indexOf(value) === -1) {
      var odd = el("option", null, value + " (unknown field)");
      odd.value = value;
      s.appendChild(odd);
    }
    s.value = value || "";
    return s;
  }

  function opSelect(value) {
    var s = el("select", "input select op-select");
    OPS.forEach(function (o) { var opt = el("option", null, o.label); opt.value = o.id; s.appendChild(opt); });
    s.value = value || "contains";
    return s;
  }

  function renderChips(host, r, input) {
    Array.prototype.slice.call(host.querySelectorAll(".value-chip, .chip-or")).forEach(function (n) { host.removeChild(n); });
    r.values.forEach(function (v, k) {
      if (k) host.insertBefore(el("span", "chip-or", "or"), input);
      var chip = el("span", "value-chip");
      chip.appendChild(el("span", "value-text", v));
      var x = el("button", "value-remove");
      x.type = "button";
      x.setAttribute("aria-label", "Remove value " + v);
      x.appendChild(icon("close"));
      x.addEventListener("click", function () {
        r.values.splice(k, 1);
        touchBuild();
        renderChips(host, r, input);
        input.focus();
      });
      chip.appendChild(x);
      host.insertBefore(chip, input);
    });
    input.placeholder = r.values.length ? "or…" : "Type a value, press Enter";
  }

  function touchBuild() {
    ed.touched = true;
    setKeepNote();
    markDirty();
    schedulePreview();
  }

  // Logic the builder can't show (or, groups, modifiers) is kept until a condition row changes; then warn.
  function setKeepNote() {
    var note = ed && ed.dom.keepNote;
    if (!note || !ed.orig) return;
    var warn = !!ed.touched;
    if (note.dataset.state === (warn ? "warn" : "keep")) return;
    note.dataset.state = warn ? "warn" : "keep";
    note.textContent = "";
    note.classList.toggle("is-warning", warn);
    note.setAttribute("role", warn ? "alert" : "note");
    note.appendChild(icon(warn ? "alert" : "info"));
    note.appendChild(el("span", null, warn ? "Saving replaces the original logic with the conditions shown." :
      "This hunt's logic uses more than the builder shows (or, groups or modifiers). " +
      "It's kept as it is unless you change a condition here."));
  }

  function chipInput(r) {
    var host = el("div", "chips-input");
    host.setAttribute("role", "group");
    host.setAttribute("aria-label", "Values; any one matches");
    var input = el("input", "chip-entry");
    input.type = "text";
    input.spellcheck = false;
    input.autocomplete = "off";
    input.setAttribute("aria-label", "Add a value");
    input.value = r.pending || "";
    host.appendChild(input);
    function commit() {
      var v = input.value;
      if (v === "") return false;
      if (r.values.indexOf(v) === -1) r.values.push(v);
      input.value = "";
      r.pending = "";
      renderChips(host, r, input);
      touchBuild();
      return true;
    }
    input.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); commit(); }
      else if (e.key === "Backspace" && input.value === "" && r.values.length) {
        e.preventDefault();
        r.values.pop();
        renderChips(host, r, input);
        touchBuild();
      }
    });
    input.addEventListener("input", function () { r.pending = input.value; host.classList.remove("is-invalid"); touchBuild(); });
    input.addEventListener("paste", function (e) {
      var text = e.clipboardData && e.clipboardData.getData("text");
      if (!text || !/[\r\n]/.test(text)) return;
      e.preventDefault();   // a pasted list: one value per line
      text.split(/\r\n|\r|\n/).forEach(function (line) { if (line !== "" && r.values.indexOf(line) === -1) r.values.push(line); });
      renderChips(host, r, input);
      touchBuild();
    });
    host.addEventListener("mousedown", function (e) { if (e.target === host) { e.preventDefault(); input.focus(); } });
    renderChips(host, r, input);
    return host;
  }

  function renderRows(host, rows, kind) {
    host.textContent = "";
    rows.forEach(function (r, k) {
      var row = el("div", "cond-row");
      row.appendChild(el("span", "cond-join", kind === "cond" ? (k ? "and" : "where") : (k ? "or" : "unless")));
      var f = fieldSelect(r.field);
      f.setAttribute("aria-label", (kind === "cond" ? "Condition " : "Exclusion ") + (k + 1) + " field");
      f.addEventListener("change", function () { r.field = f.value; f.classList.remove("is-invalid"); touchBuild(); });
      row.appendChild(f);
      var o = opSelect(r.op);
      o.setAttribute("aria-label", (kind === "cond" ? "Condition " : "Exclusion ") + (k + 1) + " operator");
      o.addEventListener("change", function () { r.op = o.value; touchBuild(); });
      row.appendChild(o);
      row.appendChild(chipInput(r));
      var rm = iconButton("close", "Remove " + (kind === "cond" ? "condition " : "exclusion ") + (k + 1), function () {
        rows.splice(k, 1);
        if (kind === "cond" && !rows.length) rows.push(newRow());
        touchBuild();
        renderRows(host, rows, kind);
        var next = host.querySelectorAll(".field-select")[Math.min(k, rows.length - 1)];
        if (next) next.focus(); else (kind === "cond" ? ed.dom.addCond : ed.dom.addExcl).focus();
      });
      rm.classList.add("cond-remove");
      row.appendChild(rm);
      var err = el("p", "field-error row-error");
      err.hidden = true;
      row.appendChild(err);
      r._row = row;
      host.appendChild(row);
    });
    if (kind === "excl" && !rows.length) host.appendChild(el("p", "rows-empty", "No exclusions. Add one to drop known-good activity."));
  }

  function renderBuildPanel() {
    var panel = ed.dom.buildPanel;
    panel.textContent = "";
    var grid = el("div", "build-grid");
    var left = el("div", "build-logic");

    var ev = el("select", "input select event-select");
    var ph = el("option", null, "Choose an event");
    ph.value = "";
    ev.appendChild(ph);
    vocabulary().kinds.forEach(function (k) { var o = el("option", null, k); o.value = k; ev.appendChild(o); });
    if (ed.event && vocabulary().kinds.indexOf(ed.event) === -1) {
      var odd = el("option", null, ed.event + " (unknown event)");
      odd.value = ed.event;
      ev.appendChild(odd);
    }
    ev.value = ed.event;
    // The event alone never replaces the original logic: it is sent with ed.orig.detection.
    ev.addEventListener("change", function () { ed.event = ev.value; setFieldError(ev, ""); markDirty(); schedulePreview(); });
    left.appendChild(field("Event", ev));
    ed.dom.event = ev;

    if (ed.orig) {
      var keepNote = el("p", "build-note");
      ed.dom.keepNote = keepNote;
      setKeepNote();
      left.appendChild(keepNote);
    }

    var ch = el("div", "rows-head");
    ch.appendChild(el("h3", "rows-title", "Conditions"));
    ch.appendChild(el("span", "rows-sub", "All must match. Values in one row are alternatives."));
    left.appendChild(ch);
    var conds = el("div", "rows");
    left.appendChild(conds);
    ed.dom.conds = conds;
    renderRows(conds, ed.conds, "cond");
    var addCond = button("button-ghost add-row", "plus", "Add condition", function () {
      ed.conds.push(newRow());
      renderRows(conds, ed.conds, "cond");
      var sels = conds.querySelectorAll(".field-select");
      sels[sels.length - 1].focus();
    });
    left.appendChild(addCond);
    ed.dom.addCond = addCond;
    var condErr = el("p", "field-error");
    condErr.hidden = true;
    left.appendChild(condErr);
    ed.dom.condErr = condErr;

    var xh = el("div", "rows-head rows-head-excl");
    xh.appendChild(el("h3", "rows-title", "Exclusions"));
    xh.appendChild(el("span", "rows-sub", "Any one drops the event."));
    left.appendChild(xh);
    var excl = el("div", "rows");
    left.appendChild(excl);
    renderRows(excl, ed.excl, "excl");
    var addExcl = button("button-ghost add-row", "plus", "Add exclusion", function () {
      ed.excl.push(newRow());
      renderRows(excl, ed.excl, "excl");
      var sels = excl.querySelectorAll(".field-select");
      sels[sels.length - 1].focus();
    });
    left.appendChild(addExcl);
    ed.dom.addExcl = addExcl;
    ed.dom.excl = excl;
    grid.appendChild(left);

    var right = el("aside", "preview");
    right.setAttribute("aria-label", "Query preview");
    var v = currentVersion();
    var ph2 = el("div", "preview-head");
    ph2.appendChild(el("span", "preview-title", "Preview"));
    ph2.appendChild(el("span", "lang-badge", langOf(v)));
    ph2.appendChild(el("span", "preview-target", v ? v.label : "No platform"));
    right.appendChild(ph2);
    var pb = el("div", "preview-body");
    pb.setAttribute("aria-live", "polite");
    right.appendChild(pb);
    right.appendChild(el("p", "preview-foot", "Pick another platform in the header to preview it there. Saving stores the logic for all platforms."));
    ed.dom.preview = pb;
    grid.appendChild(right);
    panel.appendChild(grid);
  }

  function previewHint(text) {
    var pb = ed.dom.preview;
    pb.textContent = "";
    pb.className = "preview-body is-hint";
    pb.appendChild(el("p", "preview-hint", text));
  }

  function schedulePreview(delay) {
    if (!ed || ed.mode !== "build") return;
    clearTimeout(ed.timer);
    ed.timer = setTimeout(runPreview, delay === undefined ? 250 : delay);
  }

  function runPreview() {
    if (!ed || ed.mode !== "build" || !ed.dom.preview) return;
    var v = currentVersion();
    if (!v) { previewHint("Choose a platform in the header to preview the query."); return; }
    var useOrig = ed.orig && !ed.touched;
    if (useOrig && !ed.event) { previewHint("Choose an event."); return; }
    if (!useOrig) {
      if (!ed.event) { previewHint("Choose an event, then add a condition with a value."); return; }
      if (!ed.conds.some(function (r) { return r.field && rowValues(r).length; })) {
        previewHint("Add a condition: a field, an operator and at least one value.");
        return;
      }
    }
    var hunt = huntBase();
    hunt.mode = "build";
    hunt.title = hunt.title.trim() ? hunt.title : "Preview";
    hunt.event = ed.event;
    hunt.detection = useOrig ? ed.orig.detection : buildDetectionLenient();
    var seq = ++ed.seq;
    var pb = ed.dom.preview;
    pb.classList.add("is-busy");
    Promise.resolve(state.api.preview_hunt(hunt, v.id)).then(function (res) {
      if (!ed || seq !== ed.seq) return;
      pb.textContent = "";
      pb.className = "preview-body";
      if (!res || res.error) {
        pb.classList.add("is-error");
        var e = el("p", "preview-error");
        e.appendChild(icon("alert"));
        e.appendChild(el("span", null, (res && res.error) || "No answer from Artemis"));
        pb.appendChild(e);
        return;
      }
      if (res.query) {
        var pre = el("pre", "query preview-query");
        var code = el("code");
        code.appendChild(highlightQuery(res.query, langOf(v)));
        pre.appendChild(code);
        pb.appendChild(pre);
      } else {
        var un = el("div", "unavailable");
        un.appendChild(icon("block"));
        var p = el("p");
        p.appendChild(el("strong", null, "Not available on " + v.label + ". "));
        p.appendChild(document.createTextNode(res.unavailable_reason || "No equivalent query."));
        un.appendChild(p);
        pb.appendChild(un);
      }
      if (res.notes && res.notes.length) {
        var ul = el("ul", "card-notes preview-notes");
        res.notes.forEach(function (n) { ul.appendChild(el("li", null, n)); });
        pb.appendChild(ul);
      }
    }, function (err) {
      if (!ed || seq !== ed.seq) return;
      previewHint("Preview failed: " + (err && err.message ? err.message : err));
    });
  }

  /* Preview skips half-filled rows instead of refusing them. */
  function buildDetectionLenient() {
    var saved = { conds: ed.conds, excl: ed.excl };
    var ok = function (r) { return r.field && rowValues(r).length; };
    ed.conds = saved.conds.filter(ok);
    ed.excl = saved.excl.filter(ok);
    var det = buildDetection();
    ed.conds = saved.conds;
    ed.excl = saved.excl;
    return det;
  }

  function huntBase() {
    var h = { technique_id: ed.technique.id, title: ed.title, description: ed.description,
              false_positives: ed.fp, mode: ed.mode };
    if (ed.editing) {
      h.hunt_id = ed.huntId;
      if (ed.modified) h.modified = ed.modified;   // the stale-copy guard needs the version we loaded
      if (ed.created) h.created = ed.created;
    }
    if (ed.author) h.author = ed.author;
    return h;
  }

  function collectHunt() {
    var errs = [];   // [control, message]
    var hunt = huntBase();
    if (!ed.title.trim()) errs.push([ed.dom.title, "Give the hunt a title."]);
    if (ed.mode === "raw") {
      var picked = versions().filter(function (v) { return ed.checked[v.id]; });
      ed.dom.rawErr.hidden = true;
      if (!picked.length) {
        ed.dom.rawErr.textContent = "Check at least one platform and paste its query.";
        ed.dom.rawErr.hidden = false;
        errs.push([ed.dom.rawPanel.querySelector("input[type=checkbox]"), null]);
      }
      hunt.raw_queries = {};
      picked.forEach(function (v) {
        var text = ed.raw[v.id] || "";
        var ta = ed.dom.rawList.querySelector("textarea[data-id='" + v.id + "']");
        if (!text.trim()) errs.push([ta, "Paste the " + v.label + " query, or uncheck " + v.label + "."]);
        else hunt.raw_queries[v.id] = text;
      });
    } else {
      ed.dom.condErr.hidden = true;
      if (ed.orig && !ed.touched) {
        if (!ed.event) errs.push([ed.dom.event, "Choose the event this hunt looks at."]);
        hunt.event = ed.event;   // the event may change; the logic stays the original
        hunt.detection = ed.orig.detection;
      } else {
        if (!ed.event) errs.push([ed.dom.event, "Choose the event this hunt looks at."]);
        var rowErr = function (r, kind) {
          var row = r._row;
          if (!row) return;
          var msg = !r.field ? "Choose a field" + (kind === "excl" ? " for this exclusion, or remove it." : ", or remove this row.")
            : !rowValues(r).length ? "Add at least one value (type it, then press Enter)." : "";
          var p = row.querySelector(".row-error");
          p.textContent = msg;
          p.hidden = !msg;
          row.querySelector(".field-select").classList.toggle("is-invalid", !r.field);
          row.querySelector(".chips-input").classList.toggle("is-invalid", !!r.field && !rowValues(r).length);
          if (msg) errs.push([!r.field ? row.querySelector(".field-select") : row.querySelector(".chip-entry"), null]);
        };
        var filled = ed.conds.filter(rowFilled);
        if (!filled.length) {
          ed.dom.condErr.textContent = "Add a condition: a field, an operator and at least one value.";
          ed.dom.condErr.hidden = false;
          errs.push([ed.dom.conds.querySelector(".field-select"), null]);
        }
        ed.conds.forEach(function (r) { if (rowFilled(r)) rowErr(r, "cond"); });
        ed.excl.forEach(function (r) { if (rowFilled(r)) rowErr(r, "excl"); });
        hunt.event = ed.event;
        hunt.detection = buildDetection();
      }
    }
    return { hunt: hunt, errors: errs };
  }

  function saveEditor() {
    if (!ed || ed.saving) return;
    // clear old messages
    [ed.dom.title, ed.dom.event].forEach(function (c) { if (c) setFieldError(c, ""); });
    Array.prototype.forEach.call(ed.dom.rawList.querySelectorAll("textarea"), function (t) { setFieldError(t, ""); });
    ed.dom.formErr.hidden = true;
    var got = collectHunt();
    if (got.errors.length) {
      got.errors.forEach(function (pair) { if (pair[0] && pair[1]) setFieldError(pair[0], pair[1]); });
      ed.dom.formErr.textContent = got.errors.length === 1 ? "Fix the highlighted field to save." : "Fix the " + got.errors.length + " highlighted fields to save.";
      ed.dom.formErr.hidden = false;
      var first = got.errors[0][0];
      if (first) {
        var panel = first.closest(".tab-panel");
        if (!panel || !panel.hidden) first.focus();
      }
      return;
    }
    ed.saving = true;
    var btn = ed.dom.save;
    btn.disabled = true;
    setButtonContent(btn, "check", "Saving…");
    var label = ed.editing ? "Save changes" : "Save hunt";
    var current = ed;
    Promise.resolve(state.api.save_hunt(got.hunt)).then(function (res) {
      if (ed !== current) return;
      ed.saving = false;
      btn.disabled = false;
      setButtonContent(btn, "check", label);
      if (!res || res.error || !res.payload) {
        ed.dom.formErr.textContent = "Not saved: " + ((res && res.error) || "no answer from Artemis");
        ed.dom.formErr.hidden = false;
        return;
      }
      var wasEditing = ed.editing;
      closeEditor();
      setPayload(res.payload);
      showToast(wasEditing ? "Hunt updated" : "Hunt saved");
    }, function (err) {
      if (ed !== current) return;
      ed.saving = false;
      btn.disabled = false;
      setButtonContent(btn, "check", label);
      ed.dom.formErr.textContent = "Not saved: " + (err && err.message ? err.message : err);
      ed.dom.formErr.hidden = false;
    });
  }

  function hideDiscard() { if (ed && ed.dom.discard) ed.dom.discard.hidden = true; }

  function requestCloseEditor() {
    if (!ed) { hideDialog(els.editor); return; }
    if (ed.dirty && ed.dom.discard.hidden) {
      ed.dom.discard.hidden = false;
      ed.dom.keep.focus();
      return;
    }
    closeEditor();
  }

  function closeEditor() {
    var back = ed && ed.returnFocus;
    if (ed) clearTimeout(ed.timer);
    ed = null;
    hideDialog(els.editor);
    els.editor.textContent = "";
    if (back && document.body.contains(back)) back.focus();
    else {
      var add = els.detail.querySelector(".add-hunt");
      if (add) add.focus();
    }
  }

  /* ---------- YARA editor ---------- */

  var yed = null;

  function openYaraEditor(technique, trigger) {
    yed = { technique: technique, returnFocus: trigger || document.activeElement, dirty: false };
    var d = els.yaraEditor;
    d.textContent = "";
    d.appendChild(modalHead("yara-editor-title", technique, "Add YARA", requestCloseYara));
    var body = el("div", "modal-body");
    var ta = el("textarea", "input query-input yara-input");
    ta.rows = 14;
    ta.spellcheck = false;
    ta.placeholder = "rule My_Rule\n{\n    strings:\n        $a = \"suspicious string\" ascii wide\n    condition:\n        $a\n}";
    ta.addEventListener("input", function () { yed.dirty = true; setFieldError(ta, ""); yed.discard.hidden = true; });
    body.appendChild(field("Rules", ta, "Paste one or more rules. A rule named like one of your rules for " +
      technique.id + " replaces it. Imports such as pe or math are kept."));
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var discard = el("div", "discard");
    discard.hidden = true;
    discard.appendChild(el("span", "discard-text", "Discard this rule?"));
    var keep = button("button-ghost", "edit", "Keep editing", function () { discard.hidden = true; ta.focus(); });
    discard.appendChild(keep);
    discard.appendChild(button("button-danger", "close", "Discard", closeYara));
    foot.appendChild(discard);
    var formErr = el("p", "form-error");
    formErr.setAttribute("role", "alert");
    formErr.hidden = true;
    foot.appendChild(formErr);
    var actions = el("div", "modal-actions");
    actions.appendChild(button("", "close", "Cancel", requestCloseYara));
    var save = button("button-primary", "check", "Save", function () {
      if (!ta.value.trim()) { setFieldError(ta, "Paste a YARA rule first."); ta.focus(); return; }
      save.disabled = true;
      formErr.hidden = true;
      Promise.resolve(state.api.save_yara(technique.id, ta.value)).then(function (res) {
        save.disabled = false;
        if (!res || res.error || !res.payload) {
          formErr.textContent = "Not saved: " + ((res && res.error) || "no answer from Artemis");
          formErr.hidden = false;
          return;
        }
        var n = Array.isArray(res.saved) ? res.saved.length : (res.saved || 0);
        var r = Array.isArray(res.replaced) ? res.replaced.length : (res.replaced || 0);
        closeYara();
        setPayload(res.payload);
        showToast("Saved " + plural(n, "rule") + (r ? ", replaced " + r : ""));
      }, function (err) {
        save.disabled = false;
        formErr.textContent = "Not saved: " + (err && err.message ? err.message : err);
        formErr.hidden = false;
      });
    });
    actions.appendChild(save);
    foot.appendChild(actions);
    d.appendChild(foot);
    yed.discard = discard;
    yed.keep = keep;
    showDialog(d);
    ta.focus();
  }

  function requestCloseYara() {
    if (yed && yed.dirty && yed.discard.hidden) { yed.discard.hidden = false; yed.keep.focus(); return; }
    closeYara();
  }

  function closeYara() {
    var back = yed && yed.returnFocus;
    yed = null;
    hideDialog(els.yaraEditor);
    els.yaraEditor.textContent = "";
    els.yaraEditor.classList.remove("is-library");
    if (back && document.body.contains(back)) back.focus();
  }

  /* ---------- Sigma editor (Add / Edit / Duplicate) ---------- */

  var sed = null;

  function tagIds(text) {
    var out = [], seen = {}, re = /\battack\.(t\d{4}(?:\.\d{3})?)\b/gi, m;
    while ((m = re.exec(text)) !== null) {
      var id = m[1].toUpperCase();
      if (!seen[id]) { seen[id] = 1; out.push(id); }
    }
    return out;
  }

  /* opts: technique, rule ({rule_id, text, techniques} from get_sigma) for Edit/Duplicate, asCopy, returnFocus.
     The rule text is never changed by the editor; the technique chips are stored beside it. */
  function openSigmaEditor(opts) {
    var rule = opts.rule || null;
    var technique = opts.technique || { id: (rule && rule.techniques && rule.techniques[0]) || "", name: "" };
    var text = rule ? String(rule.text || "") : "";
    var techs = rule ? (rule.techniques || []).slice() : [technique.id].concat(tagIds(text));
    var seen = {};
    tagIds(text).forEach(function (t) { seen[t] = 1; });
    sed = {
      technique: technique, ruleId: rule && !opts.asCopy ? rule.rule_id : null, asCopy: !!opts.asCopy,
      text: text, techs: techs.filter(function (t, i) { return t && techs.indexOf(t) === i; }),
      seen: seen, removed: {}, dirty: !!opts.asCopy, seq: 0, lintSeq: 0, timer: null, saving: false,
      returnFocus: opts.returnFocus || document.activeElement, dom: {}
    };
    renderSigmaEditor();
    showDialog(els.sigmaEditor);
    sed.dom.text.focus();
    schedulePreviewSigma(0);
  }

  function renderSigmaEditor() {
    var d = els.sigmaEditor;
    d.textContent = "";
    var titleText = sed.ruleId ? "Edit Sigma" : sed.asCopy ? "Duplicate Sigma" : "Add Sigma";
    d.appendChild(modalHead("sigma-editor-title", sed.technique, titleText, requestCloseSigma));
    var body = el("div", "modal-body");
    var grid = el("div", "sigma-grid");
    var left = el("div", "sigma-write");

    var ta = el("textarea", "input query-input sigma-input");
    ta.rows = 16;
    ta.spellcheck = false;
    ta.setAttribute("autocapitalize", "off");
    ta.setAttribute("autocorrect", "off");
    ta.placeholder = "title: Suspicious child of an Office app\nlogsource:\n    category: process_creation\n    product: windows\n" +
      "detection:\n    selection:\n        ParentImage|endswith: '\\winword.exe'\n    condition: selection\ntags:\n    - attack." +
      String(sed.technique.id || "t1059").toLowerCase();
    // The stored text stays untouched unless this box is edited (a textarea reports CRLF as LF).
    ta.value = sed.text;
    ta.addEventListener("input", function () {
      sed.text = ta.value;
      sed.dirty = true;
      sed.dom.discard.hidden = true;
      sed.dom.dup.hidden = true;
      sed.dom.formErr.hidden = true;
      setFieldError(ta, "");
      syncTagChips();
      schedulePreviewSigma();
    });
    left.appendChild(field("Rule", ta, "One Sigma rule in YAML, saved exactly as you paste it."));
    sed.dom.text = ta;
    var errs = el("ul", "sigma-errors");
    errs.setAttribute("role", "alert");
    errs.hidden = true;
    left.appendChild(errs);
    sed.dom.errors = errs;

    var tf = el("div", "field sigma-techs");
    var tl = el("label", "field-label", "Techniques");
    tl.htmlFor = "sigma-tech-entry";
    tf.appendChild(tl);
    var chips = el("div", "chips-input tech-chips");
    chips.setAttribute("role", "group");
    chips.setAttribute("aria-label", "Techniques this rule is filed under");
    var entry = el("input", "chip-entry");
    entry.id = "sigma-tech-entry";
    entry.type = "text";
    entry.spellcheck = false;
    entry.autocomplete = "off";
    entry.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === "," || e.key === " ") {
        if (entry.value.trim() || e.key === "Enter") { e.preventDefault(); addTechChip(); }
      } else if (e.key === "Backspace" && entry.value === "" && sed.techs.length) {
        e.preventDefault();
        removeTechChip(sed.techs.length - 1);
      }
    });
    entry.addEventListener("input", function () { chips.classList.remove("is-invalid"); sed.dom.techErr.hidden = true; });
    entry.addEventListener("blur", function () { if (entry.value.trim()) addTechChip(); });
    chips.addEventListener("mousedown", function (e) { if (e.target === chips) { e.preventDefault(); entry.focus(); } });
    chips.appendChild(entry);
    tf.appendChild(chips);
    tf.appendChild(el("p", "field-hint", "Filled from the rule's attack.tNNNN tags and this technique. Add or remove IDs; the rule text isn't changed."));
    var techErr = el("p", "field-error");
    techErr.hidden = true;
    tf.appendChild(techErr);
    var warns = el("ul", "sigma-warnings");
    warns.hidden = true;
    tf.appendChild(warns);
    left.appendChild(tf);
    sed.dom.chips = chips;
    sed.dom.entry = entry;
    sed.dom.techErr = techErr;
    sed.dom.warnings = warns;
    renderTechChips();
    grid.appendChild(left);

    var right = el("aside", "preview sigma-preview");
    right.setAttribute("aria-label", "Conversion preview");
    var v = currentVersion();
    var ph = el("div", "preview-head");
    ph.appendChild(el("span", "preview-title", "Preview"));
    ph.appendChild(el("span", "lang-badge", langOf(v)));
    ph.appendChild(el("span", "preview-target", v ? v.label : "No platform"));
    right.appendChild(ph);
    var pb = el("div", "preview-body");
    pb.setAttribute("aria-live", "polite");
    right.appendChild(pb);
    right.appendChild(el("p", "preview-foot", "Pick another platform in the header to see its query. Saving converts the rule for every platform."));
    sed.dom.preview = pb;
    var rightCol = el("div", "sigma-side");
    rightCol.appendChild(right);
    rightCol.appendChild(sigmaCheckPanel());
    grid.appendChild(rightCol);
    body.appendChild(grid);
    d.appendChild(body);

    var foot = el("footer", "modal-foot");
    var dup = el("div", "discard dup-prompt");
    dup.hidden = true;
    dup.setAttribute("role", "alert");
    var dupText = el("span", "discard-text");
    dup.appendChild(dupText);
    var replaceBtn = button("button-danger", "retry", "Replace", function () { saveSigma("replace"); });
    replaceBtn.title = "Overwrite your stored rule with this one";
    var keepBoth = button("", "copy", "Keep both", function () { saveSigma("keep_both"); });
    keepBoth.title = "Store this one next to it under a new id (the text isn't changed)";
    var dupCancel = button("button-ghost", "close", "Cancel", function () { dup.hidden = true; ta.focus(); });
    dup.appendChild(replaceBtn);
    dup.appendChild(keepBoth);
    dup.appendChild(dupCancel);
    foot.appendChild(dup);
    sed.dom.dup = dup;
    sed.dom.dupText = dupText;
    sed.dom.keepBoth = keepBoth;
    sed.dom.replaceBtn = replaceBtn;
    var discard = el("div", "discard");
    discard.hidden = true;
    discard.appendChild(el("span", "discard-text", "Discard your changes?"));
    var keep = button("button-ghost", "edit", "Keep editing", function () { discard.hidden = true; ta.focus(); });
    discard.appendChild(keep);
    discard.appendChild(button("button-danger", "close", "Discard", closeSigma));
    foot.appendChild(discard);
    sed.dom.discard = discard;
    sed.dom.keep = keep;
    var formErr = el("p", "form-error");
    formErr.setAttribute("role", "alert");
    formErr.hidden = true;
    foot.appendChild(formErr);
    sed.dom.formErr = formErr;
    var actions = el("div", "modal-actions");
    actions.appendChild(button("", "close", "Cancel", requestCloseSigma));
    var save = button("button-primary sigma-save", "check", sed.ruleId ? "Save changes" : "Save rule", function () { saveSigma("error"); });
    actions.appendChild(save);
    sed.dom.save = save;
    foot.appendChild(actions);
    d.appendChild(foot);
  }


  /* ---------- Sigma check: lint and test on sample logs (inside the Sigma editor) ---------- */

  function sigmaCheckPanel() {
    var box = el("section", "sigma-check");
    box.setAttribute("aria-label", "Check the rule");
    var head = el("div", "preview-head");
    head.appendChild(el("span", "preview-title", "Check"));
    var badge = el("span", "check-badge", "");
    head.appendChild(badge);
    box.appendChild(head);
    var lintList = el("ul", "lint-list");
    lintList.setAttribute("aria-live", "polite");
    box.appendChild(lintList);
    var test = el("div", "sigma-test");
    test.appendChild(el("p", "sigma-test-title", "Test on sample logs"));
    test.appendChild(el("p", "field-hint", "Windows event XML (Event Viewer \u201cSave as XML\u201d, wevtutil), JSON or JSON lines " +
      "(Winlogbeat, EVTX to JSON), or .evtx files. Events stay on this computer."));
    var row = el("div", "tool-actions");
    var choose = button("", "upload", "Choose files\u2026", function () { runSigmaTest(null, choose); });
    var pasteToggle = button("button-ghost", "edit", "Paste events", function () {
      pasteBox.hidden = !pasteBox.hidden;
      if (!pasteBox.hidden) pasteArea.focus();
    });
    row.appendChild(choose);
    row.appendChild(pasteToggle);
    test.appendChild(row);
    var pasteBox = el("div", "sigma-test-paste");
    pasteBox.hidden = true;
    var pasteArea = el("textarea", "input sigma-test-input");
    pasteArea.rows = 5;
    pasteArea.spellcheck = false;
    pasteArea.placeholder = '{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\cmd.exe", "CommandLine": "cmd /c whoami"}';
    pasteArea.setAttribute("aria-label", "Sample events");
    pasteBox.appendChild(pasteArea);
    var runPaste = button("button-primary", "scan", "Test pasted events", function () {
      if (!pasteArea.value.trim()) { pasteArea.focus(); return; }
      runSigmaTest([{ name: "pasted events", text: pasteArea.value }], runPaste);
    });
    pasteBox.appendChild(runPaste);
    test.appendChild(pasteBox);
    var result = el("div", "sigma-test-result");
    result.setAttribute("aria-live", "polite");
    test.appendChild(result);
    box.appendChild(test);
    sed.dom.lint = lintList;
    sed.dom.lintBadge = badge;
    sed.dom.testResult = result;
    if (!hasApi("sigma_lint")) {
      lintList.appendChild(el("li", "lint-item is-hint", "Checks need the Artemis desktop app."));
      choose.disabled = true;
      pasteToggle.disabled = true;
    }
    return box;
  }

  function runSigmaLint() {
    if (!sed || !sed.dom.lint || !hasApi("sigma_lint")) return;
    var current = sed;
    var seq = ++sed.lintSeq;
    var text = sed.text;
    Promise.resolve(state.api.sigma_lint(text)).then(function (res) {
      if (sed !== current || seq !== sed.lintSeq) return;
      renderLint(res && !res.error ? res.issues || [] : null, res && res.error);
    });
  }

  function renderLint(issues, error) {
    var host = sed.dom.lint;
    host.textContent = "";
    var badge = sed.dom.lintBadge;
    if (!sed.text.trim()) { badge.textContent = ""; badge.className = "check-badge"; return; }
    if (!issues) { host.appendChild(el("li", "lint-item is-error", "Couldn't check the rule: " + (error || "no answer"))); return; }
    var n = { error: 0, warning: 0, hint: 0 };
    issues.forEach(function (i) { n[i.level] = (n[i.level] || 0) + 1; });
    badge.className = "check-badge " + (n.error ? "is-error" : n.warning ? "is-warning" : "is-ok");
    badge.textContent = n.error ? plural(n.error, "error") : n.warning ? plural(n.warning, "warning") : "Looks good";
    if (!issues.length) {
      var ok = el("li", "lint-item is-ok");
      ok.appendChild(icon("check"));
      ok.appendChild(el("span", null, "No problems found: the rule follows the Sigma specification."));
      host.appendChild(ok);
      return;
    }
    issues.forEach(function (i) {
      var li = el("li", "lint-item is-" + i.level);
      li.appendChild(icon(i.level === "hint" ? "info" : "alert"));
      var t = el("span", "lint-text");
      t.appendChild(el("span", "lint-line", "line " + i.line));
      t.appendChild(document.createTextNode(" " + i.message));
      li.appendChild(t);
      li.title = "Go to line " + i.line;
      li.addEventListener("click", function () { gotoLine(sed.dom.text, i.line); });
      host.appendChild(li);
    });
    if (n.error && aiReady() && hasApi("ai_fix_query")) {
      var fx = el("li", "lint-item lint-ai");
      fx.appendChild(button("button-ghost", "edit", "Fix with AI", function () {
        var errs = issues.filter(function (i) { return i.level === "error"; }).map(function (i) { return "line " + i.line + ": " + i.message; }).join("; ");
        openAiFix("sigma", sed.text, errs, null, function (fixed) {
          sed.dom.text.value = fixed;
          sed.dom.text.dispatchEvent(new Event("input", { bubbles: true }));
          runSigmaLint();
        });
      }));
      host.appendChild(fx);
    }
  }

  function gotoLine(ta, line) {
    var lines = ta.value.split("\n");
    var start = 0;
    for (var k = 0; k < Math.min(line - 1, lines.length); k++) start += lines[k].length + 1;
    ta.focus();
    ta.setSelectionRange(start, start + (lines[line - 1] || "").length);
    var lh = parseFloat(getComputedStyle(ta).lineHeight) || 18;
    ta.scrollTop = Math.max(0, (line - 3) * lh);
  }

  function runSigmaTest(samples, btn) {
    if (!sed || !hasApi("sigma_test")) return;
    if (!sed.text.trim()) { showToast("Write or paste a rule first", true); return; }
    var current = sed;
    var host = sed.dom.testResult;
    btn.disabled = true;
    host.textContent = "";
    host.appendChild(el("p", "tool-note", "Testing\u2026"));
    Promise.resolve(state.api.sigma_test(sed.text, samples)).then(function (res) {
      btn.disabled = false;
      if (sed !== current) return;
      host.textContent = "";
      if (!res || res.cancelled) return;
      if (res.error) { host.appendChild(el("p", "lint-item is-error", res.error)); return; }
      renderSigmaTest(host, res);
    }, function (err) {
      btn.disabled = false;
      host.textContent = "";
      host.appendChild(el("p", "lint-item is-error", String(err && err.message || err)));
    });
  }

  function renderSigmaTest(host, res) {
    var sum = el("p", "sigma-test-sum " + (res.matched ? "is-hit" : "is-miss"));
    sum.appendChild(el("strong", null, res.matched ? plural(res.matched, "event") + " matched" : "No event matched"));
    sum.appendChild(document.createTextNode(" \u00b7 " + plural(res.checked, "event") + " read from " +
      (res.files || []).join(", ") + ", " + res.in_scope + " in the rule's log source"));
    host.appendChild(sum);
    if (res.in_scope === 0 && res.checked) {
      host.appendChild(el("p", "tool-note is-warning", "None of the events belongs to the rule's log source " +
        "(event ids and channels are compared). Check that the sample is from the right log."));
    }
    (res.matches || []).forEach(function (m) {
      var d = el("details", "sigma-hit");
      var s = el("summary");
      s.appendChild(el("span", "mono", "#" + m.index));
      s.appendChild(el("span", "sigma-hit-sel", (m.selections || []).join(", ") || "matched"));
      var first = m.fields.CommandLine || m.fields.Image || m.fields.TargetFilename || m.fields.QueryName || "";
      if (first) s.appendChild(el("span", "sigma-hit-main mono", first));
      d.appendChild(s);
      var dl = el("dl", "sigma-hit-fields");
      Object.keys(m.fields).forEach(function (k) {
        dl.appendChild(el("dt", null, k));
        dl.appendChild(el("dd", "mono", m.fields[k]));
      });
      d.appendChild(dl);
      host.appendChild(d);
    });
    if (res.truncated) host.appendChild(el("p", "tool-note", "Only the first " + res.matches.length + " matches are listed."));
  }

  function renderTechChips() {
    var host = sed.dom.chips, entry = sed.dom.entry;
    Array.prototype.slice.call(host.querySelectorAll(".value-chip")).forEach(function (n) { host.removeChild(n); });
    sed.techs.forEach(function (t, k) {
      var chip = el("span", "value-chip tech-chip");
      var name = findTechnique(t);
      chip.title = name ? t + " " + name.name : t;
      chip.appendChild(el("span", "value-text", t));
      var x = el("button", "value-remove");
      x.type = "button";
      x.setAttribute("aria-label", "Remove technique " + t);
      x.appendChild(icon("close"));
      x.addEventListener("click", function () { removeTechChip(k); entry.focus(); });
      chip.appendChild(x);
      host.insertBefore(chip, entry);
    });
    entry.placeholder = sed.techs.length ? "Add an ID" : "Add a technique ID, e.g. T1059.001";
    entry.setAttribute("aria-label", "Add a technique ID");
  }

  function addTechChip() {
    var entry = sed.dom.entry;
    var id = entry.value.trim().toUpperCase();
    if (!id) return;
    if (!TECHNIQUE_ID.test(id)) {
      sed.dom.techErr.textContent = "“" + entry.value.trim() + "” isn't an ATT&CK technique ID. Use T1059 or T1059.001.";
      sed.dom.techErr.hidden = false;
      sed.dom.chips.classList.add("is-invalid");
      return;
    }
    entry.value = "";
    delete sed.removed[id];
    if (sed.techs.indexOf(id) === -1) sed.techs.push(id);
    sed.dirty = true;
    sed.dom.techErr.hidden = true;
    renderTechChips();
    schedulePreviewSigma();
  }

  function removeTechChip(k) {
    var id = sed.techs[k];
    sed.techs.splice(k, 1);
    sed.removed[id] = 1;
    sed.dirty = true;
    renderTechChips();
    schedulePreviewSigma();
  }

  // Tags that appear while typing join the chips once; a chip the user removed stays removed.
  function syncTagChips() {
    var added = false;
    tagIds(sed.text).forEach(function (t) {
      if (sed.seen[t]) return;
      sed.seen[t] = 1;
      if (!sed.removed[t] && sed.techs.indexOf(t) === -1) { sed.techs.push(t); added = true; }
    });
    if (added) { sed.dom.techErr.hidden = true; renderTechChips(); }
  }

  function showSigmaErrors(errors) {
    var ul = sed.dom.errors;
    ul.textContent = "";
    (errors || []).forEach(function (e) {
      var li = el("li");
      var m = /^(line \d+)(:?)([\s\S]*)$/.exec(e);
      if (m) { li.appendChild(el("span", "err-line", m[1])); li.appendChild(document.createTextNode(m[2] + m[3])); }
      else li.textContent = e;
      ul.appendChild(li);
    });
    ul.hidden = !(errors && errors.length);
    if (errors && errors.length) sed.dom.text.setAttribute("aria-invalid", "true");
    else sed.dom.text.removeAttribute("aria-invalid");
  }

  function showSigmaWarnings(warnings) {
    var ul = sed.dom.warnings;
    ul.textContent = "";
    (warnings || []).forEach(function (w) {
      var li = el("li");
      li.appendChild(icon("alert"));
      li.appendChild(el("span", null, w));
      ul.appendChild(li);
    });
    ul.hidden = !(warnings && warnings.length);
  }

  function sigmaHint(text) {
    var pb = sed.dom.preview;
    pb.textContent = "";
    pb.className = "preview-body is-hint";
    pb.appendChild(el("p", "preview-hint", text));
  }

  function schedulePreviewSigma(delay) {
    if (!sed) return;
    clearTimeout(sed.timer);
    sed.timer = setTimeout(runPreviewSigma, delay === undefined ? 250 : delay);
  }

  function runPreviewSigma() {
    runSigmaLint();
    if (!sed || !sed.dom.preview) return;
    var seq = ++sed.seq;   // first, so a preview still pending can't overwrite the hint below
    var current = sed;
    var v = currentVersion();
    if (!sed.text.trim()) {
      showSigmaErrors([]);
      showSigmaWarnings([]);
      sigmaHint("Paste a Sigma rule to see where it converts.");
      return;
    }
    if (!v) { sigmaHint("Choose a platform in the header to preview the query."); return; }
    if (!hasApi("preview_sigma")) { sigmaHint("Preview needs the Artemis desktop app."); return; }
    var pb = sed.dom.preview;
    pb.classList.add("is-busy");
    Promise.resolve(state.api.preview_sigma(sed.text, sed.techs.length ? sed.techs.slice() : null, v.id)).then(function (res) {
      if (sed !== current || seq !== sed.seq) return;
      pb.textContent = "";
      pb.className = "preview-body";
      if (!res || res.error) {
        pb.classList.add("is-error");
        var e = el("p", "preview-error");
        e.appendChild(icon("alert"));
        e.appendChild(el("span", null, (res && res.error) || "No answer from Artemis"));
        pb.appendChild(e);
        return;
      }
      showSigmaErrors(res.errors);
      showSigmaWarnings(res.warnings);
      if (res.errors && res.errors.length) {
        sigmaHint("Fix the rule's " + (res.errors.length === 1 ? "error" : "errors") + " to see where it converts.");
        return;
      }
      pb.appendChild(conversionList(res.conversion || {}));
      var qh = el("p", "sigma-query-head");
      qh.appendChild(el("span", "lang-badge", langOf(v)));
      qh.appendChild(el("span", null, "Query on " + v.label));
      pb.appendChild(qh);
      if (res.query) {
        var pre = el("pre", "query preview-query");
        var code = el("code");
        code.appendChild(highlightQuery(res.query, langOf(v)));
        pre.appendChild(code);
        pb.appendChild(pre);
      } else {
        var un = el("div", "unavailable");
        un.appendChild(icon("block"));
        var p = el("p");
        p.appendChild(el("strong", null, "Not available on " + v.label + ". "));
        p.appendChild(document.createTextNode(res.unavailable_reason || "No equivalent query."));
        un.appendChild(p);
        pb.appendChild(un);
      }
    }, function (err) {
      if (sed !== current || seq !== sed.seq) return;
      sigmaHint("Preview failed: " + (err && err.message ? err.message : err));
    });
  }

  function conversionList(conv) {
    var ul = el("ul", "conv-list");
    ul.setAttribute("aria-label", "Conversion per platform");
    versions().forEach(function (v) {
      var c = conv[v.id];
      var ok = !!(c && c.ok);
      var li = el("li", "conv-row " + (ok ? "is-ok" : "is-no") + (v.id === state.versionId ? " is-current" : ""));
      var mark = icon(ok ? "check" : "block");
      li.appendChild(mark);
      li.appendChild(el("span", "lang-badge", langOf(v)));
      li.appendChild(el("span", "conv-name", v.label));
      li.appendChild(el("span", "conv-why", ok ? "converts" : ((c && c.reason) || "no query")));
      ul.appendChild(li);
    });
    return ul;
  }

  function saveSigma(mode) {
    if (!sed || sed.saving) return;
    var ta = sed.dom.text;
    setFieldError(ta, "");
    sed.dom.formErr.hidden = true;
    if (sed.dom.entry.value.trim()) addTechChip();
    if (!sed.text.trim()) { setFieldError(ta, "Paste a Sigma rule first."); ta.focus(); return; }
    if (!sed.techs.length) {
      sed.dom.techErr.textContent = SIGMA_PICK_TECHNIQUE;
      sed.dom.techErr.hidden = false;
      sed.dom.chips.classList.add("is-invalid");
      sed.dom.entry.focus();
      return;
    }
    sed.saving = true;
    var btn = sed.dom.save;
    var label = sed.ruleId ? "Save changes" : "Save rule";
    btn.disabled = true;
    setButtonContent(btn, "check", "Saving…");
    var current = sed;
    // The chip list is always sent: a supplied list is authoritative (None would reset it to the tags).
    Promise.resolve(state.api.save_sigma(sed.text, sed.techs.slice(), mode, sed.ruleId || null)).then(function (res) {
      if (sed !== current) return;
      sed.saving = false;
      btn.disabled = false;
      setButtonContent(btn, "check", label);
      if (res && res.error && res.duplicate !== undefined && res.duplicate !== null) {
        sed.dom.dupText.textContent = "You already have a Sigma rule with id “" + res.duplicate + "”.";
        sed.dom.replaceBtn.hidden = !!sed.asCopy;   // a copy never overwrites the original
        sed.dom.dup.hidden = false;
        sed.dom.keepBoth.focus();
        return;
      }
      if (!res || res.error || !res.payload) {
        var why = (res && res.error) || "no answer from Artemis";
        // Parse errors are listed under the rule with their line numbers; don't repeat them here.
        sed.dom.formErr.textContent = /^line \d+/.test(why) ? "Not saved: fix the rule's errors listed under it." : "Not saved: " + why;
        sed.dom.formErr.hidden = false;
        schedulePreviewSigma(0);   // shows line-numbered parse errors under the rule
        return;
      }
      var editing = !!sed.ruleId;
      closeSigma();
      setPayload(res.payload);
      var msg = editing ? "Sigma rule updated" : res.replaced ? "Sigma rule replaced" : "Sigma rule saved";
      if (res.sigmahq_copy) msg += " as your copy of a SigmaHQ rule";
      var warnings = res.warnings || [];
      if (warnings.length) msg += ". " + warnings.join(". ");
      showToast(msg, warnings.length > 0);
    }, function (err) {
      if (sed !== current) return;
      sed.saving = false;
      btn.disabled = false;
      setButtonContent(btn, "check", label);
      sed.dom.formErr.textContent = "Not saved: " + (err && err.message ? err.message : err);
      sed.dom.formErr.hidden = false;
    });
  }

  function requestCloseSigma() {
    if (!sed) { hideDialog(els.sigmaEditor); return; }
    if (!sed.dom.dup.hidden) { sed.dom.dup.hidden = true; sed.dom.text.focus(); return; }
    if (sed.dirty && sed.dom.discard.hidden) { sed.dom.discard.hidden = false; sed.dom.keep.focus(); return; }
    closeSigma();
  }

  function closeSigma() {
    var back = sed && sed.returnFocus;
    if (sed) clearTimeout(sed.timer);
    sed = null;
    hideDialog(els.sigmaEditor);
    els.sigmaEditor.textContent = "";
    if (back && document.body.contains(back)) back.focus();
    else {
      var add = els.detail.querySelector(".add-sigma");
      if (add) add.focus();
    }
  }

  /* ---------- Rules library view (Techniques | Rules) ----------
     One windowed list per kind. Desktop: Api.list_rules pages (100 rows) fetched as the window scrolls.
     Exported page: payload.rules_embedded, filtered and sorted here in the same way as CardStore.list_rules. */

  var RULE_PAGE = 100, RULE_OVERSCAN = 8, RULE_CHUNK = 1000;
  var RULE_LEVELS = ["critical", "high", "medium", "low", "informational"];
  var RULE_STATUSES = ["stable", "test", "experimental", "deprecated", "unsupported"];
  var RULE_SOURCES = { yara: ["mine", "curated", "yara-forge"], sigma: ["mine", "sigmahq", "generated"] };
  var RULE_SOURCE_TEXT = { curated: "Curated", "yara-forge": "YARA Forge", mine: "Mine", sigmahq: "SigmaHQ",
    generated: "Generated by Artemis" };
  var RULE_ORDER = { yara: { mine: 0, curated: 1, "yara-forge": 2 }, sigma: { mine: 0, sigmahq: 1, generated: 2 } };
  var LEVEL_RANK = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
  var RULE_SORTS = [["name", "Sort by name"], ["technique", "Sort by technique"], ["source", "Sort by source"],
    ["level", "Sort by level"], ["modified", "Yours, recently changed first"]];
  var YARA_FILE_NAME = "artemis-yara-rules.yar";
  var SIGMA_ZIP_NAME = "artemis-sigma-rules.zip";
  var KIND_TEXT = { yara: "YARA", sigma: "Sigma" };

  function emptyRuleFilters() {
    return { source: [], level: [], status: [], tactic: "", technique: "", converts: "", compiled: "" };
  }

  function newKindState(kind) {
    return { kind: kind, query: "", hl: "", filters: emptyRuleFilters(), sort: "name", seq: 0, rowsSeq: -1,
             total: -1, rows: [], pending: {}, loading: false, error: null, cursor: -1, anchor: -1, sel: {}, selN: 0,
             openKey: null, scroll: 0, detail: {}, stale: true, qStart: 0, selecting: false };
  }

  var rv = { built: false, kind: "sigma", pool: {}, rowH: 0, dom: {}, overlay: false, filtersOpen: false,
             index: null, detailToken: 0, techListGen: -1, k: { yara: newKindState("yara"), sigma: newKindState("sigma") } };

  function K() { return rv.k[rv.kind]; }

  function rulesMode() {
    if (hasApi("list_rules")) return "api";
    return state.payload && state.payload.rules_embedded ? "embedded" : "wait";
  }

  function rulePillClass(kind, source) {
    if (kind === "yara") return "pill-yara-" + (source === "yara-forge" ? "forge" : source === "mine" ? "mine" : "curated");
    return "pill-sigma-" + (SIGMA_SOURCES[source] ? source : "generated");
  }

  function ruleCounts(kind) {
    var p = state.payload || {};
    var c = p.rules_counts && p.rules_counts[kind];
    if (c) {
      var n = 0;
      for (var s in c) if (Object.prototype.hasOwnProperty.call(c, s)) n += c[s] || 0;
      return { total: n, by: c };
    }
    var rows = (p.rules_embedded && p.rules_embedded[kind]) || [];
    var by = {};
    rows.forEach(function (r) { by[r.source] = (by[r.source] || 0) + 1; });
    return { total: rows.length, by: by };
  }

  function cmpStr(a, b) { return a < b ? -1 : a > b ? 1 : 0; }

  function techTactics(tid) {
    var t = list.byId[tid] || list.byId[String(tid).split(".")[0]];
    return (t && t.tactics) || [];
  }

  /* Exported page: an index over rules_embedded, rebuilt once per payload. */
  function embeddedIndex(kind) {
    if (!rv.index || rv.index.gen !== state.generation) rv.index = { gen: state.generation };
    if (rv.index[kind]) return rv.index[kind];
    var rows = (state.payload && state.payload.rules_embedded && state.payload.rules_embedded[kind]) || [];
    var byKey = {};
    var sigma = kind === "sigma";
    var entries = rows.map(function (r) {
      var name = sigma ? r.title : r.name;
      var techs = (sigma ? (r.resolved_techniques || r.techniques) : r.techniques) || [];
      var tactics = {};
      techs.forEach(function (t) { techTactics(t).forEach(function (n) { tactics[String(n).toLowerCase()] = 1; }); });
      var conv = {}, convList = [];
      if (sigma) {
        Object.keys(r.conversion || {}).forEach(function (t) {
          if (r.conversion[t] && r.conversion[t].ok) { conv[t] = 1; convList.push(t); }
        });
      }
      var row = { key: r.key, rule_id: r.rule_id, name: name, source: r.source, techniques: (r.techniques || []).slice(),
                  description: r.description || "", author: r.author, modified: r.modified || null,
                  level: sigma ? r.level : null, status: sigma ? r.status : null };
      if (sigma) {
        row.title = name;
        row.resolved_techniques = techs.slice();
        row.converts_on = convList;
        row.convert_error = r.convert_error || null;
      } else {
        row.compiled_ok = r.compiled_ok === undefined ? null : r.compiled_ok;
      }
      byKey[r.key] = r;
      var hay = [name || "", r.rule_id || ""].concat(r.techniques || [], techs, r.tags || [],
        [r.author || "", typeof r.text === "string" ? r.text : ""]).join("\n").toLowerCase();
      return { row: row, hay: hay, techs: techs, tactics: tactics, conv: conv, nameKey: String(name || "").toLowerCase(),
               minTech: techs.length ? techs.slice().sort()[0] : "￿" };
    });
    rv.index[kind] = { entries: entries, byKey: byKey, sorted: {} };
    return rv.index[kind];
  }

  function embeddedOrdered(kind, sort) {
    var ix = embeddedIndex(kind);
    if (ix.sorted[sort]) return ix.sorted[sort];
    var rank = RULE_ORDER[kind];
    function rk(e) { var v = rank[e.row.source]; return v === undefined ? 9 : v; }
    var base = ix.entries.slice().sort(function (a, b) {
      return cmpStr(a.nameKey, b.nameKey) || rk(a) - rk(b) || cmpStr(a.row.key, b.row.key);
    });
    var got = base;
    if (sort === "technique") got = base.slice().sort(function (a, b) { return cmpStr(a.minTech, b.minTech); });
    else if (sort === "source") got = base.slice().sort(function (a, b) { return rk(a) - rk(b); });
    else if (sort === "level") {
      got = base.slice().sort(function (a, b) {
        var la = LEVEL_RANK[String(a.row.level).toLowerCase()], lb = LEVEL_RANK[String(b.row.level).toLowerCase()];
        return (la === undefined ? 5 : la) - (lb === undefined ? 5 : lb);
      });
    } else if (sort === "modified") {
      var dated = base.filter(function (e) { return !!e.row.modified; }).sort(function (a, b) {
        return cmpStr(String(b.row.modified), String(a.row.modified));
      });
      got = dated.concat(base.filter(function (e) { return !e.row.modified; }));
    }
    ix.sorted[sort] = got;
    return got;
  }

  function embeddedList(k) {
    var f = k.filters, q = k.query.trim().toLowerCase();
    var src = f.source.length ? f.source : null;
    var sigma = k.kind === "sigma";
    var lv = sigma && f.level.length ? f.level : null;
    var st = sigma && f.status.length ? f.status : null;
    var tac = f.tactic ? f.tactic.toLowerCase() : "";
    var tech = f.technique ? f.technique.toUpperCase() : "";
    var conv = sigma && f.converts && state.versionId ? f.converts === "yes" : null;
    var comp = !sigma && f.compiled ? { yes: true, no: false, unknown: null }[f.compiled] : undefined;
    return embeddedOrdered(k.kind, k.sort).filter(function (e) {
      var r = e.row;
      if (src && src.indexOf(r.source) === -1) return false;
      if (lv && lv.indexOf(String(r.level).toLowerCase()) === -1) return false;
      if (st && st.indexOf(String(r.status).toLowerCase()) === -1) return false;
      if (comp !== undefined && r.compiled_ok !== comp) return false;
      if (conv !== null && !!e.conv[state.versionId] !== conv) return false;
      if (tac && !e.tactics[tac]) return false;
      if (tech && !e.techs.some(function (t) { return t === tech || t.indexOf(tech + ".") === 0; })) return false;
      return !q || e.hay.indexOf(q) !== -1;
    });
  }

  function apiRuleFilters(k) {
    var f = k.filters, out = {};
    if (f.source.length) out.source = f.source.slice();
    if (f.tactic) out.tactic = f.tactic;
    if (f.technique) out.technique = f.technique;
    if (k.kind === "sigma") {
      if (f.level.length) out.level = f.level.slice();
      if (f.status.length) out.status = f.status.slice();
      if (f.converts && state.versionId) out.converts_on = { target: state.versionId, value: f.converts === "yes" };
    } else if (f.compiled) {
      out.compiled = f.compiled;
    }
    return out;
  }

  function fetchRules(k, offset, limit) {
    if (rulesMode() === "embedded") {
      var all = embeddedList(k);
      return Promise.resolve({ total: all.length, items: all.slice(offset, offset + limit).map(function (e) { return e.row; }) });
    }
    return Promise.resolve().then(function () {
      return state.api.list_rules(k.kind, k.query, apiRuleFilters(k), k.sort, offset, limit);
    }).then(function (res) {
      if (!res || res.error || !Array.isArray(res.items)) throw new Error((res && res.error) || "list_rules returned no list");
      return res;
    });
  }

  /* Keys of rows lo..hi (inclusive) in the current order, fetching pages the window hasn't loaded. */
  function ruleKeysBetween(k, lo, hi) {
    var seq = k.seq;
    var missing = false;
    for (var i = lo; i <= hi; i++) if (!k.rows[i]) { missing = true; break; }
    if (!missing) return Promise.resolve(k.rows.slice(lo, hi + 1).map(function (r) { return r.key; }));
    var keys = [], chain = Promise.resolve();
    function chunk(off) {
      chain = chain.then(function () {
        return fetchRules(k, off, Math.min(RULE_CHUNK, hi - off + 1)).then(function (res) {
          if (seq !== k.seq) throw new Error("The list changed while selecting. Try again.");
          res.items.forEach(function (r) { keys.push(r.key); });
        });
      });
    }
    for (var off = lo; off <= hi; off += RULE_CHUNK) chunk(off);
    return chain.then(function () { return keys; });
  }

  /* Page p (100 rows). head > 0 asks only for the first `head` rows: a new search answers with just what
     fills the window (a smaller reply over the pywebview bridge); page 0 follows when the user scrolls. */
  function loadRulePage(k, p, head) {
    if (k.pending[p]) return;
    var seq = k.seq;
    if (!head) k.pending[p] = true;
    fetchRules(k, p * RULE_PAGE, head || RULE_PAGE).then(function (res) {
      if (seq !== k.seq) return;
      if (k.rowsSeq !== seq) { k.rows = []; k.rowsSeq = seq; }
      k.loading = false;
      k.error = null;
      k.total = res.total;
      if (head && head >= res.total) k.pending[p] = true;
      res.items.forEach(function (row, i) { k.rows[p * RULE_PAGE + i] = row; });
      if (K() === k && rv.built) { renderRuleRows(); renderRulesBar(); }
    }, function (err) {
      if (seq !== k.seq) return;
      // The page stays marked, so scrolling doesn't call again in a loop; Retry starts a fresh result set.
      k.loading = false;
      k.error = err && err.message ? err.message : String(err);
      if (K() === k && rv.built) { renderRuleRows(); renderRulesBar(); }
    });
  }

  /* New query, filters or sort (or a rebuilt payload when keepPlace): start a new result set. */
  function rulesQuery(keepPlace) {
    var k = K();
    k.seq++;
    k.pending = {};
    k.error = null;
    k.stale = false;
    k.hl = k.query.trim().toLowerCase();
    if (!keepPlace) { k.cursor = -1; k.anchor = -1; }
    var mode = rulesMode();
    if (mode === "wait") {
      k.rows = []; k.total = -1; k.loading = true;
      if (rv.built) { renderRuleRows(); renderRulesBar(); }
      return;
    }
    if (!keepPlace && rv.dom.scroll) rv.dom.scroll.scrollTop = 0;
    if (mode === "embedded") {
      k.rows = embeddedList(k).map(function (e) { return e.row; });
      k.rowsSeq = k.seq;
      k.total = k.rows.length;
      k.loading = false;
      renderRuleRows();
      renderRulesBar();
      return;
    }
    k.loading = k.rowsSeq === -1;
    if (rv.dom.scroll) rv.dom.scroll.setAttribute("aria-busy", "true");
    var h = ruleRowH();
    if (keepPlace && rv.dom.scroll) {
      var first = Math.floor(Math.max(0, rv.dom.scroll.scrollTop - rv.dom.canvas.offsetTop) / h);
      loadRulePage(k, Math.floor(first / RULE_PAGE));
    } else {
      var fit = rv.dom.scroll ? Math.ceil(rv.dom.scroll.clientHeight / h) + RULE_OVERSCAN + 4 : RULE_PAGE;
      loadRulePage(k, 0, Math.min(RULE_PAGE, Math.max(20, fit)));
    }
    if (rv.built) renderRulesBar();
  }

  function ruleRowH() {
    if (!rv.rowH && rv.dom.probe) rv.rowH = rv.dom.probe.getBoundingClientRect().height || 0;
    return rv.rowH || 54;
  }

  /* ---------- Rules view: list rows ---------- */

  function versionDots(row) {
    var wrap = el("span", "rule-dots");
    wrap.setAttribute("aria-hidden", "true");
    var on = {};
    (row.converts_on || []).forEach(function (t) { on[t] = 1; });
    var n = 0, total = 0;
    groupedVersions().forEach(function (g, gi) {
      if (gi) wrap.appendChild(el("span", "rule-dots-gap"));
      g.items.forEach(function (v) {
        total++;
        if (on[v.id]) n++;
        wrap.appendChild(el("span", "rule-dot" + (on[v.id] ? " is-ok" : "") + (v.id === state.versionId ? " is-current" : "")));
      });
    });
    wrap.title = "Converts on " + n + " of " + total + " platforms";
    return wrap;
  }

  function buildRuleRow(k, row, i) {
    var node = el("div", "rule-row");
    node.id = "rule-row-" + i;
    node.setAttribute("role", "option");
    node.dataset.index = String(i);
    node.setAttribute("aria-posinset", String(i + 1));
    node.setAttribute("aria-setsize", String(Math.max(0, k.total)));
    if (!row) {
      node.classList.add("is-placeholder");
      node.setAttribute("aria-busy", "true");
      node.appendChild(el("span", "rule-skel"));
      return node;
    }
    var sigma = k.kind === "sigma";
    var name = row.name || row.rule_id || "Untitled rule";
    node.dataset.key = row.key;
    node.dataset.source = row.source;
    var checked = !!k.sel[row.key];
    node.setAttribute("aria-selected", checked ? "true" : "false");
    if (checked) node.classList.add("is-checked");
    if (i === k.cursor) node.classList.add("is-cursor");
    if (row.key === k.openKey) node.classList.add("is-open");
    var cb = el("input", "rule-check");
    cb.type = "checkbox";
    cb.tabIndex = -1;
    cb.checked = checked;
    cb.setAttribute("aria-hidden", "true");   // the option's aria-selected carries the state
    node.appendChild(cb);
    var nameEl = el("span", "rule-name" + (sigma ? "" : " mono"));
    highlightInto(nameEl, name, k.hl);
    nameEl.title = name;
    node.appendChild(nameEl);
    var descText = row.description || (row.convert_error ? "No query conversion: " + row.convert_error : "");
    var desc = el("span", "rule-desc", descText || "No description");
    if (!descText) desc.classList.add("is-none");
    node.appendChild(desc);
    var pill = el("span", "pill rule-pill " + rulePillClass(k.kind, row.source),
      sigma ? (SIGMA_SOURCES[row.source] || row.source) : (YARA_SOURCES[row.source] || row.source));
    node.appendChild(pill);
    var techs = el("span", "rule-techs");
    var ids = row.techniques || [];
    ids.slice(0, 2).forEach(function (t) { techs.appendChild(el("span", "rule-tech", t)); });
    if (ids.length > 2) techs.appendChild(el("span", "rule-tech-more", "+" + (ids.length - 2)));
    if (!ids.length) techs.appendChild(el("span", "rule-tech-none", "none"));
    techs.title = ids.join(", ");
    node.appendChild(techs);
    var meta = el("span", "rule-meta");
    if (sigma) {
      var lvl = String(row.level || "").toLowerCase();
      var top = el("span", "rule-level" + (LEVELS[lvl] ? " level-" + lvl : ""), row.level || "no level");
      meta.appendChild(top);
      if (row.status) meta.appendChild(el("span", "rule-status", row.status));
      node.appendChild(meta);
      if (row.convert_error) {
        var nc = el("span", "rule-noconv", "no conversion");
        nc.title = row.convert_error;
        node.appendChild(nc);
      } else {
        node.appendChild(versionDots(row));
      }
    } else {
      var ok = row.compiled_ok;
      meta.classList.add("is-span");
      meta.appendChild(el("span", "rule-compiled " + (ok === true ? "is-ok" : ok === false ? "is-bad" : "is-unknown"),
        ok === true ? "compiles" : ok === false ? "doesn't compile" : "not checked"));
      node.appendChild(meta);
    }
    var label = name + ", " + (sigma ? SIGMA_SOURCES[row.source] || row.source : YARA_SOURCES[row.source] || row.source) +
      (ids.length ? ", " + ids.join(" ") : "") + (sigma && row.level ? ", level " + row.level : "");
    node.setAttribute("aria-label", label);
    return node;
  }

  function renderRuleRows() {
    var k = K(), d = rv.dom;
    if (!rv.built || !d.scroll) return;
    var n = Math.max(0, k.total);
    var h = ruleRowH();
    d.canvas.style.height = (n * h) + "px";
    var top = d.scroll.scrollTop - d.canvas.offsetTop;
    var first = Math.max(0, Math.floor(top / h) - RULE_OVERSCAN);
    var last = Math.min(n - 1, Math.ceil((top + d.scroll.clientHeight) / h) + RULE_OVERSCAN);
    var keep = {}, need = {}, api = rulesMode() === "api";
    for (var i = first; i <= last; i++) {
      var row = k.rows[i];
      if (!row && api) need[Math.floor(i / RULE_PAGE)] = 1;
      var sig = k.kind + "|" + (row ? row.key : "") + "|" + (row && k.sel[row.key] ? 1 : 0) + "|" + (i === k.cursor ? 1 : 0) +
        "|" + (row && row.key === k.openKey ? 1 : 0) + "|" + k.hl + "|" + state.versionId;
      var node = rv.pool[i];
      if (!node || node._sig !== sig) {
        var fresh = buildRuleRow(k, row, i);
        fresh._sig = sig;
        if (node) d.canvas.replaceChild(fresh, node); else d.canvas.appendChild(fresh);
        node = fresh;
        rv.pool[i] = node;
      }
      node.style.transform = "translateY(" + (i * h) + "px)";
      keep[i] = 1;
    }
    Object.keys(rv.pool).forEach(function (i) {
      if (!keep[i]) { if (rv.pool[i].parentNode) d.canvas.removeChild(rv.pool[i]); delete rv.pool[i]; }
    });
    Object.keys(need).forEach(function (p) { loadRulePage(k, Number(p)); });
    var cur = k.cursor >= 0 && rv.pool[k.cursor];
    if (cur) d.scroll.setAttribute("aria-activedescendant", cur.id); else d.scroll.removeAttribute("aria-activedescendant");
    d.scroll.setAttribute("aria-label", KIND_TEXT[k.kind] + " rules" + (k.total >= 0 ? ", " + k.total : ""));
    renderRuleEmpty(k);
    d.canvas.dataset.query = k.rowsSeq === k.seq ? k.query : "\u0000pending";
    d.scroll.setAttribute("aria-busy", k.rowsSeq !== k.seq || k.loading ? "true" : "false");
    if (k.rowsSeq === k.seq && k.qStart) {
      d.canvas.dataset.ms = (performance.now() - k.qStart).toFixed(1);
      k.qStart = 0;
    }
  }

  function anyRuleFilter(k) {
    var f = k.filters;
    return !!(f.source.length || f.level.length || f.status.length || f.tactic || f.technique || f.converts || f.compiled);
  }

  function renderRuleEmpty(k) {
    var box = rv.dom.empty;
    box.textContent = "";
    var show = true;
    var someRows = k.total > 0 && k.rowsSeq === k.seq && k.rows.length > 0;
    if (k.error && !someRows) {
      box.setAttribute("role", "alert");
      box.appendChild(el("p", "rules-empty-title", "Couldn't load " + KIND_TEXT[k.kind] + " rules"));
      box.appendChild(el("p", "rules-empty-text", k.error + ". This doesn't mean there are none."));
      box.appendChild(button("", "retry", "Retry", function () { rulesQuery(false); }));
    } else if (k.total < 0 || k.loading) {
      box.removeAttribute("role");
      box.appendChild(el("p", "rules-empty-text", "Loading " + KIND_TEXT[k.kind] + " rules…"));
    } else if (k.total === 0) {
      box.removeAttribute("role");
      var q = k.query.trim();
      var totalAll = ruleCounts(k.kind).total;
      box.appendChild(el("p", "rules-empty-title", !totalAll ? "No " + KIND_TEXT[k.kind] + " rules yet"
        : q ? "No rules match “" + q + "”" : "No rules match these filters"));
      if (totalAll && (q || anyRuleFilter(k))) {
        box.appendChild(el("p", "rules-empty-text", "Search looks at names, IDs, techniques, tags, authors and rule text."));
        box.appendChild(button("", "close", "Clear search and filters", function () { resetRuleFilters(true); }));
      } else if (!totalAll && hasApi(k.kind === "yara" ? "save_yara_multi" : "save_sigma")) {
        box.appendChild(el("p", "rules-empty-text", "Add a rule you trust and it shows here and under its techniques."));
      }
    } else {
      show = false;
    }
    box.hidden = !show;
    // The message box isn't an option: while it shows, the list is a plain group.
    rv.dom.scroll.setAttribute("role", show ? "group" : "listbox");
    if (show) rv.dom.scroll.removeAttribute("aria-multiselectable");
    else rv.dom.scroll.setAttribute("aria-multiselectable", "true");
  }

  /* ---------- Rules view: toolbar, selection bar, tabs ---------- */

  function renderRulesTabs() {
    ["yara", "sigma"].forEach(function (kind) {
      var tab = rv.dom.tabs[kind];
      var n = ruleCounts(kind).total;
      tab.setAttribute("aria-selected", kind === rv.kind ? "true" : "false");
      tab.tabIndex = kind === rv.kind ? 0 : -1;
      tab.querySelector(".tab-count").textContent = n.toLocaleString("en-US");
      tab.querySelector(".tab-sub").textContent = plural(n, "rule").replace(/^\d+/, n.toLocaleString("en-US")) +
        (kind === "yara" ? " · file and memory" : " · detection YAML");
      tab.setAttribute("aria-label", KIND_TEXT[kind] + ", " + n + " rules");
    });
  }

  function renderRulesBar() {
    var k = K(), d = rv.dom;
    if (!rv.built) return;
    var bar = d.status;
    bar.textContent = "";
    var all = ruleCounts(k.kind).total;
    d.sortWrap.hidden = k.selN > 0;   // the selection bar takes the toolbar: no wrap, no jump (M-1)
    if (k.error && k.total > 0 && k.rows.length) {
      // A later page failed: say so here (the rows already shown stay); Retry asks again from this place.
      var fe = el("span", "rules-error");
      fe.setAttribute("role", "alert");
      fe.appendChild(icon("alert"));
      fe.appendChild(el("span", null, "Some rules didn't load: " + k.error));
      bar.appendChild(fe);
      bar.appendChild(button("button-ghost", "retry", "Retry", function () { rulesQuery(true); }));
    }
    if (k.selN > 0) {
      bar.classList.add("is-selecting");
      var n = el("span", "rules-selected");
      n.appendChild(el("strong", null, k.selN.toLocaleString("en-US")));
      n.appendChild(document.createTextNode(" selected"));
      bar.appendChild(n);
      var dl = button("button-primary rules-download", "download",
        k.kind === "yara" ? "Download .yar" : "Download .zip", function () { downloadSelected(dl); });
      dl.title = k.kind === "yara" ? "One .yar file: rules de-duplicated by name, imports once, licences in a header"
        : "A .zip of .yml files, one per rule, plus LICENSES.txt";
      bar.appendChild(dl);
      bar.appendChild(button("button-ghost rules-clear", "close", "Clear", function () { clearRuleSelection(); }));
    } else {
      bar.classList.remove("is-selecting");
      var count = el("span", "rules-count");
      if (k.total < 0) count.textContent = "Loading…";
      else {
        count.appendChild(el("strong", null, k.total.toLocaleString("en-US")));
        count.appendChild(document.createTextNode(k.total === all ? (k.total === 1 ? " rule" : " rules")
          : " of " + all.toLocaleString("en-US") + " rules"));
      }
      bar.appendChild(count);
    }
    if (k.total > 0 && k.selN < k.total) {
      var sa = button("button-ghost rules-select-all", "check",
        k.selecting ? "Selecting…" : "Select all " + k.total.toLocaleString("en-US") + (k.total === all ? "" : " filtered"),
        function () { selectAllFiltered(); });
      sa.disabled = k.selecting;
      bar.appendChild(sa);
    }
    d.headCheck.checked = k.total > 0 && k.selN >= k.total;
    d.headCheck.indeterminate = k.selN > 0 && k.selN < k.total;
    d.add.hidden = !hasApi(k.kind === "yara" ? "save_yara_multi" : "save_sigma");
    d.importBtn.hidden = !hasApi("bulk_parse");
    setButtonContent(d.add, "plus", k.kind === "yara" ? "Add YARA" : "Add Sigma");
    d.add.title = k.kind === "yara" ? "Add your own YARA rules and file them under techniques"
      : "Add your own Sigma rule; Artemis converts it for every platform it can";
    d.filtersButton.querySelector(".button-label").textContent = anyRuleFilter(k) ? "Filters on" : "Filters";
  }

  function toggleRuleSel(k, key, on) {
    var has = !!k.sel[key];
    var want = on === undefined ? !has : on;
    if (want && !has) { k.sel[key] = true; k.selN++; }
    else if (!want && has) { delete k.sel[key]; k.selN--; }
  }

  function clearRuleSelection() {
    var k = K();
    k.sel = {};
    k.selN = 0;
    k.anchor = -1;
    renderRuleRows();
    renderRulesBar();
  }

  function selectRuleRange(k, a, b, on) {
    var lo = Math.min(a, b), hi = Math.max(a, b);
    return ruleKeysBetween(k, lo, hi).then(function (keys) {
      keys.forEach(function (key) { toggleRuleSel(k, key, on); });
      if (K() === k) { renderRuleRows(); renderRulesBar(); }
    }, function (err) { showToast("Couldn't select those rules: " + (err && err.message ? err.message : err), true); });
  }

  function selectAllFiltered() {
    var k = K();
    if (k.total <= 0 || k.selecting) return;
    k.selecting = true;
    renderRulesBar();
    selectRuleRange(k, 0, k.total - 1, true).then(function () { k.selecting = false; if (K() === k) renderRulesBar(); });
  }

  /* ---------- Rules view: downloads ---------- */

  function downloadBlob(name, blob) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  var CRC_TABLE = null;

  function crc32(bytes) {
    if (!CRC_TABLE) {
      CRC_TABLE = new Uint32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var b = 0; b < 8; b++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1;
        CRC_TABLE[n] = c >>> 0;
      }
    }
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  /* A stored (no compression) zip: local header + data per file, then the central directory and its end record.
     Names are UTF-8 (flag bit 11). files: [{name, data: Uint8Array}] -> Uint8Array. */
  function storedZip(files) {
    var enc = new TextEncoder();
    var now = new Date();
    var time = (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
    var date = ((Math.max(1980, now.getFullYear()) - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();
    var parts = [], central = [], offset = 0;
    files.forEach(function (f) {
      var name = enc.encode(f.name), crc = crc32(f.data), size = f.data.length;
      var lh = new DataView(new ArrayBuffer(30));
      lh.setUint32(0, 0x04034b50, true);
      lh.setUint16(4, 20, true);          // version needed
      lh.setUint16(6, 0x0800, true);      // UTF-8 names
      lh.setUint16(8, 0, true);           // stored
      lh.setUint16(10, time, true);
      lh.setUint16(12, date, true);
      lh.setUint32(14, crc, true);
      lh.setUint32(18, size, true);
      lh.setUint32(22, size, true);
      lh.setUint16(26, name.length, true);
      lh.setUint16(28, 0, true);
      parts.push(new Uint8Array(lh.buffer), name, f.data);
      var ch = new DataView(new ArrayBuffer(46));
      ch.setUint32(0, 0x02014b50, true);
      ch.setUint16(4, 20, true);
      ch.setUint16(6, 20, true);
      ch.setUint16(8, 0x0800, true);
      ch.setUint16(10, 0, true);
      ch.setUint16(12, time, true);
      ch.setUint16(14, date, true);
      ch.setUint32(16, crc, true);
      ch.setUint32(20, size, true);
      ch.setUint32(24, size, true);
      ch.setUint16(28, name.length, true);
      ch.setUint32(42, offset, true);     // extra, comment, disk, attributes stay 0
      central.push(new Uint8Array(ch.buffer), name);
      offset += 30 + name.length + size;
    });
    var cdSize = 0;
    central.forEach(function (p) { cdSize += p.length; });
    var end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true);
    end.setUint16(8, files.length, true);
    end.setUint16(10, files.length, true);
    end.setUint32(12, cdSize, true);
    end.setUint32(16, offset, true);
    var all = parts.concat(central, [new Uint8Array(end.buffer)]);
    var total = 0;
    all.forEach(function (p) { total += p.length; });
    var out = new Uint8Array(total), at = 0;
    all.forEach(function (p) { out.set(p, at); at += p.length; });
    return out;
  }

  /* pure:yara-file */
  /* The exported page's .yar, built like Api.download_rules (_yara_file, Ruling T8-R1): rules unique by name,
     each helper (private) rule they use included once, imports hoisted once, a credits header. A rule whose
     name, or whose helper's name, is taken by different text is left out and listed. Self-contained so a
     test can run it under node. */
  var APP_TITLE = "Artemis Threat Hunter";

  function oneLine(v) { return v === null || v === undefined || v === "" ? "" : String(v).replace(/[\r\n]+/g, " ").trim(); }

  function ruleCredit(r) {
    var parts = ["source " + r.source, "licence " + (oneLine(r.license) || "not stated")];
    if (r.author) parts.push("author " + oneLine(r.author));
    if (r.reference) parts.push(oneLine(r.reference));
    return parts.join(", ");
  }

  function utcStamp() {
    var d = new Date();
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getUTCFullYear() + "-" + p(d.getUTCMonth() + 1) + "-" + p(d.getUTCDate()) + " " + p(d.getUTCHours()) + ":" +
      p(d.getUTCMinutes()) + " UTC";
  }

  // A row without own_text (an older export): split import lines off its text.
  function yaraParts(r) {
    if (r.own_text) return { own: r.own_text, imports: r.imports || [] };   // Python: own_text or text
    var imports = [], keep = [];
    String(r.text || "").split("\n").forEach(function (line) {
      var m = /^\s*import\s+"([^"]+)"\s*\r?$/.exec(line);
      if (m) { if (imports.indexOf(m[1]) === -1) imports.push(m[1]); } else keep.push(line);
    });
    return { own: keep.join("\n"), imports: imports };
  }

  function yarFile(rules) {
    var imports = [], blocks = {}, order = [], selected = [], helpers = [], leftOut = [];
    function has(n) { return Object.prototype.hasOwnProperty.call(blocks, n); }
    function put(n, t) { if (!has(n)) order.push(n); blocks[n] = t; }
    rules.forEach(function (r) {
      var parts = yaraParts(r), own = parts.own;
      var deps = (r.depends_on || []).map(function (d, i) { return [d, (r.deps_text || [])[i]]; });
      if (has(r.name) && blocks[r.name] !== own) {
        leftOut.push([r.name, "another rule named " + r.name + " is included"]);
        return;
      }
      var clash = null;
      deps.forEach(function (p) { if (clash === null && has(p[0]) && blocks[p[0]] !== p[1]) clash = p[0]; });
      if (clash !== null) {
        leftOut.push([r.name, "it depends on its own rule " + clash + ", and a different rule " + clash + " is included"]);
        return;
      }
      parts.imports.forEach(function (m) { if (imports.indexOf(m) === -1) imports.push(m); });
      deps.forEach(function (p) { if (!has(p[0])) { put(p[0], p[1]); helpers.push(p[0]); } });
      if (has(r.name)) {   // already here as another rule's helper (same text): now selected too
        var hi = helpers.indexOf(r.name);
        if (hi !== -1) helpers.splice(hi, 1);
        if (selected.some(function (x) { return x.name === r.name; })) return;
      }
      put(r.name, own);
      selected.push(r);
    });
    var count = selected.length + " YARA rule(s)" + (helpers.length ? " and " + helpers.length + " helper rule(s) they use" : "");
    var head = ["// " + APP_TITLE + " — " + count + ", downloaded " + utcStamp(),
                "// Each rule keeps its own licence. Rule — source, licence, author, reference:"];
    selected.forEach(function (r) { head.push("//   " + r.name + " — " + ruleCredit(r)); });
    if (helpers.length) head.push("// Helper rules included because a rule above uses them: " + helpers.join(", "));
    leftOut.forEach(function (x) { head.push("// Left out: " + x[0] + " — " + x[1] + " (a YARA ruleset needs unique names)"); });
    var out = head.join("\n") + "\n\n";
    if (imports.length) out += imports.map(function (m) { return "import \"" + m + "\"\n"; }).join("") + "\n";
    return out + order.map(function (n) { return String(blocks[n]).replace(/^[\r\n]+|[\r\n]+$/g, ""); }).join("\n\n") + "\n";
  }
  /* end pure:yara-file */

  function zipStem(r) {
    var rid = String(r.rule_id || "");
    var s = rid ? rid : String(r.title || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "rule";
    s = s.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 100).replace(/[. ]+$/, "");
    if (!s || s.charAt(0) === ".") s = "_" + s;
    if (/^(con|prn|aux|nul|com\d|lpt\d)$/i.test(s.split(".")[0])) s = "_" + s;
    return s;
  }

  /* Exported page: a .zip of <rule id>.yml (exact text) plus LICENSES.txt. Rules without text are listed, not zipped. */
  function sigmaZip(rules) {
    var enc = new TextEncoder();
    var used = { "licenses.txt": 1 }, files = [], missing = [];
    var lines = [APP_TITLE + " — Sigma rules and their licences", ""];
    rules.forEach(function (r) {
      if (typeof r.text !== "string") { missing.push(r); return; }
      var stem = zipStem(r), name = stem + ".yml", n = 2;
      while (used[name.toLowerCase()]) { name = stem + "-" + n + ".yml"; n++; }
      used[name.toLowerCase()] = 1;
      files.push({ name: name, data: enc.encode(r.text) });
      lines.push(name + ": " + oneLine(r.title) + " — " + ruleCredit(r));
    });
    if (missing.length) {
      lines.push("", "Left out (" + SIGMA_TEXT_MISSING.toLowerCase() + "):");
      missing.forEach(function (r) { lines.push("  " + oneLine(r.title) + " (" + (r.rule_id || "no id") + ")"); });
    }
    if (rules.some(function (r) { return r.source === "sigmahq"; })) {
      lines.push("", "SigmaHQ rules: Detection Rule License (DRL) 1.1, https://github.com/SigmaHQ/sigma");
    }
    files.push({ name: "LICENSES.txt", data: enc.encode(lines.join("\n") + "\n") });
    return { bytes: storedZip(files), count: files.length - 1, missing: missing.length };
  }

  function downloadSelected(btn) {
    var k = K();
    var keys = Object.keys(k.sel);
    if (!keys.length) return;
    var kind = k.kind;
    if (rulesMode() === "api") {
      if (!hasApi("download_rules")) { showToast("This window can't save rule files", true); return; }
      btn.disabled = true;
      Promise.resolve().then(function () { return state.api.download_rules(kind, keys); }).then(function (res) {
        btn.disabled = false;
        if (!res || res.cancelled) return;
        if (res.error) { showToast("Couldn't save the rules: " + res.error, true); return; }
        var missing = Array.isArray(res.missing) ? res.missing : [];
        missing.forEach(function (x) { toggleRuleSel(k, x, false); });
        if (missing.length && K() === k) { renderRuleRows(); renderRulesBar(); }
        showToast("Saved " + plural(keys.length - missing.length, KIND_TEXT[kind] + " rule") + (res.saved ? " to " + res.saved : "") +
          (missing.length ? ". " + plural(missing.length, "rule") + (missing.length === 1 ? " no longer exists and was" : " no longer exist and were") +
            " skipped" : ""), missing.length > 0);
      }, function (err) {
        btn.disabled = false;
        showToast("Couldn't save the rules: " + (err && err.message ? err.message : err), true);
      });
      return;
    }
    var ix = embeddedIndex(kind);
    var order = embeddedOrdered(kind, "name");
    var rules = order.filter(function (e) { return k.sel[e.row.key]; }).map(function (e) { return ix.byKey[e.row.key]; });
    if (kind === "yara") {
      downloadBlob(YARA_FILE_NAME, new Blob([yarFile(rules)], { type: "text/plain;charset=utf-8" }));
      showToast("Downloaded " + plural(rules.length, "YARA rule") + " as " + YARA_FILE_NAME);
      return;
    }
    var z = sigmaZip(rules);
    if (!z.count) { showToast("None of the selected rules has its text in this export", true); return; }
    downloadBlob(SIGMA_ZIP_NAME, new Blob([z.bytes], { type: "application/zip" }));
    showToast("Downloaded " + plural(z.count, "Sigma rule") + " as " + SIGMA_ZIP_NAME +
      (z.missing ? "; " + z.missing + " left out: " + SIGMA_TEXT_MISSING.toLowerCase() : ""), z.missing > 0);
  }

  /* ---------- Rules view: detail pane ---------- */

  function loadRuleFull(kind, key) {
    var k = rv.k[kind];
    if (Object.prototype.hasOwnProperty.call(k.detail, key)) return Promise.resolve(k.detail[key]);
    var generation = state.generation;
    var p;
    if (rulesMode() === "api") {
      p = Promise.resolve().then(function () { return state.api.get_rule(kind, key); }).then(function (res) {
        if (!res || res.error || !res.rule) throw new Error((res && res.error) || "get_rule returned no rule");
        return res.rule;
      });
    } else {
      var r = embeddedIndex(kind).byKey[key];
      p = r ? Promise.resolve(r) : Promise.reject(new Error("rule " + key + " not found"));
    }
    return p.then(function (rule) {
      if (generation === state.generation) k.detail[key] = rule;
      return rule;
    });
  }

  function openRule(key, reveal) {
    var k = K();
    k.openKey = key;
    renderRuleRows();
    renderRuleDetail();
    if (reveal && drawerMode()) setRulesOverlay(true);
  }

  function setRulesOverlay(open) {
    open = !!open && drawerMode();
    rv.overlay = open;
    document.documentElement.classList.toggle("rules-detail-open", open);
    if (rv.dom.main) rv.dom.main.inert = open;
    if (rv.dom.filters) rv.dom.filters.inert = open;
    if (open) {
      var t = rv.dom.detail.querySelector(".rd-close") || rv.dom.detail;
      setTimeout(function () { if (rv.overlay) t.focus({ preventScroll: true }); }, 0);
    } else if (rv.built && state.view === "rules") {
      rv.dom.scroll.focus({ preventScroll: true });
    }
  }

  function setRulesFilters(open) {
    open = !!open && document.documentElement.classList.contains("stack");
    rv.filtersOpen = open;
    document.documentElement.classList.toggle("rules-filters-open", open);
    if (rv.dom.main) rv.dom.main.inert = open;
    rv.dom.filtersButton.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) rv.dom.search.focus();
    else rv.dom.filtersButton.focus({ preventScroll: true });
  }

  function openTechnique(tid, versionId) {
    if (versionId && (versionId !== state.versionId || state.ruleView)) chooseVersion(versionId);
    setRulesOverlay(false);
    setView("techniques");
    var t = findTechnique(tid) || findTechnique(String(tid).split(".")[0]);
    if (!t) { showToast(tid + " isn't in the technique list", true); return; }
    selectTechnique(t.id, true);
    els.content.focus({ preventScroll: true });
  }

  function ruleTechniqueTarget(tid) {
    if (findTechnique(tid)) return tid;
    var parent = String(tid).split(".")[0];
    return findTechnique(parent) ? parent : null;
  }

  function rdFact(dl, term, value, cls) {
    var row = el("div", "rd-fact");
    row.appendChild(el("dt", null, term));
    var dd = el("dd", cls || null, value);
    row.appendChild(dd);
    dl.appendChild(row);
    return dd;
  }

  function rdSection(host, title) {
    var s = el("section", "rd-section");
    s.appendChild(el("h3", "rd-h", title));
    host.appendChild(s);
    return s;
  }

  function ruleIsMine(kind, rule) {
    if (rule.source !== "mine") return false;
    if (kind === "yara") return hasApi("save_yara_multi") && hasApi("replace_yara") && hasApi("delete_yara_everywhere");
    return sigmaEditable(rule) && !!rule.rule_id;
  }

  /* One Api call that deletes the rule from every technique or, if any refuses, from none (Ruling T8-R2). */
  function deleteYaraEverywhere(rule) {
    var techs = (rule.techniques || []).slice();
    return Promise.resolve(state.api.delete_yara_everywhere(rule.name, techs)).then(function (res) {
      if (res && res.error && res.payload) {
        setPayload(res.payload);
        showToast("Not deleted: " + res.error + ". “" + rule.name + "” is still filed under " + techs.join(", ") + ".", true);
      }
      return res;
    });
  }

  function renderRuleDetail() {
    var host = rv.dom.detailBody;
    if (!host) return;
    var k = K(), kind = rv.kind;
    var token = ++rv.detailToken;
    host.textContent = "";
    if (!k.openKey) {
      var e = el("div", "rd-empty");
      e.appendChild(icon(kind === "yara" ? "scan" : "file"));
      e.appendChild(el("p", "rd-empty-title", "Pick a rule"));
      e.appendChild(el("p", "rd-empty-text", "Its full text, where it's mapped" +
        (kind === "sigma" ? ", and where it converts" : "") + " show here. ↑ ↓ move through the list, Space selects."));
      host.appendChild(e);
      return;
    }
    host.appendChild(el("p", "loading rd-loading", "Loading rule…"));
    var key = k.openKey;
    loadRuleFull(kind, key).then(function (rule) {
      if (token !== rv.detailToken) return;
      host.textContent = "";
      host.appendChild(ruleDetail(kind, rule));
    }, function (err) {
      if (token !== rv.detailToken) return;
      host.textContent = "";
      var box = el("div", "load-error");
      box.setAttribute("role", "alert");
      box.appendChild(icon("alert"));
      var b = el("div", "load-error-body");
      b.appendChild(el("p", "load-error-title", "Couldn't open this rule"));
      b.appendChild(el("p", "load-error-text", (err && err.message ? err.message + ". " : "") +
        "It may have been deleted; pick another rule."));
      box.appendChild(b);
      host.appendChild(box);
    });
  }

  function ruleDetail(kind, rule) {
    var sigma = kind === "sigma";
    var name = (sigma ? rule.title : rule.name) || rule.rule_id || "Untitled rule";
    var node = el("article", "rd");
    node.dataset.source = rule.source;
    var head = el("header", "rd-head");
    var kick = el("p", "rd-kicker");
    kick.appendChild(el("span", "lang-badge " + (sigma ? "lang-sigma" : "lang-yara"), KIND_TEXT[kind]));
    var src = el("span", "pill " + rulePillClass(kind, rule.source),
      sigma ? (SIGMA_SOURCES[rule.source] || rule.source) : (YARA_SOURCES[rule.source] || rule.source));
    kick.appendChild(src);
    if (sigma && rule.level) {
      var lvl = String(rule.level).toLowerCase();
      kick.appendChild(el("span", "rule-level" + (LEVELS[lvl] ? " level-" + lvl : ""), rule.level));
    }
    if (sigma && rule.status) kick.appendChild(el("span", "rule-status", rule.status));
    head.appendChild(kick);
    var close = iconButton("close", "Close rule", function () { setRulesOverlay(false); });
    close.classList.add("rd-close");
    head.appendChild(close);
    head.appendChild(el("h2", "rd-title" + (sigma ? "" : " mono"), name));
    if (rule.description) head.appendChild(el("p", "rd-desc", rule.description));
    node.appendChild(head);

    var text = typeof rule.text === "string" ? rule.text : null;
    var actions = el("div", "rd-actions");
    var confirmHost = el("div", "rd-confirm");   // Delete is confirmed here, next to the button
    if (text !== null) {
      var copy = button("", "copy", "Copy", function () { copyWithFeedback(copy, text, "copy", "Copy"); });
      copy.setAttribute("aria-label", "Copy rule " + name);
      actions.appendChild(copy);
      var save = button("", "download", sigma ? "Download .yml" : "Download .yar", function () {
        if (sigma) saveYmlFile(rule); else saveYarFile(rule);
      });
      actions.appendChild(save);
    }
    var techs = rule.techniques || [];
    var first = null;
    for (var i = 0; i < techs.length && !first; i++) first = ruleTechniqueTarget(techs[i]);
    if (!first && sigma) (rule.resolved_techniques || []).forEach(function (t) { if (!first) first = ruleTechniqueTarget(t); });
    var openBtn = button("", "target", "Open technique", function () { openTechnique(first); });
    openBtn.disabled = !first;
    openBtn.title = first ? "Show " + first + " with its queries" : "None of this rule's techniques is in the list";
    actions.appendChild(openBtn);
    if (ruleIsMine(kind, rule)) {
      var firstTech = first ? findTechnique(first) : null;
      var edit = button("button-mine", "edit", "Edit", function () {
        if (sigma) editSigma(rule.rule_id, false, edit, firstTech);
        else openYaraLibraryEditor({ rule: rule, returnFocus: edit });
      });
      actions.appendChild(edit);
      var dup = button("", "copy", "Duplicate", function () {
        if (sigma) editSigma(rule.rule_id, true, dup, firstTech);
        else openYaraLibraryEditor({ rule: rule, asCopy: true, returnFocus: dup });
      });
      actions.appendChild(dup);
      var del = button("button-danger", "trash", "Delete", function () {
        confirmDelete(confirmHost, sigma ? {
          text: "Delete your Sigma rule “" + name + "”? It goes from every technique and platform.",
          action: "Delete rule",
          run: function () { return state.api.delete_sigma(rule.rule_id); },
          done: function () { forgetRule(kind, rule.key); showToast("Sigma rule deleted"); }
        } : {
          text: "Delete your YARA rule “" + name + "”? It goes from " + plural(techs.length, "technique") + ".",
          action: "Delete rule",
          run: function () { return deleteYaraEverywhere(rule); },
          done: function () { forgetRule(kind, rule.key); showToast("YARA rule deleted"); }
        });
      });
      del.classList.add("rd-delete");
      actions.appendChild(del);
    }
    node.appendChild(actions);
    node.appendChild(confirmHost);

    // Mapping: one line per technique, with the reason it is filed there.
    var ms = rdSection(node, "Mapped to");
    var ul = el("ul", "rd-map");
    if (!techs.length) ul.appendChild(el("li", "rd-none", "No technique"));
    techs.forEach(function (t) {
      var li = el("li");
      var target = ruleTechniqueTarget(t);
      var b = el("button", "rd-tech mono", t);
      b.type = "button";
      b.disabled = !target;
      b.title = target ? "Open " + target : t + " isn't in the technique list";
      b.addEventListener("click", function () { openTechnique(target); });
      li.appendChild(b);
      var tech = target && findTechnique(target);
      li.appendChild(el("span", "rd-tech-name", tech ? tech.name + (target !== t ? " (filed under " + target + ")" : "") : "not in the list"));
      var why = sigma ? ((rule.mapping || {})[t] || "") : (rule.mapping || "");
      li.appendChild(el("span", "rd-why", why || "reason not recorded"));
      ul.appendChild(li);
    });
    ms.appendChild(ul);

    if (sigma) {
      var cs = rdSection(node, "Conversion");
      if (rule.convert_error) {
        var bad = el("div", "unavailable sigma-skip");
        bad.appendChild(icon("block"));
        var bp = el("p");
        bp.appendChild(el("strong", null, "No query conversion. "));
        bp.appendChild(document.createTextNode(rule.convert_error));
        bad.appendChild(bp);
        cs.appendChild(bad);
      } else {
        cs.appendChild(ruleConversion(rule, first));
      }
    } else if (rule.compiled_ok === false) {
      var yb = el("div", "unavailable yara-bad");
      yb.appendChild(icon("alert"));
      yb.appendChild(el("p", null, "yara-python couldn't compile this rule. Check it before you run it."));
      node.appendChild(yb);
    }

    var rs = rdSection(node, "Rule");
    if (text !== null) {
      var wrap = el("div", "query-block");
      var bar = el("div", "query-bar");
      bar.appendChild(el("span", "lang-badge " + (sigma ? "lang-sigma" : "lang-yara"), KIND_TEXT[kind]));
      bar.appendChild(el("span", "query-meta", plural(text ? text.split("\n").length : 0, "line")));
      wrap.appendChild(bar);
      var pre = el("pre", "query rd-code " + (sigma ? "sigma-code" : "yara-code"));
      pre.tabIndex = 0;
      pre.setAttribute("aria-label", KIND_TEXT[kind] + " rule " + name);
      var code = el("code");
      code.appendChild(sigma ? highlightSigma(text) : highlightYara(text));
      pre.appendChild(code);
      wrap.appendChild(pre);
      rs.appendChild(wrap);
    } else {
      var miss = el("p", "sigma-missing");
      miss.appendChild(icon("file"));
      miss.appendChild(el("span", null, SIGMA_TEXT_MISSING));
      rs.appendChild(miss);
    }

    var ds = rdSection(node, "Details");
    var dl = el("dl", "rd-facts");
    var unset = "not stated";
    rdFact(dl, "Source", RULE_SOURCE_TEXT[rule.source] || rule.source);
    rdFact(dl, "Author", rule.author || unset);
    rdFact(dl, "Licence", rule.license || unset);
    if (rule.reference) rdFact(dl, "Reference", rule.reference, "mono rd-ref");
    rdFact(dl, sigma ? "Rule ID" : "ID", rule.rule_id || "none", "mono");
    if (!sigma) rdFact(dl, "Compiled", rule.compiled_ok === true ? "yes" : rule.compiled_ok === false ? "no" : "not checked");
    if (sigma && rule.logsource) {
      var ls = Object.keys(rule.logsource).map(function (x) { return x + ": " + rule.logsource[x]; }).join(", ");
      if (ls) rdFact(dl, "Log source", ls, "mono");
    }
    var stamp = String(rule.modified || rule.created || "").slice(0, 10);
    if (/^\d{4}-\d{2}-\d{2}$/.test(stamp)) rdFact(dl, rule.modified ? "Changed" : "Added", stamp);
    ds.appendChild(dl);
    return node;
  }

  /* Every platform: converts or why not, with a button that opens the rule's technique there. */
  function ruleConversion(rule, techId) {
    var conv = rule.conversion || {};
    var ul = el("ul", "conv-list rd-conv");
    ul.setAttribute("aria-label", "Conversion per platform");
    var ok = 0;
    versions().forEach(function (v) {
      var c = conv[v.id];
      var good = !!(c && c.ok);
      if (good) ok++;
      var li = el("li", "conv-row " + (good ? "is-ok" : "is-no") + (v.id === state.versionId ? " is-current" : ""));
      li.appendChild(icon(good ? "check" : "block"));
      li.appendChild(el("span", "lang-badge", langOf(v)));
      var txt = el("span", "rd-conv-text");
      txt.appendChild(el("span", "conv-name", v.label));
      txt.appendChild(el("span", "conv-why", good ? "converts" : ((c && c.reason) || "no query")));
      li.appendChild(txt);
      var go = el("button", "button button-ghost rd-open-on");
      go.type = "button";
      go.appendChild(icon("target"));
      go.appendChild(el("span", "button-label", "Open"));
      go.setAttribute("aria-label", "Open technique on " + v.label);
      go.title = "Open technique on " + v.label;
      go.disabled = !techId;
      go.addEventListener("click", function () { openTechnique(techId, v.id); });
      li.appendChild(go);
      ul.appendChild(li);
    });
    var wrap = el("div");
    var sum = el("p", "rd-conv-sum");
    sum.appendChild(el("strong", null, ok + "/" + versions().length));
    sum.appendChild(document.createTextNode(" platforms get a query from this rule"));
    wrap.appendChild(sum);
    wrap.appendChild(ul);
    return wrap;
  }

  function forgetRule(kind, key) {
    var k = rv.k[kind];
    if (k.sel[key]) toggleRuleSel(k, key, false);
    if (k.openKey === key) { k.openKey = null; setRulesOverlay(false); }
  }

  /* ---------- Rules view: filters ---------- */

  function fillTechniqueList() {
    if (rv.techListGen === state.generation) return;
    rv.techListGen = state.generation;
    var dl = document.getElementById("technique-ids");
    if (!dl) return;
    dl.textContent = "";
    var frag = document.createDocumentFragment();
    techniques().slice().sort(function (a, b) { return cmpStr(a.id, b.id); }).forEach(function (t) {
      if (!t || !t.id || t.stub) return;
      var o = document.createElement("option");
      o.value = t.id;
      o.label = t.name;
      o.textContent = t.name;
      frag.appendChild(o);
    });
    dl.appendChild(frag);
  }

  function filterGroup(host, title) {
    var g = el("fieldset", "rf-group");
    g.appendChild(el("legend", "rf-legend", title));
    host.appendChild(g);
    return g;
  }

  // Controls update in place (never rebuilt on a change), so focus and the pointer stay where they were.
  function filterChange(fn) {
    return function () {
      var k = K();
      fn(k);
      k.qStart = performance.now();
      rulesQuery(false);
      syncRuleFilters();
    };
  }

  function syncRuleFilters() {
    if (!rv.dom.filterBody) return;
    rv.dom.reset.hidden = !anyRuleFilter(K());
    Array.prototype.forEach.call(rv.dom.filterBody.querySelectorAll("[data-fkey]"), function (n) { if (n._sync) n._sync(); });
  }

  function toggleIn(list2, v) {
    var i = list2.indexOf(v);
    if (i === -1) list2.push(v); else list2.splice(i, 1);
  }

  function segmented(host, label, options, get, onPick) {
    var seg = el("div", "rf-seg");
    seg.setAttribute("role", "group");
    seg.setAttribute("aria-label", label);
    options.forEach(function (o) {
      var b = el("button", "rf-seg-item", o[1]);
      b.type = "button";
      b.dataset.fkey = "seg-" + o[0];
      b._sync = function () { b.setAttribute("aria-pressed", o[0] === get() ? "true" : "false"); };
      b._sync();
      b.addEventListener("click", function () { if (o[0] !== get()) onPick(o[0]); });
      seg.appendChild(b);
    });
    host.appendChild(seg);
  }

  function resetRuleFilters(withSearch) {
    var k = K();
    k.filters = emptyRuleFilters();
    if (withSearch) { k.query = ""; rv.dom.search.value = ""; }
    k.qStart = performance.now();
    rulesQuery(false);
    syncRuleFilters();
  }

  /* The search box stays; the groups below it are rebuilt (cheap: a few dozen nodes). */
  function renderRulesFilters(keepFocus) {
    var k = K(), f = k.filters, host = rv.dom.filterBody;
    var focusKey = keepFocus && document.activeElement && host.contains(document.activeElement)
      ? document.activeElement.dataset.fkey : null;
    host.textContent = "";
    function current() { return K().filters; }
    var sigma = k.kind === "sigma";
    rv.dom.search.placeholder = "Search " + KIND_TEXT[k.kind] + " rules";
    rv.dom.search.title = "Searches " + (sigma ? "titles" : "rule names") + ", IDs, techniques, tags, authors and rule text";
    rv.dom.search.setAttribute("aria-label", "Search " + KIND_TEXT[k.kind] + " rules");
    if (rv.dom.search.value !== k.query) rv.dom.search.value = k.query;
    rv.dom.reset.hidden = !anyRuleFilter(k);

    var counts = ruleCounts(k.kind).by;
    var sg = filterGroup(host, "Source");
    RULE_SOURCES[k.kind].forEach(function (s) {
      if (!counts[s] && f.source.indexOf(s) === -1) return;
      var lab = el("label", "pick rf-pick");
      var cb = el("input");
      cb.type = "checkbox";
      cb.dataset.fkey = "src-" + s;
      cb._sync = function () { cb.checked = current().source.indexOf(s) !== -1; };
      cb._sync();
      cb.addEventListener("change", filterChange(function (kk) { toggleIn(kk.filters.source, s); }));
      lab.appendChild(cb);
      lab.appendChild(el("span", "pill " + rulePillClass(k.kind, s), sigma ? SIGMA_SOURCES[s] : YARA_SOURCES[s]));
      lab.appendChild(el("span", "rf-count", (counts[s] || 0).toLocaleString("en-US")));
      sg.appendChild(lab);
    });

    var tg = filterGroup(host, "Tactic");
    var sel = el("select", "input select rf-select");
    sel.dataset.fkey = "tactic";
    sel.setAttribute("aria-label", "Tactic");
    var any = el("option", null, "Any tactic");
    any.value = "";
    sel.appendChild(any);
    tacticNames().filter(function (n) { return n !== "Other"; }).forEach(function (n) {
      var o = el("option", null, n);
      o.value = n;
      sel.appendChild(o);
    });
    sel._sync = function () { sel.value = current().tactic; };
    sel._sync();
    sel.addEventListener("change", filterChange(function (kk) { kk.filters.tactic = sel.value; }));
    tg.appendChild(sel);

    var teg = filterGroup(host, "Technique");
    var tin = el("input", "input rf-tech mono");
    tin.type = "text";
    tin.dataset.fkey = "technique";
    tin.setAttribute("list", "technique-ids");
    tin.setAttribute("aria-label", "Technique ID");
    tin.autocomplete = "off";
    tin.spellcheck = false;
    tin.placeholder = "T1059 or T1059.001";
    tin._sync = function () { if (document.activeElement !== tin) tin.value = current().technique; };
    tin.value = f.technique;
    var terr = el("p", "field-error rf-err");
    terr.hidden = true;
    function applyTech() {
      var v = tin.value.trim();
      var m = /^(T\d{4}(?:\.\d{3})?)\b/i.exec(v);
      if (v && !m) { terr.textContent = "Type a technique ID such as T1059 or T1059.001."; terr.hidden = false; return; }
      terr.hidden = true;
      var id = m ? m[1].toUpperCase() : "";
      if (id === K().filters.technique) return;
      if (m) tin.value = id;
      filterChange(function (kk) { kk.filters.technique = id; })();
    }
    tin.addEventListener("change", applyTech);
    tin.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); applyTech(); } });
    teg.appendChild(tin);
    teg.appendChild(el("p", "rf-hint", "Includes its sub-techniques."));
    teg.appendChild(terr);

    if (sigma) {
      var lg = filterGroup(host, "Level");
      var lw = el("div", "rf-toggles");
      RULE_LEVELS.forEach(function (lv) {
        var b = el("button", "rf-toggle level-" + lv, lv);
        b.type = "button";
        b.dataset.fkey = "lvl-" + lv;
        b._sync = function () { b.setAttribute("aria-pressed", current().level.indexOf(lv) !== -1 ? "true" : "false"); };
        b._sync();
        b.addEventListener("click", filterChange(function (kk) { toggleIn(kk.filters.level, lv); }));
        lw.appendChild(b);
      });
      lg.appendChild(lw);
      var stg = filterGroup(host, "Status");
      var sw = el("div", "rf-toggles");
      RULE_STATUSES.forEach(function (s) {
        var b = el("button", "rf-toggle", s);
        b.type = "button";
        b.dataset.fkey = "st-" + s;
        b._sync = function () { b.setAttribute("aria-pressed", current().status.indexOf(s) !== -1 ? "true" : "false"); };
        b._sync();
        b.addEventListener("click", filterChange(function (kk) { toggleIn(kk.filters.status, s); }));
        sw.appendChild(b);
      });
      stg.appendChild(sw);
      var v = currentVersion();
      var cg = filterGroup(host, "Converts on " + (v ? v.label : "this platform"));
      segmented(cg, "Converts on " + (v ? v.label : "this platform"), [["", "Any"], ["yes", "Yes"], ["no", "No"]],
        function () { return current().converts; },
        function (val) { filterChange(function (kk) { kk.filters.converts = val; })(); });
      cg.appendChild(el("p", "rf-hint", "Follows the platform picked in the header."));
    } else {
      var yg = filterGroup(host, "Compiled");
      segmented(yg, "Compiled by yara-python", [["", "Any"], ["yes", "Yes"], ["no", "No"], ["unknown", "Unknown"]],
        function () { return current().compiled; }, function (val) { filterChange(function (kk) { kk.filters.compiled = val; })(); });
    }
    if (focusKey) {
      var again = host.querySelector("[data-fkey=\"" + focusKey + "\"]");
      if (again) again.focus();
    }
  }

  /* ---------- Rules view: build, switch, keyboard ---------- */

  function buildRulesView() {
    if (rv.built) return;
    rv.built = true;
    var root = els.rulesView;
    root.textContent = "";
    var d = rv.dom;

    var filters = el("aside", "rules-filters");
    filters.id = "rules-filters";
    filters.setAttribute("aria-label", "Filter rules");
    var fh = el("div", "rf-head");
    fh.appendChild(el("h2", "rf-title", "Filters"));
    d.reset = button("button-ghost rf-reset", "close", "Reset", function () { resetRuleFilters(false); });
    fh.appendChild(d.reset);
    var fclose = iconButton("close", "Close filters", function () { setRulesFilters(false); });
    fclose.classList.add("rf-close");
    fh.appendChild(fclose);
    filters.appendChild(fh);
    var search = el("div", "search rf-search");
    search.appendChild(document.querySelector(".search .search-icon").cloneNode(true));
    d.search = el("input");
    d.search.id = "rules-search";
    d.search.type = "search";
    d.search.autocomplete = "off";
    d.search.spellcheck = false;
    search.appendChild(d.search);
    var kbd = el("kbd", "search-key", "/");
    kbd.setAttribute("aria-hidden", "true");
    search.appendChild(kbd);
    filters.appendChild(search);
    d.filterBody = el("div", "rf-body");
    filters.appendChild(d.filterBody);
    root.appendChild(filters);
    d.filters = filters;

    var main = el("section", "rules-main");
    main.setAttribute("aria-label", "Rules");
    var tabs = el("div", "tabs rules-tabs");
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Rule kind");
    d.tabs = {};
    ["yara", "sigma"].forEach(function (kind) {
      var t = el("button", "tab rules-tab");
      t.type = "button";
      t.id = "rules-tab-" + kind;
      t.setAttribute("role", "tab");
      t.dataset.kind = kind;
      var lab = el("span", "tab-label");
      lab.appendChild(document.createTextNode(KIND_TEXT[kind] + " "));
      lab.appendChild(el("span", "tab-count " + (kind === "yara" ? "yara-count" : "yara-count sigma-count")));
      t.appendChild(lab);
      t.appendChild(el("span", "tab-sub"));
      t.addEventListener("click", function () { setRulesKind(kind); });
      t.addEventListener("keydown", function (e) {
        if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
          e.preventDefault();
          var other = kind === "yara" ? "sigma" : "yara";
          setRulesKind(other);
          d.tabs[other].focus();
        }
      });
      tabs.appendChild(t);
      d.tabs[kind] = t;
    });
    var top = el("div", "rules-top");
    top.appendChild(tabs);
    main.appendChild(top);

    var tb = el("div", "rules-toolbar");
    d.filtersButton = button("rules-filters-button", "filter", "Filters", function () { setRulesFilters(!rv.filtersOpen); });
    d.filtersButton.setAttribute("aria-controls", "rules-filters");
    d.filtersButton.setAttribute("aria-expanded", "false");
    tb.appendChild(d.filtersButton);
    d.status = el("div", "rules-status");
    d.status.setAttribute("aria-live", "polite");
    tb.appendChild(d.status);
    var sortWrap = el("label", "rules-sort");
    sortWrap.appendChild(el("span", "rules-sort-label", "Sort rules"));
    d.sort = el("select", "input select rules-sort-select");
    d.sort.addEventListener("change", function () {
      var k = K();
      k.sort = d.sort.value;
      k.qStart = performance.now();
      rulesQuery(false);
    });
    sortWrap.appendChild(d.sort);
    tb.appendChild(sortWrap);
    d.sortWrap = sortWrap;
    d.add = button("button-mine rules-add", "plus", "Add Sigma", function () {
      if (rv.kind === "yara") openYaraLibraryEditor({ returnFocus: d.add });
      else openSigmaEditor({ returnFocus: d.add });
    });
    top.appendChild(d.add);
    d.importBtn = button("rules-import", "upload", "Import", function () { openImport(d.importBtn); });
    d.importBtn.title = "Import many hunts and rules from a spreadsheet, folder, pasted text or Artemis files";
    top.appendChild(d.importBtn);
    main.appendChild(tb);

    var scroll = el("div", "rules-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "listbox");
    scroll.setAttribute("aria-multiselectable", "true");
    var head = el("div", "rules-head");
    head.setAttribute("aria-hidden", "true");   // column labels for sighted users; rows carry their own labels
    d.headCheck = el("input", "rule-check");
    d.headCheck.type = "checkbox";
    d.headCheck.tabIndex = -1;
    d.headCheck.setAttribute("aria-label", "Select all filtered rules");
    d.headCheck.addEventListener("click", function (e) {
      e.preventDefault();
      var k = K();
      if (k.selN >= k.total && k.total > 0) clearRuleSelection(); else selectAllFiltered();
    });
    head.appendChild(d.headCheck);
    d.headName = el("span", "rh-name", "Name");
    head.appendChild(d.headName);
    head.appendChild(el("span", "rh-source", "Source"));
    head.appendChild(el("span", "rh-techs", "Techniques"));
    d.headMeta = el("span", "rh-meta");
    head.appendChild(d.headMeta);
    scroll.appendChild(head);
    d.canvas = el("div", "rules-canvas");
    scroll.appendChild(d.canvas);
    d.empty = el("div", "rules-empty");
    d.empty.hidden = true;
    scroll.appendChild(d.empty);
    d.probe = el("div", "rule-probe");
    d.probe.setAttribute("aria-hidden", "true");
    scroll.appendChild(d.probe);
    main.appendChild(scroll);
    root.appendChild(main);
    d.main = main;
    d.scroll = scroll;
    d.head = head;

    var detail = el("aside", "rules-detail");
    detail.setAttribute("aria-label", "Rule details");
    detail.tabIndex = -1;
    d.detailBody = el("div", "rules-detail-body");
    detail.appendChild(d.detailBody);
    root.appendChild(detail);
    d.detail = detail;
    var scrim = el("div", "rules-scrim");
    scrim.addEventListener("click", function () { if (rv.filtersOpen) setRulesFilters(false); else setRulesOverlay(false); });
    root.appendChild(scrim);

    var raf = 0;
    scroll.addEventListener("scroll", function () {
      if (raf) return;
      raf = requestAnimationFrame(function () { raf = 0; renderRuleRows(); });
    });
    d.search.addEventListener("input", function () {
      var k = K();
      k.query = d.search.value;
      k.qStart = performance.now();
      rulesQuery(false);
      d.reset.hidden = !anyRuleFilter(k);
    });
    d.search.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && d.search.value) {
        e.preventDefault();
        e.stopPropagation();
        d.search.value = "";
        K().query = "";
        rulesQuery(false);
      }
    });
    scroll.addEventListener("mousedown", function (e) {
      if (e.shiftKey && e.target.closest && e.target.closest(".rule-row")) e.preventDefault();  // no text selection
    });
    d.canvas.addEventListener("click", function (e) {
      var node = e.target.closest ? e.target.closest(".rule-row") : null;
      if (!node || node.classList.contains("is-placeholder")) return;
      var k = K(), i = Number(node.dataset.index), row = k.rows[i];
      if (!row || k.rowsSeq !== k.seq) return;   // rows from the previous query, still on screen until the reply
      var onBox = e.target.classList.contains("rule-check");
      if (onBox || e.shiftKey || e.ctrlKey || e.metaKey) {
        if (e.shiftKey && k.anchor >= 0 && k.anchor !== i) {
          selectRuleRange(k, k.anchor, i, true);
        } else {
          toggleRuleSel(k, row.key);
          k.anchor = i;
        }
        k.cursor = i;
        renderRuleRows();
        renderRulesBar();
        if (!onBox) scroll.focus({ preventScroll: true });
        return;
      }
      k.cursor = i;
      k.anchor = i;
      scroll.focus({ preventScroll: true });
      openRule(row.key, true);
    });
    detail.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && rv.overlay && !e.defaultPrevented) { e.preventDefault(); setRulesOverlay(false); }
    });
    renderRulesTabs();
  }

  function setRulesKind(kind) {
    if (kind !== "yara" && kind !== "sigma") return;
    var prev = K();
    if (rv.dom.scroll) prev.scroll = rv.dom.scroll.scrollTop;
    var changed = kind !== rv.kind;
    rv.kind = kind;
    Object.keys(rv.pool).forEach(function (i) { if (rv.pool[i].parentNode) rv.dom.canvas.removeChild(rv.pool[i]); });
    rv.pool = {};
    var k = K();
    renderRulesTabs();
    renderSortOptions();
    renderRulesFilters(false);
    rv.dom.headName.textContent = kind === "yara" ? "Rule name" : "Title";
    rv.dom.headMeta.textContent = kind === "yara" ? "Compiled" : "Level · converts";
    if (k.stale) rulesQuery(false);
    else {
      rv.dom.scroll.scrollTop = k.scroll;
      renderRuleRows();
      renderRulesBar();
    }
    if (changed) { setRulesOverlay(false); renderRuleDetail(); }
  }

  function renderSortOptions() {
    var k = K(), s = rv.dom.sort;
    s.textContent = "";
    RULE_SORTS.forEach(function (o) {
      if (o[0] === "level" && k.kind !== "sigma") return;
      var opt = el("option", null, o[1]);
      opt.value = o[0];
      s.appendChild(opt);
    });
    if (k.sort === "level" && k.kind !== "sigma") k.sort = "name";
    s.value = k.sort;
  }

  function setView(view) {
    view = view === "rules" || view === "docs" || EXTRA_VIEWS[view] ? view : "techniques";
    var was = state.view;
    state.view = view;
    var rules = view === "rules";
    var isDocs = view === "docs";
    document.documentElement.classList.toggle("view-rules", rules);
    document.documentElement.classList.toggle("view-docs", isDocs);
    els.layout.hidden = view !== "techniques";
    els.rulesView.hidden = !rules;
    els.docsView.hidden = !isDocs;
    Object.keys(EXTRA_VIEWS).forEach(function (id) {
      var x = EXTRA_VIEWS[id];
      document.documentElement.classList.toggle("view-" + id, view === id);
      x.main().hidden = view !== id;
    });
    if (EXTRA_VIEWS[view]) {
      if (state.drawerOpen) setDrawer(false);
      EXTRA_VIEWS[view].show(was !== view);
    }
    if (isDocs) {
      if (state.drawerOpen) setDrawer(false);
      buildDocsView();
      if (was !== view) docs.scroll.focus({ preventScroll: true });
    }
    viewTabs().forEach(function (b) {
      var on = b.dataset.view === view;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    renderSections();
    renderViewIntro();
    if (rules) {
      if (state.drawerOpen) setDrawer(false);
      fillTechniqueList();
      var fresh = !rv.built;
      buildRulesView();
      rv.rowH = 0;
      if (fresh) { setRulesKind(rv.kind); renderRuleDetail(); }
      else if (K().stale) rulesQuery(true);
      else { renderRulesTabs(); renderRulesFilters(false); renderRuleRows(); renderRulesBar(); renderRuleDetail(); }
    } else {
      setRulesOverlay(false);
      setRulesFiltersQuiet(false);
    }
    if (was !== view && rules) rv.dom.scroll.focus({ preventScroll: true });
  }

  function viewTabs() { return Array.prototype.slice.call(document.querySelectorAll("#view-switch .view-tab")); }

  function renderViewIntro() {
    var box = els.viewIntro;
    if (!box) return;
    var text = VIEW_INTROS[state.view] || "";
    box.textContent = "";
    box.hidden = !text;
    if (!text) return;
    var tab = document.querySelector("#view-switch .view-tab[aria-selected=true]");
    box.appendChild(el("span", "view-intro-caret"));
    var line = el("p", "view-intro-text");
    line.appendChild(el("span", "view-intro-name", tab && !tab.hidden ? tab.textContent : state.view === "home" ? "Home" : ""));
    line.appendChild(el("span", "view-intro-desc", text));
    box.appendChild(line);
    positionViewIntro();
  }

  // The line is centred in the window; a short accent mark on its top edge points at the open tab.
  function positionViewIntro() {
    var box = els.viewIntro;
    if (!box || box.hidden || !box.firstChild) return;
    var caret = box.firstChild;
    caret.hidden = true;   // the usage line now sits beside the section's tabs
    if (caret) return;
    var tab = document.querySelector("#view-switch .view-tab[aria-selected=true]");
    var b = box.getBoundingClientRect();
    if (!tab || !b.width || document.documentElement.classList.contains("stack")) { caret.hidden = true; return; }
    var t = tab.getBoundingClientRect();
    caret.hidden = false;
    caret.style.left = (t.left - b.left + t.width / 2) + "px";
  }

  function setRulesFiltersQuiet(open) {
    rv.filtersOpen = open;
    document.documentElement.classList.toggle("rules-filters-open", open);
    if (rv.dom.main) rv.dom.main.inert = false;
  }

  /* After an edit the rule's library key changes (mine YARA keys hash the text). The Api reports the key of the
     row it wrote (res.keys, matched by name and the chosen techniques: mine rules may share a name under other
     techniques). An older Api without keys: look the name up and keep only rows filed under exactly the chosen
     techniques, else ones that overlap them. Without a match the prune drops the old key. */
  function remapRuleKey(kind, oldKey, name, keys, techniques) {
    var k = rv.k[kind];
    if (!oldKey || !(k.sel[oldKey] || k.openKey === oldKey)) return Promise.resolve();
    function move(newKey) {
      if (!newKey || newKey === oldKey) return;
      if (k.sel[oldKey]) { delete k.sel[oldKey]; if (!k.sel[newKey]) k.sel[newKey] = true; else k.selN--; }
      if (k.openKey === oldKey) k.openKey = newKey;
    }
    if (keys && Object.prototype.hasOwnProperty.call(keys, name)) { move(keys[name]); return Promise.resolve(); }
    if (!hasApi("list_rules")) return Promise.resolve();
    var want = (techniques || []).slice().sort().join(",");
    return Promise.resolve().then(function () {
      return state.api.list_rules(kind, name, { source: ["mine"] }, "name", 0, 1000);
    }).then(function (res) {
      var rows = res && Array.isArray(res.items) ? res.items.filter(function (r) { return r.name === name; }) : [];
      var exact = rows.filter(function (r) { return (r.techniques || []).slice().sort().join(",") === want; });
      var near = rows.filter(function (r) { return (r.techniques || []).some(function (t) { return (techniques || []).indexOf(t) !== -1; }); });
      var hit = exact[0] || near[0];
      if (hit) move(hit.key);
    }, function () {});
  }

  /* Keys the rebuilt library no longer has leave the selection and the detail pane. */
  function pruneRuleKeys() {
    if (!hasApi("rules_exist")) return;
    ["yara", "sigma"].forEach(function (kind) {
      var k = rv.k[kind];
      var keys = Object.keys(k.sel);
      if (k.openKey && keys.indexOf(k.openKey) === -1) keys.push(k.openKey);
      if (!keys.length) return;
      var generation = state.generation;
      Promise.resolve().then(function () { return state.api.rules_exist(kind, keys); }).then(function (res) {
        if (!res || !Array.isArray(res.existing) || generation !== state.generation) return;
        var ok = {};
        res.existing.forEach(function (x) { ok[x] = 1; });
        var changed = false;
        Object.keys(k.sel).forEach(function (x) { if (!ok[x]) { delete k.sel[x]; k.selN--; changed = true; } });
        if (k.openKey && !ok[k.openKey]) {
          k.openKey = null;
          changed = true;
          if (K() === k) setRulesOverlay(false);
        }
        if (changed && rv.built && K() === k && state.view === "rules") { renderRuleRows(); renderRulesBar(); renderRuleDetail(); }
      }, function () {});
    });
  }

  /* After setPayload: counts, filter lists and the open result set follow the new payload. */
  function rulesOnPayload() {
    ["yara", "sigma"].forEach(function (kind) { rv.k[kind].stale = true; rv.k[kind].detail = {}; });
    pruneRuleKeys();
    if (!rv.built) return;
    renderRulesTabs();
    if (state.view !== "rules") return;
    fillTechniqueList();
    renderRulesFilters(false);
    rulesQuery(true);
    renderRuleDetail();
  }

  function rulesOnVersion() {
    if (!rv.built) return;
    var k = K();
    if (state.view === "rules") renderRulesFilters(true);
    if (k.kind === "sigma" && k.filters.converts) { rulesQuery(false); }
    else renderRuleRows();
    if (k.kind === "sigma") renderRuleDetail();
  }

  function rulesOnResize() {
    if (!rv.built) return;
    rv.rowH = 0;
    if (rv.overlay && !drawerMode()) setRulesOverlay(false);
    if (rv.filtersOpen && !document.documentElement.classList.contains("stack")) setRulesFiltersQuiet(false);
    if (state.view === "rules") renderRuleRows();
  }

  function moveRuleCursor(k, to) {
    if (k.total <= 0) return;
    var i = Math.max(0, Math.min(k.total - 1, to));
    k.cursor = i;
    var d = rv.dom, h = ruleRowH();
    var rowTop = d.canvas.offsetTop + i * h;
    var headH = d.head.offsetHeight;
    if (rowTop - headH < d.scroll.scrollTop) d.scroll.scrollTop = rowTop - headH;
    else if (rowTop + h > d.scroll.scrollTop + d.scroll.clientHeight) d.scroll.scrollTop = rowTop + h - d.scroll.clientHeight;
    renderRuleRows();
    var row = k.rows[i];
    // Wide layout: the detail pane follows the cursor. Narrow: Enter opens it.
    if (row && !drawerMode()) openRule(row.key, false);
  }

  function rulesKey(e) {
    var k = K(), d = rv.dom, t = e.target;
    var inSearch = t === d.search;
    var typing = isTyping(t) && !inSearch;
    if (e.key === "Escape") {
      if (rv.filtersOpen) { e.preventDefault(); setRulesFilters(false); return; }
      if (rv.overlay) { e.preventDefault(); setRulesOverlay(false); return; }
      return;
    }
    if (e.key === "/" && !isTyping(t)) {
      e.preventDefault();
      if (document.documentElement.classList.contains("stack") && !rv.filtersOpen) setRulesFilters(true);
      d.search.focus();
      d.search.select();
      return;
    }
    if (typing || (t && t.classList && t.classList.contains("query")) || rv.overlay) return;
    if (d.detail.contains(t) || d.filters.contains(t) && !inSearch) return;
    var page = Math.max(1, Math.floor(d.scroll.clientHeight / ruleRowH()) - 1);
    var moves = { ArrowDown: 1, ArrowUp: -1, PageDown: page, PageUp: -page };
    if (Object.prototype.hasOwnProperty.call(moves, e.key)) {
      e.preventDefault();
      var from = k.cursor < 0 ? (moves[e.key] > 0 ? -1 : k.total) : k.cursor;
      var to = from + moves[e.key];
      if (e.shiftKey && k.cursor >= 0) {
        if (k.anchor < 0) k.anchor = k.cursor;
        selectRuleRange(k, k.anchor, Math.max(0, Math.min(k.total - 1, to)), true);
      }
      moveRuleCursor(k, to);
      if (inSearch) d.scroll.focus({ preventScroll: true });
      return;
    }
    if ((e.key === "Home" || e.key === "End") && !inSearch) {
      e.preventDefault();
      moveRuleCursor(k, e.key === "Home" ? 0 : k.total - 1);
      return;
    }
    if (e.key === "Enter" && (t === d.scroll || inSearch)) {
      e.preventDefault();
      if (k.cursor < 0) { moveRuleCursor(k, 0); if (!drawerMode()) return; }
      var row = k.rows[k.cursor];
      if (!row) return;
      openRule(row.key, true);
      if (!drawerMode()) d.detail.focus({ preventScroll: true });
      return;
    }
    if (e.key === " " && t === d.scroll) {
      e.preventDefault();
      var r2 = k.rows[k.cursor];
      if (!r2) return;
      if (e.shiftKey && k.anchor >= 0) selectRuleRange(k, k.anchor, k.cursor, true);
      else { toggleRuleSel(k, r2.key); k.anchor = k.cursor; }
      renderRuleRows();
      renderRulesBar();
    }
  }

  /* ---------- Technique chips (library editors) ---------- */

  function techPicker(initial, labelText, hint) {
    var p = { ids: [], removed: {} };
    var wrap = el("div", "field");
    var id = "tp-" + Math.random().toString(36).slice(2, 9);
    var lab = el("label", "field-label", labelText);
    lab.htmlFor = id;
    wrap.appendChild(lab);
    var chips = el("div", "chips-input tech-chips");
    chips.setAttribute("role", "group");
    chips.setAttribute("aria-label", labelText);
    var entry = el("input", "chip-entry");
    entry.id = id;
    entry.type = "text";
    entry.spellcheck = false;
    entry.autocomplete = "off";
    entry.setAttribute("list", "technique-ids");
    chips.appendChild(entry);
    wrap.appendChild(chips);
    if (hint) wrap.appendChild(el("p", "field-hint", hint));
    var err = el("p", "field-error");
    err.hidden = true;
    wrap.appendChild(err);
    function render() {
      Array.prototype.slice.call(chips.querySelectorAll(".value-chip")).forEach(function (n) { chips.removeChild(n); });
      p.ids.forEach(function (t, k) {
        var chip = el("span", "value-chip tech-chip");
        var tech = findTechnique(t);
        chip.title = tech ? t + " " + tech.name : t;
        chip.appendChild(el("span", "value-text", t));
        var x = el("button", "value-remove");
        x.type = "button";
        x.setAttribute("aria-label", "Remove technique " + t);
        x.appendChild(icon("close"));
        x.addEventListener("click", function () { remove(k); entry.focus(); });
        chip.appendChild(x);
        chips.insertBefore(chip, entry);
      });
      entry.placeholder = p.ids.length ? "Add an ID" : "Add a technique ID, e.g. T1059.001";
      entry.setAttribute("aria-label", "Add a technique ID");
    }
    function add() {
      var v = entry.value.trim();
      if (!v) return true;
      var m = /^(T\d{4}(?:\.\d{3})?)\b/i.exec(v);
      if (!m) {
        err.textContent = "“" + v + "” isn't an ATT&CK technique ID. Use T1059 or T1059.001.";
        err.hidden = false;
        chips.classList.add("is-invalid");
        return false;
      }
      var t = m[1].toUpperCase();
      entry.value = "";
      if (p.ids.indexOf(t) === -1) p.ids.push(t);
      err.hidden = true;
      chips.classList.remove("is-invalid");
      render();
      if (p.onChange) p.onChange();
      return true;
    }
    function remove(k) {
      p.ids.splice(k, 1);
      render();
      if (p.onChange) p.onChange();
    }
    entry.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === "," || e.key === " ") {
        if (entry.value.trim() || e.key === "Enter") { e.preventDefault(); add(); }
      } else if (e.key === "Backspace" && entry.value === "" && p.ids.length) {
        e.preventDefault();
        remove(p.ids.length - 1);
      }
    });
    entry.addEventListener("input", function (e) {
      chips.classList.remove("is-invalid");
      err.hidden = true;
      // A pick from the technique list arrives as one replacement, not as typing: take it at once.
      var v = entry.value.trim().toUpperCase();
      var picked = !e.inputType || e.inputType === "insertReplacementText";
      if (picked && TECHNIQUE_ID.test(v) && findTechnique(v)) add();
    });
    entry.addEventListener("blur", function () { if (entry.value.trim()) add(); });
    chips.addEventListener("mousedown", function (e) { if (e.target === chips) { e.preventDefault(); entry.focus(); } });
    (initial || []).forEach(function (t) { if (t && p.ids.indexOf(t) === -1) p.ids.push(t); });
    render();
    p.node = wrap;
    p.entry = entry;
    p.get = function () { return add() ? p.ids.slice() : null; };
    return p;
  }

  /* Rules tab Add / Edit / Duplicate YARA: one text, filed under every chosen technique (save_yara_multi). */
  function openYaraLibraryEditor(opts) {
    var rule = opts.rule || null;
    var editing = !!(rule && !opts.asCopy);
    var original = rule ? String(rule.text || "") : "";
    var text = original;
    yed = { technique: null, returnFocus: opts.returnFocus || document.activeElement, dirty: !!opts.asCopy };
    var d = els.yaraEditor;
    d.textContent = "";
    d.classList.add("is-library");
    d.appendChild(modalHead("yara-editor-title", null, editing ? "Edit YARA" : rule ? "Duplicate YARA" : "Add YARA", requestCloseYara));
    var body = el("div", "modal-body");
    var ta = el("textarea", "input query-input yara-input");
    ta.rows = 14;
    ta.spellcheck = false;
    ta.value = original;
    ta.placeholder = "rule My_Rule\n{\n    meta:\n        mitre_attack = \"T1059.001\"\n    strings:\n        $a = \"suspicious string\" ascii wide\n    condition:\n        $a\n}";
    ta.addEventListener("input", function () { text = ta.value; yed.dirty = true; setFieldError(ta, ""); yed.discard.hidden = true; formErr.hidden = true; });
    body.appendChild(field("Rules", ta, editing
      ? "Saved exactly as written under each technique below. Renaming the rule replaces your old one."
      : rule ? "Give the copy a new rule name; a rule with the same name replaces yours."
      : "Paste one or more rules; imports such as pe or math are kept. A rule named like one of yours replaces it."));
    var picker = techPicker(rule ? rule.techniques || [] : [], "Techniques",
      "Leave empty to file each rule under the ATT&CK IDs in its meta or tags.");
    picker.onChange = function () { yed.dirty = true; };
    var pf = picker.node;
    pf.classList.add("yara-techs");
    body.appendChild(pf);
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var discard = el("div", "discard");
    discard.hidden = true;
    discard.appendChild(el("span", "discard-text", editing ? "Discard your changes?" : "Discard this rule?"));
    var keep = button("button-ghost", "edit", "Keep editing", function () { discard.hidden = true; ta.focus(); });
    discard.appendChild(keep);
    discard.appendChild(button("button-danger", "close", "Discard", closeYara));
    foot.appendChild(discard);
    var formErr = el("p", "form-error");
    formErr.setAttribute("role", "alert");
    formErr.hidden = true;
    foot.appendChild(formErr);
    var actions = el("div", "modal-actions");
    actions.appendChild(button("", "close", "Cancel", requestCloseYara));
    var label = editing ? "Save changes" : "Save";
    var save = button("button-primary", "check", label, function () {
      if (!text.trim()) { setFieldError(ta, "Paste a YARA rule first."); ta.focus(); return; }
      var ids = picker.get();
      if (ids === null) { picker.entry.focus(); return; }
      save.disabled = true;
      formErr.hidden = true;
      setButtonContent(save, "check", "Saving…");
      function fail(why) {
        save.disabled = false;
        setButtonContent(save, "check", label);
        formErr.textContent = "Not saved: " + why;
        formErr.hidden = false;
      }
      var want = ids.length ? ids : null;
      // Edit is one Api call (save, then the old rule leaves the techniques it no longer has, or all of them if
      // renamed), rolled back as a whole on any failure (Ruling T8-R2).
      var call = editing ? function () { return state.api.replace_yara(rule.name, (rule.techniques || []).slice(), text, want); }
        : function () { return state.api.save_yara_multi(text, want); };
      Promise.resolve().then(call).then(function (res) {
        if (!res || res.error || !res.payload) {
          if (res && res.error && res.payload) setPayload(res.payload);   // files were restored: show what is stored
          fail(((res && res.error) || "no answer from Artemis") + (editing ? ". Your rule is unchanged." : ""));
          return;
        }
        var names = Array.isArray(res.saved) ? res.saved : [];
        var filed = res.techniques || ids;
        // The edited text has a new library key: move the open rule and the selection to it before the refresh.
        var moved = editing && names.length ? remapRuleKey("yara", rule.key, names.indexOf(rule.name) !== -1 ? rule.name : names[0], res.keys, filed)
          : Promise.resolve();
        moved.then(function () {
          closeYara();
          setPayload(res.payload);
          var r = Array.isArray(res.replaced) ? res.replaced.length : 0;
          var clash = editing && Array.isArray(res.clash) ? res.clash : [];
          showToast((editing ? "Updated " : "Saved ") + plural(names.length, "YARA rule") + " under " +
            plural(filed.length, "technique") + (r && !editing ? ", replaced " + r : "") +
            (clash.length ? "; replaced the existing rule '" + clash[0].name + "' under " + clash[0].technique +
              (clash.length > 1 ? " (and " + (clash.length - 1) + " more)" : "") : ""));
        });
      }, function (err) { fail(err && err.message ? err.message : String(err)); });
    });
    actions.appendChild(save);
    foot.appendChild(actions);
    d.appendChild(foot);
    yed.discard = discard;
    yed.keep = keep;
    fillTechniqueList();
    showDialog(d);
    ta.focus();
  }

  /* ---------- Bulk import window ----------
     Four sources (spreadsheet, folder, paste, Artemis files) feed one preview (Api.bulk_parse); nothing is written
     until Import (Api.bulk_apply, a worker thread polled through Api.bulk_progress). Every cell goes in through
     textContent: titles, reasons and rule text are untrusted. While an import runs the window cannot close, so
     the rest of the app (edit, save, delete) stays inert until bulk_progress reports running = false. */

  var IMPORT_TABS = [
    { id: "sheet", label: "Spreadsheet", sub: ".csv or .xlsx, a row per platform" },
    { id: "folder", label: "Folder", sub: "Sigma .yml and YARA .yar files" },
    { id: "paste", label: "Paste many", sub: "Items split by ### lines" },
    { id: "artemis", label: "Artemis files", sub: ".artemis-hunts.yaml exports" }
  ];
  var IMPORT_SLOW_TEXT = "This can take a while for large imports";
  var IMPORT_REPORT_FILE = "import-report.txt";
  var IMPORT_KIND_TEXT = { hunt: "Hunt", sigma: "Sigma", yara: "YARA" };
  var IMPORT_CHOICE_TEXT = { skip: "Skip", replace: "Replace", keep_both: "Keep both" };
  var IMPORT_OVERSCAN = 8;
  var IMPORT_POLL_MS = 250;
  var IMPORT_POLL_FAIL_MAX = 20;    // about 5 s of failed bulk_progress calls
  var IMPORT_MARKERS = [
    ["### T1059.001 | splunk_spl | Encoded PowerShell", "a hunting query (technique | platform | title)"],
    ["### T1059.001 | sigma", "a Sigma rule"],
    ["### T1059.001 | yara", "YARA"]
  ];
  var imp = null;
  var impMemory = { tab: "sheet", paste: "" };   // the last tab and pasted text, kept between openings

  function fmtN(n) { return Number(n || 0).toLocaleString("en-US"); }

  function importPreview() { return imp && imp.res[imp.tab]; }

  function impItems(p) { return (p && p.items) || []; }

  // What the row will do: ready | assigned | duplicate (choice) | rejected.
  function impStatus(p, it) {
    if (it.status === "rejected") return it.needs_technique && (p.assigned[it.key] || []).length ? "assigned" : "rejected";
    return it.status === "duplicate" ? "duplicate" : "ready";
  }

  function impChoice(p, it) { return p.choices[it.key] || it.default_choice || "skip"; }

  function impWill(p, it) {
    var s = impStatus(p, it);
    return s === "ready" || s === "assigned" || (s === "duplicate" && impChoice(p, it) !== "skip");
  }

  function impChoiceText(it, c) {
    // A rule bundled from SigmaHQ offers Skip / Keep both; keeping it imports your own copy.
    if (c === "keep_both" && (it.choices || []).indexOf("replace") === -1) return "Import anyway";
    return IMPORT_CHOICE_TEXT[c] || c;
  }

  function impCounts(p) {
    var c = { all: 0, ready: 0, duplicate: 0, rejected: 0, assign: 0, will: 0, dupWill: 0 };
    impItems(p).forEach(function (it) {
      var s = impStatus(p, it);
      c.all++;
      if (s === "ready" || s === "assigned") c.ready++;
      else if (s === "duplicate") { c.duplicate++; if (impChoice(p, it) !== "skip") c.dupWill++; }
      else c.rejected++;
      if (it.needs_technique && !(p.assigned[it.key] || []).length) c.assign++;
      if (impWill(p, it)) c.will++;
    });
    return c;
  }

  function impFilterAccepts(p, it, f) {
    if (f === "all") return true;
    var s = impStatus(p, it);
    if (f === "ready") return s === "ready" || s === "assigned";
    if (f === "assign") return it.needs_technique && s === "rejected";
    return s === f;
  }

  function impReorder(p) {
    var order = [];
    impItems(p).forEach(function (it, i) { if (impFilterAccepts(p, it, p.filter)) order.push(i); });
    p.order = order;
  }

  function newPreview(res) {
    var p = { items: res.items || [], ignored: res.ignored || {}, warnings: res.warnings || [], error: res.error || null,
      choices: {}, assigned: {}, filter: "all", order: [], cursor: -1, openKey: null, note: "", touched: false };
    p.byKey = {};
    p.items.forEach(function (it) { p.byKey[it.key] = it; });
    impReorder(p);
    return p;
  }

  // After a reload while the bulk worker still runs: reopen the window on its progress (the app stays locked).
  function resumeImport() {
    if (imp || !hasApi("bulk_progress") || !hasApi("bulk_parse")) return;
    Promise.resolve(state.api.bulk_progress()).then(function (pr) {
      if (pr && pr.running && !imp) openImport(null);
    }, function () {});
  }

  function openImport(returnFocus) {
    if (!hasApi("bulk_parse")) return;
    closePopover(false);
    var d = els.importWin;
    imp = { tab: impMemory.tab, res: {}, busy: false, running: false, pool: {}, dom: {},
      returnFocus: returnFocus || document.activeElement, paste: impMemory.paste, pasteParsed: null,
      phase: "preview" };
    buildImport(d);
    fillTechniqueList();
    showDialog(d);
    imp.dom.tabs[imp.tab].focus();
    // An import started earlier (window reloaded) is still running: show its progress, keep the app locked.
    if (hasApi("bulk_progress")) {
      Promise.resolve(state.api.bulk_progress()).then(function (pr) {
        if (pr && pr.running && imp) { imp.running = true; showImportProgress(pr); pollImport(); }
      }, function () {});
    }
  }

  function buildImport(d) {
    var dom = imp.dom;
    d.textContent = "";
    dom.head = modalHead("import-title", "My hunts and rules", "Import", requestCloseImport);
    dom.close = dom.head.querySelector(".icon-button");
    dom.title = dom.head.querySelector(".modal-title");
    dom.title.tabIndex = -1;
    d.appendChild(dom.head);

    var tabs = el("div", "tabs import-tabs");
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Import from");
    dom.tabs = {};
    IMPORT_TABS.forEach(function (t, i) {
      var b = el("button", "tab");
      b.type = "button";
      b.id = "import-tab-" + t.id;
      b.setAttribute("role", "tab");
      b.setAttribute("aria-controls", "import-source");
      b.appendChild(el("span", "tab-label", t.label));
      b.appendChild(el("span", "tab-sub", t.sub));
      b.addEventListener("click", function () { setImportTab(t.id); });
      b.addEventListener("keydown", function (e) {
        var step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (!step) return;
        e.preventDefault();
        var next = IMPORT_TABS[(i + step + IMPORT_TABS.length) % IMPORT_TABS.length].id;
        setImportTab(next);
        dom.tabs[next].focus();
      });
      tabs.appendChild(b);
      dom.tabs[t.id] = b;
    });
    d.appendChild(tabs);
    dom.tablist = tabs;

    var body = el("div", "modal-body import-body");
    dom.body = body;
    dom.source = el("section", "import-source");
    dom.source.id = "import-source";
    dom.source.setAttribute("role", "tabpanel");
    body.appendChild(dom.source);
    dom.notices = el("ul", "import-notices");
    body.appendChild(dom.notices);

    var tb = el("div", "import-toolbar");
    dom.filter = el("div", "rf-seg import-filter");
    dom.filter.setAttribute("role", "group");
    dom.filter.setAttribute("aria-label", "Show rows");
    tb.appendChild(dom.filter);
    var all = el("label", "import-all");
    all.appendChild(el("span", "import-all-label", "Apply to all duplicates"));
    dom.applyAll = el("select", "input select import-all-select");
    [["", "Choose…"], ["skip", "Skip"], ["replace", "Replace"], ["keep_both", "Keep both"]].forEach(function (o) {
      var opt = el("option", null, o[1]);
      opt.value = o[0];
      dom.applyAll.appendChild(opt);
    });
    dom.applyAll.addEventListener("change", function () {
      var v = dom.applyAll.value;
      dom.applyAll.value = "";
      if (v) applyChoiceToAll(v);
    });
    all.appendChild(dom.applyAll);
    dom.applyAllWrap = all;
    tb.appendChild(all);
    body.appendChild(tb);
    dom.toolbar = tb;
    dom.toolNote = el("p", "import-toolnote");
    dom.toolNote.setAttribute("aria-live", "polite");
    body.appendChild(dom.toolNote);

    var wrap = el("div", "import-table-wrap");
    var scroll = el("div", "import-scroll");
    scroll.tabIndex = 0;
    scroll.setAttribute("role", "grid");
    scroll.setAttribute("aria-readonly", "true");
    scroll.setAttribute("aria-label", "Preview");
    var head = el("div", "import-head");
    head.setAttribute("role", "row");
    head.setAttribute("aria-rowindex", "1");
    [["ih-status", "Status"], ["ih-kind", "Kind"], ["ih-title", "Title / name"], ["ih-techs", "Techniques"],
     ["ih-platform", "Platform"], ["ih-action", "If already yours"]].forEach(function (c) {
      var s = el("span", c[0]);
      s.setAttribute("role", "columnheader");
      s.appendChild(el("span", c[0] === "ih-status" ? "sr-only-text" : null, c[1]));
      head.appendChild(s);
    });
    scroll.appendChild(head);
    dom.canvas = el("div", "import-canvas");
    dom.canvas.setAttribute("role", "rowgroup");
    scroll.appendChild(dom.canvas);
    dom.probe = el("div", "import-probe");
    dom.probe.setAttribute("aria-hidden", "true");
    scroll.appendChild(dom.probe);
    dom.empty = el("div", "import-empty");
    var raf = 0;
    scroll.addEventListener("scroll", function () {
      if (raf) return;
      raf = requestAnimationFrame(function () { raf = 0; renderImportRows(); });
    });
    scroll.addEventListener("click", function (e) {
      if (e.target.closest("select, button, input")) return;
      var row = e.target.closest(".import-row");
      if (row) openImportRow(Number(row.dataset.pos), false);
    });
    scroll.addEventListener("keydown", importTableKey);
    wrap.appendChild(scroll);
    wrap.appendChild(dom.empty);      // outside the grid: a message, not a row
    dom.scroll = scroll;
    dom.detail = el("aside", "import-detail");
    dom.detail.setAttribute("aria-label", "Item details");
    dom.detail.tabIndex = -1;
    dom.detail.hidden = true;
    wrap.appendChild(dom.detail);
    body.appendChild(wrap);
    dom.tableWrap = wrap;

    dom.stage = el("section", "import-stage");     // progress, then the result
    dom.stage.hidden = true;
    body.appendChild(dom.stage);
    dom.announce = el("p", "sr-only-text");
    dom.announce.setAttribute("role", "status");
    body.appendChild(dom.announce);
    d.appendChild(body);

    var foot = el("footer", "modal-foot import-foot");
    dom.discard = el("div", "discard");
    dom.discard.hidden = true;
    dom.discard.appendChild(el("span", "discard-text", "Close and lose this preview and your choices?"));
    dom.keep = button("button-ghost", "edit", "Keep it open", function () { dom.discard.hidden = true; dom.go.focus(); });
    dom.discard.appendChild(dom.keep);
    dom.discard.appendChild(button("button-danger", "close", "Close", closeImport));
    foot.appendChild(dom.discard);
    dom.summary = el("p", "import-summary");
    dom.summary.setAttribute("aria-live", "polite");
    foot.appendChild(dom.summary);
    dom.error = el("p", "form-error");
    dom.error.setAttribute("role", "alert");
    dom.error.hidden = true;
    foot.appendChild(dom.error);
    var actions = el("div", "modal-actions");
    dom.cancel = button("", "close", "Close", requestCloseImport);
    actions.appendChild(dom.cancel);
    dom.go = button("button-primary import-go", "upload", "Import 0 items", startImport);
    actions.appendChild(dom.go);
    foot.appendChild(actions);
    d.appendChild(foot);
    dom.actions = actions;
    setImportTab(imp.tab);
  }

  function setImportTab(id) {
    imp.tab = id;
    Object.keys(imp.dom.tabs).forEach(function (k) {
      var on = k === id;
      imp.dom.tabs[k].setAttribute("aria-selected", on ? "true" : "false");
      imp.dom.tabs[k].tabIndex = on ? 0 : -1;
    });
    imp.dom.source.setAttribute("aria-labelledby", "import-tab-" + id);
    renderImportSource();
    imp.dom.detail.hidden = true;
    renderImportPreview(true);
  }

  function importSourceButton(iconName, label, source, arg) {
    var b = button("import-choose", iconName, label, function () { runBulkParse(source, arg, b); });
    b.disabled = !!imp.busy;
    return b;
  }

  function renderImportSource() {
    var src = imp.dom.source;
    src.textContent = "";
    var row = el("div", "import-source-row");
    var hint = el("p", "field-hint import-hint");
    if (imp.tab === "sheet") {
      row.appendChild(importSourceButton("file", "Choose .csv file…", "csv"));
      row.appendChild(importSourceButton("file", "Choose .xlsx file…", "xlsx"));
      var tpl = el("span", "import-template");
      tpl.appendChild(el("span", "import-template-label", "Download template"));
      ["csv", "xlsx"].forEach(function (fmt) {
        var b = button("button-ghost", "download", fmt.toUpperCase(), function () { saveImportTemplate(fmt, b); });
        b.title = "Save artemis-hunts-template." + fmt + " with the columns and two example rows";
        tpl.appendChild(b);
      });
      row.appendChild(tpl);
      hint.appendChild(document.createTextNode("Columns "));
      ["technique_id", "platform", "title", "query"].forEach(function (c, i) {
        if (i) hint.appendChild(document.createTextNode(", "));
        hint.appendChild(el("code", null, c));
      });
      hint.appendChild(document.createTextNode(" are required; "));
      ["description", "false_positives", "author"].forEach(function (c, i) {
        if (i) hint.appendChild(document.createTextNode(", "));
        hint.appendChild(el("code", null, c));
      });
      hint.appendChild(document.createTextNode(" are optional. Rows with the same technique and title become one hunt with a query per platform."));
    } else if (imp.tab === "folder") {
      row.appendChild(importSourceButton("folder", "Choose folder…", "folder"));
      hint.textContent = "Reads Sigma (.yml, .yaml) and YARA (.yar, .yara) files in the folder and its sub-folders, up to 5,000 rules at a time. Other files are counted and skipped.";
    } else if (imp.tab === "artemis") {
      row.appendChild(importSourceButton("file", "Choose files…", "artemis"));
      hint.textContent = "One or more .artemis-hunts.yaml files from Export my hunts. Their hunts, YARA and Sigma rules are merged into one preview.";
    } else {
      renderPasteSource(src);
      return;
    }
    src.appendChild(row);
    src.appendChild(hint);
    imp.dom.sourceNote = el("p", "import-source-note");
    imp.dom.sourceNote.setAttribute("aria-live", "polite");
    imp.dom.sourceNote.hidden = true;
    src.appendChild(imp.dom.sourceNote);
  }

  function renderPasteSource(src) {
    var ta = el("textarea", "input query-input import-paste");
    ta.spellcheck = false;
    ta.rows = 6;
    ta.value = imp.paste;
    ta.placeholder = "### T1059.001 | splunk_spl | Encoded PowerShell\nindex=wineventlog EventCode=4688 CommandLine=\"*-enc*\"\n\n### T1059.001 | sigma\ntitle: Encoded PowerShell\n…";
    ta.setAttribute("aria-label", "Paste many items");
    ta.setAttribute("aria-describedby", "import-marker-help");
    ta.addEventListener("input", function () {
      imp.paste = ta.value;
      syncPasteStale();
    });
    ta.addEventListener("keydown", function (e) {
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); previewPaste(); }
    });
    src.appendChild(ta);
    imp.dom.paste = ta;
    var row = el("div", "import-source-row import-paste-row");
    var help = el("p", "field-hint import-marker-help");
    help.id = "import-marker-help";
    help.appendChild(document.createTextNode("Start each item with a marker line: "));
    IMPORT_MARKERS.forEach(function (m, i) {
      if (i) help.appendChild(document.createTextNode(i === IMPORT_MARKERS.length - 1 ? ", or " : ", "));
      help.appendChild(el("code", null, m[0]));
      help.appendChild(document.createTextNode(" for " + m[1]));
    });
    help.appendChild(document.createTextNode(". Markers with the same technique and title merge into one hunt."));
    row.appendChild(help);
    imp.dom.pasteGo = button("import-choose", "scan", "Preview items", previewPaste);
    imp.dom.pasteGo.title = "Read the pasted text (Ctrl+Enter)";
    imp.dom.pasteGo.disabled = !!imp.busy;
    row.appendChild(imp.dom.pasteGo);
    src.appendChild(row);
    imp.dom.sourceNote = el("p", "import-source-note");
    imp.dom.sourceNote.setAttribute("aria-live", "polite");
    imp.dom.sourceNote.hidden = true;
    src.appendChild(imp.dom.sourceNote);
    syncPasteStale();
  }

  function previewPaste() {
    if (!imp.paste.trim()) {
      setImportSourceNote("Paste some items first, each starting with a ### marker line.", true);
      imp.dom.paste.focus();
      return;
    }
    runBulkParse("paste", imp.paste, imp.dom.pasteGo);
  }

  // The paste preview no longer matches the text box (computed each time; other tabs never reset it).
  function pasteStale() { return !!(imp && imp.res.paste) && imp.pasteParsed !== imp.paste; }

  function syncPasteStale() {
    var stale = imp.tab === "paste" && pasteStale();
    if (stale) setImportSourceNote("The text changed since the preview. Preview it again to import it.", false);
    else if (imp.dom.sourceNote) imp.dom.sourceNote.hidden = true;
    renderImportFoot();
  }

  function setImportSourceNote(text, isError) {
    var n = imp.dom.sourceNote;
    if (!n) return;
    n.textContent = text || "";
    n.classList.toggle("is-error", !!isError);
    n.hidden = !text;
  }

  function saveImportTemplate(fmt, btn) {
    btn.disabled = true;
    Promise.resolve(state.api.save_template(fmt)).then(function (res) {
      btn.disabled = false;
      if (!imp || !res || res.cancelled) return;
      if (res.error) setImportSourceNote("Template not saved: " + res.error, true);
      else setImportSourceNote("Template saved" + (res.path ? " to " + res.path : ""), false);
    }, function (err) {
      btn.disabled = false;
      if (imp) setImportSourceNote("Template not saved: " + (err && err.message ? err.message : err), true);
    });
  }

  function setImportBusy(on, btn) {
    imp.busy = on;
    Array.prototype.forEach.call(imp.dom.source.querySelectorAll(".import-choose"), function (b) { b.disabled = on; });
    if (btn) {
      if (on) { btn._label = btn.querySelector(".button-label").textContent; btn.querySelector(".button-label").textContent = "Reading…"; }
      else if (btn._label) btn.querySelector(".button-label").textContent = btn._label;
    }
    renderImportFoot();
    if (on) keepImportFocus();
  }

  function runBulkParse(source, arg, btn) {
    if (imp.busy || imp.running) return;
    var tab = imp.tab;
    setImportSourceNote("", false);
    setImportBusy(true, btn);
    if (imp.res[tab]) imp.dom.empty.hidden = true;
    Promise.resolve(state.api.bulk_parse(source, arg === undefined ? null : arg)).then(function (res) {
      if (!imp) return;
      setImportBusy(false, btn);
      if (!res || res.cancelled) return;
      imp.res[tab] = newPreview(res.error && !res.items ? { items: [], error: res.error } : res);
      if (tab === "paste") imp.pasteParsed = arg;
      if (imp.tab !== tab) return;
      if (tab === "paste") syncPasteStale();
      imp.dom.detail.hidden = true;
      renderImportPreview(true);
    }, function (err) {
      if (!imp) return;
      setImportBusy(false, btn);
      imp.res[tab] = newPreview({ items: [], error: err && err.message ? err.message : String(err) });
      if (imp.tab === tab) renderImportPreview(true);
    });
  }

  /* Preview: notices, filter, table, footer. */

  function renderImportPreview(resetScroll) {
    var p = importPreview(), dom = imp.dom;
    dom.source.classList.toggle("has-preview", !!(p && !p.error && p.items.length));
    dom.notices.textContent = "";
    if (p && !p.error) {
      (p.warnings || []).forEach(function (w) { dom.notices.appendChild(importNotice("alert", w, "is-warning")); });
      var cols = (p.ignored && p.ignored.columns) || [];
      if (cols.length) {
        dom.notices.appendChild(importNotice("info", (cols.length === 1 ? "Ignored column: " : "Ignored columns: ") +
          cols.map(function (c) { return String(c); }).join(", ")));
      }
      var nf = (p.ignored && p.ignored.files) || 0;
      if (nf) dom.notices.appendChild(importNotice("info", fmtN(nf) + (nf === 1 ? " file" : " files") + " skipped: not Sigma or YARA rules"));
    }
    dom.notices.hidden = !dom.notices.childNodes.length;
    var has = !!(p && !p.error && p.items.length);
    dom.toolbar.hidden = !has;
    dom.toolNote.textContent = p ? p.note || "" : "";
    dom.toolNote.hidden = !has || !dom.toolNote.textContent;
    if (has) renderImportFilter(p);
    imp.pool = {};
    dom.canvas.textContent = "";
    if (resetScroll) dom.scroll.scrollTop = 0;
    renderImportEmpty(p);
    renderImportRows();
    renderImportFoot();
  }

  function importNotice(iconName, text, cls) {
    var li = el("li", "import-notice" + (cls ? " " + cls : ""));
    li.appendChild(icon(iconName));
    li.appendChild(el("span", null, text));
    return li;
  }

  function renderImportFilter(p) {
    var c = impCounts(p), dom = imp.dom;
    var hadFocus = dom.filter.contains(document.activeElement) ? document.activeElement.dataset.f : null;
    dom.filter.textContent = "";
    var opts = [["all", "All", c.all], ["ready", "Ready", c.ready], ["duplicate", "Duplicates", c.duplicate],
      ["rejected", "Rejected", c.rejected]];
    if (c.assign) opts.push(["assign", "Need a technique", c.assign]);
    if (p.filter === "assign" && !c.assign) p.filter = "all";
    opts.forEach(function (o) {
      var b = el("button", "rf-seg-item import-filter-item is-" + o[0]);
      b.type = "button";
      b.dataset.f = o[0];
      b.appendChild(el("span", null, o[1] + " "));
      b.appendChild(el("strong", "import-filter-n", fmtN(o[2])));
      b.setAttribute("aria-pressed", p.filter === o[0] ? "true" : "false");
      b.disabled = !o[2] && o[0] !== "all";
      b.addEventListener("click", function () {
        if (p.filter === o[0]) return;
        p.filter = o[0];
        impReorder(p);
        p.cursor = -1;
        imp.dom.detail.hidden = true;
        renderImportPreview(true);
      });
      dom.filter.appendChild(b);
    });
    dom.applyAllWrap.hidden = !c.duplicate;
    if (hadFocus) {
      var again = dom.filter.querySelector("[data-f='" + hadFocus + "']:not(:disabled)") || dom.filter.querySelector("[data-f='all']");
      if (again) again.focus({ preventScroll: true });
    }
  }

  function renderImportEmpty(p) {
    var e = imp.dom.empty;
    e.textContent = "";
    var tab = IMPORT_TABS.filter(function (t) { return t.id === imp.tab; })[0];
    if (imp.busy) {
      e.appendChild(el("p", "rules-empty-title", "Reading…"));
      e.appendChild(el("p", "rules-empty-text", imp.tab === "folder" ? "A folder with thousands of rules takes a few seconds." : "Checking every item against what you already have."));
    } else if (!p) {
      e.appendChild(el("p", "rules-empty-title", imp.tab === "paste" ? "Paste items, then preview them" :
        imp.tab === "folder" ? "Choose a folder to preview its rules" :
        imp.tab === "artemis" ? "Choose Artemis files to preview them" : "Choose a spreadsheet to preview its rows"));
      e.appendChild(el("p", "rules-empty-text", "Every item is listed here first, with what Artemis will do with it. Nothing is saved until you press Import."));
    } else if (p.error) {
      e.classList.add("is-error");
      e.appendChild(el("p", "rules-empty-title", "Nothing to preview"));
      e.appendChild(el("p", "rules-empty-text", p.error));
    } else if (!p.items.length) {
      e.appendChild(el("p", "rules-empty-title", "No items found"));
      e.appendChild(el("p", "rules-empty-text", imp.tab === "paste" ? "Start each item with a ### marker line, as shown under the text box." :
        "The " + tab.label.toLowerCase() + " held nothing Artemis could read as a hunt or rule."));
    } else if (!p.order.length) {
      e.appendChild(el("p", "rules-empty-title", "No rows in this view"));
    }
    if (!(p && p.error)) e.classList.remove("is-error");
    e.hidden = !e.childNodes.length;
  }

  // Measured on every render (one read): zoom and window size change the row height.
  function importRowH() {
    var h = imp.dom.probe.getBoundingClientRect().height || 0;
    if (h && h !== imp.rowH) { imp.rowH = h; imp.pool = {}; imp.dom.canvas.textContent = ""; }
    return imp.rowH || 48;
  }

  function platformLabel(id) {
    var v = findVersion(id);
    return v ? v.label : id;
  }

  function impStatusIcon(s) {
    var ic = icon(s === "ready" || s === "assigned" ? "check" : s === "duplicate" ? "alert" : "block");
    return ic;
  }

  function impStatusText(p, it) {
    var s = impStatus(p, it);
    if (s === "assigned") return "Ready (technique assigned by you)";
    if (s === "ready") return "Ready";
    if (s === "duplicate") return "Duplicate: " + impChoiceText(it, impChoice(p, it));
    return "Rejected";
  }

  function impTechs(p, it) {
    var a = p.assigned[it.key];
    return a && a.length ? a : (it.techniques || []);
  }

  function buildImportRow(p, pos) {
    var idx = p.order[pos], it = p.items[idx], s = impStatus(p, it);
    var row = el("div", "import-row is-" + s + (pos === p.cursor ? " is-cursor" : "") + (it.key === p.openKey ? " is-open" : "") +
      (s === "duplicate" && impChoice(p, it) === "skip" ? " is-skipped" : ""));
    row.setAttribute("role", "row");
    row.setAttribute("aria-rowindex", String(pos + 2));
    row.setAttribute("aria-selected", pos === p.cursor ? "true" : "false");
    row.id = "import-row-" + pos;
    row.dataset.pos = pos;
    var st = el("span", "ic-status");
    st.setAttribute("role", "gridcell");
    st.appendChild(impStatusIcon(s));
    st.title = impStatusText(p, it);
    st.appendChild(el("span", "sr-only-text", impStatusText(p, it)));
    row.appendChild(st);
    var kind = el("span", "ic-kind");
    kind.setAttribute("role", "gridcell");
    kind.appendChild(el("span", "imp-kind imp-kind-" + it.kind, IMPORT_KIND_TEXT[it.kind] || it.kind));
    row.appendChild(kind);
    var main = el("span", "ic-main");
    main.setAttribute("role", "gridcell");
    var title = el("span", "imp-title" + (it.kind === "yara" ? " mono" : ""), oneLine(it.title) || "(no title)");
    title.title = String(it.title || "");
    main.appendChild(title);
    var sub = el("span", "imp-sub");
    var reason = s === "assigned" ? "technique assigned by you" : it.reason;
    if (reason) {
      var r = el("span", "imp-reason", oneLine(reason));
      sub.appendChild(r);
    }
    if (it.origin) sub.appendChild(el("span", "imp-origin", oneLine(it.origin)));
    sub.title = [reason, it.origin].filter(Boolean).join(" — ");
    main.appendChild(sub);
    row.appendChild(main);
    var techs = el("span", "ic-techs");
    techs.setAttribute("role", "gridcell");
    var ids = impTechs(p, it);
    ids.slice(0, 2).forEach(function (t) { techs.appendChild(el("span", "imp-tech" + (s === "assigned" ? " is-assigned" : ""), t)); });
    if (ids.length > 2) techs.appendChild(el("span", "imp-more", "+" + (ids.length - 2)));
    if (!ids.length) techs.appendChild(el("span", "imp-none", "none"));
    techs.title = ids.map(function (t) { var tt = findTechnique(t); return tt ? t + " " + tt.name : t; }).join("\n");
    row.appendChild(techs);
    var plat = el("span", "ic-platform");
    plat.setAttribute("role", "gridcell");
    var ps = it.platforms || [];
    if (ps.length === 1) plat.textContent = platformLabel(ps[0]);
    else if (ps.length > 1) plat.textContent = ps.length + " platforms";
    else { plat.textContent = "\u2014"; plat.classList.add("is-muted"); }
    plat.title = ps.map(platformLabel).join("\n");
    row.appendChild(plat);
    var act = el("span", "ic-action");
    act.setAttribute("role", "gridcell");
    if (s === "duplicate" && (it.choices || []).length) {
      var sel = el("select", "input select import-choice");
      sel.setAttribute("aria-label", "If already yours: " + oneLine(it.title));
      it.choices.forEach(function (c) {
        var o = el("option", null, impChoiceText(it, c));
        o.value = c;
        sel.appendChild(o);
      });
      sel.value = impChoice(p, it);
      sel.addEventListener("change", function () {
        p.choices[it.key] = sel.value;
        p.touched = true;
        row.classList.toggle("is-skipped", sel.value === "skip");
        st.title = impStatusText(p, it);
        row._sig = importRowSig(p, pos);
        renderImportFilter(p);
        renderImportFoot();
        if (p.openKey === it.key) renderImportDetail();
      });
      act.appendChild(sel);
    } else if (it.needs_technique) {
      var b = button("button-ghost import-assign", s === "assigned" ? "edit" : "target", s === "assigned" ? "Change" : "Assign technique", function () {
        openImportRow(pos, true);
      });
      act.appendChild(b);
    }
    row.appendChild(act);
    return row;
  }

  function importRowSig(p, pos) {
    var it = p.items[p.order[pos]];
    return it.key + "|" + (pos === p.cursor ? 1 : 0) + "|" + (it.key === p.openKey ? 1 : 0) + "|" + impChoice(p, it) + "|" +
      (p.assigned[it.key] || []).join(",");
  }

  function renderImportRows() {
    if (!imp) return;
    var p = importPreview(), dom = imp.dom;
    var n = p && !p.error ? p.order.length : 0;
    var h = importRowH();
    dom.canvas.style.height = (n * h) + "px";
    dom.scroll.setAttribute("aria-rowcount", String(n + 1));
    var top = dom.scroll.scrollTop - dom.canvas.offsetTop;
    var first = Math.max(0, Math.floor(top / h) - IMPORT_OVERSCAN);
    var last = Math.min(n - 1, Math.ceil((top + dom.scroll.clientHeight) / h) + IMPORT_OVERSCAN);
    var keep = {};
    for (var i = first; i <= last; i++) {
      var sig = importRowSig(p, i);
      var node = imp.pool[i];
      if (!node || node._sig !== sig) {
        var fresh = buildImportRow(p, i);
        fresh._sig = sig;
        // Keep a focused control (a choice select) in place instead of rebuilding under the user.
        if (node && node.contains(document.activeElement)) { node._sig = sig; fresh = node; }
        else if (node) dom.canvas.replaceChild(fresh, node);
        else dom.canvas.appendChild(fresh);
        node = fresh;
        imp.pool[i] = node;
      }
      node.style.transform = "translateY(" + (i * h) + "px)";
      keep[i] = 1;
    }
    Object.keys(imp.pool).forEach(function (k) {
      if (!keep[k]) { if (imp.pool[k].parentNode) dom.canvas.removeChild(imp.pool[k]); delete imp.pool[k]; }
    });
    var cur = p && p.cursor >= 0 && imp.pool[p.cursor];
    if (cur) dom.scroll.setAttribute("aria-activedescendant", cur.id); else dom.scroll.removeAttribute("aria-activedescendant");
  }

  function scrollImportTo(pos) {
    var h = importRowH(), s = imp.dom.scroll;
    var head = imp.dom.canvas.offsetTop;
    var y = pos * h + head;
    if (y < s.scrollTop + head) s.scrollTop = y - head;
    else if (y + h > s.scrollTop + s.clientHeight) s.scrollTop = y + h - s.clientHeight;
  }

  function importTableKey(e) {
    var p = importPreview();
    if (!p || !p.order.length || e.target !== imp.dom.scroll) return;
    var n = p.order.length, page = Math.max(1, Math.floor(imp.dom.scroll.clientHeight / importRowH()) - 1);
    var to = { ArrowDown: p.cursor + 1, ArrowUp: p.cursor - 1, PageDown: p.cursor + page, PageUp: p.cursor - page,
      Home: 0, End: n - 1 }[e.key];
    if (to !== undefined) {
      e.preventDefault();
      p.cursor = Math.max(0, Math.min(n - 1, to < 0 && p.cursor < 0 ? 0 : to));
      scrollImportTo(p.cursor);
      if (!imp.dom.detail.hidden) openImportRow(p.cursor, false, true);
      renderImportRows();
    } else if (e.key === "Enter" && p.cursor >= 0) {
      e.preventDefault();
      openImportRow(p.cursor, false);
    }
  }

  /* Detail panel: the full text of one item (exactly as read) and, for a rule with no technique, the picker. */

  function openImportRow(pos, focusPicker, keepFocus) {
    var p = importPreview();
    if (!p || pos < 0 || pos >= p.order.length) return;
    p.cursor = pos;
    p.openKey = p.items[p.order[pos]].key;
    renderImportDetail();
    renderImportRows();
    if (focusPicker && imp.dom.picker) imp.dom.picker.entry.focus();
    else if (!keepFocus) imp.dom.detail.focus({ preventScroll: true });
  }

  function closeImportDetail() {
    var p = importPreview();
    imp.dom.detail.hidden = true;
    imp.dom.picker = null;
    if (p) { p.openKey = null; renderImportRows(); }
    imp.dom.scroll.focus({ preventScroll: true });
  }

  function idFact(dl, term, value) {
    if (value === null || value === undefined || value === "") return;
    dl.appendChild(el("dt", null, term));
    dl.appendChild(el("dd", null, value));
  }

  function duplicateOfText(p, d) {
    if (!d) return "";
    d = String(d);
    if (d.indexOf("stored:") === 0) return "already saved: " + d.slice(7);
    if (d.indexOf("sigmahq:") === 0) return "bundled SigmaHQ rule " + d.slice(8);
    var other = p.byKey[d];
    return other ? "an earlier item in this import (" + oneLine(other.origin || other.title) + ")" : d;
  }

  function renderImportDetail() {
    var p = importPreview(), d = imp.dom.detail;
    var it = p && p.byKey[p.openKey];
    d.textContent = "";
    imp.dom.picker = null;
    if (!it) { d.hidden = true; return; }
    var s = impStatus(p, it);
    var head = el("header", "imp-d-head is-" + s);
    head.appendChild(impStatusIcon(s));
    var ht = el("div", "imp-d-titles");
    ht.appendChild(el("p", "imp-d-kicker", (IMPORT_KIND_TEXT[it.kind] || it.kind) + " · " + impStatusText(p, it)));
    ht.appendChild(el("h3", "imp-d-title" + (it.kind === "yara" ? " mono" : ""), it.title || "(no title)"));
    head.appendChild(ht);
    head.appendChild(iconButton("close", "Close details", closeImportDetail));
    d.appendChild(head);
    var body = el("div", "imp-d-body");
    if (it.reason && !it.needs_technique) body.appendChild(el("p", "imp-d-reason is-" + s, it.reason));
    var assignAt = body.childNodes.length;
    var dl = el("dl", "imp-d-facts");
    var ids = impTechs(p, it);
    idFact(dl, "Techniques", ids.length ? ids.map(function (t) { var tt = findTechnique(t); return tt ? t + " " + tt.name : t; }).join(", ") : "none");
    if ((it.platforms || []).length) idFact(dl, "Platforms", it.platforms.map(platformLabel).join(", "));
    idFact(dl, "From", it.origin);
    idFact(dl, "Duplicate of", duplicateOfText(p, it.duplicate_of));
    var pl = it.payload || {};
    if (it.kind === "hunt") {
      idFact(dl, "Author", pl.author);
      idFact(dl, "Description", pl.description);
      idFact(dl, "False positives", pl.false_positives);
    } else {
      idFact(dl, "Author", pl.author);
    }
    body.appendChild(dl);

    if (it.needs_technique) {
      var box = el("div", "imp-assign");
      var picker = techPicker(p.assigned[it.key] || [], "Assign techniques", "This rule names no ATT&CK technique. Pick where to file it.");
      box.appendChild(picker.node);
      var others = 0;
      p.items.forEach(function (x) { if (x !== it && x.needs_technique && !(p.assigned[x.key] || []).length) others++; });
      var also = null;
      if (others) {
        var lab = el("label", "imp-also");
        also = el("input");
        also.type = "checkbox";
        lab.appendChild(also);
        lab.appendChild(el("span", null, "Also assign to the other " + plural(others, "rule") + " that need a technique"));
        box.appendChild(lab);
      }
      var acts = el("div", "imp-assign-actions");
      acts.appendChild(button("button-primary", "check", "Assign", function () {
        var got = picker.get();
        if (got === null) { picker.entry.focus(); return; }
        if (!got.length) { picker.entry.focus(); setFieldErrorText(picker, "Add at least one technique ID."); return; }
        assignTechniques(p, it, got, also && also.checked);
      }));
      if ((p.assigned[it.key] || []).length) {
        acts.appendChild(button("button-ghost", "close", "Remove", function () {
          delete p.assigned[it.key];
          p.touched = true;
          afterAssign(p, it, false);
        }));
      }
      box.appendChild(acts);
      body.insertBefore(box, body.childNodes[assignAt] || null);
      imp.dom.picker = picker;
      picker.entry.addEventListener("keydown", function (e) {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); acts.firstChild.click(); }
      });
    }

    var texts = [];
    if (it.kind === "hunt") {
      var rq = pl.raw_queries || {};
      Object.keys(rq).forEach(function (t) { texts.push([platformLabel(t), rq[t]]); });
      if (!texts.length && pl.mode === "build") body.appendChild(el("p", "field-hint", "Built once in Artemis: its queries are generated for every platform after import."));
    } else if (typeof pl.text === "string") {
      texts.push([it.kind === "yara" ? "Rule" : "Rule text", pl.text]);
    }
    texts.forEach(function (t) {
      var sec = el("section", "imp-d-text");
      var th = el("div", "imp-d-text-head");
      th.appendChild(el("h4", null, t[0]));
      th.appendChild(button("button-ghost", "copy", "Copy", function (e) { copyWithFeedback(e.currentTarget, String(t[1]), "copy", "Copy"); }));
      sec.appendChild(th);
      var pre = el("pre", "imp-d-pre");
      pre.appendChild(el("code", null, String(t[1])));
      sec.appendChild(pre);
      body.appendChild(sec);
    });
    if (!texts.length && it.status === "rejected" && it.kind !== "hunt") body.appendChild(el("p", "field-hint", "Nothing readable to show."));
    d.appendChild(body);
    d.hidden = false;
  }

  function setFieldErrorText(picker, text) {
    var err = picker.node.querySelector(".field-error");
    if (err) { err.textContent = text; err.hidden = false; }
  }

  function assignTechniques(p, it, ids, toOthers) {
    var n = 0;
    p.items.forEach(function (x) {
      if (x === it || (toOthers && x.needs_technique && !(p.assigned[x.key] || []).length)) { p.assigned[x.key] = ids.slice(); n++; }
    });
    p.touched = true;
    p.note = n > 1 ? "Assigned " + ids.join(", ") + " to " + plural(n, "rule") : "";
    afterAssign(p, it, true);
  }

  // The row turns ready; with the "Need a technique" view on it leaves the list and the next one opens.
  function afterAssign(p, it, assigned) {
    var pos = p.cursor;
    impReorder(p);
    renderImportPreview(false);
    if (p.filter === "assign" || p.filter === "rejected") {
      if (p.order.length && assigned) {
        var next = Math.min(pos, p.order.length - 1);
        var nx = p.items[p.order[next]];
        if (nx && nx.needs_technique && !(p.assigned[nx.key] || []).length) { openImportRow(next, true); return; }
      }
      closeImportDetail();
      return;
    }
    var at = p.order.indexOf(p.items.indexOf(it));
    if (at >= 0) openImportRow(at, false); else closeImportDetail();
  }

  function applyChoiceToAll(choice) {
    var p = importPreview();
    if (!p) return;
    var set = 0, kept = 0;
    p.items.forEach(function (it) {
      if (it.status !== "duplicate") return;
      if ((it.choices || []).indexOf(choice) !== -1) { p.choices[it.key] = choice; set++; } else kept++;
    });
    p.touched = true;
    p.note = "Set " + fmtN(set) + (set === 1 ? " duplicate" : " duplicates") + " to " + IMPORT_CHOICE_TEXT[choice] +
      (kept ? "; " + fmtN(kept) + " can't be " + (choice === "replace" ? "replaced" : "kept twice") +
        " (" + (choice === "replace" ? "bundled SigmaHQ rules" : "YARA rule names must be unique") + ") and kept their choice" : "");
    renderImportPreview(false);
    if (p.openKey) renderImportDetail();
  }

  function renderImportFoot() {
    if (!imp) return;
    var dom = imp.dom, p = importPreview();
    dom.summary.textContent = "";
    if (imp.phase !== "preview") return;
    var c = p && !p.error ? impCounts(p) : null;
    if (c && c.all) {
      var parts = [fmtN(c.ready) + " ready"];
      if (c.duplicate) parts.push(plural(c.duplicate, "duplicate") + " (" + fmtN(c.dupWill) + " to import)");
      if (c.rejected) parts.push(fmtN(c.rejected) + " rejected");
      dom.summary.textContent = parts.join(" · ");
    }
    var n = c ? c.will : 0;
    setButtonContent(dom.go, "upload", "Import " + fmtN(n) + (n === 1 ? " item" : " items"));
    var stale = imp.tab === "paste" && pasteStale();
    dom.go.disabled = !n || imp.busy || imp.running || stale;
    dom.go.title = stale ? "The pasted text changed: preview it again first" : "";
  }

  /* Import: start, poll, result. */

  function startImport() {
    var p = importPreview();
    if (!p || imp.running || imp.busy || !impCounts(p).will || (imp.tab === "paste" && pasteStale())) return;
    var items = p.items.map(function (it) {
      var a = p.assigned[it.key];
      if (!(a && a.length)) return it;
      var copy = {};
      Object.keys(it).forEach(function (k) { copy[k] = it[k]; });
      copy.techniques = a.slice();
      return copy;
    });
    var choices = {};
    p.items.forEach(function (it) { if (it.status === "duplicate") choices[it.key] = impChoice(p, it); });
    imp.dom.error.hidden = true;
    imp.dom.go.disabled = true;
    keepImportFocus();
    imp.willN = impCounts(p).will;
    Promise.resolve(state.api.bulk_apply(items, choices)).then(function (res) {
      if (!imp) return;
      if (!res || res.error || !res.started) {
        imp.dom.error.textContent = "Not imported: " + ((res && res.error) || "no answer from Artemis");
        imp.dom.error.hidden = false;
        renderImportFoot();
        return;
      }
      imp.running = true;
      showImportProgress({ running: true, done: 0, total: res.total || items.length, current: "" });
      pollImport();
    }, function (err) {
      if (!imp) return;
      imp.dom.error.textContent = "Not imported: " + (err && err.message ? err.message : err);
      imp.dom.error.hidden = false;
      renderImportFoot();
    });
  }

  // Focus never falls to <body> while the window is open: there Esc reaches the dialog only as a `cancel`,
  // which the engine lets the page refuse just once without a user gesture, and the dialog would close.
  function keepImportFocus() {
    if (!imp || !els.importWin.open) return;
    var a = document.activeElement;
    if (a && els.importWin.contains(a) && !a.disabled && a.getClientRects().length) return;
    var home = imp.phase === "running" && imp.dom.stageTitle ? imp.dom.stageTitle : imp.dom.title;
    if (home) home.focus({ preventScroll: true });
  }

  function setImportLocked(on) {
    var dom = imp.dom;
    state.bulkRunning = on;
    dom.close.disabled = on;
    dom.close.title = on ? "The import is still running" : "Close";
    Object.keys(dom.tabs).forEach(function (k) { dom.tabs[k].disabled = on; });
  }

  function showImportProgress(pr) {
    var dom = imp.dom;
    imp.phase = "running";
    setImportLocked(true);
    dom.detail.hidden = true;
    dom.tablist.hidden = true;
    [dom.source, dom.notices, dom.toolbar, dom.toolNote, dom.tableWrap].forEach(function (n) { n.hidden = true; });
    dom.discard.hidden = true;
    dom.error.hidden = true;
    dom.stage.hidden = false;
    dom.stage.textContent = "";
    dom.stage.className = "import-stage is-running";
    // Every previewed row goes to the worker (skipped and rejected ones too, so the report lists them all).
    dom.stageTitle = el("h3", "imp-stage-title", imp.willN ? "Importing " + fmtN(imp.willN) + (imp.willN === 1 ? " item" : " items") : "Importing");
    dom.stageTitle.tabIndex = -1;
    dom.stage.appendChild(dom.stageTitle);
    var bar = el("div", "imp-bar");
    bar.setAttribute("role", "progressbar");
    bar.setAttribute("aria-valuemin", "0");
    bar.setAttribute("aria-label", "Import progress");
    dom.barFill = el("div", "imp-bar-fill");
    bar.appendChild(dom.barFill);
    dom.bar = bar;
    dom.stage.appendChild(bar);
    dom.progress = el("p", "imp-progress");
    dom.progressN = el("span", "imp-progress-n");
    dom.progressCur = el("span", "imp-progress-cur");
    dom.progress.appendChild(dom.progressN);
    dom.progress.appendChild(dom.progressCur);
    dom.stage.appendChild(dom.progress);
    dom.stage.appendChild(el("p", "imp-stage-note", IMPORT_SLOW_TEXT + ". Every previewed row is checked, skipped and rejected ones included, so the report can list them. Editing and saving elsewhere in Artemis waits until the import finishes."));
    dom.cancel.hidden = true;
    dom.go.disabled = true;
    setButtonContent(dom.go, "upload", "Importing…");
    dom.go.title = "Wait for the import to finish";
    dom.summary.textContent = "";
    updateImportProgress(pr);
    announceImport(dom.stageTitle.textContent + ". " + IMPORT_SLOW_TEXT + ".");
    dom.stageTitle.focus({ preventScroll: true });
  }

  // One polite announcement at a time (start, result); the progress bar carries the running count.
  function announceImport(text) {
    if (!imp || !imp.dom.announce) return;
    imp.dom.announce.textContent = "";
    setTimeout(function () { if (imp) imp.dom.announce.textContent = text; }, 30);
  }

  function updateImportProgress(pr) {
    var dom = imp.dom, total = pr.total || 0, done = Math.min(pr.done || 0, total);
    dom.bar.setAttribute("aria-valuemax", String(total));
    dom.bar.setAttribute("aria-valuenow", String(done));
    dom.barFill.style.width = (total ? (done / total) * 100 : 0).toFixed(2) + "%";
    dom.progressN.textContent = fmtN(done) + " of " + fmtN(total);
    dom.progressCur.textContent = pr.current ? "  ·  " + oneLine(pr.current) : "";
    dom.progressCur.title = pr.current ? String(pr.current) : "";
  }

  function pollImport() {
    clearTimeout(imp.pollTimer);
    imp.pollTimer = setTimeout(function () {
      if (!imp || !imp.running) return;
      Promise.resolve(state.api.bulk_progress()).then(function (pr) {
        if (!imp || !imp.running) return;
        pr = pr || {};
        imp.pollFails = 0;
        if (pr.running) { updateImportProgress(pr); pollImport(); return; }
        imp.running = false;
        finishImport(pr.result || { error: "the import stopped without a result" }, pr);
      }, function () {
        if (!imp || !imp.running) return;
        imp.pollFails = (imp.pollFails || 0) + 1;
        if (imp.pollFails >= IMPORT_POLL_FAIL_MAX) lostImport(); else pollImport();
      });
    }, IMPORT_POLL_MS);
  }

  // The bridge stopped answering: unlock (the Api refuses saves while its worker runs) and offer Retry.
  function lostImport() {
    var dom = imp.dom;
    imp.running = false;
    imp.phase = "lost";
    setImportLocked(false);
    dom.stage.className = "import-stage is-lost";
    dom.lost = el("p", "imp-result-text is-warning", "Lost contact with the import; it may still be running. Retry to keep watching it, or close this window and open Import again later.");
    dom.stage.appendChild(dom.lost);
    dom.actions.textContent = "";
    dom.cancel.hidden = false;
    dom.actions.appendChild(dom.cancel);
    var retry = button("button-primary", "retry", "Retry", function () {
      if (dom.lost && dom.lost.parentNode) dom.lost.parentNode.removeChild(dom.lost);
      dom.actions.textContent = "";
      dom.actions.appendChild(dom.cancel);
      dom.actions.appendChild(dom.go);
      imp.running = true;
      imp.pollFails = 0;
      imp.phase = "running";
      setImportLocked(true);
      dom.cancel.hidden = true;
      dom.stage.className = "import-stage is-running";
      dom.stageTitle.focus({ preventScroll: true });
      pollImport();
    });
    dom.actions.appendChild(retry);
    announceImport("Lost contact with the import; it may still be running.");
    retry.focus();
  }

  function importResultLine(r) {
    var im = r.imported || {};
    var n = (im.hunt || 0) + (im.sigma || 0) + (im.yara || 0);
    var parts = [];
    function count(n, word) { return fmtN(n) + " " + word + (n === 1 ? "" : "s"); }
    if (im.hunt) parts.push(count(im.hunt, "hunt"));
    if (im.sigma) parts.push(count(im.sigma, "Sigma rule"));
    if (im.yara) parts.push(count(im.yara, "YARA rule"));
    return { n: n, text: "Imported " + (parts.length ? parts.join(", ") : "nothing") };
  }

  function finishImport(r, pr) {
    var dom = imp.dom;
    setImportLocked(false);
    imp.phase = "result";
    imp.result = r;
    if (r.payload) setPayload(r.payload);
    dom.stage.textContent = "";
    dom.stage.className = "import-stage is-result";
    dom.actions.textContent = "";
    dom.cancel.hidden = false;
    var failed = (r.outcomes || []).filter(function (o) { return o.outcome === "failed"; }).length;
    var bad = !!r.error || !!r.stopped || failed > 0;
    var line = importResultLine(r);
    var head = el("div", "imp-result-head" + (bad ? " is-warning" : ""));
    head.appendChild(icon(bad ? "alert" : "check"));
    var ht = el("h3", "imp-stage-title", r.error ? "Import failed" : r.stopped ? "Import stopped early" : line.text);
    head.appendChild(ht);
    dom.stage.appendChild(head);
    if (r.error) {
      dom.stage.appendChild(el("p", "imp-result-text", r.error + ". Items saved before the failure stay saved."));
    } else {
      var dl = el("dl", "imp-result-grid");
      var im = r.imported || {};
      [["Hunts", im.hunt], ["Sigma rules", im.sigma], ["YARA rules", im.yara], ["Skipped", r.skipped], ["Rejected", r.rejected],
       ["Failed", failed]].forEach(function (f, i) {
        var cell = el("div", "imp-result-cell" + (i < 3 ? " is-imported" : "") + (f[0] === "Failed" && f[1] ? " is-failed" : ""));
        cell.appendChild(el("dd", null, fmtN(f[1] || 0)));
        cell.appendChild(el("dt", null, f[0]));
        dl.appendChild(cell);
      });
      dom.stage.appendChild(dl);
      if (r.stopped) dom.stage.appendChild(el("p", "imp-result-text is-warning", r.stopped));
      if (r.total && r.processed !== undefined && r.processed < r.total && !r.stopped) {
        dom.stage.appendChild(el("p", "imp-result-text is-warning", "Processed " + fmtN(r.processed) + " of " + fmtN(r.total) + "."));
      }
      var errs = r.errors || [];
      if (errs.length) {
        var ul = el("ul", "imp-result-errors");
        errs.slice(0, 6).forEach(function (e) { ul.appendChild(el("li", null, oneLine(e))); });
        if (errs.length > 6) ul.appendChild(el("li", "is-more", "and " + fmtN(errs.length - 6) + " more in the report"));
        dom.stage.appendChild(ul);
      }
      if (r.payload_error) dom.stage.appendChild(el("p", "imp-result-text is-warning", "Saved, but the list didn't refresh (" + r.payload_error + "). Restart Artemis to see the new items."));
      dom.stage.appendChild(el("p", "imp-stage-note", "The report lists every item: imported, skipped and rejected, with the reason."));
    }
    if (typeof r.report === "string" && r.report) {
      var save = button("", "download", "Save report", function () {
        save.disabled = true;
        Promise.resolve(state.api.save_text(IMPORT_REPORT_FILE, r.report)).then(function (res) {
          save.disabled = false;
          if (!res || res.cancelled) return;
          dom.summary.textContent = res.error ? "" : "Report saved" + (res.path ? " to " + res.path : "");
          if (res.error) { dom.error.textContent = "Report not saved: " + res.error; dom.error.hidden = false; }
          else dom.error.hidden = true;
        }, function (err) { save.disabled = false; dom.error.textContent = "Report not saved: " + (err && err.message ? err.message : err); dom.error.hidden = false; });
      });
      save.classList.add("import-save-report");
      dom.actions.appendChild(save);
    }
    dom.actions.appendChild(button("", "plus", "Import more", function () {
      var tab = imp.tab, ret = imp.returnFocus;
      imp.res = {};
      imp.phase = "preview";
      dom.stage.hidden = true;
      dom.tablist.hidden = false;
      [dom.source, dom.tableWrap].forEach(function (n) { n.hidden = false; });
      dom.actions.textContent = "";
      dom.actions.appendChild(dom.cancel);
      dom.actions.appendChild(dom.go);
      dom.summary.textContent = "";
      dom.error.hidden = true;
      imp.returnFocus = ret;
      setImportTab(tab);
      dom.tabs[tab].focus();
    }));
    var done = button("button-primary import-done", "check", "Done", closeImport);
    dom.actions.appendChild(done);
    done.focus();
    announceImport(ht.textContent);
  }

  function importToast() {
    var r = imp && imp.result;
    if (!r) return;
    if (r.error) { showToast("Import failed: " + r.error, true); return; }
    var line = importResultLine(r);
    var extra = [];
    if (r.skipped) extra.push(fmtN(r.skipped) + " skipped");
    if (r.rejected) extra.push(fmtN(r.rejected) + " rejected");
    showToast(line.text + (extra.length ? " (" + extra.join(", ") + ")" : ""), !!r.stopped);
  }

  function requestCloseImport() {
    if (!imp) return;
    if (imp.running) return;          // locked until bulk_progress reports running = false
    if (!imp.dom.detail.hidden && imp.phase === "preview") { closeImportDetail(); return; }
    var touched = Object.keys(imp.res).some(function (k) { return imp.res[k] && imp.res[k].touched; });
    if (imp.phase === "preview" && touched && imp.dom.discard.hidden) {
      imp.dom.discard.hidden = false;
      imp.dom.keep.focus();
      return;
    }
    closeImport();
  }

  function closeImport() {
    if (!imp || imp.running) return;
    clearTimeout(imp.pollTimer);
    var ret = imp.returnFocus;
    if (imp.phase === "result") importToast();
    impMemory = { tab: imp.tab, paste: imp.paste };
    imp = null;
    state.bulkRunning = false;
    hideDialog(els.importWin);
    els.importWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  /* ---------- Connect SIEM ---------- */

  var SIEM_KIND_LABELS = {
    process_start: "Process start", file_change: "File created", registry: "Registry change",
    network: "Network connection", dns: "DNS query", winlog: "Windows event log (Security, System …)",
    process_access: "Process access", injection: "Remote thread (injection)", wmi: "WMI activity",
    pipe: "Named pipe", console_input: "Console input", script_scan: "PowerShell script block"
  };
  var SIEM_STATUS = {
    found: ["Found", "ok"], kept: ["Found", "ok"], matched: ["Matched", "info"],
    guessed: ["Not in sample", "warn"], not_seen: ["Not in sample", "warn"], unverified: ["Unverified", "warn"],
    missing: ["Not found", "bad"], unmapped: ["Not mapped", "off"], unsupported: ["Not supported", "off"],
    off: ["Not collected", "off"], edited: ["Your choice", "info"]
  };
  var SIEM_HELP = {
    splunk: {
      url: "https://splunk.example.com:8089",
      token: "Authentication token (Settings > Tokens) of a user whose role can only search the Windows indexes.",
      urlHint: "The REST management port (usually 8089), not the web port.",
      run: "Run this search in Splunk (Search & Reporting, time range Last 24 hours), then Export > CSV.",
      files: "The exported CSV"
    },
    qradar: {
      url: "https://qradar.example.com",
      token: "Authorized service token (Admin > Authorized Services) with a read-only security profile.",
      urlHint: "The QRadar console address.",
      run: "1) In the API page (https://<console>/api_doc, Ariel > /databases/{database_name}, name: events) " +
        "run GET and save the response as a .json file. 2) Run this AQL in Log Activity (Advanced search), " +
        "then Actions > Export to CSV.",
      files: "Select both files together: the property list (.json) and the AQL result (.csv)"
    },
    elastic: {
      url: "https://elastic.example.com:9200",
      token: "Encoded API key with the read and view_index_metadata privileges on the indices below.",
      urlHint: "The Elasticsearch address (not Kibana).",
      run: "Run both requests in Kibana > Dev Tools and save each response (or paste them below).",
      files: "Select both saved responses (.json) together"
    }
  };

  var sw = null;   // the open Connect SIEM window

  function openSiem(returnFocus) {
    if (!hasApi("siem_info")) return;
    closePopover(false);
    sw = { view: "home", platform: "splunk", mode: "live", busy: false, info: null, returnFocus: returnFocus ||
      document.activeElement, opts: { verify: true }, paste: "", dom: {} };
    showDialog(els.siemWin);
    renderSiem();
    Promise.resolve(state.api.siem_info()).then(function (res) {
      if (!sw) return;
      if (!res || res.error) { siemError((res && res.error) || "Couldn't load"); return; }
      sw.info = res;
      renderSiem();
    }, function (e) { siemError(String(e)); });
  }

  function closeSiem() {
    if (!sw) return;
    var ret = sw.returnFocus;
    sw = null;
    hideDialog(els.siemWin);
    els.siemWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function requestCloseSiem() {
    if (sw && sw.busy) return;
    if (sw && sw.view === "map" && sw.dirty && !window.confirm("Close without saving this environment?")) return;
    closeSiem();
  }

  function siemError(msg) {
    if (!sw || !sw.dom.err) return;
    sw.dom.err.textContent = msg || "";
    sw.dom.err.hidden = !msg;
  }

  function siemBusy(on, label) {
    sw.busy = on;
    els.siemWin.classList.toggle("is-busy", on);
    if (sw.dom.busy) { sw.dom.busy.textContent = on ? (label || "Working…") : ""; sw.dom.busy.hidden = !on; }
    Array.prototype.forEach.call(els.siemWin.querySelectorAll("button, input, select, textarea"), function (b) {
      if (on) { b.dataset.wasDisabled = b.disabled ? "1" : ""; b.disabled = true; }
      else { b.disabled = b.dataset.wasDisabled === "1"; }
    });
  }

  function siemPlatform(id) {
    var ps = (sw.info && sw.info.platforms) || [];
    for (var i = 0; i < ps.length; i++) if (ps[i].id === id) return ps[i];
    return null;
  }

  function renderSiem() {
    var d = els.siemWin;
    d.textContent = "";
    sw.dom = {};
    var title = sw.view === "map" ? "Review the mapping" : "Connect SIEM";
    var kicker = sw.view === "map" ? (siemPlatform(sw.platform) || {}).label || "" : "Your environment";
    d.appendChild(modalHead("siem-title", kicker, title, requestCloseSiem));
    var body = el("div", "modal-body siem-body");
    d.appendChild(body);
    if (!sw.info) body.appendChild(el("p", "siem-note", "Loading…"));
    else if (sw.view === "map") renderSiemMap(body);
    else renderSiemHome(body);
    var foot = el("footer", "modal-foot");
    var err = el("p", "form-error");
    err.setAttribute("role", "alert");
    err.hidden = true;
    foot.appendChild(err);
    sw.dom.err = err;
    var busy = el("p", "siem-busy");
    busy.setAttribute("aria-live", "polite");
    busy.hidden = true;
    foot.appendChild(busy);
    sw.dom.busy = busy;
    var actions = el("div", "modal-actions");
    if (sw.view === "map") {
      actions.appendChild(button("siem-back", "chevron", "Back", function () {
        if (sw.dirty && !window.confirm("Go back and lose these changes?")) return;
        sw.view = "home"; sw.dirty = false; renderSiem();
      }));
      actions.appendChild(button("", "scan", "Preview", siemPreview));
      actions.appendChild(button("button-primary", "check", sw.profileId ? "Save changes" : "Save environment", siemSave));
    } else {
      actions.appendChild(button("", "close", "Close", requestCloseSiem));
    }
    foot.appendChild(actions);
    d.appendChild(foot);
  }

  function siemSection(parent, heading, sub) {
    var s = el("section", "siem-section");
    s.appendChild(el("h3", "siem-h", heading));
    if (sub) s.appendChild(el("p", "siem-note", sub));
    parent.appendChild(s);
    return s;
  }

  function renderSiemHome(body) {
    var profiles = sw.info.profiles || [];
    if (profiles.length) {
      var saved = siemSection(body, "Saved environments", "Each one is a platform in the platform menu, with " +
        "queries built for your indexes, log sources and field names.");
      var ul = el("ul", "siem-profiles");
      profiles.forEach(function (p) {
        var li = el("li", "siem-profile");
        var name = el("div", "siem-profile-name");
        name.appendChild(el("span", "lang-badge", (/\(([^()]+)\)\s*$/.exec(p.label || "") || [])[1] || "SIEM"));
        name.appendChild(el("span", null, p.label));
        li.appendChild(name);
        li.appendChild(el("span", "siem-profile-meta", p.error ? "Unreadable: " + p.error :
          [p.built, p.mode === "import" ? "from imported files" : p.url].filter(Boolean).join(" · ")));
        var acts = el("div", "siem-profile-actions");
        if (!p.error) {
          acts.appendChild(button("button-ghost", "target", "Use", function () {
            if (findVersion(p.id)) { setVersion(p.id); closeSiem(); }
          }));
          acts.appendChild(button("button-ghost", "edit", "Edit", function () { siemEdit(p.id); }));
        }
        acts.appendChild(button("button-ghost", "trash", "Delete", function () { siemDelete(p); }));
        li.appendChild(acts);
        ul.appendChild(li);
      });
      saved.appendChild(ul);
    }

    var conn = siemSection(body, profiles.length ? "Connect another environment" : "Connect your SIEM",
      "Artemis reads which indexes and log sources hold your Windows and Sysmon events and what the fields " +
      "are called, then builds every hunt for them. It only reads: nothing is changed in your SIEM.");
    var seg = el("div", "siem-seg");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "SIEM");
    (sw.info.platforms || []).forEach(function (p) {
      var b = el("button", "siem-seg-btn" + (sw.platform === p.id ? " is-on" : ""), p.label);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", sw.platform === p.id ? "true" : "false");
      b.addEventListener("click", function () { sw.platform = p.id; sw.paste = ""; renderSiem(); });
      seg.appendChild(b);
    });
    conn.appendChild(seg);
    var modes = el("div", "siem-seg");
    modes.setAttribute("role", "radiogroup");
    modes.setAttribute("aria-label", "How");
    [["live", "Connect with a read-only token"], ["import", "Import an export (offline)"]].forEach(function (m) {
      var b = el("button", "siem-seg-btn" + (sw.mode === m[0] ? " is-on" : ""), m[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", sw.mode === m[0] ? "true" : "false");
      b.addEventListener("click", function () { sw.mode = m[0]; renderSiem(); });
      modes.appendChild(b);
    });
    conn.appendChild(modes);
    if (sw.mode === "live") renderSiemLive(conn); else renderSiemImport(conn);
  }

  function siemInput(o, key, placeholder, type) {
    var inp = el("input", "input");
    inp.type = type || "text";
    inp.spellcheck = false;
    inp.autocomplete = "off";
    if (placeholder) inp.placeholder = placeholder;
    inp.value = o[key] || "";
    inp.addEventListener("input", function () { o[key] = inp.value; });
    return inp;
  }

  function siemScopeFields(parent, onChange) {
    var off = (sw.info.offline || {})[sw.platform] || {};
    var o = sw.opts;
    var pair = el("div", "field-pair");
    if (sw.platform === "elastic") {
      var pat = siemInput(o, "pattern", off.pattern);
      if (onChange) pat.addEventListener("change", onChange);
      pair.appendChild(field("Indices", pat, "Comma-separated patterns holding your Windows events."));
    } else {
      var scope = siemInput(o, "scope", off.scope);
      if (onChange) scope.addEventListener("change", onChange);
      pair.appendChild(field(sw.platform === "splunk" ? "Which events" : "AQL filter", scope,
        "Leave empty for the default (Windows, Sysmon and PowerShell logs)."));
    }
    var win = siemInput(o, "window", off.window);
    if (onChange) win.addEventListener("change", onChange);
    pair.appendChild(field("Time window", win, "How far back to sample."));
    parent.appendChild(pair);
  }

  function renderSiemLive(parent) {
    var help = SIEM_HELP[sw.platform];
    var o = sw.opts;
    var form = el("div", "editor-fields siem-form");
    form.appendChild(field("Server", siemInput(o, "url", help.url), help.urlHint));
    var tok = siemInput(o, "token", "", "password");
    form.appendChild(field("Token", tok, help.token + " Used for this connection only; never saved."));
    var tls = el("label", "siem-check");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = o.verify !== false;
    cb.addEventListener("change", function () { o.verify = cb.checked; });
    tls.appendChild(cb);
    tls.appendChild(el("span", null, "Check the server certificate"));
    var caRow = el("div", "siem-ca");
    caRow.appendChild(tls);
    caRow.appendChild(button("button-ghost", "file", o.ca_file ? "CA: " + o.ca_file.split(/[\\/]/).pop() : "Use a CA file…",
      function () {
        Promise.resolve(state.api.siem_choose_ca()).then(function (r) {
          if (r && r.path) { o.ca_file = r.path; renderSiem(); }
        });
      }));
    form.appendChild(caRow);
    siemScopeFields(form);
    var go = button("button-primary", "scan", "Discover", siemDiscover);
    var row = el("div", "siem-go");
    row.appendChild(go);
    form.appendChild(row);
    parent.appendChild(form);
  }

  function siemQueryBox(parent, text, label) {
    var wrap = el("div", "siem-query");
    var ta = el("textarea", "input siem-code");
    ta.readOnly = true;
    ta.value = text;
    ta.rows = Math.min(10, text.split("\n").length + 1);
    ta.setAttribute("aria-label", label);
    wrap.appendChild(ta);
    var copy = button("button-ghost", "copy", "Copy", function () { copyWithFeedback(copy, ta.value, "copy", "Copy"); });
    wrap.appendChild(copy);
    parent.appendChild(wrap);
    return ta;
  }

  function renderSiemImport(parent) {
    var help = SIEM_HELP[sw.platform];
    var off = (sw.info.offline || {})[sw.platform] || {};
    var form = el("div", "editor-fields siem-form");
    var box;
    function refresh() {
      Promise.resolve(state.api.siem_queries(sw.platform, sw.opts)).then(function (r) {
        if (r && r.text && box) box.value = r.text;
      });
    }
    siemScopeFields(form, refresh);
    form.appendChild(el("p", "siem-step", help.run));
    var first = sw.platform === "splunk" ? off.search : sw.platform === "qradar" ? off.aql :
      (off.requests || []).join("\n\n");
    box = siemQueryBox(form, first || "", "Discovery query");
    if (sw.opts.scope || sw.opts.window || sw.opts.pattern) refresh();
    var row = el("div", "siem-go");
    row.appendChild(button("button-primary", "upload", "Choose files…", function () { siemImport(null); }));
    row.appendChild(el("span", "siem-note", help.files));
    form.appendChild(row);
    var paste = el("textarea", "input siem-paste");
    paste.placeholder = "…or paste a result here";
    paste.value = sw.paste || "";
    paste.rows = 4;
    paste.addEventListener("input", function () { sw.paste = paste.value; });
    form.appendChild(field("Paste instead", paste));
    var prow = el("div", "siem-go");
    prow.appendChild(button("", "check", "Use pasted text", function () {
      if (!sw.paste.trim()) { siemError("Paste a result first."); return; }
      siemImport([sw.paste]);
    }));
    form.appendChild(prow);
    parent.appendChild(form);
  }

  function siemTakeResult(res, extra) {
    if (!sw) return;
    if (!res || res.cancelled) return;
    if (res.error) { siemError(res.error); return; }
    sw.inventory = res.inventory;
    sw.mapping = res.mapping;
    sw.profileId = (extra && extra.id) || null;
    sw.name = (extra && extra.name) || sw.name || "";
    sw.platform = res.inventory.platform;
    sw.view = "map";
    sw.dirty = !extra;
    renderSiem();
  }

  function siemDiscover() {
    if (!sw.opts.url || !String(sw.opts.url).trim()) { siemError("Enter the server address."); return; }
    if (!sw.opts.token || !String(sw.opts.token).trim()) { siemError("Enter the token."); return; }
    siemError("");
    siemBusy(true, "Reading your environment…");
    var opts = {};
    Object.keys(sw.opts).forEach(function (k) { opts[k] = sw.opts[k]; });
    Promise.resolve(state.api.siem_discover(sw.platform, opts, null)).then(function (res) {
      if (!sw) return;
      siemBusy(false);
      if (res && !res.error) sw.opts.token = "";   // used once; ask again for the next connection
      siemTakeResult(res);
    }, function (e) { if (sw) { siemBusy(false); siemError(String(e)); } });
  }

  function siemImport(texts) {
    siemError("");
    siemBusy(true, "Reading the files…");
    Promise.resolve(state.api.siem_import(sw.platform, texts, null, sw.opts)).then(function (res) {
      if (!sw) return;
      siemBusy(false);
      if (res && !res.error && !res.cancelled) sw.paste = "";
      siemTakeResult(res);
    }, function (e) { if (sw) { siemBusy(false); siemError(String(e)); } });
  }

  function siemEdit(id) {
    siemError("");
    Promise.resolve(state.api.siem_get(id)).then(function (res) {
      if (!sw) return;
      if (!res || res.error) { siemError((res && res.error) || "Couldn't open it"); return; }
      siemTakeResult({ inventory: res.inventory, mapping: res.mapping }, { id: res.id, name: res.name });
    });
  }

  function siemDelete(p) {
    if (!window.confirm("Delete " + p.label + "? Its queries disappear from the platform menu.")) return;
    Promise.resolve(state.api.siem_delete(p.id)).then(function (res) {
      if (!sw) return;
      if (!res || res.error || !res.payload) { siemError((res && res.error) || "Couldn't delete"); return; }
      setPayload(res.payload);
      sw.info.profiles = (sw.info.profiles || []).filter(function (x) { return x.id !== p.id; });
      renderSiem();
      showToast("Deleted " + p.label);
    });
  }

  function siemBadge(status) {
    var s = SIEM_STATUS[status] || [status, "off"];
    return el("span", "siem-badge siem-" + s[1], s[0]);
  }

  function siemSourceName(id) {
    var ss = (sw.inventory && sw.inventory.sources) || [];
    for (var i = 0; i < ss.length; i++) if (ss[i].id === id) return ss[i].name;
    return id;
  }

  function renderSiemMap(body) {
    var inv = sw.inventory, m = sw.mapping;
    var top = el("div", "siem-map-top");
    var name = siemInput(sw, "name", siemPlatform(sw.platform) ? "e.g. Production " + siemPlatform(sw.platform).label : "");
    name.addEventListener("input", function () { sw.dirty = true; });
    top.appendChild(field("Name", name, "Shown in the platform menu."));
    var p = siemPlatform(sw.platform);
    if (p && p.targets.length > 1) {
      var sel = el("select", "input select");
      p.targets.forEach(function (t) {
        var o = el("option", null, t.label);
        o.value = t.id;
        o.selected = t.id === m.target;
        sel.appendChild(o);
      });
      sel.addEventListener("change", function () {
        Promise.resolve(state.api.siem_suggest(inv, sel.value)).then(function (r) {
          if (!sw) return;
          if (!r || r.error) { siemError((r && r.error) || "Couldn't switch"); return; }
          sw.mapping = r.mapping; sw.dirty = true; renderSiem();
        });
      });
      top.appendChild(field("Query language", sel));
    }
    if (m.platform === "elastic") {
      var ip = el("input", "input");
      ip.value = m.index_pattern || "";
      ip.addEventListener("input", function () { m.index_pattern = ip.value; sw.dirty = true; });
      top.appendChild(field("Indices", ip, "ES|QL reads FROM these; for KQL/EQL pick a matching data view."));
    } else {
      var cf = el("input", "input");
      cf.value = m.event_code_field || "";
      cf.addEventListener("input", function () { m.event_code_field = cf.value; sw.dirty = true; });
      top.appendChild(field("Event id field", cf));
    }
    body.appendChild(top);

    var summary = el("p", "siem-note", plural((inv.sources || []).length, "source") + " and " +
      plural((inv.fields || []).length, "field name") + " found" +
      (inv.meta && inv.meta.window ? " (" + inv.meta.window + ")" : "") + ".");
    body.appendChild(summary);
    (inv.warnings || []).forEach(function (w) { body.appendChild(el("p", "siem-warn", w)); });

    var ks = siemSection(body, "Where each event type is", "Pick the source that holds it. “Not collected” " +
      "makes hunts on that event type say so instead of returning a query that finds nothing.");
    var table = el("div", "siem-table");
    var order = Object.keys(SIEM_KIND_LABELS);
    Object.keys(m.kinds).sort(function (a, b) {
      var ia = order.indexOf(a), ib = order.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib);
    }).forEach(function (kind) {
      var k = m.kinds[kind];
      var row = el("div", "siem-row");
      row.appendChild(el("span", "siem-key", SIEM_KIND_LABELS[kind] || kind));
      var badge = siemBadge(k.status);
      row.appendChild(badge);
      if (k.status === "unsupported") {
        row.appendChild(el("span", "siem-note", "No query for this event type on this platform"));
        table.appendChild(row);
        return;
      }
      var sel = el("select", "input select");
      sel.setAttribute("aria-label", SIEM_KIND_LABELS[kind] || kind);
      var opts = [["__off", "Not collected"]];
      if (m.platform === "elastic") opts.push(["__all", "All data (ECS filter)"]);
      if ((k.sources || []).length > 1) opts.push(["__suggested", k.sources.map(siemSourceName).join(" + ")]);
      (inv.sources || []).forEach(function (s) { opts.push([s.id, s.name]); });
      var current = k.status === "off" ? "__off" : (k.sources || []).length > 1 ? "__suggested" :
        (k.sources || []).length === 1 ? k.sources[0] : (m.platform === "elastic" ? "__all" : "__off");
      var keepSources = (k.sources || []).slice();
      opts.forEach(function (o) {
        var opt = el("option", null, o[1]);
        opt.value = o[0];
        opt.selected = o[0] === current;
        sel.appendChild(opt);
      });
      sel.addEventListener("change", function () {
        var v = sel.value;
        if (v === "__off") { k.sources = []; k.status = "off"; }
        else if (v === "__all") { k.sources = []; k.status = "kept"; }
        else if (v === "__suggested") { k.sources = keepSources.slice(); k.status = "edited"; }
        else { k.sources = [v]; k.status = "edited"; }
        row.replaceChild(siemBadge(k.status), row.children[1]);
        sw.dirty = true;
      });
      row.appendChild(sel);
      table.appendChild(row);
    });
    ks.appendChild(table);

    var fs = siemSection(body, "Field names", "Type or pick the name your SIEM uses. Leave empty when the " +
      "field is not collected.");
    var dl = el("datalist");
    dl.id = "siem-fields";
    (inv.fields || []).forEach(function (f) { var o = el("option"); o.value = f; dl.appendChild(o); });
    fs.appendChild(dl);
    var ft = el("div", "siem-table");
    function fieldRow(labelText, entry) {
      var row = el("div", "siem-row");
      row.appendChild(el("span", "siem-key siem-mono", labelText));
      row.appendChild(siemBadge(entry.status));
      var inp = el("input", "input siem-mono");
      inp.setAttribute("list", "siem-fields");
      inp.setAttribute("aria-label", labelText);
      inp.spellcheck = false;
      inp.value = entry.value || "";
      inp.placeholder = "not collected";
      inp.addEventListener("input", function () {
        entry.value = inp.value.trim() || null;
        entry.status = entry.value ? "edited" : "off";
        row.replaceChild(siemBadge(entry.status), row.children[1]);
        sw.dirty = true;
      });
      row.appendChild(inp);
      ft.appendChild(row);
    }
    Object.keys(m.fields).forEach(function (f) { fieldRow(f, m.fields[f]); });
    Object.keys(m.overrides || {}).forEach(function (kind) {
      Object.keys(m.overrides[kind]).forEach(function (f) {
        fieldRow(f + " (" + (SIEM_KIND_LABELS[kind] || kind) + ")", m.overrides[kind][f]);
      });
    });
    fs.appendChild(ft);
    var pv = el("section", "siem-section");
    pv.hidden = true;
    sw.dom.preview = pv;
    body.appendChild(pv);
  }

  function siemPreview() {
    siemError("");
    Promise.resolve(state.api.siem_preview(sw.name || "Preview", sw.inventory, sw.mapping)).then(function (r) {
      if (!sw) return;
      if (!r || r.error) { siemError((r && r.error) || "Couldn't build it"); return; }
      var pv = sw.dom.preview;
      pv.textContent = "";
      pv.appendChild(el("h3", "siem-h", "What " + r.label + " will search"));
      var lines = ["Template: " + r.query_template, ""];
      Object.keys(r.event_filters).forEach(function (k) {
        lines.push((SIEM_KIND_LABELS[k] || k) + ": " + (r.event_filters[k] || "not collected"));
      });
      siemQueryBox(pv, lines.join("\n"), "Preview");
      pv.hidden = false;
      pv.scrollIntoView({ block: "nearest" });
    });
  }

  function siemSave() {
    if (!sw.name || !String(sw.name).trim()) { siemError("Give this environment a name."); return; }
    siemError("");
    siemBusy(true, "Saving…");
    Promise.resolve(state.api.siem_save(sw.name, sw.inventory, sw.mapping, sw.profileId)).then(function (res) {
      if (!sw) return;
      siemBusy(false);
      if (!res || res.error || !res.payload) { siemError((res && res.error) || "Couldn't save"); return; }
      setPayload(res.payload);
      var v = findVersion(res.id);
      closeSiem();
      if (v) setVersion(res.id);
      showToast("Saved. Queries now use " + (v ? v.label : "your environment"));
    }, function (e) { if (sw) { siemBusy(false); siemError(String(e)); } });
  }

  /* ---------- Docs tab ---------- */
  // Built once from <template id="docs-source"> (docs.html, its screenshots inlined by the exporter): a table of
  // contents from the sections' h2/h3, a search box that narrows sections to those mentioning every word, and a
  // click-to-zoom view for screenshots.
  var docs = { built: false };

  /* ---------- Extra views: IOCs, Campaigns, Coverage ---------- */
  // Each extra view is a <main id="<id>-view"> with a header tab data-view="<id>". It registers itself here:
  // main(), show(fresh), key (the g-shortcut letter), optional onVersion / onPayload / onKey.

  function extraViewsNotify(hook) {
    Object.keys(EXTRA_VIEWS).forEach(function (id) {
      var x = EXTRA_VIEWS[id];
      if (x[hook] && state.view === id) x[hook]();
      else if (x[hook]) x.stale = true;
    });
  }

  function toolLayout(main, opts) {
    main.textContent = "";
    var side = el("aside", "tool-side");
    var head = el("div", "tool-side-head");
    head.appendChild(el("h2", "tool-title", opts.title));
    if (opts.sub) head.appendChild(el("p", "tool-sub", opts.sub));
    side.appendChild(head);
    var body = el("section", "tool-body");
    body.tabIndex = -1;
    body.setAttribute("aria-live", "polite");
    main.appendChild(side);
    main.appendChild(body);
    return { side: side, body: body };
  }

  function desktopOnly(host, what) {
    host.appendChild(stateBox(what + " runs in the Artemis desktop app",
      "This exported page has no backend. Open Artemis on Windows to use it."));
  }

  function copyAllButton(getText, label) {
    var b = button("button-ghost", "copy", label || "Copy all", function () {
      var t = getText();
      if (t) copyWithFeedback(b, t, "copy", label || "Copy all");
    });
    return b;
  }

  function platformHints(host, cov, onPick) {
    // Other targets and how many of these queries each one renders; click one to switch the platform.
    var wrap = el("div", "platform-hints");
    wrap.appendChild(el("span", "platform-hints-label", "Other platforms:"));
    versions().forEach(function (v) {
      var c = cov && cov[v.id];
      if (!c || v.id === state.versionId || !v.supported) return;
      var chip = el("button", "hint-chip" + (c.ok ? "" : " is-none"), v.label + " " + c.ok + "/" + c.total);
      chip.type = "button";
      chip.title = c.ok ? "Show the " + plural(c.ok, "query", "queries") + " for " + v.label : "Nothing renders on " + v.label;
      chip.addEventListener("click", function () { onPick(v.id); });
      wrap.appendChild(chip);
    });
    host.appendChild(wrap);
  }

  /* ---------- IOC hunting ---------- */

  var iocv = { built: false, text: "", res: null, timer: 0, seq: 0 };
  var IOC_KIND_LABELS = { sha256: "SHA256", sha1: "SHA1", md5: "MD5", ip: "IP", domain: "Domain", url: "URL" };
  var IOC_EXAMPLE = "# Paste indicators from a report, a CSV column or a defanged list\n" +
    "44d88612fea8a8f36de82e1278abb02f\n185.220.101[.]4\nhxxps://update-check[.]example[.]com/agent.exe";

  function buildIocView() {
    var main = els.iocsView;
    var parts = toolLayout(main, { title: "IOC hunt",
      sub: "Paste hashes, IP addresses, domains or URLs. Artemis writes the hunting queries for the platform you pick." });
    iocv.body = parts.body;
    iocv.built = true;
    if (!hasApi("ioc_hunt")) { desktopOnly(parts.body, "IOC hunting"); return; }
    var ta = el("textarea", "input ioc-input");
    ta.id = "ioc-input";
    ta.spellcheck = false;
    ta.placeholder = IOC_EXAMPLE;
    ta.setAttribute("aria-label", "Indicators to hunt");
    ta.value = iocv.text;
    ta.addEventListener("input", function () {
      iocv.text = ta.value;
      clearTimeout(iocv.timer);
      iocv.timer = setTimeout(runIocHunt, 350);
    });
    parts.side.appendChild(ta);
    var row = el("div", "tool-actions");
    row.appendChild(button("button-primary", "scan", "Build queries", runIocHunt));
    row.appendChild(button("", "close", "Clear", function () {
      ta.value = ""; iocv.text = ""; iocv.res = null; renderIocResults(); ta.focus();
    }));
    parts.side.appendChild(row);
    iocv.summary = el("div", "ioc-summary");
    parts.side.appendChild(iocv.summary);
    iocv.input = ta;
    renderIocResults();
  }

  function runIocHunt() {
    clearTimeout(iocv.timer);
    if (!iocv.text.trim()) { iocv.res = null; renderIocResults(); return; }
    var seq = ++iocv.seq;
    var vid = state.versionId;
    Promise.resolve().then(function () { return state.api.ioc_hunt(iocv.text, vid); }).then(function (res) {
      if (seq !== iocv.seq) return;
      if (!res || res.error) { showToast("Couldn't build IOC queries: " + ((res && res.error) || "no answer"), true); return; }
      res.versionId = vid;
      iocv.res = res;
      renderIocResults();
    }, function (err) { showToast("Couldn't build IOC queries: " + (err && err.message ? err.message : err), true); });
  }

  function renderIocSummary() {
    var host = iocv.summary;
    if (!host) return;
    host.textContent = "";
    var res = iocv.res;
    if (!res) return;
    var vals = res.iocs.values;
    var chips = el("div", "ioc-kinds");
    Object.keys(IOC_KIND_LABELS).forEach(function (k) {
      if (!vals[k] || !vals[k].length) return;
      var d = el("details", "ioc-kind");
      var s = el("summary");
      s.appendChild(el("span", "ioc-kind-name", IOC_KIND_LABELS[k]));
      s.appendChild(el("span", "ioc-kind-count", String(vals[k].length)));
      d.appendChild(s);
      var ul = el("ul", "ioc-values");
      vals[k].slice(0, 300).forEach(function (v) { ul.appendChild(el("li", "mono", v)); });
      if (vals[k].length > 300) ul.appendChild(el("li", null, "and " + (vals[k].length - 300) + " more"));
      d.appendChild(ul);
      chips.appendChild(d);
    });
    host.appendChild(el("p", "tool-note", res.iocs.count ? plural(res.iocs.count, "indicator") + " found"
      : "No indicator found yet: paste MD5, SHA1 or SHA256 hashes, IP addresses, domains or URLs."));
    host.appendChild(chips);
    if (res.iocs.truncated) host.appendChild(el("p", "tool-note is-warning", "Only the first 5,000 indicators are used."));
    if (res.iocs.ignored_count) {
      var ig = el("details", "ioc-ignored");
      ig.appendChild(el("summary", null, plural(res.iocs.ignored_count, "word") + " ignored (not an indicator)"));
      ig.appendChild(el("p", "mono", res.iocs.ignored.join("  ")));
      host.appendChild(ig);
    }
  }

  function renderIocResults() {
    renderIocSummary();
    var body = iocv.body;
    if (!body) return;
    body.textContent = "";
    var v = currentVersion();
    var res = iocv.res;
    if (!res) {
      body.appendChild(stateBox("Paste indicators to start",
        "Artemis finds the hashes, IP addresses, domains and URLs in what you paste (defanged forms such as " +
        "hxxp and [.] are understood) and builds queries for " + (v ? v.label : "the selected platform") + "."));
      return;
    }
    if (res.versionId !== state.versionId) { runIocHunt(); return; }
    var cards = res.cards || [];
    var ok = cards.filter(function (c) { return !!c.query; });
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode(plural(ok.length, "query", "queries") + " for "));
    h.appendChild(el("span", "section-target", v ? v.label : ""));
    head.appendChild(h);
    if (ok.length) head.appendChild(copyAllButton(function () { return ok.map(function (c) { return c.query; }).join("\n\n"); }));
    if (cards.length) enrichButton(head);
    if (cards.length && aiReady() && hasApi("ai_draft_rule")) {
      head.appendChild(button("button-ghost", "edit", "Draft rule with AI", function () {
        openAiDraft({ iocs: iocv.text || "" }, "Draft a rule from these indicators");
      }));
    }
    body.appendChild(head);
    platformHints(body, res.coverage, function (id) { chooseVersion(id); });
    if (!cards.length) { body.appendChild(stateBox("No indicator to hunt", "Nothing in the text is a hash, IP address, domain or URL.")); return; }
    var cav = v && caveatBox(v);
    if (cav) body.appendChild(cav);
    var listNode = el("div", "cards");
    cards.slice().sort(function (a, b) { return (a.query ? 0 : 1) - (b.query ? 0 : 1); })
      .forEach(function (c) { listNode.appendChild(renderCard(c, v, (v && v.caveats) || [])); });
    body.appendChild(listNode);
  }

  EXTRA_VIEWS.iocs = {
    key: "i",
    main: function () { return els.iocsView; },
    show: function (fresh) {
      if (!iocv.built) buildIocView();
      else if (iocv.res && iocv.res.versionId !== state.versionId) runIocHunt();
      if (fresh && iocv.input) iocv.input.focus({ preventScroll: true });
    },
    onVersion: function () { if (iocv.res) runIocHunt(); else renderIocResults(); },
    onPayload: function () { if (iocv.built && !hasApi("ioc_hunt") !== !iocv.input) { iocv.built = false; buildIocView(); } }
  };

  /* ---------- Convert between platforms ---------- */
  // Paste a query written for one platform (any KATA version, a SIEM or an EDR/XDR) and get it for every other
  // platform. The desktop app reads the query back into Artemis' neutral form (artemis/convert.py) and writes it
  // again with the same renderers as the Techniques tab; anything it can't read exactly is refused, never widened.

  var cvt = { built: false, text: "", source: "", event: "", os: "", dest: "", res: null, timer: 0, seq: 0, info: null };
  var CONVERT_EXAMPLE = "Paste a query, for example\n\nindex=* EventCode=1 CommandLine=\"*-enc*\" NOT ParentImage=\"*\\\\explorer.exe\"";

  function convertTargets() {
    return ((cvt.info && cvt.info.targets) || versions().map(function (v) {
      return { id: v.id, label: v.label, group: groupOf(v), readable: !!v.supported };
    }));
  }

  function targetSelect(opts) {
    // A <select> of platforms grouped Kaspersky / SIEM / EDR/XDR. opts: {first: [value, label], readable, value}
    var s = el("select", "input select convert-select");
    if (opts.first) {
      var f = el("option", null, opts.first[1]);
      f.value = opts.first[0];
      s.appendChild(f);
    }
    GROUPS.forEach(function (g) {
      var og = el("optgroup");
      og.label = g.label;
      convertTargets().forEach(function (t) {
        if (groupOf(t) !== g.id || (opts.readable && !t.readable)) return;
        var o = el("option", null, t.label);
        o.value = t.id;
        og.appendChild(o);
      });
      if (og.children.length) s.appendChild(og);
    });
    if (opts.value !== undefined) s.value = opts.value;
    return s;
  }

  function idField(labelText, control, id, hint) {
    var f = field(labelText, control, hint);
    control.id = id;
    f.querySelector("label").htmlFor = id;
    return f;
  }

  function eventSelect(firstLabel, value) {
    var s = el("select", "input select convert-select");
    var f = el("option", null, firstLabel);
    f.value = "";
    s.appendChild(f);
    ((cvt.info && cvt.info.events) || []).forEach(function (e) {
      var o = el("option", null, e.label);
      o.value = e.id;
      s.appendChild(o);
    });
    s.value = value || "";
    return s;
  }

  function loadConvertInfo(then) {
    if (cvt.info || !hasApi("convert_info")) { then(); return; }
    Promise.resolve().then(function () { return state.api.convert_info(); }).then(function (res) {
      if (res && !res.error) cvt.info = res;
      then();
    }, function () { then(); });
  }

  function buildConvertView() {
    var main = els.convertView;
    var parts = toolLayout(main, { title: "Convert between platforms",
      sub: "Paste a query written for one platform and get it for every other one. Artemis refuses what it can't convert exactly, so a converted query never matches more than yours." });
    cvt.body = parts.body;
    cvt.side = parts.side;
    cvt.built = true;
    if (!hasApi("convert_query")) { desktopOnly(parts.body, "Query conversion"); return; }
    loadConvertInfo(function () { fillConvertSide(parts.side); renderConvertResults(); });
  }

  function fillConvertSide(side) {
    var head = side.firstChild;
    side.textContent = "";
    side.appendChild(head);
    if (!cvt.source) {
      var cur = currentVersion();
      cvt.source = cur && convertTargets().some(function (t) { return t.id === cur.id && t.readable; }) ? cur.id : "auto";
    }
    var from = targetSelect({ first: ["auto", "Detect from the query"], readable: true, value: cvt.source });
    from.addEventListener("change", function () { cvt.source = from.value; scheduleConvert(0); });
    side.appendChild(idField("Written for", from, "convert-from"));
    var ta = el("textarea", "input ioc-input convert-input");
    ta.id = "convert-input";
    ta.spellcheck = false;
    ta.placeholder = CONVERT_EXAMPLE;
    ta.setAttribute("aria-label", "Query to convert");
    ta.value = cvt.text;
    ta.addEventListener("input", function () { cvt.text = ta.value; scheduleConvert(450); });
    side.appendChild(ta);
    cvt.input = ta;
    var ev = eventSelect("From the query's event filter", cvt.event);
    ev.addEventListener("change", function () { cvt.event = ev.value; scheduleConvert(0); });
    side.appendChild(idField("Event kind", ev, "convert-event", "Used when the query has no event filter Artemis recognises (a bare condition list, or KATA process queries)."));
    var osSel = el("select", "input select convert-select");
    [["", "Windows, or from the query"], ["linux", "Linux"], ["macos", "macOS"]].forEach(function (o) {
      var opt = el("option", null, o[1]);
      opt.value = o[0];
      osSel.appendChild(opt);
    });
    osSel.value = cvt.os || "";
    osSel.addEventListener("change", function () { cvt.os = osSel.value; scheduleConvert(0); });
    side.appendChild(idField("Endpoint OS", osSel, "convert-os", "For EDR and Sysmon queries: the converted queries keep the operating system's own filter."));
    var to = targetSelect({ first: ["", "Every other platform"], value: cvt.dest });
    to.addEventListener("change", function () { cvt.dest = to.value; renderConvertResults(); });
    side.appendChild(idField("Convert to", to, "convert-to"));
    var row = el("div", "tool-actions");
    row.appendChild(button("button-primary", "swap", "Convert", function () { runConvert(); }));
    row.appendChild(button("", "plus", "Save to rule library", function () { saveConvertSource(); }));
    row.appendChild(button("button-ghost", "close", "Clear", function () {
      ta.value = ""; cvt.text = ""; cvt.res = null; renderConvertResults(); ta.focus();
    }));
    side.appendChild(row);
    cvt.status = el("div", "convert-status");
    cvt.status.setAttribute("aria-live", "polite");
    side.appendChild(cvt.status);
  }

  function scheduleConvert(ms) {
    clearTimeout(cvt.timer);
    cvt.timer = setTimeout(runConvert, ms);
  }

  function runConvert() {
    clearTimeout(cvt.timer);
    if (!hasApi("convert_query")) return;
    if (!cvt.text.trim()) { cvt.res = null; renderConvertResults(); return; }
    var seq = ++cvt.seq;
    var text = cvt.text;
    var go = function (sourceId, detected) {
      return Promise.resolve(state.api.convert_query(text, sourceId, cvt.event || null, null, null, cvt.os || null)).then(function (res) {
        if (seq !== cvt.seq) return;
        cvt.res = res || { error: "no answer" };
        cvt.res.sourceId = sourceId;
        cvt.res.detectedSource = detected || null;
        renderConvertResults();
      });
    };
    Promise.resolve().then(function () {
      if (cvt.source !== "auto") return go(cvt.source);
      return Promise.resolve(state.api.convert_detect(text)).then(function (d) {
        if (seq !== cvt.seq) return;
        var m = (d && d.matches) || [];
        if (!m.length) {
          cvt.res = { error: "Artemis couldn't read this query as any platform's language. Choose the platform it is written for to see where it stops.", sourceId: null };
          renderConvertResults();
          return;
        }
        return go(m[0].target_id, m);
      });
    }).catch(function (err) { showToast("Couldn't convert: " + (err && err.message ? err.message : err), true); });
  }

  function convertErrorBox(res) {
    var box = el("div", "convert-error");
    box.setAttribute("role", "alert");
    var p = el("p");
    p.appendChild(el("strong", null, "Can't convert this query. "));
    p.appendChild(document.createTextNode(res.error.charAt(0).toUpperCase() + res.error.slice(1) + "."));
    box.appendChild(p);
    if (res.line && cvt.text) {
      var lines = cvt.text.split("\n");
      var line = lines[res.line - 1] || "";
      var from = Math.max(0, res.column - 40);
      var snippet = (from ? "\u2026" : "") + line.slice(from, res.column + 40);
      box.appendChild(el("p", "tool-note", "Line " + res.line + ", column " + res.column + ":"));
      var pre = el("pre", "convert-snippet mono");
      pre.appendChild(document.createTextNode(snippet + "\n" + new Array((from ? 1 : 0) + res.column - from).join(" ") + "^"));
      box.appendChild(pre);
    }
    if (res.sourceId && aiReady() && hasApi("ai_fix_query")) {
      var fr = el("div", "tool-actions");
      fr.appendChild(button("", "edit", "Fix with AI", function () {
        openAiFix(res.sourceId, cvt.text, res.error + (res.line ? " (line " + res.line + ", column " + res.column + ")" : ""), cvt.event || null, function (fixed) {
          cvt.text = fixed;
          if (cvt.input) cvt.input.value = fixed;
          runConvert();
        });
      }));
      box.appendChild(fr);
    }
    return box;
  }

  function renderConvertStatus() {
    var host = cvt.status;
    if (!host) return;
    host.textContent = "";
    var res = cvt.res;
    if (!res || res.error) return;
    var src = findVersion(res.sourceId) || {};
    var dl = el("dl", "convert-facts");
    function fact(k, v) { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); }
    fact("Read as", src.label || res.sourceId);
    if (res.detectedSource && res.detectedSource.length > 1) {
      fact("Also reads as", res.detectedSource.slice(1, 4).map(function (m) { return m.label; }).join(", "));
    }
    var how = { template: "from the query's event filter", filter: "from the query's event filter",
                eventtype: "from the EventType condition", chosen: "as you chose" }[res.detected] || "";
    fact("Event kind", res.event_label ? res.event_label + (how ? " (" + how + ")" : "") :
      (res.candidates && res.candidates.length ? "could be " + res.candidates.join(" or ") + ": choose one" : "unknown: choose one"));
    if (res.os) fact("Endpoint OS", res.os === "macos" ? "macOS" : "Linux");
    fact("Conditions", String(res.conditions));
    host.appendChild(dl);
    var neutral = el("details", "convert-neutral");
    neutral.appendChild(el("summary", null, "Neutral form"));
    neutral.appendChild(el("pre", "convert-snippet mono", res.neutral));
    host.appendChild(neutral);
  }

  function convertCard(c) {
    var v = findVersion(c.target_id) || { id: c.target_id, label: c.label, group: c.group };
    var card = { title: c.label, description: "", query: c.query, unavailable_reason: c.unavailable_reason,
                 notes: c.notes || [], source: "convert", false_positives: "" };
    var node = renderCard(card, v, (v && v.caveats) || []);
    if (c.query && hasApi("vlib_save")) {
      var foot = el("div", "convert-card-actions");
      var save = button("button-ghost", "plus", "Save to " + v.label + " library", function () {
        apiCall(function () {
          return state.api.vlib_save({ target_id: v.id, title: convertTitle(), query: c.query,
                                       event: (cvt.res && cvt.res.event) || null,
                                       converted_from: { target_id: cvt.res.sourceId, title: convertTitle() } });
        }, function () {
          setButtonContent(save, "check", "Saved");
          save.disabled = true;
          vlib.stale = true;
          showToast("Saved to the " + v.label + " rule library");
        }, "Couldn't save the rule");
      });
      foot.appendChild(save);
      node.appendChild(foot);
    }
    return node;
  }

  function convertTitle() {
    var first = (cvt.text || "").trim().split("\n")[0];
    return cvt.title || ("Converted: " + first.slice(0, 70) + (first.length > 70 ? "\u2026" : ""));
  }

  function saveConvertSource() {
    if (!cvt.text.trim()) { showToast("Paste a query first", true); return; }
    var sid = cvt.res && cvt.res.sourceId || (cvt.source !== "auto" ? cvt.source : null);
    if (!sid) { showToast("Choose the platform the query is written for", true); return; }
    openVendorEditor({ target_id: sid, title: cvt.title || "", query: cvt.text,
                       event: (cvt.res && cvt.res.event) || cvt.event || null });
  }

  function renderConvertResults() {
    renderConvertStatus();
    var body = cvt.body;
    if (!body) return;
    body.textContent = "";
    var res = cvt.res;
    if (!res) {
      body.appendChild(stateBox("Paste a query to convert",
        "Artemis reads queries for KATA 5.0 to 7.1, KEDR Expert 8.0, QRadar AQL, Splunk SPL, Elastic KQL, EQL and ES|QL, " +
        "Microsoft Sentinel and Defender XDR KQL, CrowdStrike CQL, Cortex XQL and SentinelOne S1QL, and writes it for the " +
        "others. It understands the queries it builds itself and hand-written ones in the same style."));
      return;
    }
    if (res.error) { body.appendChild(convertErrorBox(res)); return; }
    var all = (res.results || []).filter(function (c) { return !cvt.dest || c.target_id === cvt.dest; });
    var ok = all.filter(function (c) { return !!c.query; });
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode(cvt.dest ? (ok.length ? "Converted for " : "Not available on ") :
      ok.length + " of " + plural(all.length, "platform") + " "));
    if (cvt.dest) h.appendChild(el("span", "section-target", (findVersion(cvt.dest) || {}).label || cvt.dest));
    else h.appendChild(el("span", "section-target", "converted"));
    head.appendChild(h);
    if (ok.length) head.appendChild(copyAllButton(function () {
      return ok.map(function (c) { return c.query; }).join("\n\n");
    }));
    body.appendChild(head);
    if (res.notes && res.notes.length) {
      var nb = el("div", "convert-notes");
      nb.appendChild(icon("info"));
      var ul = el("ul");
      res.notes.forEach(function (n) { ul.appendChild(el("li", null, n)); });
      nb.appendChild(ul);
      body.appendChild(nb);
    }
    var listNode = el("div", "cards");
    all.slice().sort(function (a, b) { return (a.query ? 0 : 1) - (b.query ? 0 : 1); })
      .forEach(function (c) { listNode.appendChild(convertCard(c)); });
    body.appendChild(listNode);
  }

  function openConverter(text, sourceId, event, title) {
    cvt.text = text || "";
    cvt.source = sourceId || "auto";
    cvt.event = event || "";
    cvt.title = title || "";
    cvt.res = null;
    if (cvt.built && cvt.side && hasApi("convert_query")) fillConvertSide(cvt.side);
    setView("convert");
    runConvert();
  }

  EXTRA_VIEWS.convert = {
    key: "v",
    main: function () { return els.convertView; },
    show: function (fresh) {
      if (!cvt.built) buildConvertView();
      if (fresh && cvt.input) cvt.input.focus({ preventScroll: true });
    },
    onPayload: function () { cvt.info = null; if (cvt.built) { cvt.built = false; buildConvertView(); } }
  };

  /* ---------- Vendor rule library ---------- */
  // Your saved queries for each platform (data/vendor-rules), next to the built-in queries Artemis writes for it.
  // Add, edit, import and export them, and convert one or all of them to another platform.

  var vlib = { built: false, target: "", query: "", builtin: true, res: null, seq: 0, timer: 0, editing: null, stale: false };

  function buildVendorView() {
    var main = els.vendorView;
    var parts = toolLayout(main, { title: "Rule library",
      sub: "Your saved queries for every platform, plus the queries Artemis ships for it. Search, add, import, export and convert them." });
    vlib.body = parts.body;
    vlib.side = parts.side;
    vlib.built = true;
    if (!hasApi("vlib_list")) { desktopOnly(parts.body, "The rule library"); return; }
    if (!vlib.target) vlib.target = state.versionId || "";
    var search = el("input", "input vendor-search");
    search.type = "search";
    search.id = "vendor-search";
    search.placeholder = "Search title, query, technique";
    search.setAttribute("aria-label", "Search rules");
    search.value = vlib.query;
    search.addEventListener("input", function () {
      vlib.query = search.value;
      clearTimeout(vlib.timer);
      vlib.timer = setTimeout(vendorQuery, 250);
    });
    parts.side.appendChild(search);
    vlib.search = search;
    var acts = el("div", "tool-actions");
    acts.appendChild(button("button-primary", "plus", "Add rule", function () {
      openVendorEditor({ target_id: vlib.target || state.versionId });
    }));
    acts.appendChild(button("", "upload", "Import", vendorImport));
    acts.appendChild(button("", "download", "Export", function () { vendorExport(null); }));
    parts.side.appendChild(acts);
    vlib.platforms = el("nav", "vendor-platforms");
    vlib.platforms.setAttribute("aria-label", "Platforms");
    parts.side.appendChild(vlib.platforms);
    loadConvertInfo(vendorQuery);
  }

  function vendorQuery() {
    var seq = ++vlib.seq;
    Promise.resolve().then(function () {
      return state.api.vlib_list(vlib.target || null, vlib.query, vlib.builtin, 300);
    }).then(function (res) {
      if (seq !== vlib.seq) return;
      if (!res || res.error) { showToast("Couldn't load the rule library: " + ((res && res.error) || "no answer"), true); return; }
      vlib.res = res;
      vlib.stale = false;
      renderVendorPlatforms();
      renderVendorRules();
    }, function (err) { showToast("Couldn't load the rule library: " + (err && err.message ? err.message : err), true); });
  }

  function renderVendorPlatforms() {
    var host = vlib.platforms;
    host.textContent = "";
    var counts = (vlib.res && vlib.res.counts) || {};
    GROUPS.forEach(function (g) {
      var ts = convertTargets().filter(function (t) { return groupOf(t) === g.id; });
      if (!ts.length) return;
      host.appendChild(el("h3", "vendor-group", g.label));
      ts.forEach(function (t) {
        var c = counts[t.id] || { mine: 0, builtin: 0 };
        var b = el("button", "vendor-platform" + (t.id === vlib.target ? " is-selected" : ""));
        b.type = "button";
        b.setAttribute("aria-pressed", t.id === vlib.target ? "true" : "false");
        b.appendChild(el("span", "vendor-platform-name", t.label));
        var n = el("span", "vendor-platform-count", c.mine ? c.mine + " yours" : "");
        if (c.builtin) n.appendChild(el("span", "vendor-platform-builtin", (c.mine ? " \u00b7 " : "") + c.builtin + " built-in"));
        b.appendChild(n);
        b.addEventListener("click", function () { vlib.target = t.id; vlib.editing = null; vendorQuery(); });
        host.appendChild(b);
      });
    });
  }

  function renderVendorRules() {
    var body = vlib.body;
    if (!body) return;
    body.textContent = "";
    if (vlib.editing) { renderVendorEditor(body); return; }
    var res = vlib.res;
    if (!res) return;
    var v = findVersion(vlib.target);
    var rules = res.rules || [];
    var mine = rules.filter(function (r) { return r.kind === "mine"; });
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode(plural(mine.length, "rule") + " of yours for "));
    h.appendChild(el("span", "section-target", v ? v.label : "every platform"));
    head.appendChild(h);
    var tools = el("div", "vendor-tools");
    var bi = el("label", "check vendor-builtin-toggle");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = vlib.builtin;
    cb.addEventListener("change", function () { vlib.builtin = cb.checked; vendorQuery(); });
    bi.appendChild(cb);
    bi.appendChild(el("span", null, "Show built-in queries"));
    tools.appendChild(bi);
    if (mine.length) {
      tools.appendChild(copyAllButton(function () { return mine.map(function (r) { return r.query; }).join("\n\n"); }, "Copy yours"));
      var to = targetSelect({ first: ["", "Convert all of yours to\u2026"] });
      to.setAttribute("aria-label", "Convert every rule of yours shown here to");
      to.addEventListener("change", function () {
        if (!to.value) return;
        vendorConvert(mine, to.value);
        to.value = "";
      });
      tools.appendChild(to);
      if (v) tools.appendChild(button("button-ghost", "download", "Export " + v.label, function () { vendorExport(v.id); }));
    }
    head.appendChild(tools);
    body.appendChild(head);
    if (res.storage === false) body.appendChild(el("p", "tool-note is-warning", "Your rules can't be saved: the data folder is not available."));
    if (!rules.length) {
      body.appendChild(stateBox(vlib.query ? "No rule matches" : "No rules yet",
        vlib.query ? "Try fewer words, or another platform." :
          "Add a rule, import a file of queries, or save a converted query from the Convert tab."));
      return;
    }
    var listNode = el("div", "cards");
    rules.forEach(function (r) { listNode.appendChild(vendorRuleCard(r)); });
    body.appendChild(listNode);
    if (res.truncated) body.appendChild(el("p", "tool-note", "Showing the first " + rules.length + " rules: search to narrow them down."));
  }

  function vendorRuleCard(r) {
    var v = findVersion(r.target_id) || { id: r.target_id, label: r.target_id };
    var card = { title: r.title, description: r.description, query: r.query, notes: r.kind === "builtin" ? [] : [],
                 source: r.kind === "mine" ? "vendor" : (r.source || "curated"), level: r.level, false_positives: "",
                 technique_id: (r.techniques || [])[0] };
    var node = renderCard(card, v, (v && v.caveats) || []);
    node.classList.add("vendor-rule");
    node.dataset.rule = r.id;
    var meta = el("p", "vendor-meta");
    var bits = [];
    if (!vlib.target) bits.push(v.label);
    if (r.techniques && r.techniques.length) bits.push(r.techniques.join(", ") + (r.technique_name ? " " + r.technique_name : ""));
    if (r.event) bits.push(((cvt.info && cvt.info.events) || []).filter(function (e) { return e.id === r.event; }).map(function (e) { return e.label; })[0] || r.event);
    if (r.tags && r.tags.length) bits.push(r.tags.join(" \u00b7 "));
    if (r.converted_from) bits.push("converted from " + ((findVersion(r.converted_from.target_id) || {}).label || r.converted_from.target_id));
    if (bits.length) { meta.textContent = bits.join("  \u2022  "); node.insertBefore(meta, node.children[1] || null); }
    var acts = el("div", "convert-card-actions");
    acts.appendChild(button("button-ghost", "swap", "Convert", function () {
      openConverter(r.query, r.target_id, r.event, r.title);
    }));
    var to = targetSelect({ first: ["", "Convert and save to\u2026"] });
    to.setAttribute("aria-label", "Convert " + r.title + " and save it to");
    to.addEventListener("change", function () {
      if (!to.value) return;
      vendorConvert([r], to.value);
      to.value = "";
    });
    acts.appendChild(to);
    if (hasApi("rule_quality")) {
      acts.appendChild(button("button-ghost", "check", "Quality", function () { openQuality(r.query, r.target_id, r.title, r.event); }));
    }
    if (hasApi("backtest")) {
      var btHost = el("span", "live-actions");
      acts.appendChild(btHost);
      liveInfo().then(function (info) {
        var t = info && info.targets && info.targets[r.target_id];
        if (t && t.run) btHost.appendChild(button("button-ghost", "play", "Backtest (30 days)", function () {
          openBacktest(r.target_id, r.query, "Backtest: " + r.title);
        }));
      });
    }
    if (r.kind === "mine") {
      acts.appendChild(button("button-ghost", "edit", "Edit", function () { openVendorEditor(r); }));
      var del = button("button-ghost", "trash", "Delete", function () {
        if (!del.classList.contains("is-armed")) {
          del.classList.add("is-armed");
          setButtonContent(del, "trash", "Delete rule?");
          setTimeout(function () { del.classList.remove("is-armed"); setButtonContent(del, "trash", "Delete"); }, 4000);
          return;
        }
        apiCall(function () { return state.api.vlib_delete(r.id); }, function () {
          showToast("Deleted " + r.title);
          vendorQuery();
        }, "Couldn't delete the rule");
      });
      acts.appendChild(del);
    } else {
      acts.appendChild(button("button-ghost", "plus", "Save a copy", function () {
        openVendorEditor({ target_id: r.target_id, title: r.title, description: r.description, query: r.query,
                           event: r.event, techniques: r.techniques });
      }));
    }
    node.appendChild(acts);
    return node;
  }

  function vendorConvert(rules, destId) {
    var dest = findVersion(destId);
    apiCall(function () {
      return state.api.vlib_convert(rules.map(function (r) {
        return { id: r.kind === "mine" ? r.id : "", target_id: r.target_id, query: r.query, title: r.title,
                 event: r.event, techniques: r.techniques, tags: r.tags, description: r.description };
      }), destId, true);
    }, function (res) {
      var failed = (res.results || []).filter(function (x) { return x.error; });
      var msg = "Converted " + plural(res.saved || 0, "rule") + " to " + (res.dest_label || (dest && dest.label) || destId) +
        " and saved " + ((res.saved || 0) === 1 ? "it" : "them") + " in its library";
      if (failed.length) msg += ". " + plural(failed.length, "rule") + " couldn't be converted: " +
        failed.slice(0, 3).map(function (x) { return x.title + " (" + x.error + ")"; }).join("; ");
      showToast(msg, !res.saved);
      vendorQuery();
    }, "Couldn't convert");
  }

  function vendorImport() {
    apiCall(function () { return state.api.vlib_import(vlib.target || null); }, function (res) {
      var msg = "Imported " + plural(res.added || 0, "rule");
      if (res.skipped) msg += ", " + res.skipped + " already in the library";
      if (res.errors && res.errors.length) msg += ". " + res.errors.slice(0, 3).join("; ");
      showToast(msg, !res.added && !!(res.errors && res.errors.length));
      if (res.targets && res.targets.length === 1) vlib.target = res.targets[0];
      vendorQuery();
    }, "Import failed");
  }

  function vendorExport(targetId) {
    apiCall(function () { return state.api.vlib_export(null, targetId); }, function (res) {
      showToast("Exported " + plural(res.count || 0, "rule") + (res.path ? " to " + res.path : ""));
    }, "Export failed");
  }

  function openVendorEditor(rule) {
    vlib.editing = Object.assign({ id: null, target_id: vlib.target || state.versionId, title: "", description: "",
                                   query: "", event: null, techniques: [], tags: [] }, rule || {});
    if (state.view !== "vendor") setView("vendor");
    if (vlib.target !== vlib.editing.target_id) { vlib.target = vlib.editing.target_id; }
    if (vlib.res) { renderVendorPlatforms(); renderVendorRules(); } else if (vlib.built) vendorQuery();
  }

  function renderVendorEditor(body) {
    var r = vlib.editing;
    var form = el("form", "vendor-editor");
    form.addEventListener("submit", function (e) { e.preventDefault(); });
    form.appendChild(el("h2", "section-title", r.id ? "Edit rule" : "Add a rule"));
    var title = el("input", "input");
    title.value = r.title || "";
    title.maxLength = 200;
    form.appendChild(field("Title", title));
    var plat = targetSelect({ value: r.target_id });
    form.appendChild(field("Platform", plat));
    var ev = eventSelect("Not set (taken from the query)", r.event);
    form.appendChild(field("Event kind", ev, "Conversion needs it when the query has no event filter of its own."));
    var q = el("textarea", "input ioc-input");
    q.spellcheck = false;
    q.value = r.query || "";
    form.appendChild(field("Query", q));
    var check = el("p", "tool-note vendor-check");
    check.setAttribute("aria-live", "polite");
    form.appendChild(check);
    var techs = el("input", "input");
    techs.value = (r.techniques || []).join(", ");
    techs.placeholder = "T1059.001, T1027";
    form.appendChild(field("ATT&CK techniques", techs));
    var tags = el("input", "input");
    tags.value = (r.tags || []).join(", ");
    form.appendChild(field("Tags", tags));
    var desc = el("textarea", "input vendor-desc");
    desc.value = r.description || "";
    form.appendChild(field("Description", desc));
    var timer = 0;
    function checkQuery() {
      clearTimeout(timer);
      timer = setTimeout(function () {
        if (!q.value.trim()) { check.textContent = ""; return; }
        Promise.resolve(state.api.convert_query(q.value, plat.value, ev.value || null, [])).then(function (res) {
          check.classList.toggle("is-warning", !!(res && res.error));
          check.textContent = res && res.error ? "Saved as is, but Artemis can't convert it: " + res.error :
            "Artemis can convert this query" + (res && res.event_label ? " (" + res.event_label + " events)." : ".");
        });
      }, 350);
    }
    [q, plat, ev].forEach(function (c) { c.addEventListener(c.tagName === "TEXTAREA" ? "input" : "change", checkQuery); });
    checkQuery();
    var acts = el("div", "tool-actions");
    acts.appendChild(button("button-primary", "check", "Save rule", function () {
      var list = function (s) { return s.split(/[,\s]+/).filter(Boolean); };
      apiCall(function () {
        return state.api.vlib_save({ id: r.id || undefined, target_id: plat.value, title: title.value, query: q.value,
                                     event: ev.value || null, description: desc.value,
                                     techniques: list(techs.value), tags: tags.value.split(",").map(function (t) { return t.trim(); }).filter(Boolean),
                                     converted_from: r.converted_from });
      }, function (res) {
        showToast("Saved " + res.rule.title);
        vlib.editing = null;
        vlib.target = res.rule.target_id;
        vendorQuery();
      }, "Couldn't save the rule");
    }));
    acts.appendChild(button("button-ghost", "close", "Cancel", function () { vlib.editing = null; renderVendorRules(); }));
    form.appendChild(acts);
    body.appendChild(form);
    title.focus({ preventScroll: true });
  }

  EXTRA_VIEWS.vendor = {
    key: "l",
    main: function () { return els.vendorView; },
    show: function () {
      if (!vlib.built) buildVendorView();
      else if (vlib.stale || !vlib.res) vendorQuery();
    },
    onPayload: function () { if (vlib.built) vlib.stale = true; }
  };

  /* ---------- Hunt campaigns ---------- */

  var cv = { built: false, list: [], groups: 0, current: null, mode: "detail", draft: null, open: {} };
  var CAMP_STATUS = [
    { id: "todo", label: "To do" }, { id: "clean", label: "Nothing found" },
    { id: "findings", label: "Findings" }, { id: "skipped", label: "Skipped" }];

  function campStatusLabel(id) { return (CAMP_STATUS.filter(function (s) { return s.id === id; })[0] || CAMP_STATUS[0]).label; }

  function buildCampaignView() {
    var parts = toolLayout(els.campaignsView, { title: "Hunt campaigns",
      sub: "Group hunts by threat actor, report or incident, and track which ones you have run." });
    cv.side = parts.side;
    cv.body = parts.body;
    cv.built = true;
    if (!hasApi("campaign_list")) { desktopOnly(parts.body, "Hunt campaigns"); return; }
    var actions = el("div", "tool-actions");
    actions.appendChild(button("button-primary", "plus", "New campaign", function () { campEdit(null); }));
    parts.side.appendChild(actions);
    cv.listEl = el("div", "camp-list");
    cv.listEl.setAttribute("role", "list");
    parts.side.appendChild(cv.listEl);
    campRefresh();
  }

  function campRefresh(selectId) {
    apiCall(function () { return state.api.campaign_list(); }, function (res) {
      cv.list = res.campaigns || [];
      cv.groups = res.groups || 0;
      if (selectId) cv.currentId = selectId;
      if (!cv.list.some(function (c) { return c.id === cv.currentId; })) cv.currentId = cv.list.length ? cv.list[0].id : null;
      renderCampList();
      if (cv.mode === "edit") return;
      if (cv.currentId) campOpen(cv.currentId);
      else renderCampEmpty();
    }, "Couldn't load campaigns");
  }

  function progressBar(pr) {
    var bar = el("div", "camp-bar");
    bar.setAttribute("role", "img");
    bar.setAttribute("aria-label", pr.done + " of " + pr.total + " hunted");
    ["findings", "clean", "skipped"].forEach(function (k) {
      if (!pr[k]) return;
      var seg = el("span", "camp-bar-seg is-" + k);
      seg.style.width = (100 * pr[k] / Math.max(pr.total, 1)) + "%";
      bar.appendChild(seg);
    });
    return bar;
  }

  function renderCampList() {
    var host = cv.listEl;
    host.textContent = "";
    if (!cv.list.length) {
      host.appendChild(el("p", "tool-note", "No campaign yet. Start one from a threat report, a technique list" +
        (cv.groups ? " or an ATT&CK group." : ".")));
      return;
    }
    cv.list.forEach(function (c) {
      var b = el("button", "camp-item" + (c.id === cv.currentId ? " is-selected" : ""));
      b.type = "button";
      b.setAttribute("role", "listitem");
      b.appendChild(el("span", "camp-item-name", c.name));
      var meta = el("span", "camp-item-meta", (c.actor ? c.actor + " · " : "") + c.progress.done + "/" + c.progress.total + " hunted" +
        (c.progress.findings ? " · " + c.progress.findings + " with findings" : ""));
      b.appendChild(meta);
      b.appendChild(progressBar(c.progress));
      b.addEventListener("click", function () { cv.mode = "detail"; cv.currentId = c.id; renderCampList(); campOpen(c.id); });
      host.appendChild(b);
    });
  }

  function renderCampEmpty() {
    cv.body.textContent = "";
    cv.body.appendChild(stateBox("No campaign selected",
      "A campaign is a pack of techniques to hunt together, for example everything a threat report says an actor " +
      "used. Press New campaign, paste the report or the technique ids" + (cv.groups ? ", or pick an ATT&CK group" : "") +
      ", then mark each technique as you hunt it."));
  }

  function campOpen(id) {
    apiCall(function () { return state.api.campaign_get(id); }, function (res) {
      cv.current = res.campaign;
      cv.mode = "detail";
      renderCampDetail();
    }, "Couldn't open the campaign");
  }

  function renderCampDetail() {
    var c = cv.current;
    var body = cv.body;
    body.textContent = "";
    if (!c) { renderCampEmpty(); return; }
    var v = currentVersion();
    var head = el("header", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("h2", "camp-name", c.name));
    var sub = [];
    if (c.actor) sub.push(c.actor);
    sub.push(plural(c.techniques.length, "technique"));
    titles.appendChild(el("p", "camp-sub", sub.join(" · ")));
    if (c.reference) {
      var ref = el("p", "camp-ref");
      if (/^https?:\/\//i.test(c.reference)) {
        var a = el("a", null, c.reference);
        a.href = c.reference;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        ref.appendChild(a);
      } else ref.textContent = c.reference;
      titles.appendChild(ref);
    }
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    acts.appendChild(button("", "edit", "Edit", function () { campEdit(c); }));
    var copyAll = button("", "copy", "Copy all queries", function () {
      campAllQueries(function (text) {
        if (!text) { showToast("No query for these techniques on " + (v ? v.label : "this platform"), true); return; }
        copyWithFeedback(copyAll, text, "copy", "Copy all queries");
      });
    });
    acts.appendChild(copyAll);
    acts.appendChild(button("", "download", "Hunt sheet", function () {
      apiCall(function () { return state.api.campaign_report(c.id, state.versionId); }, function (res) {
        showToast("Saved the hunt sheet" + (res.path ? " to " + res.path : ""));
      }, "Couldn't save the hunt sheet");
    }));
    var del = button("button-ghost", "trash", "Delete", function () {
      if (!del.classList.contains("is-armed")) {
        del.classList.add("is-armed");
        setButtonContent(del, "trash", "Delete campaign?");
        setTimeout(function () { del.classList.remove("is-armed"); setButtonContent(del, "trash", "Delete"); }, 4000);
        return;
      }
      apiCall(function () { return state.api.campaign_delete(c.id); }, function () {
        showToast("Deleted " + c.name);
        cv.current = null;
        cv.currentId = null;
        campRefresh();
      }, "Couldn't delete the campaign");
    });
    del.title = "Press twice to delete this campaign";
    acts.appendChild(del);
    head.appendChild(acts);
    body.appendChild(head);
    if (c.description) body.appendChild(el("p", "camp-desc", c.description));

    var pr = c.progress;
    var stats = el("div", "camp-stats");
    CAMP_STATUS.forEach(function (s) {
      var st = el("div", "camp-stat is-" + s.id);
      st.appendChild(el("span", "camp-stat-num", String(pr[s.id] || 0)));
      st.appendChild(el("span", "camp-stat-label", s.label));
      stats.appendChild(st);
    });
    body.appendChild(stats);
    body.appendChild(progressBar(pr));
    body.appendChild(el("p", "tool-note camp-platform", "Queries for " + (v ? v.label : "the selected platform") +
      ". Change the platform in the header to hunt elsewhere; a status records the platform it was set on."));

    var listNode = el("div", "camp-techs");
    c.techniques.forEach(function (t) { listNode.appendChild(campTechRow(c, t)); });
    body.appendChild(listNode);
  }

  function campTechRow(c, t) {
    var tech = findTechnique(t.id) || { id: t.id, name: t.id, tactics: [] };
    var cov = coverageOf(state.versionId, t.id);
    var n = coverageTotal(cov);
    var row = el("details", "camp-tech is-" + t.status);
    row.open = !!cv.open[c.id + t.id];
    var sum = el("summary", "camp-tech-head");
    sum.appendChild(icon("chevron"));
    sum.appendChild(el("span", "mono camp-tech-id", t.id));
    sum.appendChild(el("span", "camp-tech-name", tech.name || t.id));
    sum.appendChild(el("span", "camp-tech-count" + (n ? "" : " is-none"), n ? plural(n, "query", "queries") : "no query here"));
    var seg = el("span", "camp-seg");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "Hunt status of " + t.id);
    CAMP_STATUS.forEach(function (s) {
      var b = el("button", "camp-seg-item is-" + s.id, s.label);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", t.status === s.id ? "true" : "false");
      b.addEventListener("click", function (e) {
        e.preventDefault();
        e.stopPropagation();
        campSetStatus(c, t, s.id, undefined);
      });
      seg.appendChild(b);
    });
    sum.appendChild(seg);
    row.appendChild(sum);
    var inner = el("div", "camp-tech-body");
    var meta = el("div", "camp-tech-meta");
    if (t.updated) {
      var on = findVersion(t.platform);
      meta.appendChild(el("span", "tool-note", campStatusLabel(t.status) + " on " + (on ? on.label : t.platform || "?") +
        ", " + String(t.updated).slice(0, 10)));
    }
    var openLink = button("button-ghost", "target", "Open technique", function () { setView("techniques"); selectTechnique(t.id, true); });
    meta.appendChild(openLink);
    inner.appendChild(meta);
    var note = el("textarea", "input camp-note");
    note.rows = 2;
    note.placeholder = "Note: hosts, findings, why it was skipped…";
    note.value = t.note || "";
    note.setAttribute("aria-label", "Note for " + t.id);
    note.addEventListener("change", function () { campSetStatus(c, t, t.status, note.value); });
    inner.appendChild(note);
    var cardsHost = el("div", "cards camp-cards");
    inner.appendChild(cardsHost);
    row.appendChild(inner);
    function fill() {
      if (cardsHost.dataset.loaded === state.versionId) return;
      cardsHost.dataset.loaded = state.versionId;
      cardsHost.textContent = "";
      var v = currentVersion();
      loadCards(state.versionId, t.id).then(function (cards) {
        cardsHost.textContent = "";
        var ok = cards.filter(function (x) { return !!x.query; });
        if (!ok.length) { cardsHost.appendChild(el("p", "tool-note", "No query for " + t.id + " on " + (v ? v.label : "this platform") + ".")); return; }
        ok.forEach(function (x) { cardsHost.appendChild(renderCard(x, v, (v && v.caveats) || [], findTechnique(t.id) || t)); });
      }, function () { cardsHost.appendChild(el("p", "tool-note is-warning", "Couldn't load the queries.")); });
    }
    row.addEventListener("toggle", function () {
      cv.open[c.id + t.id] = row.open;
      if (row.open) fill();
    });
    if (row.open) fill();
    return row;
  }

  function campSetStatus(c, t, status, note) {
    apiCall(function () { return state.api.campaign_set_status(c.id, t.id, status, note === undefined ? null : note, state.versionId); },
      function (res) {
        cv.current = res.campaign;
        var item = cv.list.filter(function (x) { return x.id === c.id; })[0];
        if (item) item.progress = res.campaign.progress;
        renderCampList();
        if (note === undefined) renderCampDetail();
      }, "Couldn't save the status");
  }

  function campAllQueries(done) {
    var c = cv.current;
    Promise.all(c.techniques.map(function (t) {
      return loadCards(state.versionId, t.id).catch(function () { return []; });
    })).then(function (all) {
      var out = [];
      all.forEach(function (cards, i) {
        cards.filter(function (x) { return !!x.query; }).forEach(function (x) {
          out.push("// " + c.techniques[i].id + " " + x.title + "\n" + x.query);
        });
      });
      done(out.join("\n\n"));
    });
  }

  function campEdit(c) {
    cv.mode = "edit";
    cv.draft = {
      id: c ? c.id : null, name: c ? c.name : "", actor: c ? c.actor : "", reference: c ? c.reference : "",
      description: c ? c.description : "",
      techniques: c ? c.techniques.map(function (t) { return { id: t.id, name: (findTechnique(t.id) || {}).name || t.id }; }) : []
    };
    renderCampEditor();
  }

  function renderCampEditor() {
    var d = cv.draft;
    var body = cv.body;
    body.textContent = "";
    body.appendChild(el("h2", "camp-name", d.id ? "Edit campaign" : "New campaign"));
    var form = el("div", "camp-form");
    function text(label, key, hint, multi) {
      var input = el(multi ? "textarea" : "input", "input");
      if (!multi) input.type = "text";
      else input.rows = 3;
      input.value = d[key] || "";
      input.addEventListener("input", function () { d[key] = input.value; });
      form.appendChild(field(label, input, hint));
      return input;
    }
    var nameInput = text("Name", "name", "For example “APT29 pack” or “Q4 ransomware report”.");
    text("Threat actor", "actor", "Optional.");
    text("Reference", "reference", "Optional: the report's URL or title.");
    text("Description", "description", "Optional.", true);

    var techField = el("div", "field");
    techField.appendChild(el("span", "field-label", "Techniques"));
    var chips = el("div", "camp-chips");
    function renderChips() {
      chips.textContent = "";
      if (!d.techniques.length) chips.appendChild(el("span", "tool-note", "No technique yet."));
      d.techniques.forEach(function (t, i) {
        var chip = el("span", "value-chip tech-chip");
        chip.appendChild(el("span", "mono", t.id));
        chip.appendChild(el("span", "camp-chip-name", t.name && t.name !== t.id ? t.name : ""));
        var x = iconButton("close", "Remove " + t.id, function () { d.techniques.splice(i, 1); renderChips(); });
        chip.appendChild(x);
        chips.appendChild(chip);
      });
      count.textContent = plural(d.techniques.length, "technique");
    }
    var count = el("span", "tool-note");
    techField.appendChild(count);
    techField.appendChild(chips);
    var paste = el("textarea", "input camp-paste");
    paste.rows = 4;
    paste.placeholder = "Paste technique ids or a whole report: Artemis picks out every T1234 / T1234.001";
    paste.setAttribute("aria-label", "Technique ids or report text");
    techField.appendChild(paste);
    var row = el("div", "tool-actions");
    var addBtn = button("", "plus", "Add techniques", function () {
      if (!paste.value.trim()) { paste.focus(); return; }
      apiCall(function () { return state.api.campaign_parse(paste.value); }, function (res) {
        var have = {};
        d.techniques.forEach(function (t) { have[t.id] = 1; });
        var added = 0;
        (res.techniques || []).forEach(function (t) { if (!have[t.id]) { d.techniques.push(t); have[t.id] = 1; added++; } });
        paste.value = "";
        renderChips();
        var msg = added ? "Added " + plural(added, "technique") : "No new technique id found";
        if (res.unknown && res.unknown.length) msg += "; not in ATT&CK: " + res.unknown.join(", ");
        showToast(msg, !added);
      }, "Couldn't read the techniques");
    });
    row.appendChild(addBtn);
    if (cv.groups) {
      var gInput = el("input", "input camp-group");
      gInput.type = "search";
      gInput.placeholder = "ATT&CK group, e.g. APT29";
      gInput.setAttribute("aria-label", "ATT&CK group");
      gInput.setAttribute("list", "camp-groups");
      var dl = el("datalist");
      dl.id = "camp-groups";
      row.appendChild(gInput);
      row.appendChild(dl);
      var groups = null;
      apiCall(function () { return state.api.campaign_groups(); }, function (res) {
        groups = res.groups || [];
        groups.forEach(function (g) {
          var o = el("option");
          o.value = g.name + " (" + g.id + ")";
          o.label = g.aliases && g.aliases.length ? g.aliases.slice(0, 4).join(", ") : "";
          dl.appendChild(o);
        });
      }, "Couldn't load ATT&CK groups");
      row.appendChild(button("", "target", "Add group's techniques", function () {
        var q = gInput.value.trim().toLowerCase();
        var g = (groups || []).filter(function (x) {
          return (x.name + " (" + x.id + ")").toLowerCase() === q || x.name.toLowerCase() === q || x.id.toLowerCase() === q ||
            (x.aliases || []).some(function (a) { return a.toLowerCase() === q; });
        })[0];
        if (!g) { showToast("Pick a group from the list", true); gInput.focus(); return; }
        var have = {};
        d.techniques.forEach(function (t) { have[t.id] = 1; });
        var added = 0;
        g.techniques.forEach(function (id) {
          if (!have[id]) { d.techniques.push({ id: id, name: (findTechnique(id) || {}).name || id }); added++; }
        });
        if (!d.name) { d.name = g.name + " pack"; nameInput.value = d.name; }
        if (!d.actor) { d.actor = g.name; form.querySelectorAll("input")[1].value = g.name; }
        if (!d.reference) { d.reference = "https://attack.mitre.org/groups/" + g.id + "/"; form.querySelectorAll("input")[2].value = d.reference; }
        renderChips();
        showToast("Added " + plural(added, "technique") + " from " + g.name);
      }));
    }
    techField.appendChild(row);
    form.appendChild(techField);
    renderChips();
    body.appendChild(form);
    var err = el("p", "form-error");
    err.hidden = true;
    body.appendChild(err);
    var foot = el("div", "tool-actions camp-foot");
    foot.appendChild(button("", "close", "Cancel", function () {
      cv.mode = "detail";
      if (cv.current) renderCampDetail(); else renderCampEmpty();
    }));
    foot.appendChild(button("button-primary", "check", d.id ? "Save changes" : "Create campaign", function () {
      Promise.resolve(state.api.campaign_save({ id: d.id, name: d.name, actor: d.actor, reference: d.reference,
        description: d.description, techniques: d.techniques.map(function (t) { return t.id; }) })).then(function (res) {
        if (!res || res.error) { err.textContent = (res && res.error) || "Couldn't save"; err.hidden = false; return; }
        cv.mode = "detail";
        cv.current = res.campaign;
        cv.currentId = res.campaign.id;
        campRefresh(res.campaign.id);
      });
    }));
    body.appendChild(foot);
    nameInput.focus();
  }

  EXTRA_VIEWS.campaigns = {
    key: "c",
    main: function () { return els.campaignsView; },
    show: function () { if (!cv.built) buildCampaignView(); else if (cv.mode === "detail" && cv.current) renderCampDetail(); },
    onVersion: function () { if (cv.built && cv.mode === "detail" && cv.current) renderCampDetail(); },
    onPayload: function () { if (cv.built && cv.mode === "detail" && cv.current) renderCampDetail(); }
  };

  /* ---------- ATT&CK coverage heatmap ---------- */

  var covv = { built: false, mode: "matrix", subs: false };

  function covTactics() {
    var seen = {};
    techniques().forEach(function (t) { (t.tactics || []).forEach(function (n) { if (n) seen[n] = 1; }); });
    var order = TACTIC_ORDER.filter(function (n) { return seen[n]; });
    Object.keys(seen).sort().forEach(function (n) { if (order.indexOf(n) === -1) order.push(n); });
    return order;
  }

  // Per technique on one platform: own query count, and (for a parent) its sub-techniques with queries.
  function covModel(vid) {
    var all = techniques();
    var byParent = {};
    all.forEach(function (t) {
      if (t.is_subtechnique && t.parent_id) (byParent[t.parent_id] = byParent[t.parent_id] || []).push(t);
    });
    var cells = all.filter(function (t) { return !t.is_subtechnique || !findTechnique(t.parent_id); }).map(function (t) {
      var own = coverageTotal(coverageOf(vid, t.id));
      var subs = byParent[t.id] || [];
      var subHit = subs.filter(function (s) { return coverageTotal(coverageOf(vid, s.id)) > 0; }).length;
      var subQ = subs.reduce(function (n, s) { return n + coverageTotal(coverageOf(vid, s.id)); }, 0);
      return { t: t, own: own, subs: subs, subHit: subHit, total: own + subQ, covered: own > 0 || subHit > 0 };
    });
    return cells;
  }

  function covLevel(n) { return n <= 0 ? 0 : n === 1 ? 1 : n <= 3 ? 2 : n <= 6 ? 3 : 4; }

  function covStats(vid) {
    // Counts every technique and sub-technique of the catalog (what "N of M techniques" means elsewhere).
    var all = techniques();
    var hit = all.filter(function (t) { return coverageTotal(coverageOf(vid, t.id)) > 0; }).length;
    var perTactic = {};
    all.forEach(function (t) {
      var ok = coverageTotal(coverageOf(vid, t.id)) > 0;
      (t.tactics || []).forEach(function (n) {
        var p = perTactic[n] = perTactic[n] || { hit: 0, total: 0 };
        p.total++;
        if (ok) p.hit++;
      });
    });
    return { hit: hit, total: all.length, perTactic: perTactic };
  }

  function buildCoverageView() {
    var parts = toolLayout(els.coverageView, { title: "ATT&CK coverage",
      sub: "Which techniques you can hunt on each platform. Connected SIEM environments count only what your SIEM collects." });
    covv.side = parts.side;
    covv.body = parts.body;
    covv.built = true;
    var seg = el("div", "camp-seg cov-mode");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "Coverage view");
    [["matrix", "Matrix"], ["compare", "Compare platforms"]].concat(hasApi("gap_analyze") ? [["gaps", "Detection gaps"]] : [])
      .concat(hasApi("coverage_history") ? [["history", "Over time"]] : []).forEach(function (m) {
      var b = el("button", "camp-seg-item", m[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.dataset.mode = m[0];
      b.addEventListener("click", function () { covv.mode = m[0]; renderCoverage(); });
      seg.appendChild(b);
    });
    covv.seg = seg;
    parts.side.appendChild(seg);
    var subs = el("label", "cov-check");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = covv.subs;
    cb.addEventListener("change", function () { covv.subs = cb.checked; renderCoverage(); });
    subs.appendChild(cb);
    subs.appendChild(document.createTextNode(" Show sub-techniques in the matrix"));
    parts.side.appendChild(subs);
    covv.summary = el("div", "cov-summary");
    parts.side.appendChild(covv.summary);
    var legend = el("div", "cov-legend");
    legend.appendChild(el("span", "tool-note", "Queries per technique:"));
    [["0", 0], ["1", 1], ["2-3", 2], ["4-6", 3], ["7+", 4]].forEach(function (l) {
      var k = el("span", "cov-key");
      k.appendChild(el("span", "cov-swatch cov-l" + l[1]));
      k.appendChild(document.createTextNode(l[0]));
      legend.appendChild(k);
    });
    parts.side.appendChild(legend);
    covv.legend = legend;
    var gl = el("div", "cov-legend gap-legend");
    GAP_CATS.forEach(function (k) {
      var key = el("span", "cov-key");
      key.appendChild(el("span", "cov-swatch gap-" + k[0]));
      key.appendChild(document.createTextNode(k[1]));
      key.title = k[2];
      gl.appendChild(key);
    });
    parts.side.appendChild(gl);
    covv.gapLegend = gl;
    var nav = button("", "download", "ATT&CK Navigator layer", function () {
      var v = currentVersion();
      if (!v) return;
      saveHuntSheet("artemis-coverage-" + v.id + ".json", navigatorLayer(v));
    });
    nav.title = "Download this platform's coverage as a layer for the MITRE ATT&CK Navigator";
    parts.side.appendChild(nav);
    renderCoverage();
  }

  function navigatorLayer(v) {
    var tech = [];
    techniques().forEach(function (t) {
      var c = coverageOf(v.id, t.id);
      var n = coverageTotal(c);
      if (!n) return;
      tech.push({ techniqueID: t.id, score: n, enabled: true,
                  comment: [c.curated ? c.curated + " curated" : "", c.mine ? c.mine + " yours" : "", c.auto ? c.auto + " from Sigma" : ""]
                    .filter(Boolean).join(", ") });
    });
    return JSON.stringify({
      name: "Artemis coverage: " + v.label, domain: "enterprise-attack",
      versions: { layer: "4.5", navigator: "5.1.0" },
      description: "Techniques Artemis Threat Hunter has hunting queries for on " + v.label + " (score = number of queries).",
      techniques: tech,
      gradient: { colors: ["#dbeafe", "#1d4ed8"], minValue: 0, maxValue: 8 },
      hideDisabled: false, showTacticRowBackground: true, tacticRowBackground: "#0f1729"
    }, null, 2) + "\n";
  }

  function renderCoverage() {
    if (!covv.built) return;
    Array.prototype.forEach.call(covv.seg.children, function (b) {
      b.setAttribute("aria-checked", b.dataset.mode === covv.mode ? "true" : "false");
    });
    var v = currentVersion();
    var sum = covv.summary;
    sum.textContent = "";
    covv.legend.hidden = covv.mode === "gaps" || covv.mode === "history";
    covv.gapLegend.hidden = covv.mode !== "gaps";
    if (covv.mode === "history") {
      covv.body.textContent = "";
      renderCoverageHistory(covv.body, sum, v);
      return;
    }
    if (v && covv.mode === "gaps") renderGapSummary(sum, v);
    else if (v) {
      var st = covStats(v.id);
      var big = el("p", "cov-big");
      big.appendChild(el("span", "cov-big-num", Math.round(100 * st.hit / Math.max(st.total, 1)) + " %"));
      big.appendChild(el("span", "tool-note", st.hit + " of " + st.total + " techniques have a query on " + v.label));
      sum.appendChild(big);
      var tl = el("ul", "cov-tactics");
      covTactics().forEach(function (n) {
        var p = st.perTactic[n] || { hit: 0, total: 0 };
        var li = el("li");
        li.appendChild(el("span", "cov-tactic-name", n));
        var bar = el("span", "cov-tactic-bar");
        var fill = el("span", "cov-tactic-fill");
        fill.style.width = (100 * p.hit / Math.max(p.total, 1)) + "%";
        bar.appendChild(fill);
        li.appendChild(bar);
        li.appendChild(el("span", "cov-tactic-num", p.hit + "/" + p.total));
        tl.appendChild(li);
      });
      sum.appendChild(tl);
    }
    var body = covv.body;
    body.textContent = "";
    if (!techniques().length) { body.appendChild(stateBox("No techniques loaded", "")); return; }
    if (covv.mode === "compare") renderCoverageCompare(body);
    else if (covv.mode === "gaps") renderGaps(body, v);
    else renderCoverageMatrix(body, v);
  }

  function renderCoverageMatrix(body, v) {
    if (!v) return;
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode("ATT&CK matrix for "));
    h.appendChild(el("span", "section-target", v.label));
    head.appendChild(h);
    head.appendChild(el("span", "cards-sub", "Click a technique to open its queries"));
    body.appendChild(head);
    var cells = covModel(v.id);
    var grid = el("div", "cov-matrix");
    covTactics().forEach(function (tactic) {
      var col = el("section", "cov-col");
      var inTactic = cells.filter(function (c) { return (c.t.tactics || []).indexOf(tactic) !== -1; });
      var hit = inTactic.filter(function (c) { return c.covered; }).length;
      var ch = el("header", "cov-col-head");
      ch.appendChild(el("span", "cov-col-name", tactic));
      ch.appendChild(el("span", "cov-col-num", hit + "/" + inTactic.length));
      col.appendChild(ch);
      inTactic.sort(function (a, b) { return b.total - a.total || (a.t.name < b.t.name ? -1 : 1); }).forEach(function (c) {
        col.appendChild(covCell(c.t, c.total, c.subs.length ? c.subHit + "/" + c.subs.length + " sub" : ""));
        if (covv.subs) {
          c.subs.forEach(function (s) {
            var n = coverageTotal(coverageOf(v.id, s.id));
            var sc = covCell(s, n, "");
            sc.classList.add("is-sub");
            col.appendChild(sc);
          });
        }
      });
      grid.appendChild(col);
    });
    body.appendChild(grid);
  }

  function covCell(t, n, extra) {
    var b = el("button", "cov-cell cov-l" + covLevel(n));
    b.type = "button";
    b.appendChild(el("span", "cov-cell-id", t.id));
    b.appendChild(el("span", "cov-cell-name", t.name));
    var meta = n ? plural(n, "query", "queries") : "no query";
    b.appendChild(el("span", "cov-cell-meta", meta + (extra ? " · " + extra : "")));
    b.title = t.id + " " + t.name + ": " + meta;
    b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.id, true); });
    return b;
  }

  function renderCoverageCompare(body) {
    var head = el("div", "cards-head");
    head.appendChild(el("h2", "section-title", "Coverage by platform and tactic"));
    head.appendChild(el("span", "cards-sub", "Share of techniques with at least one query; click a row to switch platform"));
    body.appendChild(head);
    var tactics = covTactics();
    var table = el("table", "cov-table");
    var thead = el("thead");
    var tr = el("tr");
    tr.appendChild(el("th", null, "Platform"));
    tr.appendChild(el("th", "cov-num", "All"));
    tactics.forEach(function (n) { var th = el("th", "cov-num", n); th.title = n; tr.appendChild(th); });
    thead.appendChild(tr);
    table.appendChild(thead);
    var tb = el("tbody");
    groupedVersions().forEach(function (g) {
      if (!g.items.length) return;
      var gr = el("tr", "cov-group");
      var gh = el("th", null, groupInfo(g.id).label);
      gh.colSpan = tactics.length + 2;
      gr.appendChild(gh);
      tb.appendChild(gr);
      g.items.forEach(function (v) {
        var row = el("tr", "cov-row" + (v.id === state.versionId ? " is-current" : ""));
        var name = el("th", "cov-platform");
        var link = el("button", "cov-platform-btn", v.label);
        link.type = "button";
        link.addEventListener("click", function () { chooseVersion(v.id); covv.mode = "matrix"; renderCoverage(); });
        name.appendChild(link);
        if (v.status === "environment") name.appendChild(el("span", "cov-env", "your SIEM"));
        row.appendChild(name);
        var st = v.supported ? covStats(v.id) : null;
        row.appendChild(covPct(st ? st.hit : 0, st ? st.total : 0, true));
        tactics.forEach(function (n) {
          var p = st && st.perTactic[n] || { hit: 0, total: 0 };
          row.appendChild(covPct(p.hit, p.total, false));
        });
        tb.appendChild(row);
      });
    });
    table.appendChild(tb);
    var wrap = el("div", "cov-table-wrap");
    wrap.appendChild(table);
    body.appendChild(wrap);
  }

  function covPct(hit, total, strong) {
    var pct = total ? Math.round(100 * hit / total) : 0;
    var td = el("td", "cov-num cov-p" + (pct === 0 ? 0 : pct < 15 ? 1 : pct < 35 ? 2 : pct < 60 ? 3 : 4) + (strong ? " is-strong" : ""),
      total ? pct + "%" : "–");
    td.title = hit + " of " + total + " techniques";
    return td;
  }

  /* Detection gaps (Coverage > Detection gaps): deployed detections against what Artemis can hunt. */

  var GAP_CATS = [["covered", "Covered", "a hunt query and an enabled detection"],
                  ["gap", "Gap", "huntable here, but nothing alerts on it"],
                  ["alert_only", "Alert only", "a detection, but no hunt query on this platform"],
                  ["blind", "Neither", "no hunt query and no detection"]];

  function gapState() {
    return covv.gap || (covv.gap = { detections: null, source: "", files: [], res: null, resFor: null,
                                     includeDisabled: false, filter: "gap", busy: false, error: null, paste: "" });
  }

  function gapAnalyze() {
    var g = gapState(), v = currentVersion();
    if (!g.detections || !v) return;
    var key = v.id + "|" + g.includeDisabled;
    if (g.resFor === key) return;
    g.resFor = key;
    g.res = null;
    Promise.resolve(state.api.gap_analyze(v.id, g.detections, g.includeDisabled)).then(function (res) {
      if (g.resFor !== key) return;
      if (!res || res.error) { g.error = (res && res.error) || "No answer"; g.resFor = null; }
      else g.res = res;
      renderCoverage();
    });
  }

  function gapLoaded(res) {
    var g = gapState();
    g.busy = false;
    if (!res || res.cancelled) { renderCoverage(); return; }
    if (res.error) { g.error = res.error; renderCoverage(); return; }
    g.error = null;
    g.detections = res.detections;
    g.source = res.source || "";
    g.files = res.files || [];
    g.resFor = null;
    renderCoverage();
  }

  function renderGapSource(body, v) {
    var g = gapState();
    var box = el("section", "gap-source");
    box.appendChild(el("h2", "section-title", "Where are your detections?"));
    box.appendChild(el("p", "tool-note", "Artemis reads the rules, alerts and saved searches already deployed (read-only), " +
      "maps them to ATT&CK, and compares them with what it can hunt on " + (v ? v.label : "this platform") + "."));
    var row = el("div", "tool-actions gap-source-actions");
    var conns = (live.info && live.info.connections) || {};
    ["splunk", "elastic", "qradar"].forEach(function (p) {
      if (!conns[p]) return;
      var b = button("button-primary", "target", "Read from " + livePlatform(p).label, function () {
        g.busy = true; g.error = null; renderCoverage();
        Promise.resolve(state.api.gap_live(p)).then(gapLoaded, function (e) { gapLoaded({ error: String(e) }); });
      });
      b.disabled = g.busy;
      row.appendChild(b);
    });
    var imp = button(Object.keys(conns).length ? "" : "button-primary", "upload", "Import rule files…", function () {
      g.busy = true; g.error = null; renderCoverage();
      Promise.resolve(state.api.gap_import()).then(gapLoaded, function (e) { gapLoaded({ error: String(e) }); });
    });
    imp.disabled = g.busy;
    row.appendChild(imp);
    if (hasApi("live_info")) {
      var lc = button("button-ghost", "play", "Live connections…", function () { openLive({ mode: "connections", returnFocus: lc }); });
      lc.title = "Connect Splunk, Elastic (with the Kibana address) or QRadar to read their rules directly";
      row.appendChild(lc);
    }
    box.appendChild(row);
    var ul = el("ul", "gap-formats");
    ["Splunk: savedsearches.conf, or the JSON of /services/saved/searches (alerts and correlation searches count; " +
       "ES annotations give the ATT&CK ids)",
     "Elastic: the rules export (.ndjson) or the _find JSON (the rule's MITRE ATT&CK mapping)",
     "Microsoft Sentinel: an analytics rules export (ARM template JSON, techniques and sub-techniques)",
     "Sigma rules (.yml, attack.t… tags), or any CSV / text that names technique ids, one detection per line"
    ].forEach(function (t) { ul.appendChild(el("li", null, t)); });
    box.appendChild(ul);
    var ta = el("textarea", "input gap-paste");
    ta.rows = 4;
    ta.placeholder = "Or paste: one detection per line with its technique ids, e.g.  Encoded PowerShell, T1059.001";
    ta.value = g.paste;
    ta.setAttribute("aria-label", "Paste detections");
    ta.addEventListener("input", function () { g.paste = ta.value; });
    box.appendChild(ta);
    var go = button("", "check", "Use pasted list", function () {
      if (!g.paste.trim()) return;
      g.busy = true; renderCoverage();
      Promise.resolve(state.api.gap_import(g.paste)).then(gapLoaded, function (e) { gapLoaded({ error: String(e) }); });
    });
    go.disabled = g.busy;
    box.appendChild(go);
    if (g.busy) box.appendChild(el("p", "tool-note", "Reading detections…"));
    if (g.error) box.appendChild(el("p", "form-error", g.error));
    body.appendChild(box);
  }

  function renderGapSummary(sum, v) {
    var g = gapState();
    if (!g.res) return;
    var c = g.res.counts;
    var big = el("p", "cov-big");
    big.appendChild(el("span", "cov-big-num gap-num", String(c.gap)));
    big.appendChild(el("span", "tool-note", "techniques you can hunt on " + v.label + " but nothing alerts on"));
    sum.appendChild(big);
    sum.appendChild(el("p", "tool-note", plural(g.res.detections, "detection") + " read from " + g.source + ": " +
      g.res.enabled + " enabled, " + g.res.mapped + " mapped to ATT&CK."));
    if (g.res.unmapped_count) {
      var d = el("details", "gap-unmapped");
      d.appendChild(el("summary", null, plural(g.res.unmapped_count, "detection") + " without an ATT&CK mapping"));
      var ul = el("ul");
      g.res.unmapped.forEach(function (n) { ul.appendChild(el("li", null, n)); });
      d.appendChild(ul);
      sum.appendChild(d);
    }
  }

  function renderGaps(body, v) {
    var g = gapState();
    if (!v) return;
    if (!g.detections) { renderGapSource(body, v); return; }
    gapAnalyze();
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode("Detection gaps on "));
    h.appendChild(el("span", "section-target", v.label));
    head.appendChild(h);
    var acts = el("div", "gap-head-actions");
    var lab = el("label", "cov-check");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = g.includeDisabled;
    cb.addEventListener("change", function () { g.includeDisabled = cb.checked; renderCoverage(); });
    lab.appendChild(cb);
    lab.appendChild(document.createTextNode(" Count disabled detections"));
    acts.appendChild(lab);
    var rep = button("", "download", "Gap report", function () {
      Promise.resolve(state.api.gap_report(v.id, g.detections, g.includeDisabled)).then(function (res) {
        if (res && res.error) showToast(res.error, true);
        else if (res && res.path) showToast("Saved " + res.path);
      });
    });
    rep.title = "Save the gaps by tactic as a Markdown report";
    acts.appendChild(rep);
    acts.appendChild(button("button-ghost", "retry", "Change source", function () {
      g.detections = null; g.res = null; g.resFor = null; renderCoverage();
    }));
    head.appendChild(acts);
    body.appendChild(head);
    if (g.error) body.appendChild(el("p", "form-error", g.error));
    if (!g.res) { body.appendChild(el("p", "tool-note", "Comparing…")); return; }
    var chips = el("div", "gap-chips");
    chips.setAttribute("role", "radiogroup");
    chips.setAttribute("aria-label", "Show");
    GAP_CATS.forEach(function (k) {
      var b = el("button", "gap-chip gap-" + k[0]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", g.filter === k[0] ? "true" : "false");
      b.appendChild(el("span", "gap-chip-num", String(g.res.counts[k[0]])));
      b.appendChild(el("span", "gap-chip-label", k[1]));
      b.title = k[1] + ": " + k[2];
      b.addEventListener("click", function () { g.filter = g.filter === k[0] ? null : k[0]; renderCoverage(); });
      chips.appendChild(b);
    });
    body.appendChild(chips);
    body.appendChild(el("p", "tool-note gap-hint", g.filter ? "Highlighting " + GAP_CATS.filter(function (k) { return k[0] === g.filter; })[0][2] +
      ". Click a technique to open its queries (Export turns one into a detection)." : "Click a technique to open its queries."));
    var byId = {};
    g.res.rows.forEach(function (r) { byId[r.id] = r; });
    var grid = el("div", "cov-matrix gap-matrix");
    var cells = covModel(v.id);
    covTactics().forEach(function (tactic) {
      var col = el("section", "cov-col");
      var inTactic = cells.filter(function (c) { return (c.t.tactics || []).indexOf(tactic) !== -1; });
      var ch = el("header", "cov-col-head");
      ch.appendChild(el("span", "cov-col-name", tactic));
      var nGap = 0;
      var nodes = [];
      inTactic.forEach(function (c) {
        [c.t].concat(covv.subs ? c.subs : []).forEach(function (t) {
          var r = byId[t.id];
          if (!r) return;
          if (r.category === "gap") nGap++;
          nodes.push({ r: r, t: t, sub: t !== c.t });
        });
      });
      ch.appendChild(el("span", "cov-col-num", nGap + " gap" + (nGap === 1 ? "" : "s")));
      col.appendChild(ch);
      var order = { gap: 0, covered: 1, alert_only: 2, blind: 3 };
      if (!covv.subs) nodes.sort(function (a, b) { return order[a.r.category] - order[b.r.category] || b.r.hunts - a.r.hunts; });
      nodes.forEach(function (n) { col.appendChild(gapCell(n.t, n.r, n.sub, g.filter)); });
      grid.appendChild(col);
    });
    body.appendChild(grid);
    renderGapMitigations(body, g);
  }

  // MITRE D3FEND: a countermeasure to put in place next to each gap, while its detection is written.
  function renderGapMitigations(body, g) {
    var cat = g.filter === "blind" ? "blind" : "gap";
    var rows = g.res.rows.filter(function (r) { return r.category === cat && r.d3fend && r.d3fend.length; });
    var sec = el("section", "hyp-section d3-section");
    var h = el("div", "case-sec-head");
    h.appendChild(el("h3", "hyp-h", "Mitigate the " + (cat === "gap" ? "gaps" : "blind spots") + " (MITRE D3FEND)"));
    h.appendChild(el("span", "camp-item-meta", plural(rows.length, "technique") + " · countermeasures that act on what each technique uses"));
    sec.appendChild(h);
    if (!rows.length) { sec.appendChild(el("p", "tool-note", "No D3FEND countermeasure is mapped for these techniques.")); body.appendChild(sec); return; }
    var table = el("table", "hyp-table d3-table");
    var thead = el("thead");
    var tr = el("tr");
    ["Technique", "Harden", "Detect", "Isolate, evict or deceive"].forEach(function (x) { tr.appendChild(el("th", null, x)); });
    thead.appendChild(tr);
    table.appendChild(thead);
    var tb = el("tbody");
    rows.slice(0, 200).forEach(function (r) {
      var row = el("tr");
      var tc = el("td");
      var tl = el("button", "link-button", r.id + " " + r.name);
      tl.type = "button";
      tl.addEventListener("click", function () { setView("techniques"); selectTechnique(r.id, true); });
      tc.appendChild(tl);
      row.appendChild(tc);
      [["Harden"], ["Detect"], ["Isolate", "Evict", "Deceive", "Restore", "Model"]].forEach(function (tacs) {
        var td = el("td");
        r.d3fend.filter(function (m) { return tacs.indexOf(m.tactic) >= 0; }).forEach(function (m) {
          var c = el("button", "actor-alias d3-chip", m.name);
          c.type = "button";
          c.title = m.id + " (" + m.tactic + "): open it on d3fend.mitre.org";
          c.addEventListener("click", function () { apiCall(function () { return state.api.d3fend_open(m.id); }, function () {}, "Couldn't open D3FEND"); });
          td.appendChild(c);
        });
        row.appendChild(td);
      });
      tb.appendChild(row);
    });
    table.appendChild(tb);
    sec.appendChild(table);
    sec.appendChild(el("p", "field-hint", "Inferred from the MITRE D3FEND ontology: a countermeasure is listed when it acts on the same artifact as the technique (a process, a file, a credential ...). The gap report includes them."));
    body.appendChild(sec);
  }

  function gapCell(t, r, sub, filter) {
    var b = el("button", "cov-cell gap-cell gap-" + r.category + (sub ? " is-sub" : "") +
      (filter && filter !== r.category ? " is-dim" : ""));
    b.type = "button";
    b.appendChild(el("span", "cov-cell-id", t.id));
    b.appendChild(el("span", "cov-cell-name", t.name));
    var meta = (r.hunts ? plural(r.hunts, "query", "queries") : "no query") + " · " +
      (r.rule_count ? plural(r.rule_count, "rule") + (r.via_parent ? " (parent)" : "") : "no alert");
    b.appendChild(el("span", "cov-cell-meta", meta));
    b.title = t.id + " " + t.name + ": " + meta + (r.rules.length ? "\n" + r.rules.join("\n") : "") +
      (r.d3fend && r.d3fend.length ? "\nMitigate (D3FEND): " + r.d3fend.map(function (m) { return m.name; }).join(", ") : "");
    b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.id, true); });
    return b;
  }

  EXTRA_VIEWS.coverage = {
    key: "m",
    main: function () { return els.coverageView; },
    show: function () { if (!covv.built) buildCoverageView(); else renderCoverage(); },
    onVersion: renderCoverage,
    onPayload: renderCoverage
  };

  /* ---------- Hunt plan (hypothesis builder) ---------- */

  var hyp = { built: false, mode: "techniques", text: "", group: "", groups: null, plan: null, planFor: null,
              statement: null, seq: 0 };

  function buildHypothesisView() {
    var parts = toolLayout(els.plansView, { title: "Hunt plan",
      sub: "Pick a technique or a threat group. Artemis writes the hypothesis, lists the data you need and orders the queries to run." });
    hyp.side = parts.side;
    hyp.body = parts.body;
    hyp.built = true;
    if (!hasApi("hypothesis_build")) { desktopOnly(parts.body, "The hunt plan builder"); return; }
    var seg = el("div", "camp-seg");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "Start from");
    [["techniques", "Techniques"], ["group", "Threat group"]].forEach(function (m) {
      var b = el("button", "camp-seg-item", m[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.dataset.mode = m[0];
      b.addEventListener("click", function () { hyp.mode = m[0]; renderHypothesisSide(); });
      seg.appendChild(b);
    });
    hyp.seg = seg;
    parts.side.appendChild(seg);
    hyp.form = el("div", "hyp-form");
    parts.side.appendChild(hyp.form);
    renderHypothesisSide();
    renderHypothesis();
  }

  function renderHypothesisSide() {
    Array.prototype.forEach.call(hyp.seg.children, function (b) {
      b.setAttribute("aria-checked", b.dataset.mode === hyp.mode ? "true" : "false");
    });
    var f = hyp.form;
    f.textContent = "";
    if (hyp.mode === "techniques") {
      fillTechniqueList();
      var inp = el("input", "input hyp-techs");
      inp.type = "text";
      inp.setAttribute("list", "technique-ids");
      inp.placeholder = "T1047, T1059.001";
      inp.value = hyp.text;
      inp.spellcheck = false;
      inp.addEventListener("input", function () { hyp.text = inp.value; });
      inp.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); runHypothesis(); } });
      f.appendChild(field("Technique ids", inp, "One or more, separated by commas or spaces."));
      var cur = findTechnique(state.techniqueId);
      if (cur) {
        var use = button("button-ghost", "plus", "Use " + cur.id + " " + cur.name, function () {
          hyp.text = hyp.text.trim() ? hyp.text.trim() + ", " + cur.id : cur.id;
          inp.value = hyp.text;
        });
        use.classList.add("hyp-use");
        f.appendChild(use);
      }
    } else {
      var g = el("input", "input");
      g.type = "search";
      g.placeholder = "ATT&CK group, e.g. APT29";
      g.setAttribute("list", "hyp-groups");
      g.value = hyp.group;
      g.addEventListener("input", function () { hyp.group = g.value; });
      g.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); runHypothesis(); } });
      var dl = el("datalist");
      dl.id = "hyp-groups";
      f.appendChild(field("Threat group", g, "Built-in threat actor profiles, ATT&CK groups and the actors you pulled from Group-IB."));
      f.appendChild(dl);
      var fill = function () {
        (hyp.groups || []).forEach(function (x) {
          var o = el("option");
          o.value = x.name + " (" + x.id + ")";
          o.label = (x.aliases || []).slice(0, 4).join(", ");
          dl.appendChild(o);
        });
        if (hyp.groups && !hyp.groups.length) f.appendChild(el("p", "tool-note is-warning", "No threat group is available."));
      };
      if (hyp.groups) fill();
      else apiCall(function () { return state.api.campaign_groups(); }, function (res) { hyp.groups = res.groups || []; fill(); }, "Couldn't load threat groups");
    }
    var row = el("div", "tool-actions");
    row.appendChild(button("button-primary", "zoom", "Build hunt plan", function () { runHypothesis(); }));
    f.appendChild(row);
    aiHuntBox(f);
  }

  function hypothesisArgs() {
    if (hyp.mode === "group") {
      var q = hyp.group.trim().toLowerCase();
      var g = (hyp.groups || []).filter(function (x) {
        return (x.name + " (" + x.id + ")").toLowerCase() === q || x.name.toLowerCase() === q || x.id.toLowerCase() === q ||
          (x.aliases || []).some(function (a) { return a.toLowerCase() === q; });
      })[0];
      return g ? { ids: null, actor: g.id } : null;
    }
    var ids = (hyp.text.toUpperCase().match(/T\d{4}(?:\.\d{3})?/g) || []);
    return ids.length ? { ids: ids, actor: null } : null;
  }

  function runHypothesis(given) {
    var a = given && (given.actor || given.intel || given.ids || given.malware) ? given : hypothesisArgs();
    if (!a) { showToast(hyp.mode === "group" ? "Pick a group from the list" : "Enter at least one technique id", true); return; }
    var vid = state.versionId, seq = ++hyp.seq;
    Promise.resolve(state.api.hypothesis_build(vid, a.ids, a.actor, a.intel || null, a.malware || null)).then(function (res) {
      if (seq !== hyp.seq) return;
      if (!res || res.error) { showToast("Couldn't build the plan: " + ((res && res.error) || "no answer"), true); return; }
      hyp.plan = res;
      hyp.planFor = { vid: vid, args: a };
      hyp.statement = (given && given.statement) || null;
      renderHypothesis();
    });
  }

  function renderHypothesis() {
    var body = hyp.body;
    if (!body || !hasApi("hypothesis_build")) return;
    body.textContent = "";
    var p = hyp.plan;
    if (!p) {
      body.appendChild(stateBox("Build a hunt plan", "Pick techniques or a threat group on the left. The plan follows the platform in the header."));
      return;
    }
    var v = currentVersion();
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("h2", "camp-name", p.title));
    titles.appendChild(el("p", "camp-sub", (p.intel ? "From the " + (p.intel.kind === "news" ? "News" : p.intel.kind === "malware" ? "Malware tab" : "Intel feed") + " · " : "") +
      "On " + p.platform.label + " · " + plural(p.techniques.length, "technique") + " · " + plural(p.steps.length, "query", "queries")));
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    acts.appendChild(copyAllButton(function () {
      return p.steps.map(function (s) { return s.card.query; }).join("\n\n");
    }, "Copy all queries"));
    acts.appendChild(button("", "download", "Save plan", function () {
      var a = hyp.planFor.args;
      apiCall(function () { return state.api.hypothesis_save(hyp.planFor.vid, a.ids, a.actor, hyp.statement, a.intel || null, a.malware || null); },
        function (res) { if (res.path) showToast("Saved " + res.path); }, "Couldn't save the plan");
    }));
    if (hasApi("campaign_save")) {
      acts.appendChild(button("", "plus", "Track as campaign", function () {
        apiCall(function () {
          return state.api.campaign_save({ name: p.title.slice(0, 120), actor: p.actor ? p.actor.name : "",
            description: hyp.statement || p.statement, techniques: p.techniques.map(function (t) { return t.id; }) });
        }, function () { showToast("Campaign created: open the Campaigns tab to track it"); }, "Couldn't create the campaign");
      }));
    }
    head.appendChild(acts);
    body.appendChild(head);
    if (v && v.id !== p.platform.id) {
      var stale = el("p", "tool-note is-warning", "The platform changed to " + v.label + ". ");
      stale.appendChild(button("button-ghost", "retry", "Rebuild for " + v.label, function () {
        hyp.planFor.vid = v.id;
        Promise.resolve(state.api.hypothesis_build(v.id, hyp.planFor.args.ids, hyp.planFor.args.actor, hyp.planFor.args.intel || null, hyp.planFor.args.malware || null)).then(function (res) {
          if (res && !res.error) { hyp.plan = res; renderHypothesis(); }
        });
      }));
      body.appendChild(stale);
    }
    var hs = el("section", "hyp-section");
    hs.appendChild(el("h3", "hyp-h", "Hypothesis"));
    var ta = el("textarea", "input hyp-statement");
    ta.rows = 3;
    ta.value = hyp.statement || p.statement;
    ta.setAttribute("aria-label", "Hypothesis");
    ta.addEventListener("input", function () { hyp.statement = ta.value; });
    hs.appendChild(ta);
    hs.appendChild(el("p", "field-hint", "Edit it to fit your environment; Save plan keeps your wording."));
    body.appendChild(hs);
    var ds = el("section", "hyp-section");
    ds.appendChild(el("h3", "hyp-h", "Data you need"));
    var table = el("table", "hyp-table");
    var tr = el("tr");
    ["Data", "Where it comes from", "On " + p.platform.label, "Techniques"].forEach(function (h) { tr.appendChild(el("th", null, h)); });
    var thead = el("thead");
    thead.appendChild(tr);
    table.appendChild(thead);
    var tb = el("tbody");
    p.data_sources.forEach(function (d) {
      var row = el("tr");
      row.appendChild(el("td", null, d.label));
      row.appendChild(el("td", "hyp-where", d.where));
      var c = el("td");
      c.appendChild(el("span", "hyp-pill " + (d.collected ? "is-yes" : "is-no"), d.collected ? "collected" : "not collected"));
      row.appendChild(c);
      row.appendChild(el("td", "mono", d.techniques.join(", ")));
      tb.appendChild(row);
    });
    table.appendChild(tb);
    ds.appendChild(table);
    body.appendChild(ds);
    var how = el("section", "hyp-section");
    how.appendChild(el("h3", "hyp-h", "How to run it"));
    var ol = el("ol", "hyp-checks");
    p.checks.forEach(function (c) { ol.appendChild(el("li", null, c)); });
    how.appendChild(ol);
    body.appendChild(how);
    var qs = el("section", "hyp-section");
    qs.appendChild(el("h3", "hyp-h", "Queries, in order"));
    var cards = el("div", "cards hyp-steps");
    p.steps.forEach(function (s) {
      var step = el("div", "hyp-step");
      var lab = el("p", "hyp-step-label");
      lab.appendChild(el("span", "hyp-step-num", String(s.order)));
      lab.appendChild(el("span", "detail-id", s.technique_id));
      lab.appendChild(el("span", null, s.technique_name + (s.tactic ? " · " + s.tactic : "")));
      lab.appendChild(el("span", "hyp-why", s.why + (s.more ? " (" + s.more + " more on the technique page)" : "")));
      step.appendChild(lab);
      step.appendChild(renderCard(s.card, v && v.id === p.platform.id ? v : findVersion(p.platform.id), (v && v.caveats) || [],
        findTechnique(s.technique_id)));
      cards.appendChild(step);
    });
    qs.appendChild(cards);
    if (p.no_query.length) {
      qs.appendChild(el("p", "tool-note", "No query on " + p.platform.label + " for: " +
        p.no_query.map(function (t) { return t.id + " " + t.name; }).join(", ") + "."));
    }
    body.appendChild(qs);
  }

  EXTRA_VIEWS.plans = {
    key: "h",
    main: function () { return els.plansView; },
    show: function () { if (!hyp.built) buildHypothesisView(); else { renderHypothesisSide(); renderHypothesis(); } },
    onVersion: function () { if (hyp.built) renderHypothesis(); },
    onPayload: function () { if (hyp.built) renderHypothesis(); }
  };

  /* ---------- Threat actor profiles (and Group-IB Threat Intelligence) ---------- */

  var av = { built: false, list: [], q: "", src: "all", currentId: null, actor: null };

  function buildActorsView() {
    var parts = toolLayout(els.actorsView, { title: "Threat actors",
      sub: "Well-known groups, what they target and the ATT&CK techniques they use, with a hunt plan for each." });
    av.side = parts.side;
    av.body = parts.body;
    av.built = true;
    if (!hasApi("actors_list")) { desktopOnly(parts.body, "Threat actor profiles"); return; }
    var search = el("input", "input actor-search");
    search.type = "search";
    search.placeholder = "Name, alias or country";
    search.setAttribute("aria-label", "Search threat actors");
    search.addEventListener("input", function () { av.q = search.value; renderActorList(); });
    parts.side.appendChild(search);
    av.seg = el("div", "camp-seg actor-src");
    av.seg.setAttribute("role", "radiogroup");
    av.seg.setAttribute("aria-label", "Source");
    parts.side.appendChild(av.seg);
    var gibBtn = button("", "target", "Group-IB Threat Intelligence…", function () { openGib(gibBtn); });
    gibBtn.classList.add("actor-gib-button");
    parts.side.appendChild(gibBtn);
    av.listEl = el("div", "camp-list actor-list");
    av.listEl.setAttribute("role", "list");
    parts.side.appendChild(av.listEl);
    actorsRefresh();
  }

  function actorsRefresh(selectId) {
    apiCall(function () { return state.api.actors_list(state.versionId); }, function (res) {
      av.list = res.actors || [];
      av.builtinSource = res.builtin_source || "";
      av.gib = res.gib || {};
      if (selectId) av.currentId = selectId;
      if (!av.list.some(function (a) { return a.id === av.currentId; })) av.currentId = av.list.length ? av.list[0].id : null;
      renderActorList();
      if (av.currentId) actorOpen(av.currentId); else renderActor();
    }, "Couldn't load threat actors");
  }

  function actorSourceLabel(src) { return src === "mitre" ? "MITRE ATT&CK" : src === "group-ib" ? "Group-IB" : src; }

  function renderActorList() {
    var srcs = ["all"];
    av.list.forEach(function (a) { if (srcs.indexOf(a.source) < 0) srcs.push(a.source); });
    if (srcs.indexOf(av.src) < 0) av.src = "all";
    av.seg.textContent = "";
    srcs.forEach(function (s) {
      var b = el("button", "camp-seg-item", s === "all" ? "All" : actorSourceLabel(s));
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", av.src === s ? "true" : "false");
      b.addEventListener("click", function () { av.src = s; renderActorList(); });
      av.seg.appendChild(b);
    });
    var q = av.q.trim().toLowerCase();
    var host = av.listEl;
    host.textContent = "";
    var shown = av.list.filter(function (a) {
      if (av.src !== "all" && a.source !== av.src) return false;
      if (!q) return true;
      return [a.name, a.origin || "", a.motivation || "", a.id].concat(a.aliases || []).some(function (x) { return x.toLowerCase().indexOf(q) >= 0; });
    });
    if (!shown.length) { host.appendChild(el("p", "tool-note", av.list.length ? "No actor matches." : "No threat actor profile.")); return; }
    shown.forEach(function (a) {
      var b = el("button", "camp-item actor-item" + (a.id === av.currentId ? " is-selected" : ""));
      b.type = "button";
      b.setAttribute("role", "listitem");
      var top = el("span", "camp-item-name", a.name);
      if (a.source !== "mitre") top.appendChild(el("span", "actor-src-pill", actorSourceLabel(a.source)));
      b.appendChild(top);
      b.appendChild(el("span", "camp-item-meta", [a.origin, plural(a.techniques, "technique"),
        a.huntable !== undefined ? a.huntable + " huntable here" : ""].filter(Boolean).join(" · ")));
      b.addEventListener("click", function () { av.currentId = a.id; renderActorList(); actorOpen(a.id); });
      host.appendChild(b);
    });
  }

  function actorOpen(id) {
    apiCall(function () { return state.api.actor_get(id, state.versionId); }, function (res) { av.actor = res; renderActor(); },
      "Couldn't open the profile");
  }

  function actorPlan(a) {
    setView("plans");
    hyp.mode = "group";
    hyp.group = a.name;
    if (hyp.built) renderHypothesisSide();
    runHypothesis({ ids: null, actor: a.id });
  }

  function renderActor() {
    var body = av.body;
    if (!body) return;
    body.textContent = "";
    var a = av.actor;
    if (!a) { body.appendChild(stateBox("No profile selected", "Pick a threat actor on the left.")); return; }
    var v = currentVersion();
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("h2", "camp-name", a.name));
    titles.appendChild(el("p", "camp-sub", [a.origin, a.motivation].filter(Boolean).join(" · ") ||
      actorSourceLabel(a.source)));
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    if (hasApi("hypothesis_build")) acts.appendChild(button("button-primary", "zoom", "Build hunt plan", function () { actorPlan(a); }));
    if (hasApi("campaign_save")) {
      acts.appendChild(button("", "plus", "Track as campaign", function () {
        apiCall(function () {
          return state.api.campaign_save({ name: (a.name + " hunt").slice(0, 120), actor: a.name, reference: a.url || "",
            description: a.description.slice(0, 2000), techniques: a.techniques.map(function (t) { return t.id; }) });
        }, function () { showToast("Campaign created: open the Campaigns tab to track it"); }, "Couldn't create the campaign");
      }));
    }
    acts.appendChild(copyAllButton(function () { return a.techniques.map(function (t) { return t.id; }).join(", "); }, "Copy technique ids"));
    head.appendChild(acts);
    body.appendChild(head);
    if (a.aliases && a.aliases.length) {
      var al = el("div", "actor-aliases");
      a.aliases.slice(0, 20).forEach(function (x) { al.appendChild(el("span", "actor-alias", x)); });
      body.appendChild(al);
    }
    var facts = el("dl", "case-kv actor-facts");
    [["Attributed to", a.origin], ["Motivation", a.motivation], ["Targets", a.targets], ["First seen", a.first_seen],
     ["Last seen", a.last_seen], ["Source", (a.source === "mitre" && av.builtinSource ? av.builtinSource : actorSourceLabel(a.source)) +
       (a.imported ? ", pulled " + String(a.imported).slice(0, 10) : "")]].forEach(function (f) {
      if (!f[1]) return;
      facts.appendChild(el("dt", null, f[0]));
      facts.appendChild(el("dd", null, f[1]));
    });
    if (a.url) {
      facts.appendChild(el("dt", null, "Reference"));
      var dd = el("dd");
      var link = el("a", null, a.url);
      link.href = a.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      dd.appendChild(link);
      facts.appendChild(dd);
    }
    body.appendChild(facts);
    if (a.description) body.appendChild(el("p", "actor-desc", a.description));

    var sec = el("section", "hyp-section");
    var h = el("div", "case-sec-head");
    h.appendChild(el("h3", "hyp-h", "Techniques (" + a.techniques.length + ")"));
    h.appendChild(el("span", "camp-item-meta", a.huntable + " of " + a.techniques.length + " have queries on " + (v ? v.label : "this platform")));
    sec.appendChild(h);
    if (!a.techniques.length) sec.appendChild(el("p", "tool-note", "This profile lists no ATT&CK technique."));
    var byTactic = {}, order = [];
    a.techniques.forEach(function (t) {
      var tac = (t.tactics && t.tactics[0]) || "Other";
      if (!byTactic[tac]) { byTactic[tac] = []; order.push(tac); }
      byTactic[tac].push(t);
    });
    order.sort(function (x, y) { return actorTacticRank(x) - actorTacticRank(y); });
    var grid = el("div", "actor-ttps");
    order.forEach(function (tac) {
      var col = el("div", "actor-tactic");
      col.appendChild(el("h4", "actor-tactic-name", tac + " (" + byTactic[tac].length + ")"));
      byTactic[tac].forEach(function (t) {
        var b = el("button", "actor-ttp" + (t.queries ? " is-huntable" : ""));
        b.type = "button";
        b.appendChild(el("span", "detail-id", t.id));
        b.appendChild(el("span", "actor-ttp-name", t.name));
        b.appendChild(el("span", "actor-ttp-q", t.queries ? plural(t.queries, "query", "queries") : "no query"));
        b.title = t.queries ? "Open " + t.id + " and its queries" : "No query for " + t.id + " on this platform yet";
        b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.id, true); });
        col.appendChild(b);
      });
      grid.appendChild(col);
    });
    sec.appendChild(grid);
    body.appendChild(sec);
    if (a.software && a.software.length) {
      var sw = el("section", "hyp-section");
      sw.appendChild(el("h3", "hyp-h", "Malware and tools"));
      var al2 = el("div", "actor-aliases");
      a.software.forEach(function (x) { al2.appendChild(el("span", "actor-alias is-tool", x)); });
      sw.appendChild(al2);
      body.appendChild(sw);
    }
    if (a.reports && a.reports.length) {
      var rs = el("section", "hyp-section");
      rs.appendChild(el("h3", "hyp-h", "Reports"));
      var ul = el("ul", "actor-reports");
      a.reports.forEach(function (r) { ul.appendChild(el("li", null, (r.date ? String(r.date).slice(0, 10) + "  " : "") + r.name)); });
      rs.appendChild(ul);
      body.appendChild(rs);
    }
  }

  var ACTOR_TACTICS = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration", "Impact"];
  function actorTacticRank(t) { var i = ACTOR_TACTICS.indexOf(t); return i < 0 ? 99 : i; }

  EXTRA_VIEWS.actors = {
    key: "a",
    main: function () { return els.actorsView; },
    show: function () { if (!av.built) buildActorsView(); else actorsRefresh(); },
    onVersion: function () { if (av.built) actorsRefresh(); }
  };

  // Group-IB Threat Intelligence: connect (session only), pull actors and their TTPs, review, save.
  var gw = null;

  function openGib(returnFocus) {
    if (!hasApi("gib_connect")) return;
    gw = { user: "", key: "", url: (av.gib && av.gib.url) || "", verify: true, kinds: { apt: true, hi: true }, threats: true,
           busy: false, error: null, preview: null, pick: {}, returnFocus: returnFocus || document.activeElement };
    if (!els.gibWin._wired) {
      els.gibWin._wired = true;
      els.gibWin.addEventListener("cancel", function (e) { e.preventDefault(); if (gw && !gw.busy) closeGib(); });
      els.gibWin.addEventListener("keydown", function (e) { if (e.key !== "Escape") trapTab(els.gibWin, e); });
    }
    showDialog(els.gibWin);
    renderGib();
  }

  function closeGib() {
    if (!gw) return;
    var ret = gw.returnFocus;
    gw = null;
    hideDialog(els.gibWin);
    els.gibWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function gibBusy(on) { gw.busy = on; els.gibWin.classList.toggle("is-busy", on); }

  function gibCall(fn, onOk) {
    gibBusy(true);
    gw.error = null;
    renderGib();
    Promise.resolve(fn()).then(function (res) {
      if (!gw) return;
      gibBusy(false);
      if (!res || res.cancelled) { renderGib(); return; }
      if (res.error) { gw.error = res.error; renderGib(); return; }
      onOk(res);
      if (gw) renderGib();
    }, function (e) { if (gw) { gibBusy(false); gw.error = String(e); renderGib(); } });
  }

  function renderGib() {
    var d = els.gibWin;
    d.textContent = "";
    d.classList.toggle("is-busy", gw.busy);
    d.appendChild(modalHead("gib-title", "Threat actors", "Group-IB Threat Intelligence", function () { if (!gw.busy) closeGib(); }));
    var body = el("div", "modal-body sync-body");
    var g = av.gib || {};
    if (!gw.preview) {
      body.appendChild(el("p", "field-hint", "Pull threat actor profiles and the ATT&CK techniques of their threat reports " +
        "from your Group-IB TI licence. Artemis only reads, shows you every actor before saving, and keeps the API key in " +
        "memory for this session only."));
      if (g.connected) {
        var ok = el("div", "live-created");
        ok.appendChild(icon("check"));
        var t = el("div");
        t.appendChild(el("strong", null, "Connected to " + g.url + " as " + g.user));
        t.appendChild(el("p", "field-hint", "Until you disconnect or close Artemis. The key is never saved."));
        ok.appendChild(t);
        ok.appendChild(button("button-ghost", "close", "Disconnect", function () {
          gibCall(function () { return state.api.gib_disconnect(); }, function (res) { av.gib = res; });
        }));
        body.appendChild(ok);
        var opts = el("div", "pack-opts");
        [["apt", "Nation-state actors (APT)"], ["hi", "Financially motivated actors"]].forEach(function (k) {
          var lab = el("label", "pack-opt");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = gw.kinds[k[0]];
          cb.addEventListener("change", function () { gw.kinds[k[0]] = cb.checked; });
          lab.appendChild(cb);
          lab.appendChild(el("span", null, k[1]));
          opts.appendChild(lab);
        });
        var lab2 = el("label", "pack-opt");
        var cb2 = el("input");
        cb2.type = "checkbox";
        cb2.checked = gw.threats;
        cb2.addEventListener("change", function () { gw.threats = cb2.checked; });
        lab2.appendChild(cb2);
        lab2.appendChild(el("span", null, "Read their threat reports for the ATT&CK techniques (slower, recommended)"));
        opts.appendChild(lab2);
        body.appendChild(opts);
        var row = el("div", "tool-actions");
        row.appendChild(button("button-primary", "download", gw.busy ? "Reading…" : "Pull threat actors", function () {
          var kinds = Object.keys(gw.kinds).filter(function (k) { return gw.kinds[k]; });
          if (!kinds.length) { gw.error = "Choose at least one actor type"; renderGib(); return; }
          gibCall(function () { return state.api.gib_pull(kinds, gw.threats); }, gibPreviewLoaded);
        }));
        body.appendChild(row);
      } else {
        var form = el("div", "live-form");
        var mk = function (label, key, type, ph, hint) {
          var inp = el("input", "input");
          inp.type = type;
          inp.placeholder = ph;
          inp.value = gw[key];
          inp.autocomplete = "off";
          inp.spellcheck = false;
          inp.addEventListener("input", function () { gw[key] = inp.value; });
          var f = field(label, inp, hint);
          f.dataset.key = key;
          form.appendChild(f);
          return inp;
        };
        mk("API address", "url", "text", g.default_url || "https://tap.group-ib.com/api/v2", "Leave empty for the Group-IB cloud. https only.");
        mk("User name", "user", "text", "you@company.com", "The e-mail you sign in to the TI portal with.");
        mk("API key", "key", "password", "Profile > Security and Access > Personal token", "Kept in memory for this session only; never saved or shown again.");
        body.appendChild(form);
        var vlab = el("label", "pack-opt");
        var vcb = el("input");
        vcb.type = "checkbox";
        vcb.checked = gw.verify;
        vcb.addEventListener("change", function () { gw.verify = vcb.checked; });
        vlab.appendChild(vcb);
        vlab.appendChild(el("span", null, "Check the server certificate"));
        body.appendChild(vlab);
        var crow = el("div", "tool-actions");
        crow.appendChild(button("button-primary", "target", gw.busy ? "Connecting…" : "Connect", function () {
          gibCall(function () { return state.api.gib_connect(gw.user, gw.key, gw.url || null, gw.verify); }, function (res) {
            av.gib = res;
            gw.key = "";
          });
        }));
        body.appendChild(crow);
      }
      var alt = el("div", "tool-actions");
      alt.appendChild(el("span", "tool-note", "No API access from this computer?"));
      alt.appendChild(button("button-ghost", "upload", "Import JSON files…", function () {
        gibCall(function () { return state.api.actors_import_files(); }, gibPreviewLoaded);
      }));
      body.appendChild(alt);
    } else {
      var p = gw.preview;
      body.appendChild(el("p", "tool-note", plural(p.actors.length, "threat actor") + " read" +
        (p.threats ? ", with techniques from " + plural(p.threats, "threat report") : "") +
        ". Choose which to save; they appear in the Threat actors list as Group-IB profiles."));
      var grp = el("div", "pack-items gib-items");
      p.actors.forEach(function (a) {
        var lab = el("label", "pack-item");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = !!gw.pick[a.id];
        cb.addEventListener("change", function () { gw.pick[a.id] = cb.checked; renderGib(); });
        lab.appendChild(cb);
        var txt = el("span", "pack-item-text");
        txt.appendChild(el("span", "pack-item-name", a.name + (a.aliases.length ? " (" + a.aliases.slice(0, 3).join(", ") + ")" : "")));
        txt.appendChild(el("span", "pack-item-meta", [a.kind === "apt" ? "Nation-state" : a.kind === "hi" ? "Financially motivated" : "",
          a.origin, plural(a.techniques, "technique")].filter(Boolean).join(" · ")));
        lab.appendChild(txt);
        if (a.known) lab.appendChild(el("span", "pack-dup", "also built in"));
        grp.appendChild(lab);
      });
      body.appendChild(grp);
      (p.errors || []).forEach(function (e) { body.appendChild(el("p", "tool-note is-warning", e)); });
    }
    if (gw.error) {
      var err = el("p", "form-error", gw.error);
      err.setAttribute("role", "alert");
      body.appendChild(err);
    }
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var acts = el("div", "modal-actions");
    acts.appendChild(button("", "close", gw.preview ? "Cancel" : "Close", function () {
      if (gw.busy) return;
      if (gw.preview) { gw.preview = null; renderGib(); } else closeGib();
    }));
    if (gw.preview) {
      var ids = Object.keys(gw.pick).filter(function (k) { return gw.pick[k]; });
      var save = button("button-primary", "download", "Save " + plural(ids.length, "actor"), function () {
        gibCall(function () { return state.api.actors_install(ids); }, function (res) {
          showToast("Saved " + plural(res.installed, "Group-IB threat actor"));
          closeGib();
          av.q = "";
          av.src = "group-ib";
          var si = av.side && av.side.querySelector(".actor-search");
          if (si) si.value = "";
          actorsRefresh();
        });
      });
      save.disabled = !ids.length || gw.busy;
      acts.appendChild(save);
    }
    foot.appendChild(acts);
    d.appendChild(foot);
  }

  function gibPreviewLoaded(res) {
    gw.preview = res;
    gw.pick = {};
    res.actors.forEach(function (a) { gw.pick[a.id] = a.techniques > 0; });
  }

  /* ---------- Cases: case notes, evidence and the hunt report ---------- */

  var CASE_TAGS = [["unreviewed", "Not reviewed"], ["true_positive", "True positive"], ["false_positive", "False positive"]];
  var kv = { built: false, list: [], currentId: null, case: null, filter: "all", newName: "" };

  function buildCasesView() {
    var parts = toolLayout(els.casesView, { title: "Cases",
      sub: "Keep the evidence, notes and timeline of an investigation, then hand the team a hunt report." });
    kv.side = parts.side;
    kv.body = parts.body;
    kv.built = true;
    if (!hasApi("case_list")) { desktopOnly(parts.body, "Cases"); return; }
    var form = el("div", "case-new");
    var inp = el("input", "input");
    inp.type = "text";
    inp.maxLength = 120;
    inp.placeholder = "e.g. WMI lateral movement, Dec 10";
    inp.addEventListener("input", function () { kv.newName = inp.value; });
    inp.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); caseCreate(); } });
    form.appendChild(field("New case", inp));
    var row = el("div", "tool-actions");
    row.appendChild(button("button-primary", "plus", "Open case", caseCreate));
    form.appendChild(row);
    kv.newInput = inp;
    parts.side.appendChild(form);
    kv.listEl = el("div", "camp-list case-list");
    kv.listEl.setAttribute("role", "list");
    parts.side.appendChild(kv.listEl);
    caseRefresh();
  }

  function caseCreate() {
    var name = kv.newName.trim();
    if (!name) { showToast("Name the case first", true); kv.newInput.focus(); return; }
    apiCall(function () { return state.api.case_save({ name: name }); }, function (res) {
      kv.newName = "";
      kv.newInput.value = "";
      caseRefresh(res.case.id);
    }, "Couldn't open the case");
  }

  function caseRefresh(selectId) {
    apiCall(function () { return state.api.case_list(); }, function (res) {
      kv.list = res.cases || [];
      if (selectId) kv.currentId = selectId;
      if (!kv.list.some(function (c) { return c.id === kv.currentId; })) kv.currentId = kv.list.length ? kv.list[0].id : null;
      renderCaseList();
      if (kv.currentId) caseOpen(kv.currentId);
      else { kv.case = null; renderCase(); }
    }, "Couldn't load cases");
  }

  function caseMeta(c) {
    var n = c.counts || {};
    return (c.status === "closed" ? "Closed" : "Open") + " · " + plural(n.evidence || 0, "evidence item", "evidence items") +
      (n.true_positive ? " · " + n.true_positive + " true positive" : "");
  }

  function renderCaseList() {
    var host = kv.listEl;
    host.textContent = "";
    if (!kv.list.length) {
      host.appendChild(el("p", "tool-note", "No case yet. Open one here, or save hits to a new case from a Run result."));
      return;
    }
    kv.list.forEach(function (c) {
      var b = el("button", "camp-item case-item" + (c.id === kv.currentId ? " is-selected" : "") + (c.status === "closed" ? " is-closed" : ""));
      b.type = "button";
      b.setAttribute("role", "listitem");
      b.appendChild(el("span", "camp-item-name", c.name));
      b.appendChild(el("span", "camp-item-meta", caseMeta(c)));
      b.addEventListener("click", function () { kv.currentId = c.id; renderCaseList(); caseOpen(c.id); });
      host.appendChild(b);
    });
  }

  function caseOpen(id) {
    apiCall(function () { return state.api.case_get(id); }, function (res) { caseLoaded(res); }, "Couldn't open the case");
  }

  function caseLoaded(res) {
    kv.case = res.case;
    var row = kv.list.filter(function (c) { return c.id === res.case.id; })[0];
    if (row) {
      row.name = res.case.name;
      row.status = res.case.status;
      row.counts = caseCounts(res.case);
      renderCaseList();
    }
    renderCase();
  }

  function caseCounts(c) {
    var n = { evidence: c.evidence.length, queries: c.queries.length, unreviewed: 0, true_positive: 0, false_positive: 0 };
    c.evidence.forEach(function (e) { n[e.tag] = (n[e.tag] || 0) + 1; });
    return n;
  }

  // Every change goes through here: the answer is the whole case, so the view always shows what is stored.
  function caseDo(fn, failText, after) {
    apiCall(fn, function (res) { caseLoaded(res); if (after) after(res); }, failText);
  }

  function caseWhen(s) { return String(s || "").replace("T", " ").replace("Z", "").slice(0, 16); }

  function renderCase() {
    var body = kv.body;
    if (!body) return;
    var keep = body.scrollTop;
    body.textContent = "";
    var c = kv.case;
    if (!c) {
      body.appendChild(stateBox("No case open",
        "A case holds one investigation: the hits you saved from Run results, whether each is a true or false " +
        "positive, your notes and a timeline. Open one on the left, then save hits to it from any Run window."));
      return;
    }
    var n = caseCounts(c);
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("h2", "camp-name", c.name));
    titles.appendChild(el("p", "camp-sub", (c.status === "closed" ? "Closed" : "Open") + " · opened " + caseWhen(c.created) +
      " UTC" + (c.analyst ? " by " + c.analyst : "") + " · " + plural(n.queries, "query", "queries") + " · " + plural(n.evidence, "evidence item", "evidence items")));
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    acts.appendChild(button("button-primary", "download", "Report (PDF)", function () { caseReport("pdf"); }));
    acts.appendChild(button("", "download", "Report (Markdown)", function () { caseReport("md"); }));
    if (aiReady() && hasApi("ai_case_report")) acts.appendChild(button("", "edit", "Draft report with AI", function () { openAiCaseReport(c); }));
    acts.appendChild(button("", c.status === "closed" ? "retry" : "check", c.status === "closed" ? "Reopen" : "Close case", function () {
      caseDo(function () { return state.api.case_save({ id: c.id, status: c.status === "closed" ? "open" : "closed" }); }, "Couldn't change the case");
    }));
    var del = button("button-ghost", "trash", "Delete", function () {
      if (!del.classList.contains("is-armed")) {
        del.classList.add("is-armed");
        setButtonContent(del, "trash", "Delete case?");
        setTimeout(function () { del.classList.remove("is-armed"); setButtonContent(del, "trash", "Delete"); }, 4000);
        return;
      }
      apiCall(function () { return state.api.case_delete(c.id); }, function () {
        showToast("Deleted " + c.name);
        kv.case = null;
        kv.currentId = null;
        caseRefresh();
      }, "Couldn't delete the case");
    });
    acts.appendChild(del);
    head.appendChild(acts);
    body.appendChild(head);

    var sum = el("section", "hyp-section");
    var who = el("input", "input case-analyst");
    who.type = "text";
    who.maxLength = 120;
    who.value = c.analyst || "";
    who.placeholder = "Your name or team";
    who.autocomplete = "name";
    who.addEventListener("change", function () {
      caseDo(function () { return state.api.case_save({ id: c.id, analyst: who.value }); }, "Couldn't save the analyst name");
    });
    var whoField = field("Analyst", who, "Shown on the hunt report. New cases start with the last name you used.");
    whoField.classList.add("case-analyst-field");
    sum.appendChild(whoField);
    sum.appendChild(el("h3", "hyp-h", "Summary"));
    var ta = el("textarea", "input case-summary");
    ta.rows = 3;
    ta.value = c.summary || "";
    ta.placeholder = "What triggered the hunt, what you found, what was done about it.";
    ta.setAttribute("aria-label", "Summary");
    ta.addEventListener("change", function () {
      caseDo(function () { return state.api.case_save({ id: c.id, summary: ta.value }); }, "Couldn't save the summary");
    });
    sum.appendChild(ta);
    body.appendChild(sum);

    body.appendChild(caseEvidence(c, n));
    body.appendChild(caseQueries(c));
    body.appendChild(caseTimeline(c));
    body.scrollTop = keep;
  }

  function caseReport(fmt) {
    var c = kv.case;
    apiCall(function () { return state.api.case_report(c.id, fmt, true); }, function (res) {
      showToast("Saved the hunt report" + (res.path ? " to " + res.path : ""));
    }, "Couldn't save the report");
  }

  function caseEvidence(c, n) {
    var sec = el("section", "hyp-section case-evidence");
    var h = el("div", "case-sec-head");
    h.appendChild(el("h3", "hyp-h", "Evidence"));
    var chips = el("div", "camp-seg");
    chips.setAttribute("role", "radiogroup");
    chips.setAttribute("aria-label", "Show");
    [["all", "All " + n.evidence]].concat(CASE_TAGS.map(function (t) { return [t[0], t[1] + " " + (n[t[0]] || 0)]; })).forEach(function (o) {
      var b = el("button", "camp-seg-item" + (o[0] === "true_positive" ? " is-findings" : o[0] === "false_positive" ? " is-clean" : ""), o[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", kv.filter === o[0] ? "true" : "false");
      b.addEventListener("click", function () { kv.filter = o[0]; renderCase(); });
      chips.appendChild(b);
    });
    h.appendChild(chips);
    sec.appendChild(h);
    var qs = {};
    c.queries.forEach(function (q) { qs[q.id] = q; });
    var list = el("div", "case-ev-list");
    var shown = 0;
    c.evidence.forEach(function (e, i) {
      if (kv.filter !== "all" && e.tag !== kv.filter) return;
      shown++;
      list.appendChild(caseEvidenceItem(c, e, i + 1, qs[e.query_id]));
    });
    if (!c.evidence.length) {
      list.appendChild(el("p", "tool-note", "No evidence yet. Run a hunt query, then press Save to case under its hits, or add evidence by hand below."));
    } else if (!shown) list.appendChild(el("p", "tool-note", "Nothing with this tag."));
    sec.appendChild(list);
    var add = el("details", "case-add");
    add.appendChild(el("summary", null, "Add evidence by hand"));
    var ev = el("textarea", "input mono");
    ev.rows = 3;
    ev.placeholder = "Paste a log line, an EDR alert or an indicator with its context";
    ev.setAttribute("aria-label", "Evidence");
    add.appendChild(ev);
    var row = el("div", "tool-actions");
    row.appendChild(button("", "plus", "Add evidence", function () {
      if (!ev.value.trim()) { ev.focus(); return; }
      caseDo(function () { return state.api.case_add_evidence(c.id, ev.value, "", "unreviewed"); }, "Couldn't add the evidence");
    }));
    add.appendChild(row);
    sec.appendChild(add);
    return sec;
  }

  function caseEvidenceItem(c, e, num, q) {
    var item = el("article", "case-ev is-" + e.tag);
    var top = el("div", "case-ev-head");
    top.appendChild(el("span", "case-ev-num", "E" + num));
    top.appendChild(el("span", "case-ev-src", q ? q.title + (q.platform_label ? " · " + q.platform_label : "") : "Added by hand"));
    var seg = el("div", "camp-seg case-tag");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "Verdict for E" + num);
    CASE_TAGS.forEach(function (t) {
      var b = el("button", "camp-seg-item" + (t[0] === "true_positive" ? " is-findings" : t[0] === "false_positive" ? " is-clean" : ""), t[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", e.tag === t[0] ? "true" : "false");
      b.addEventListener("click", function () {
        if (e.tag === t[0]) return;
        caseDo(function () { return state.api.case_tag(c.id, e.id, t[0], null); }, "Couldn't tag the evidence");
      });
      seg.appendChild(b);
    });
    top.appendChild(seg);
    top.appendChild(iconButton("trash", "Remove E" + num, function () {
      caseDo(function () { return state.api.case_remove(c.id, "evidence", e.id); }, "Couldn't remove the evidence");
    }));
    item.appendChild(top);
    var grid = el("dl", "case-kv");
    e.columns.forEach(function (col, i) {
      var v = e.values[i];
      if (v === undefined || v === "") return;
      grid.appendChild(el("dt", null, col));
      var dd = el("dd", "mono", v);
      grid.appendChild(dd);
    });
    item.appendChild(grid);
    var note = el("input", "input case-note");
    note.type = "text";
    note.maxLength = 2000;
    note.placeholder = "Why: e.g. finance workstation, no admin task scheduled";
    note.value = e.note || "";
    note.setAttribute("aria-label", "Note for E" + num);
    note.addEventListener("change", function () {
      caseDo(function () { return state.api.case_tag(c.id, e.id, null, note.value); }, "Couldn't save the note");
    });
    item.appendChild(note);
    return item;
  }

  function caseQueries(c) {
    var sec = el("section", "hyp-section");
    sec.appendChild(el("h3", "hyp-h", "Queries run"));
    if (!c.queries.length) { sec.appendChild(el("p", "tool-note", "The queries whose hits you save show here.")); return sec; }
    c.queries.forEach(function (q) {
      var box = el("div", "case-query");
      var h = el("div", "case-query-head");
      var t = el("div", "case-query-title");
      t.appendChild(el("strong", null, q.title));
      t.appendChild(el("span", "camp-item-meta", [q.technique_id, q.platform_label, q.window_label, plural(q.count || 0, "hit") + " returned",
        caseWhen(q.ran) + " UTC"].filter(Boolean).join(" · ")));
      h.appendChild(t);
      var cp = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(cp, q.query, "copy", "Copy"); });
      h.appendChild(cp);
      box.appendChild(h);
      box.appendChild(el("pre", "query case-query-text", q.query));
      sec.appendChild(box);
    });
    return sec;
  }

  function caseTimeline(c) {
    var sec = el("section", "hyp-section");
    sec.appendChild(el("h3", "hyp-h", "Timeline"));
    var form = el("div", "case-note-form");
    var ta = el("textarea", "input");
    ta.rows = 2;
    ta.placeholder = "What happened or what you did: e.g. Isolated ws-17, asked IT about the WMI job";
    ta.setAttribute("aria-label", "Note");
    var when = el("input", "input case-when");
    when.type = "datetime-local";
    when.setAttribute("aria-label", "When it happened");
    when.title = "When it happened (optional, your local time). Empty: now.";
    var row = el("div", "case-note-row");
    row.appendChild(when);
    row.appendChild(button("", "plus", "Add note", function () {
      if (!ta.value.trim()) { ta.focus(); return; }
      var at = when.value ? new Date(when.value).toISOString() : null;
      caseDo(function () { return state.api.case_note(c.id, ta.value, at); }, "Couldn't add the note");
    }));
    form.appendChild(ta);
    form.appendChild(row);
    sec.appendChild(form);
    var ol = el("ol", "case-timeline");
    c.timeline.slice().sort(function (a, b) { return (a.at + a.logged) < (b.at + b.logged) ? -1 : 1; }).forEach(function (t) {
      var li = el("li", "case-t is-" + t.kind);
      li.appendChild(el("time", "case-t-when", caseWhen(t.at)));
      li.appendChild(el("span", "case-t-text", t.text));
      if (t.kind === "note") {
        li.appendChild(iconButton("trash", "Remove note", function () {
          caseDo(function () { return state.api.case_remove(c.id, "note", t.id); }, "Couldn't remove the note");
        }));
      }
      ol.appendChild(li);
    });
    sec.appendChild(ol);
    return sec;
  }

  EXTRA_VIEWS.cases = {
    key: "k",
    main: function () { return els.casesView; },
    show: function () { if (!kv.built) buildCasesView(); else caseRefresh(); }
  };

  // Run results > Save to case: the chosen rows (or all of them) become evidence in a case.
  function liveSaveToCase(res) {
    var box = el("div", "live-case");
    if (!hasApi("case_add_hits")) return box;
    var pick = lw.casePick || (lw.casePick = { open: false, id: "", name: "", cases: null });
    var picked = lw.picked || {};
    var nPicked = Object.keys(picked).filter(function (k) { return picked[k]; }).length;
    if (!pick.open) {
      box.appendChild(button("", "plus", "Save to case…", function () {
        pick.open = true;
        Promise.resolve(state.api.case_list()).then(function (r) {
          pick.cases = ((r && r.cases) || []).filter(function (c) { return c.status !== "closed"; });
          pick.id = pick.id || (pick.cases[0] ? pick.cases[0].id : "new");
          if (lw) renderLive();
        });
        renderLive();
      }));
      return box;
    }
    if (!pick.cases) { box.appendChild(el("p", "tool-note", "Loading cases…")); return box; }
    var sel = el("select", "input");
    pick.cases.forEach(function (c) {
      var o = el("option", null, c.name);
      o.value = c.id;
      sel.appendChild(o);
    });
    var on = el("option", null, "New case…");
    on.value = "new";
    sel.appendChild(on);
    sel.value = pick.id;
    sel.addEventListener("change", function () { pick.id = sel.value; renderLive(); });
    box.appendChild(field("Case", sel));
    if (pick.id === "new") {
      var nm = el("input", "input");
      nm.type = "text";
      nm.maxLength = 120;
      nm.value = pick.name || ((lw.technique && lw.technique.id ? lw.technique.id + " " : "") + (lw.card ? lw.card.title : "IOC hunt")).slice(0, 120);
      pick.name = nm.value;
      nm.addEventListener("input", function () { pick.name = nm.value; });
      box.appendChild(field("New case name", nm));
    }
    var label = nPicked ? "Save " + plural(nPicked, "selected row") : "Save all " + plural(res.rows.length, "row");
    box.appendChild(button("button-primary", "check", label, function () {
      var rows = nPicked ? res.rows.filter(function (r, i) { return picked[i]; }) : res.rows;
      var run = { title: lw.card ? lw.card.title : "IOC hunt", technique_id: lw.technique && lw.technique.id || "",
                  technique_name: lw.technique && lw.technique.name || "", target_id: lw.version ? lw.version.id : "",
                  platform_label: lw.version ? lw.version.label : livePlatform(lw.platform).label, query: res.query,
                  window_label: res.window_label, count: res.count, columns: res.columns, rows: rows };
      var go = function (cid) {
        Promise.resolve(state.api.case_add_hits(cid, run)).then(function (r) {
          if (!r || r.error) { showToast("Couldn't save to the case: " + ((r && r.error) || "no answer"), true); return; }
          showToast("Saved " + plural(rows.length, "row") + " to " + r.case.name + ". Open the Cases tab to review them.");
          if (lw) { lw.casePick = null; lw.picked = {}; renderLive(); }
          if (kv.built) caseRefresh(kv.currentId);
        });
      };
      if (pick.id !== "new") { go(pick.id); return; }
      if (!(pick.name || "").trim()) { showToast("Name the new case", true); return; }
      Promise.resolve(state.api.case_save({ name: pick.name.trim() })).then(function (r) {
        if (!r || r.error) { showToast("Couldn't open the case: " + ((r && r.error) || "no answer"), true); return; }
        go(r.case.id);
      });
    }));
    box.appendChild(button("button-ghost", "close", "Cancel", function () { lw.casePick = null; renderLive(); }));
    return box;
  }

  /* ---------- Run hunts and export them (live connections; Copy always stays) ---------- */

  var live = { info: null, loading: null, forms: {} };   // forms: the non-secret connection fields per platform
  var lw = null;   // the open Run / Export window

  function liveInfo(refresh) {
    if (!hasApi("live_info")) return Promise.resolve(null);
    if (live.info && !refresh) return Promise.resolve(live.info);
    if (live.loading && !refresh) return live.loading;
    live.loading = Promise.resolve(state.api.live_info()).then(function (res) {
      live.loading = null;
      if (res && !res.error) live.info = res;
      return live.info;
    }, function () { live.loading = null; return null; });
    return live.loading;
  }

  function livePlatform(id) {
    return ((live.info && live.info.platforms) || []).filter(function (p) { return p.id === id; })[0] || { id: id, label: id };
  }

  function liveButtons(bar, card, version, technique) {
    if (!hasApi("live_run") || !version || !card.query) return;
    var host = el("span", "live-actions");
    bar.appendChild(host);
    liveInfo().then(function (info) {
      var t = info && info.targets && info.targets[version.id];
      if (!t) return;
      var tech = card.source === "ioc" ? null : technique || null;
      if (t.run) {
        var run = button("button-ghost run-button", "play", "Run", function () {
          openLive({ mode: "run", card: card, version: version, technique: tech, platform: t.run, returnFocus: run });
        });
        run.title = "Run this query on your " + livePlatform(t.run).label + " and see the hits here";
        run.setAttribute("aria-label", "Run query: " + card.title);
        host.appendChild(run);
      }
      if (t["export"]) {
        var exp = button("button-ghost export-button", "send", "Export…", function () {
          openLive({ mode: "export", card: card, version: version, technique: tech, platform: t["export"], returnFocus: exp });
        });
        exp.title = t["export"] === "qradar" ? "Save this AQL as a QRadar search (guided steps)"
          : "Create a saved search, alert or detection rule in " + livePlatform(t["export"]).label + " (you confirm first)";
        exp.setAttribute("aria-label", "Export query: " + card.title);
        host.appendChild(exp);
      }
    });
  }

  function openLive(opts) {
    if (!hasApi("live_run")) return;
    closePopover(false);
    lw = { mode: opts.mode || "connections", card: opts.card || null, version: opts.version || null,
           technique: opts.technique || null, platform: opts.platform || null, token: "", window: "24h", limit: 100,
           result: null, error: null, busy: false, plan: null, created: null, pick: opts.platform || "splunk",
           returnFocus: opts.returnFocus || document.activeElement,
           exp: { name: opts.card ? ((opts.technique && opts.technique.id ? opts.technique.id + " " : "") + opts.card.title).slice(0, 100) : "",
                  description: opts.card ? (opts.card.description || "") : "", kind: "search", schedule: "1h",
                  severity: "medium", enabled: false } };
    if (!els.liveWin._wired) {
      els.liveWin._wired = true;
      els.liveWin.addEventListener("cancel", function (e) { e.preventDefault(); if (lw && !lw.busy) closeLive(); });
    }
    showDialog(els.liveWin);
    liveInfo(true).then(function () { if (lw) renderLive(); });
    renderLive();
  }

  function closeLive() {
    if (!lw) return;
    var ret = lw.returnFocus;
    lw = null;
    hideDialog(els.liveWin);
    els.liveWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function liveBusy(on) {
    lw.busy = on;
    els.liveWin.classList.toggle("is-busy", on);
  }

  function liveConn(p) { return live.info && live.info.connections ? live.info.connections[p] : null; }

  function renderLive() {
    var d = els.liveWin;
    var keep = d.querySelector(".live-table-wrap");
    var scroll = keep ? keep.scrollTop : 0;
    d.textContent = "";
    d.classList.toggle("is-busy", lw.busy);
    var p = livePlatform(lw.platform || lw.pick);
    var title = lw.mode === "run" ? "Run on " + p.label : lw.mode === "export" ? "Export to " + p.label : "Live connections";
    d.appendChild(modalHead("live-title", lw.technique || (lw.mode === "connections" ? "Run and export" : "IOC hunt"),
      title, function () { if (!lw.busy) closeLive(); }));
    var body = el("div", "modal-body live-body");
    if (lw.card) body.appendChild(liveQueryBox());
    if (lw.mode === "connections") body.appendChild(liveConnections());
    else if (!(lw.mode === "export" && lw.platform === "qradar")) body.appendChild(liveConnectionBox(lw.platform));
    if (lw.mode === "run") body.appendChild(liveRunBox());
    if (lw.mode === "export") body.appendChild(liveExportBox());
    if (lw.error) {
      var err = el("p", "form-error live-error", lw.error);
      err.setAttribute("role", "alert");
      body.appendChild(err);
    }
    if (lw.mode === "run" && lw.result) body.appendChild(liveResult(lw.result));
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var acts = el("div", "modal-actions");
    acts.appendChild(button("", "close", "Close", function () { if (!lw.busy) closeLive(); }));
    foot.appendChild(acts);
    d.appendChild(foot);
    var wrap = d.querySelector(".live-table-wrap");
    if (wrap && scroll) wrap.scrollTop = scroll;
  }

  function liveQueryBox() {
    var box = el("details", "live-query");
    var sum = el("summary", null);
    sum.appendChild(el("span", "live-query-title", lw.card.title));
    sum.appendChild(el("span", "lang-badge", langOf(lw.version)));
    box.appendChild(sum);
    var pre = el("pre", "query live-query-text");
    var code = el("code");
    code.appendChild(highlightQuery(lw.card.query, langOf(lw.version)));
    pre.appendChild(code);
    box.appendChild(pre);
    var copy = button("button-ghost copy-button", "copy", "Copy query", function () {
      copyWithFeedback(copy, lw.card.query, "copy", "Copy query");
    });
    box.appendChild(copy);
    return box;
  }

  function liveConnections() {
    var box = el("section", "live-section");
    box.appendChild(el("p", "field-hint", "Connect to run hunts from their cards and to export them. A connection " +
      "lasts until you disconnect or close Artemis; the token is kept in memory only and never saved."));
    var list = el("div", "live-conn-list");
    ((live.info && live.info.platforms) || []).forEach(function (p) {
      var c = liveConn(p.id);
      var row = el("div", "live-conn-row" + (c ? " is-on" : ""));
      var txt = el("span", "live-conn-text");
      txt.appendChild(el("span", "live-conn-name", p.label));
      txt.appendChild(el("span", "live-conn-meta", c ? "Connected to " + c.url + " since " + c.since : "Not connected"));
      row.appendChild(txt);
      if (c) row.appendChild(button("button-ghost", "close", "Disconnect", function () { liveDisconnect(p.id); }));
      else row.appendChild(button("button-ghost", "plus", "Connect…", function () { lw.pick = p.id; lw.error = null; renderLive(); }));
      list.appendChild(row);
    });
    box.appendChild(list);
    if (!liveConn(lw.pick)) box.appendChild(liveConnectionBox(lw.pick));
    return box;
  }

  function liveConnectionBox(pid) {
    var p = livePlatform(pid);
    var c = liveConn(pid);
    var box = el("section", "live-section live-conn");
    if (c) {
      var line = el("div", "live-connected");
      line.appendChild(icon("check"));
      line.appendChild(el("span", null, "Connected to " + c.url + (c.pattern ? " · " + c.pattern : "") +
        (c.workspace ? " · workspace " + c.workspace : "") + " since " + c.since + (c.verify ? "" : " · certificate not checked")));
      line.appendChild(button("button-ghost", "close", "Disconnect", function () { liveDisconnect(pid); }));
      box.appendChild(line);
      if (lw.mode === "export" && pid === "elastic" && !c.kibana_url) {
        box.appendChild(el("p", "tool-note is-warning", "Detection rules are created in Kibana: disconnect and connect " +
          "again with the Kibana address to export."));
      }
      return box;
    }
    var f = live.forms[pid] || (live.forms[pid] = { url: p.default_url || "", verify: true, pattern: "", kibana_url: "", workspace: "" });
    box.appendChild(el("h3", "live-h", "Connect to " + p.label));
    var grid = el("div", "live-form");
    function input(label, key, ph, hint, type) {
      var i = el("input", "input");
      i.type = type || "text";
      i.placeholder = ph || "";
      i.spellcheck = false;
      i.autocomplete = "off";
      i.value = key === "token" ? lw.token : (f[key] || "");
      i.addEventListener("input", function () { if (key === "token") lw.token = i.value; else f[key] = i.value; });
      i.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); liveConnect(pid); } });
      var w = field(label, i, hint);
      w.dataset.key = key;
      grid.appendChild(w);
      return i;
    }
    input("Address", "url", p.url_hint, null);
    input(p.token || "Token", "token", "", "Needs " + (p.permission || "read access") + ". Kept in memory until you " +
      "disconnect or close Artemis; never saved, sent only to this address over https.", "password");
    if (pid === "elastic") {
      input("Index pattern", "pattern", "logs-*,winlogbeat-*", "Where EQL hunts search (ES|QL hunts name their own indexes).");
      input("Kibana address", "kibana_url", "https://kibana.example.com:5601", "Optional: needed only to export detection rules.");
    }
    if (pid === "sentinel") input("Workspace ID", "workspace", "00000000-0000-0000-0000-000000000000", "On the Log Analytics workspace Overview page.");
    box.appendChild(grid);
    var row = el("div", "tool-actions");
    var lab = el("label", "live-check");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = f.verify !== false;
    cb.addEventListener("change", function () { f.verify = cb.checked; });
    lab.appendChild(cb);
    lab.appendChild(el("span", null, "Check the server certificate"));
    row.appendChild(lab);
    var go = button("button-primary", "target", lw.busy ? "Connecting…" : "Connect", function () { liveConnect(pid); });
    go.disabled = lw.busy;
    row.appendChild(go);
    box.appendChild(row);
    return box;
  }

  function liveConnect(pid) {
    var f = live.forms[pid] || {};
    if (!String(lw.token || "").trim()) { lw.error = "Enter the token"; renderLive(); return; }
    lw.error = null;
    liveBusy(true);
    renderLive();
    var opts = { url: f.url, token: lw.token, verify: f.verify !== false, pattern: f.pattern, kibana_url: f.kibana_url, workspace: f.workspace };
    Promise.resolve(state.api.live_connect(pid, opts)).then(function (res) {
      if (!lw) return;
      lw.token = "";
      opts.token = "";
      liveBusy(false);
      if (!res || res.error) { lw.error = (res && res.error) || "No answer"; renderLive(); return; }
      liveInfo(true).then(function () {
        if (!lw) return;
        showToast("Connected to " + livePlatform(pid).label);
        renderLive();
        if (lw.mode === "run" && !lw.result) liveRun();
      });
    }, function (e) { if (lw) { lw.token = ""; liveBusy(false); lw.error = String(e); renderLive(); } });
  }

  function liveDisconnect(pid) {
    Promise.resolve(state.api.live_disconnect(pid)).then(function () {
      return liveInfo(true);
    }).then(function () {
      if (!lw) return;
      lw.plan = null;
      showToast("Disconnected from " + livePlatform(pid).label);
      renderLive();
    });
  }

  function liveRunBox() {
    var box = el("section", "live-section live-run");
    var row = el("div", "live-run-row");
    var sel = el("select", "input select");
    ((live.info && live.info.windows) || [{ id: "24h", label: "Last 24 hours" }]).forEach(function (w) {
      var o = el("option", null, w.label);
      o.value = w.id;
      sel.appendChild(o);
    });
    sel.value = lw.window;
    sel.addEventListener("change", function () { lw.window = sel.value; });
    row.appendChild(field("Time range", sel));
    var lim = el("input", "input");
    lim.type = "number";
    lim.min = "1";
    lim.max = String((live.info && live.info.limit_max) || 1000);
    lim.value = String(lw.limit);
    lim.addEventListener("input", function () { lw.limit = parseInt(lim.value, 10) || 100; });
    row.appendChild(field("Max rows", lim));
    var go = button("button-primary", "play", lw.busy ? "Running…" : lw.result ? "Run again" : "Run", liveRun);
    go.disabled = lw.busy || !liveConn(lw.platform);
    row.appendChild(go);
    box.appendChild(row);
    return box;
  }

  function liveRun() {
    if (!lw || lw.busy) return;
    lw.error = null;
    lw.triage = null;
    liveBusy(true);
    renderLive();
    Promise.resolve(state.api.live_run(lw.version.id, lw.card.query, lw.window, lw.limit)).then(function (res) {
      if (!lw) return;
      liveBusy(false);
      if (!res || res.error) {
        lw.error = (res && res.error) || "No answer";
        if (res && res.need) liveInfo(true).then(function () { if (lw) renderLive(); });
      } else lw.result = res;
      renderLive();
    }, function (e) { if (lw) { liveBusy(false); lw.error = String(e); renderLive(); } });
  }

  function liveResult(res) {
    var box = el("section", "live-result");
    var head = el("div", "live-result-head");
    var n = res.count;
    var summary = el("p", "live-count" + (n ? " has-hits" : ""), n ? plural(n, "hit") + (res.truncated ? " (row limit reached)" : "")
      : "No hits");
    head.appendChild(summary);
    head.appendChild(el("span", "live-meta", res.window_label + " · " + (res.elapsed_ms / 1000).toFixed(1) + " s"));
    if (n) {
      var tsv = button("button-ghost copy-button", "copy", "Copy rows", function () {
        var lines = [res.columns.join("\t")].concat(res.rows.map(function (r) {
          return r.map(function (v) { return String(v).replace(/[\t\r\n]+/g, " "); }).join("\t");
        }));
        copyWithFeedback(tsv, lines.join("\n"), "copy", "Copy rows");
      });
      tsv.title = "Copy the rows as tab-separated text (pastes into a spreadsheet)";
      head.appendChild(tsv);
    }
    var sent = button("button-ghost copy-button", "copy", "Copy sent query", function () {
      copyWithFeedback(sent, res.query, "copy", "Copy sent query");
    });
    sent.title = "The query exactly as Artemis sent it, with the row limit and time range added";
    head.appendChild(sent);
    box.appendChild(head);
    if (n) box.appendChild(liveSaveToCase(res));
    if (n) box.appendChild(aiTriageBox(res));
    if (!n) {
      box.appendChild(el("p", "tool-note", "Nothing matched in " + res.window_label.toLowerCase() +
        ". Try a longer time range, or check that the data is collected (Coverage tab)."));
      return box;
    }
    if (res.hidden_columns) box.appendChild(el("p", "tool-note", plural(res.hidden_columns, "more column") + " not shown."));
    var wrap = el("div", "live-table-wrap");
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Hits");
    var table = el("table", "live-table");
    var thead = el("thead");
    var tr = el("tr");
    var withPick = hasApi("case_add_hits");
    lw.picked = lw.picked || {};
    if (withPick) tr.appendChild(el("th", "live-pick", ""));
    res.columns.forEach(function (c) { tr.appendChild(el("th", null, c)); });
    thead.appendChild(tr);
    table.appendChild(thead);
    var tbody = el("tbody");
    res.rows.forEach(function (r, ri) {
      var row = el("tr");
      if (withPick) {
        var pc = el("td", "live-pick");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = !!lw.picked[ri];
        cb.setAttribute("aria-label", "Pick row " + (ri + 1) + " for a case");
        cb.addEventListener("change", function () { lw.picked[ri] = cb.checked; if (lw.casePick && lw.casePick.open) renderLive(); });
        pc.appendChild(cb);
        row.appendChild(pc);
      }
      r.forEach(function (v) {
        var td = el("td", null, v);
        if (v.length > 80) td.title = v;
        row.appendChild(td);
      });
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    box.appendChild(wrap);
    return box;
  }

  function liveExportBox() {
    var box = el("section", "live-section live-export");
    var e = lw.exp;
    if (lw.created) {
      var ok = el("div", "live-created");
      ok.setAttribute("role", "status");
      ok.appendChild(icon("check"));
      var t = el("div", null);
      t.appendChild(el("strong", null, "Created " + (lw.created.created === "rule" ? "detection rule" :
        lw.created.created === "alert" ? "alert" : "saved search") + " “" + lw.created.name + "”."));
      t.appendChild(el("p", "field-hint", "Find it in " + lw.created.where + "." + (e.enabled ? "" : " It was created disabled: review and enable it there.")));
      ok.appendChild(t);
      box.appendChild(ok);
      return box;
    }
    if (lw.plan) return liveExportPlan(lw.plan);
    var grid = el("div", "live-form");
    var name = el("input", "input");
    name.type = "text";
    name.maxLength = 100;
    name.value = e.name;
    name.addEventListener("input", function () { e.name = name.value; });
    var nw = field("Name", name);
    nw.classList.add("is-wide");
    grid.appendChild(nw);
    var desc = el("textarea", "input live-desc");
    desc.rows = 2;
    desc.value = e.description;
    desc.addEventListener("input", function () { e.description = desc.value; });
    var dw = field("Description", desc);
    dw.classList.add("is-wide");
    grid.appendChild(dw);
    if (lw.platform !== "qradar") {
      if (lw.platform === "splunk") {
        var kindWrap = el("div", "field");
        kindWrap.appendChild(el("span", "field-label", "Create"));
        segmented(kindWrap, "Create", [["search", "Saved search"], ["alert", "Alert"]], function () { return e.kind; },
          function (k) { e.kind = k; renderLive(); });
        grid.appendChild(kindWrap);
      }
      if (lw.platform !== "splunk" || e.kind === "alert") {
        grid.appendChild(liveSelect("Runs", (live.info && live.info.schedules) || [], e.schedule, function (v) { e.schedule = v; }));
        grid.appendChild(liveSelect("Severity", ((live.info && live.info.severities) || ["low", "medium", "high", "critical"]).map(function (s) {
          return { id: s, label: s.charAt(0).toUpperCase() + s.slice(1) };
        }), e.severity, function (v) { e.severity = v; }));
      }
    }
    box.appendChild(grid);
    if (lw.platform !== "qradar") {
      var lab = el("label", "live-check");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = e.enabled;
      cb.addEventListener("change", function () { e.enabled = cb.checked; });
      lab.appendChild(cb);
      lab.appendChild(el("span", null, "Enable it right away (otherwise it is created disabled, for you to review)"));
      box.appendChild(lab);
    }
    var row = el("div", "tool-actions");
    var review = button("button-primary", "zoom", lw.busy ? "Preparing…" : lw.platform === "qradar" ? "Show the steps" : "Review what will be created", liveExportReview);
    review.disabled = lw.busy;
    row.appendChild(review);
    var canTest = hasApi("backtest") && lw.version && lw.card && lw.card.query && live.info && live.info.targets &&
      live.info.targets[lw.version.id] && live.info.targets[lw.version.id].run;
    if (canTest) {
      var bt = button("button-ghost", "play", lw.backtest === "running" ? "Backtesting…" : "Backtest first (30 days)", function () {
        lw.backtest = "running";
        renderLive();
        runBacktest(lw.version.id, lw.card.query, function (res) { if (lw) { lw.backtest = res; renderLive(); } });
      });
      bt.disabled = lw.backtest === "running";
      bt.title = "Run the query read-only over the last 30 days and see how often it would have fired before you deploy it";
      row.appendChild(bt);
    }
    box.appendChild(row);
    if (lw.backtest && lw.backtest !== "running") {
      if (lw.backtest.error) box.appendChild(el("p", "tool-note is-warning", "Backtest: " + lw.backtest.error));
      else {
        if (!lw.tune || lw.tune.query !== lw.card.query) lw.tune = { targetId: lw.version.id, query: lw.card.query, res: null };
        backtestPanel(box, lw.backtest, lw.tune);
      }
    }
    return box;
  }

  function liveSelect(label, options, value, onChange) {
    var sel = el("select", "input select");
    options.forEach(function (o) {
      var opt = el("option", null, o.label);
      opt.value = o.id;
      sel.appendChild(opt);
    });
    sel.value = value;
    sel.addEventListener("change", function () { onChange(sel.value); });
    return field(label, sel);
  }

  function liveExportReview() {
    var e = lw.exp;
    if (!String(e.name || "").trim()) { lw.error = "Give it a name"; renderLive(); return; }
    lw.error = null;
    liveBusy(true);
    renderLive();
    var t = lw.technique;
    var opts = { name: e.name, description: e.description, kind: e.kind, schedule: e.schedule, severity: e.severity,
                 enabled: e.enabled, technique: t && t.id ? { id: t.id, name: t.name, tactics: t.tactics || [],
                 parent_name: t.parent_id ? ((findTechnique(t.parent_id) || {}).name || "") : "" } : null };
    Promise.resolve(state.api.live_export_plan(lw.version.id, lw.card.query, opts)).then(function (res) {
      if (!lw) return;
      liveBusy(false);
      if (!res || res.error) lw.error = (res && res.error) || "No answer";
      else lw.plan = res;
      renderLive();
    }, function (err) { if (lw) { liveBusy(false); lw.error = String(err); renderLive(); } });
  }

  function liveExportPlan(plan) {
    var box = el("section", "live-plan");
    var p = livePlatform(plan.platform);
    if (plan.manual) {
      box.appendChild(el("p", "field-hint", p.label + "'s API cannot create a saved search from AQL, so this one is a few clicks:"));
      var ol = el("ol", "live-steps");
      plan.steps.forEach(function (s) { ol.appendChild(el("li", null, s)); });
      box.appendChild(ol);
      var copy = button("button-primary copy-button", "copy", "Copy the AQL", function () { copyWithFeedback(copy, plan.query, "copy", "Copy the AQL"); });
      var row = el("div", "tool-actions");
      row.appendChild(button("live-back", "chevron", "Back", function () { lw.plan = null; renderLive(); }));
      row.appendChild(copy);
      box.appendChild(row);
      return box;
    }
    var warn = el("div", "live-confirm");
    warn.setAttribute("role", "note");
    warn.appendChild(icon("alert"));
    warn.appendChild(el("p", null, "This will create the following in your " + p.label + ". Nothing has been written yet."));
    box.appendChild(warn);
    var dl = el("dl", "live-summary");
    plan.summary.forEach(function (kv) {
      dl.appendChild(el("dt", null, kv[0]));
      dl.appendChild(el("dd", null, kv[1]));
    });
    box.appendChild(dl);
    var det = el("details", "live-preview");
    det.appendChild(el("summary", null, "Exactly what will be sent"));
    det.appendChild(el("pre", "query", JSON.stringify(plan.preview, null, 2)));
    box.appendChild(det);
    if (!liveConn(plan.platform)) box.appendChild(el("p", "tool-note is-warning", "Connect above to create it."));
    var row2 = el("div", "tool-actions");
    row2.appendChild(button("live-back", "chevron", "Back", function () { lw.plan = null; renderLive(); }));
    var create = button("button-primary live-create", "send", lw.busy ? "Creating…" : "Create in " + p.label, liveExportConfirm);
    create.disabled = lw.busy || !liveConn(plan.platform) || !!plan.needs_kibana && !(liveConn("elastic") || {}).kibana_url;
    row2.appendChild(create);
    box.appendChild(row2);
    return box;
  }

  function liveExportConfirm() {
    if (!lw || !lw.plan || lw.busy) return;
    lw.error = null;
    liveBusy(true);
    renderLive();
    Promise.resolve(state.api.live_export_confirm(lw.plan.plan_id)).then(function (res) {
      if (!lw) return;
      liveBusy(false);
      if (!res || res.error) {
        lw.error = (res && res.error) || "No answer";
        lw.plan = null;   // a plan is confirmed once: review it again
      } else {
        lw.created = res;
        showToast("Created in " + livePlatform(lw.platform).label);
      }
      renderLive();
    }, function (e) { if (lw) { liveBusy(false); lw.error = String(e); lw.plan = null; renderLive(); } });
  }

  /* ---------- Team sharing: hunt packs (Settings > Share hunt pack) ---------- */

  var PACK_SECTIONS = ["hunts", "yara", "sigma", "siem_environments", "campaigns"];
  var PACK_LABELS = { hunts: "Hunts", yara: "YARA rules", sigma: "Sigma rules", siem_environments: "SIEM environments",
                      campaigns: "Campaigns" };
  var pk = null;

  function openPack(tab, returnFocus) {
    if (!hasApi("pack_contents")) return;
    closePopover(false);
    pk = { tab: tab || "export", contents: null, sel: {}, meta: { name: "", author: "", description: "" },
           opts: { keep_addresses: false, keep_progress: false }, preview: null, isel: {}, dup: "skip",
           busy: false, result: null, error: null, returnFocus: returnFocus || document.activeElement };
    if (!els.packWin._wired) {
      els.packWin._wired = true;
      els.packWin.addEventListener("cancel", function (e) { e.preventDefault(); if (pk && !pk.busy) closePack(); });
    }
    showDialog(els.packWin);
    renderPack();
    packLoadContents();
  }

  function packLoadContents() {
    Promise.resolve(state.api.pack_contents()).then(function (res) {
      if (!pk) return;
      if (!res || res.error) { pk.error = "Couldn't read your data folder: " + ((res && res.error) || "no answer"); renderPack(); return; }
      pk.contents = res.sections;
      PACK_SECTIONS.forEach(function (s) {
        pk.sel[s] = {};
        (pk.contents[s] || []).forEach(function (it) { pk.sel[s][it.key] = s !== "siem_environments"; });
      });
      renderPack();
    });
  }

  function closePack() {
    if (!pk) return;
    var ret = pk.returnFocus;
    pk = null;
    hideDialog(els.packWin);
    els.packWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function packBusy(on) {
    pk.busy = on;
    els.packWin.classList.toggle("is-busy", on);
  }

  function packChosen(sel) {
    var out = {}, n = 0;
    PACK_SECTIONS.forEach(function (s) {
      out[s] = Object.keys(sel[s] || {}).filter(function (k) { return sel[s][k]; });
      n += out[s].length;
    });
    return { selection: out, count: n };
  }

  function renderPack() {
    var d = els.packWin;
    d.textContent = "";
    d.classList.toggle("is-busy", pk.busy);
    d.appendChild(modalHead("pack-title", "Team sharing", "Share hunt pack", function () { if (!pk.busy) closePack(); }));
    var body = el("div", "modal-body pack-body");
    var seg = el("div", "camp-seg pack-tabs");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", "Share or receive");
    [["export", "Export a pack"], ["import", "Import a pack"]].forEach(function (t) {
      var b = el("button", "camp-seg-item", t[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", pk.tab === t[0] ? "true" : "false");
      b.addEventListener("click", function () { if (pk.busy) return; pk.tab = t[0]; pk.error = null; renderPack(); });
      seg.appendChild(b);
    });
    body.appendChild(seg);
    if (pk.tab === "export") renderPackExport(body); else renderPackImport(body);
    if (pk.error) {
      var err = el("p", "form-error", pk.error);
      err.setAttribute("role", "alert");
      body.appendChild(err);
    }
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var acts = el("div", "modal-actions");
    acts.appendChild(button("", "close", "Close", function () { if (!pk.busy) closePack(); }));
    if (pk.tab === "export") {
      var n = packChosen(pk.sel).count;
      var save = button("button-primary", "download", n ? "Save pack (" + plural(n, "item") + ")…" : "Save pack…", packExport);
      save.disabled = !n || pk.busy;
      acts.appendChild(save);
    } else if (pk.preview && !pk.result) {
      var m = packChosen(pk.isel).count;
      var inst = button("button-primary", "upload", "Install " + plural(m, "item"), packInstall);
      inst.disabled = !m || pk.busy;
      acts.appendChild(inst);
    }
    foot.appendChild(acts);
    d.appendChild(foot);
  }

  function packPicker(host, sections, sel, showDup) {
    var any = false;
    PACK_SECTIONS.forEach(function (s) {
      var items = sections[s] || [];
      if (!items.length) return;
      any = true;
      var grp = el("fieldset", "pack-group");
      var leg = el("legend", "pack-legend");
      var all = el("input");
      all.type = "checkbox";
      var on = items.filter(function (it) { return sel[s][it.key]; }).length;
      all.checked = on === items.length;
      all.indeterminate = on > 0 && on < items.length;
      all.setAttribute("aria-label", "All " + PACK_LABELS[s].toLowerCase());
      all.addEventListener("change", function () {
        items.forEach(function (it) { sel[s][it.key] = all.checked; });
        renderPack();
      });
      var ll = el("label", "pack-all");
      ll.appendChild(all);
      ll.appendChild(el("span", null, PACK_LABELS[s] + " (" + on + " of " + items.length + ")"));
      leg.appendChild(ll);
      grp.appendChild(leg);
      var list = el("div", "pack-items");
      items.forEach(function (it) {
        var lab = el("label", "pack-item");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = !!sel[s][it.key];
        cb.dataset.section = s;
        cb.dataset.key = it.key;
        cb.addEventListener("change", function () { sel[s][it.key] = cb.checked; renderPack(); });
        lab.appendChild(cb);
        var txt = el("span", "pack-item-text");
        txt.appendChild(el("span", "pack-item-name", it.label));
        if (it.detail) txt.appendChild(el("span", "pack-item-meta", it.detail));
        lab.appendChild(txt);
        if (showDup && it.duplicate) lab.appendChild(el("span", "pack-dup", "already here"));
        list.appendChild(lab);
      });
      grp.appendChild(list);
      host.appendChild(grp);
    });
    return any;
  }

  function renderPackExport(body) {
    body.appendChild(el("p", "field-hint", "Bundle your hunts, rules, SIEM environments and campaigns into one file " +
      "for your team. They import it here, in Settings > Share hunt pack."));
    var meta = el("div", "pack-meta");
    [["name", "Pack name", "Ransomware precursors, Q1"], ["author", "Author", "Your name or team"]].forEach(function (f) {
      var inp = el("input", "input");
      inp.type = "text";
      inp.maxLength = 120;
      inp.placeholder = f[2];
      inp.value = pk.meta[f[0]];
      inp.addEventListener("input", function () { pk.meta[f[0]] = inp.value; });
      meta.appendChild(field(f[1], inp));
    });
    var desc = el("textarea", "input");
    desc.rows = 2;
    desc.maxLength = 4000;
    desc.value = pk.meta.description;
    desc.addEventListener("input", function () { pk.meta.description = desc.value; });
    var df = field("Description", desc, "What the pack is for and how to use it.");
    df.classList.add("pack-desc");
    meta.appendChild(df);
    body.appendChild(meta);
    if (!pk.contents) { body.appendChild(el("p", "tool-note", "Reading your data folder…")); return; }
    if (!packPicker(body, pk.contents, pk.sel, false)) {
      body.appendChild(stateBox("Nothing to share yet", "Write a hunt, save a YARA or Sigma rule, connect a SIEM or start a campaign first."));
      return;
    }
    var opts = el("div", "pack-opts");
    [["keep_addresses", "Include server addresses and discovery details of SIEM environments"],
     ["keep_progress", "Include campaign progress and notes"]].forEach(function (o) {
      var lab = el("label", "pack-opt");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = pk.opts[o[0]];
      cb.addEventListener("change", function () { pk.opts[o[0]] = cb.checked; });
      lab.appendChild(cb);
      lab.appendChild(el("span", null, o[1]));
      opts.appendChild(lab);
    });
    body.appendChild(opts);
    body.appendChild(el("p", "tool-note pack-safe", "A pack never holds a token or password: Artemis keeps them in memory only. " +
      "Server addresses and campaign notes stay out unless you tick the boxes above."));
  }

  function packExport() {
    var c = packChosen(pk.sel);
    if (!c.count) return;
    packBusy(true);
    pk.error = null;
    Promise.resolve(state.api.pack_export(pk.meta, c.selection, pk.opts)).then(function (res) {
      if (!pk) return;
      packBusy(false);
      if (!res || res.cancelled) { renderPack(); return; }
      if (res.error) { pk.error = "Couldn't save the pack: " + res.error; renderPack(); return; }
      showToast("Saved a hunt pack with " + plural(c.count, "item") + (res.path ? " to " + res.path : ""));
      renderPack();
    });
  }

  function renderPackImport(body) {
    if (pk.result) { renderPackResult(body); return; }
    var row = el("div", "tool-actions pack-open");
    row.appendChild(button(pk.preview ? "" : "button-primary", "upload", pk.preview ? "Open another pack…" : "Open pack file…", function () {
      packBusy(true);
      pk.error = null;
      Promise.resolve(state.api.pack_open()).then(function (res) {
        if (!pk) return;
        packBusy(false);
        if (!res || res.cancelled) { renderPack(); return; }
        if (res.error) { pk.error = "Couldn't open the pack: " + res.error; renderPack(); return; }
        packPreviewLoaded(res);
      });
    }));
    body.appendChild(row);
    if (!pk.preview) {
      body.appendChild(el("p", "field-hint", "Open an .artemis-pack.yaml file a teammate shared, or an .artemis-hunts.yaml " +
        "file from Export my hunts. You see everything in it, and choose what to install, before anything is written."));
      return;
    }
    var p = pk.preview;
    var info = el("div", "pack-info");
    info.appendChild(el("h3", "pack-name", p.pack.name || p.file));
    var by = [p.pack.author ? "by " + p.pack.author : "", p.pack.created ? String(p.pack.created).slice(0, 10) : "", p.file]
      .filter(Boolean).join(" · ");
    info.appendChild(el("p", "pack-by", by));
    if (p.pack.description) info.appendChild(el("p", "pack-desc-text", p.pack.description));
    body.appendChild(info);
    var pickHost = el("div", "pack-body");
    if (!packPicker(pickHost, p.sections, pk.isel, true)) {
      body.appendChild(stateBox("This pack is empty", "It holds no hunts, rules, environments or campaigns."));
      return;
    }
    if (p.duplicates) {
      var dup = el("fieldset", "pack-dupmode");
      dup.appendChild(el("legend", "pack-legend", plural(p.duplicates, "item") + " already here"));
      [["skip", "Skip them (keep mine)"], ["replace", "Replace mine with the pack's"], ["keep_both", "Keep both"]].forEach(function (o) {
        var lab = el("label", "pack-opt");
        var r = el("input");
        r.type = "radio";
        r.name = "pack-dup";
        r.checked = pk.dup === o[0];
        r.addEventListener("change", function () { pk.dup = o[0]; });
        lab.appendChild(r);
        lab.appendChild(el("span", null, o[1]));
        dup.appendChild(lab);
      });
      body.appendChild(dup);
    }
    body.appendChild(pickHost);
  }

  function packPreviewLoaded(res) {
    pk.preview = res;
    pk.isel = {};
    PACK_SECTIONS.forEach(function (s) {
      pk.isel[s] = {};
      (res.sections[s] || []).forEach(function (it) { pk.isel[s][it.key] = true; });
    });
    renderPack();
  }

  function packInstall() {
    var c = packChosen(pk.isel);
    if (!c.count) return;
    packBusy(true);
    pk.error = null;
    Promise.resolve(state.api.pack_install(c.selection, pk.dup)).then(function (res) {
      if (!pk) return;
      packBusy(false);
      if (!res || res.error) { pk.error = "Couldn't install the pack: " + ((res && res.error) || "no answer"); renderPack(); return; }
      if (res.payload) setPayload(res.payload);
      pk.result = res;
      renderPack();
    });
  }

  function renderPackResult(body) {
    var r = pk.result;
    var total = 0;
    var ok = el("div", "live-created pack-done");
    ok.appendChild(icon("check"));
    var txt = el("div");
    var lines = [];
    PACK_SECTIONS.forEach(function (s) {
      var n = (r.installed || {})[s] || 0, d = (r.duplicates || {})[s] || 0;
      total += n;
      if (n || d) lines.push(PACK_LABELS[s] + ": " + n + " installed" + (d ? ", " + d + " already here" +
        (pk.dup === "skip" ? " (skipped)" : pk.dup === "replace" ? " (replaced)" : " (kept both)") : ""));
    });
    txt.appendChild(el("strong", null, "Installed " + plural(total, "item")));
    lines.forEach(function (l) { txt.appendChild(el("p", null, l)); });
    ok.appendChild(txt);
    body.appendChild(ok);
    var errs = r.errors || [];
    if (errs.length) {
      var box = el("details", "pack-errors");
      box.appendChild(el("summary", null, plural(errs.length, "entry", "entries") + " not installed"));
      var ul = el("ul");
      errs.slice(0, 50).forEach(function (e) { ul.appendChild(el("li", null, e)); });
      box.appendChild(ul);
      box.open = true;
      body.appendChild(box);
    }
    var row = el("div", "tool-actions");
    row.appendChild(button("", "upload", "Import another pack", function () { pk.result = null; pk.preview = null; renderPack(); }));
    body.appendChild(row);
  }

  /* ---------- YARA Forge sync (Settings > Sync YARA Forge rules) ---------- */

  var ysn = null;

  function openYaraSync(returnFocus) {
    if (!hasApi("yara_sync_check")) return;
    closePopover(false);
    ysn = { info: null, pkg: "core", res: null, busy: false, error: null, returnFocus: returnFocus || document.activeElement };
    if (!els.yaraSyncWin._wired) {
      els.yaraSyncWin._wired = true;
      els.yaraSyncWin.addEventListener("cancel", function (e) { e.preventDefault(); if (ysn && !ysn.busy) closeYaraSync(); });
      els.yaraSyncWin.addEventListener("keydown", function (e) { if (e.key !== "Escape") trapTab(els.yaraSyncWin, e); });
    }
    showDialog(els.yaraSyncWin);
    renderYaraSync();
    yaraSyncLoad();
  }

  function yaraSyncLoad() {
    Promise.resolve(state.api.yara_sync_info()).then(function (res) {
      if (!ysn) return;
      ysn.info = res && !res.error ? res : { packages: [] };
      if (ysn.info.package) ysn.pkg = ysn.info.package;
      renderYaraSync();
    });
  }

  function closeYaraSync() {
    if (!ysn) return;
    var ret = ysn.returnFocus;
    ysn = null;
    hideDialog(els.yaraSyncWin);
    els.yaraSyncWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function yaraSyncBusy(on) {
    ysn.busy = on;
    els.yaraSyncWin.classList.toggle("is-busy", on);
  }

  function renderYaraSync() {
    var d = els.yaraSyncWin;
    d.textContent = "";
    d.classList.toggle("is-busy", ysn.busy);
    d.appendChild(modalHead("yara-sync-title", "YARA", "Sync YARA Forge rules", function () { if (!ysn.busy) closeYaraSync(); }));
    var body = el("div", "modal-body sync-body");
    body.appendChild(el("p", "field-hint", "Pull the latest YARA Forge release from GitHub. Artemis shows which rules " +
      "are new, changed or removed before anything is installed. Your own YARA rules and the curated rules are never touched."));
    var inf = ysn.info;
    var now = el("p", "tool-note yara-sync-now");
    if (!inf) now.textContent = "Reading what is installed…";
    else if (inf.synced) now.textContent = "Installed: YARA Forge " + inf.package + ", " + plural(inf.rule_count || 0, "rule") +
      ", synced " + String(inf.synced).slice(0, 10) + ".";
    else now.textContent = "Installed: the YARA Forge rules built into Artemis" +
      (inf.builtin && inf.builtin.rule_count ? " (" + plural(inf.builtin.rule_count, "rule") + ", " + String(inf.builtin.generated || "").slice(0, 10) + ")" : "") + ".";
    body.appendChild(now);
    if (inf && inf.synced) {
      body.appendChild(button("button-ghost", "close", "Use the built-in rules again", function () {
        yaraSyncBusy(true);
        Promise.resolve(state.api.yara_sync_forget()).then(function (res) {
          if (!ysn) return;
          yaraSyncBusy(false);
          if (res && res.payload) setPayload(res.payload);
          if (res && res.error) showToast(res.error, true);
          ysn.res = null;
          yaraSyncLoad();
        });
      }));
    }
    var list = el("div", "sync-sources");
    list.setAttribute("role", "radiogroup");
    list.setAttribute("aria-label", "Package");
    ((inf && inf.packages) || []).forEach(function (p) {
      var lab = el("label", "sync-source" + (ysn.pkg === p.id ? " is-selected" : ""));
      var r = el("input");
      r.type = "radio";
      r.name = "yara-sync-pkg";
      r.checked = ysn.pkg === p.id;
      r.addEventListener("change", function () { ysn.pkg = p.id; ysn.res = null; renderYaraSync(); });
      lab.appendChild(r);
      var txt = el("span", "sync-source-text");
      var parts = p.label.split(": ");
      txt.appendChild(el("span", "sync-source-name", parts[0]));
      txt.appendChild(el("span", "sync-source-meta", parts.slice(1).join(": ")));
      lab.appendChild(txt);
      list.appendChild(lab);
    });
    body.appendChild(list);
    var actions = el("div", "tool-actions");
    var check = button("button-primary", "retry", ysn.busy ? "Checking…" : "Check for updates", yaraSyncCheck);
    check.disabled = ysn.busy;
    actions.appendChild(check);
    body.appendChild(actions);
    if (ysn.error) body.appendChild(el("p", "form-error", ysn.error));
    if (ysn.res) body.appendChild(yaraSyncResult(ysn.res));
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var acts = el("div", "modal-actions");
    acts.appendChild(button("", "close", "Close", function () { if (!ysn.busy) closeYaraSync(); }));
    if (ysn.res) {
      var apply = button("button-primary", "download", "Install " + plural(ysn.res.total, "rule"), yaraSyncApply);
      apply.disabled = ysn.busy;
      acts.appendChild(apply);
    }
    foot.appendChild(acts);
    d.appendChild(foot);
  }

  function yaraSyncCheck() {
    ysn.error = null;
    ysn.res = null;
    yaraSyncBusy(true);
    renderYaraSync();
    Promise.resolve(state.api.yara_sync_check(ysn.pkg)).then(function (res) {
      if (!ysn) return;
      yaraSyncBusy(false);
      if (!res || res.error) ysn.error = (res && res.error) || "No answer";
      else ysn.res = res;
      renderYaraSync();
    }, function (e) { if (ysn) { yaraSyncBusy(false); ysn.error = String(e); renderYaraSync(); } });
  }

  function yaraSyncResult(res) {
    var box = el("section", "sync-result");
    var dd = res.diff;
    var head = el("div", "sync-counts");
    [["new", "New", dd["new"].length], ["changed", "Changed", dd.changed.length],
     ["removed", "Removed", dd.removed.length], ["same", "Unchanged", dd.unchanged]].forEach(function (c) {
      var s = el("div", "camp-stat sync-count is-" + c[0]);
      s.appendChild(el("span", "camp-stat-num", String(c[2])));
      s.appendChild(el("span", "camp-stat-label", c[1]));
      head.appendChild(s);
    });
    box.appendChild(head);
    box.appendChild(el("p", "tool-note", plural(res.total, "rule") + " in the latest " + res.source.label + ", compared with " +
      (res.first ? "the rules built into Artemis" : "your sync of " + String(res.synced || "").slice(0, 10) +
        (res.previous_package && res.previous_package !== res.source.package ? " (" + res.previous_package + " package)" : "")) +
      ". Installing replaces the YARA Forge rules (removed rules go away); you can go back to the built-in rules at any time."));
    [["new", "New rules"], ["changed", "Changed rules"], ["removed", "Removed in this release"]].forEach(function (k) {
      var items = dd[k[0]];
      if (!items.length) return;
      var det = el("details", "sync-list is-" + k[0]);
      det.open = k[0] !== "new" && items.length <= 30;
      det.appendChild(el("summary", null, k[1] + " (" + items.length + ")"));
      var ul = el("ul");
      items.slice(0, 500).forEach(function (it) {
        var li = el("li");
        li.appendChild(el("span", "sync-item-title mono", it.title));
        if (it.path) li.appendChild(el("span", "sync-item-path mono", it.path));
        ul.appendChild(li);
      });
      if (items.length > 500) ul.appendChild(el("li", "tool-note", "and " + (items.length - 500) + " more"));
      det.appendChild(ul);
      box.appendChild(det);
    });
    return box;
  }

  function yaraSyncApply() {
    yaraSyncBusy(true);
    renderYaraSync();
    Promise.resolve(state.api.yara_sync_apply()).then(function (out) {
      if (!ysn) return;
      yaraSyncBusy(false);
      if (!out || out.error) { ysn.error = (out && out.error) || "No answer"; renderYaraSync(); return; }
      if (out.payload) setPayload(out.payload);
      var msg = "Installed " + plural(out.installed || 0, "YARA Forge rule") + " (" + (out.mapped || 0) + " mapped to ATT&CK)";
      if (out.skipped && out.skipped.length) msg += "; " + out.skipped.length + " left out (e.g. " + out.skipped[0][0] + ": " + out.skipped[0][1] + ")";
      showToast(msg);
      ysn.res = null;
      yaraSyncLoad();
    }, function (e) { if (ysn) { yaraSyncBusy(false); ysn.error = String(e); renderYaraSync(); } });
  }

  /* ---------- Sigma repository sync (Settings > Sync Sigma rules) ---------- */

  var syn = null;

  function openSync(returnFocus, preset) {
    if (!hasApi("sync_sources")) return;
    closePopover(false);
    syn = { sel: preset ? "new" : "sigmahq", sources: [],
            form: preset || { url: "", branch: "main", subdir: "", label: "" }, token: "",
            res: null, busy: false, removeDeleted: false, returnFocus: returnFocus || document.activeElement };
    if (!els.syncWin._wired) {
      els.syncWin._wired = true;
      els.syncWin.addEventListener("cancel", function (e) { e.preventDefault(); if (syn && !syn.busy) closeSync(); });
    }
    showDialog(els.syncWin);
    renderSync();
    syncLoadSources();
  }

  function syncLoadSources() {
    Promise.resolve(state.api.sync_sources()).then(function (res) {
      if (!syn) return;
      syn.sources = (res && res.sources) || [];
      renderSync();
    });
  }

  function closeSync() {
    if (!syn) return;
    var ret = syn.returnFocus;
    syn = null;
    hideDialog(els.syncWin);
    els.syncWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function syncSource() {
    if (syn.sel === "new") return { url: syn.form.url, branch: syn.form.branch, subdir: syn.form.subdir, label: syn.form.label,
                                     kind: /^(?:[A-Za-z]:[\\/]|\\\\|\/)/.test(syn.form.url) ? "folder" : undefined };
    return syn.sources.filter(function (s) { return s.id === syn.sel; })[0] || { id: "sigmahq" };
  }

  function renderSync() {
    var d = els.syncWin;
    d.textContent = "";
    d.classList.toggle("is-busy", syn.busy);
    d.appendChild(modalHead("sync-title", "Sigma", "Sync Sigma rules", function () { if (!syn.busy) closeSync(); }));
    var body = el("div", "modal-body sync-body");
    body.appendChild(el("p", "field-hint", "Pull the latest rules from SigmaHQ or your own Git repository. Artemis " +
      "shows what is new, changed or removed before anything is installed."));
    var list = el("div", "sync-sources");
    list.setAttribute("role", "radiogroup");
    list.setAttribute("aria-label", "Source");
    var rows = syn.sources.length ? syn.sources : [{ id: "sigmahq", label: "SigmaHQ", url: "https://github.com/SigmaHQ/sigma" }];
    rows.concat([{ id: "new", label: "Add a repository…" }]).forEach(function (s) {
      var lab = el("label", "sync-source" + (syn.sel === s.id ? " is-selected" : ""));
      var r = el("input");
      r.type = "radio";
      r.name = "sync-source";
      r.checked = syn.sel === s.id;
      r.addEventListener("change", function () { syn.sel = s.id; syn.res = null; renderSync(); });
      lab.appendChild(r);
      var txt = el("span", "sync-source-text");
      txt.appendChild(el("span", "sync-source-name", s.id === "sigmahq" ? "SigmaHQ (Windows rules)" : s.label));
      if (s.id !== "new") {
        txt.appendChild(el("span", "sync-source-meta", (s.url || "") + (s.subdir ? " · " + s.subdir + "/" : "") +
          " · " + (s.synced ? "synced " + String(s.synced).slice(0, 10) + ", " + plural(s.rule_count || 0, "rule") :
          s.id === "sigmahq" ? "using the rules built into Artemis" : "not synced yet")));
      } else txt.appendChild(el("span", "sync-source-meta", "github.com or gitlab.com, an https .zip link, or a local folder"));
      lab.appendChild(txt);
      if (s.id !== "new" && s.synced) {
        var forget = button("button-ghost", "close", s.id === "sigmahq" ? "Use built-in" : "Forget", function (e) {
          e.preventDefault();
          syncBusy(true);
          Promise.resolve(state.api.sync_forget(s.id)).then(function (res) {
            syncBusy(false);
            if (res && res.payload) setPayload(res.payload);
            if (res && res.error) showToast(res.error, true);
            syn.sel = "sigmahq";
            syncLoadSources();
          });
        });
        forget.title = s.id === "sigmahq" ? "Go back to the SigmaHQ rules built into Artemis" :
          "Forget this repository (your rules already installed from it stay)";
        lab.appendChild(forget);
      }
      list.appendChild(lab);
    });
    body.appendChild(list);

    if (syn.sel === "new") {
      var form = el("div", "sync-form");
      function input(label, key, ph, hint) {
        var i = el("input", "input");
        i.type = "text";
        i.placeholder = ph;
        i.value = syn.form[key] || "";
        i.spellcheck = false;
        i.addEventListener("input", function () { syn.form[key] = i.value; syn.res = null; });
        form.appendChild(field(label, i, hint));
        return i;
      }
      var addr = input("Address", "url", "https://github.com/your-org/sigma-rules", "A github.com or gitlab.com repository, an https link to a .zip, or a local folder.");
      if (hasApi("sync_choose_folder")) {
        var pick = button("button-ghost", "folder", "Choose a local folder…", function () {
          Promise.resolve(state.api.sync_choose_folder()).then(function (res) {
            if (res && res.path) { syn.form.url = res.path; addr.value = res.path; }
          });
        });
        form.appendChild(pick);
      }
      input("Branch", "branch", "main");
      input("Folder in the repository", "subdir", "rules", "Optional: only rules under this folder.");
      input("Name", "label", "Our detection rules", "Optional: how the source is listed.");
      body.appendChild(form);
    }
    var src = syncSource();
    if (syn.sel !== "sigmahq" && src.kind !== "folder") {
      var tok = el("input", "input");
      tok.type = "password";
      tok.autocomplete = "off";
      tok.value = syn.token;
      tok.placeholder = "Only for a private repository";
      tok.addEventListener("input", function () { syn.token = tok.value; });
      body.appendChild(field("Access token", tok, "Read-only is enough. Sent in a header for this download only, over https; never saved."));
    }
    var actions = el("div", "tool-actions");
    var check = button("button-primary", "retry", syn.busy ? "Checking…" : "Check for updates", syncCheck);
    check.disabled = syn.busy;
    actions.appendChild(check);
    body.appendChild(actions);
    if (syn.error) body.appendChild(el("p", "form-error", syn.error));
    if (syn.res) body.appendChild(syncResult(syn.res));
    d.appendChild(body);
    var foot = el("footer", "modal-foot");
    var acts = el("div", "modal-actions");
    acts.appendChild(button("", "close", "Close", function () { if (!syn.busy) closeSync(); }));
    if (syn.res) {
      var dd = syn.res.diff;
      var isHQ = syn.res.source.id === "sigmahq";
      var n = dd["new"].length + dd.changed.length;
      var apply = button("button-primary", "download", isHQ ? "Install " + plural(syn.res.total, "rule") :
        n ? "Install " + plural(n, "new or changed rule", "new or changed rules") : "Save sync", syncApply);
      apply.disabled = syn.busy || (isHQ ? false : !n && !(syn.removeDeleted && dd.removed.length) && !syn.res.first);
      acts.appendChild(apply);
    }
    foot.appendChild(acts);
    d.appendChild(foot);
  }

  function syncBusy(on) {
    syn.busy = on;
    els.syncWin.classList.toggle("is-busy", on);
  }

  function syncCheck() {
    var src = syncSource();
    if (syn.sel === "new" && !String(src.url || "").trim()) { syn.error = "Enter the repository address"; renderSync(); return; }
    syn.error = null;
    syn.res = null;
    syncBusy(true);
    renderSync();
    Promise.resolve(state.api.sync_check(src, syn.token || null)).then(function (res) {
      if (!syn) return;
      syncBusy(false);
      if (!res || res.error) syn.error = (res && res.error) || "No answer";
      else {
        syn.res = res;
        if (syn.sel === "new") syn.sel = res.source.id;
        if (!syn.sources.some(function (s) { return s.id === res.source.id; })) syn.sources.push(res.source);
      }
      renderSync();
    }, function (e) { if (syn) { syncBusy(false); syn.error = String(e); renderSync(); } });
  }

  function syncResult(res) {
    var box = el("section", "sync-result");
    var dd = res.diff;
    var head = el("div", "sync-counts");
    [["new", "New", dd["new"].length], ["changed", "Changed", dd.changed.length],
     ["removed", "Removed upstream", dd.removed.length], ["same", "Unchanged", dd.unchanged]].forEach(function (c) {
      var s = el("div", "camp-stat sync-count is-" + c[0]);
      s.appendChild(el("span", "camp-stat-num", String(c[2])));
      s.appendChild(el("span", "camp-stat-label", c[1]));
      head.appendChild(s);
    });
    box.appendChild(head);
    var isHQ = res.source.id === "sigmahq";
    box.appendChild(el("p", "tool-note", plural(res.total, "rule") + " in " + (res.source.label || res.source.url) +
      (res.first ? (isHQ ? ", compared with the SigmaHQ rules built into Artemis" : ", first sync") : ", compared with the sync of " + String(res.synced || "").slice(0, 10)) + ". " +
      (isHQ ? "Installing replaces the built-in SigmaHQ rules with these (Settings keeps a way back)."
            : "Installing stores new and changed rules as your own Sigma rules (My Sigma); your own rules and rules you edited there are never replaced.")));
    [["new", "New rules"], ["changed", "Changed rules"], ["removed", "Removed upstream"]].forEach(function (k) {
      var items = dd[k[0]];
      if (!items.length) return;
      var det = el("details", "sync-list is-" + k[0]);
      det.open = k[0] === "changed" && items.length <= 30;
      det.appendChild(el("summary", null, k[1] + " (" + items.length + ")"));
      var ul = el("ul");
      items.slice(0, 500).forEach(function (it) {
        var li = el("li");
        li.appendChild(el("span", "sync-item-title", it.title));
        li.appendChild(el("span", "sync-item-path mono", it.path + (it.old_path ? " (was " + it.old_path + ")" : "")));
        ul.appendChild(li);
      });
      if (items.length > 500) ul.appendChild(el("li", "tool-note", "and " + (items.length - 500) + " more"));
      det.appendChild(ul);
      box.appendChild(det);
    });
    if (!isHQ && dd.removed.length) {
      var lab = el("label", "cov-check");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = syn.removeDeleted;
      cb.addEventListener("change", function () { syn.removeDeleted = cb.checked; renderSync(); });
      lab.appendChild(cb);
      lab.appendChild(document.createTextNode(" Also remove the " + plural(dd.removed.length, "rule") + " deleted upstream from My Sigma"));
      box.appendChild(lab);
    }
    return box;
  }

  function syncApply() {
    var res = syn.res;
    syncBusy(true);
    renderSync();
    Promise.resolve(state.api.sync_apply(res.source.id, !!syn.removeDeleted)).then(function (out) {
      if (!syn) return;
      syncBusy(false);
      if (!out || out.error) { syn.error = (out && out.error) || "No answer"; renderSync(); return; }
      if (out.payload) setPayload(out.payload);
      var msg = "Installed " + plural(out.installed || 0, "rule");
      if (out.removed) msg += ", removed " + out.removed;
      if (out.kept && out.kept.length) msg += ", kept " + out.kept.length + " still in another repository";
      if (out.skipped && out.skipped.length) msg += "; " + out.skipped.length + " not installed (e.g. " + out.skipped[0][1] + ")";
      showToast(msg, !!(out.skipped && out.skipped.length && !out.installed));
      syn.res = null;
      syncLoadSources();
    }, function (e) { if (syn) { syncBusy(false); syn.error = String(e); renderSync(); } });
  }

  function buildDocsView() {
    if (docs.built) return;
    docs.built = true;
    var root = els.docsView;
    var src = document.getElementById("docs-source");
    var side = el("nav", "docs-side");
    side.setAttribute("aria-label", "Documentation contents");
    var search = el("div", "search docs-search");
    var input = el("input");
    input.type = "search";
    input.id = "docs-search";
    input.placeholder = "Search the docs";
    input.autocomplete = "off";
    input.spellcheck = false;
    input.setAttribute("aria-label", "Search the documentation");
    search.appendChild(input);
    var toc = el("ol", "docs-toc");
    side.appendChild(el("div", "docs-side-title", "Documentation"));
    side.appendChild(search);
    side.appendChild(toc);
    var scroll = el("div", "docs-scroll");
    scroll.tabIndex = -1;
    var article = el("article", "docs-body");
    if (src && src.content) article.appendChild(src.content.cloneNode(true));
    var empty = el("p", "docs-empty", "No section mentions that. Try fewer or shorter words.");
    empty.hidden = true;
    article.appendChild(empty);
    scroll.appendChild(article);
    root.appendChild(side);
    root.appendChild(scroll);
    docs.input = input;
    docs.scroll = scroll;
    docs.sections = Array.prototype.slice.call(article.querySelectorAll("section[id]"));
    docs.links = [];
    docs.empty = empty;

    docs.sections.forEach(function (sec) {
      var h2 = sec.querySelector("h2");
      if (!h2) return;
      sec.dataset.text = sec.textContent.toLowerCase();
      var li = el("li", "docs-toc-item");
      var a = docsLink(sec.id, h2.textContent, "docs-toc-link");
      li.appendChild(a);
      var subs = sec.querySelectorAll("h3[id]");
      if (subs.length) {
        var ol = el("ol", "docs-toc-sub");
        Array.prototype.forEach.call(subs, function (h3) {
          var sli = el("li");
          sli.appendChild(docsLink(h3.id, h3.textContent, "docs-toc-sublink"));
          ol.appendChild(sli);
        });
        li.appendChild(ol);
      }
      li.dataset.section = sec.id;
      toc.appendChild(li);
    });

    // In-page links (TOC and cross references) scroll the docs pane; they never change the page's address.
    root.addEventListener("click", function (e) {
      var a = e.target.closest && e.target.closest("a[href^='#']");
      if (a && root.contains(a)) {
        e.preventDefault();
        docsGo(a.getAttribute("href").slice(1));
        return;
      }
      // Web links (the video walkthrough) open in the system browser; the app window never navigates away.
      var ext = e.target.closest && e.target.closest("a[href^='https://']");
      if (ext && root.contains(ext)) {
        e.preventDefault();
        var href = ext.getAttribute("href");
        if (hasApi("open_link")) {
          state.api.open_link(href).then(function (res) {
            if (res && res.error) showToast("Couldn't open the link: " + res.error, true);
          });
        } else {
          window.open(href, "_blank", "noopener");
        }
        return;
      }
      var img = e.target.closest && e.target.closest(".docs-body img");
      if (img) docsZoom(img);
    });
    input.addEventListener("input", function () { docsFilter(input.value); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && input.value) { e.preventDefault(); e.stopPropagation(); input.value = ""; docsFilter(""); }
    });
    scroll.addEventListener("scroll", docsSpy, { passive: true });
    Array.prototype.forEach.call(article.querySelectorAll("img"), function (img) {
      img.loading = "lazy";
      img.tabIndex = 0;
      img.setAttribute("role", "button");
      img.title = "Click to enlarge";
      img.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); docsZoom(img); }
      });
    });
    els.docsZoom.addEventListener("click", function () { els.docsZoom.close(); });
    docsSpy();
  }

  function docsLink(id, text, cls) {
    var a = el("a", cls, text);
    a.href = "#" + id;
    a.dataset.target = id;
    docs.links.push(a);
    return a;
  }

  function docsGo(id) {
    var target = document.getElementById(id);
    if (!target || !els.docsView.contains(target)) return;
    var sec = target.closest("section");
    if (sec && sec.hidden) { docs.input.value = ""; docsFilter(""); }
    docs.scroll.scrollTop += target.getBoundingClientRect().top - docs.scroll.getBoundingClientRect().top - 8;
    docsMark(sec ? sec.id : id, id);
  }

  function docsFilter(q) {
    var words = q.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    docs.sections.forEach(function (sec) {
      var hit = words.every(function (w) { return sec.dataset.text.indexOf(w) !== -1; });
      sec.hidden = !hit;
      if (hit) shown++;
      var li = els.docsView.querySelector(".docs-toc-item[data-section='" + sec.id + "']");
      if (li) li.hidden = !hit;
    });
    docs.empty.hidden = shown > 0;
    docs.scroll.scrollTop = 0;
    docsSpy();
  }

  function docsSpy() {
    var top = docs.scroll.getBoundingClientRect().top + 24;
    var cur = null, sub = null;
    docs.sections.forEach(function (sec) {
      if (sec.hidden) return;
      if (!cur || sec.getBoundingClientRect().top <= top) cur = sec;
    });
    if (cur) {
      Array.prototype.forEach.call(cur.querySelectorAll("h3[id]"), function (h) {
        if (h.getBoundingClientRect().top <= top) sub = h;
      });
    }
    docsMark(cur && cur.id, sub && sub.id);
  }

  function docsMark(secId, subId) {
    docs.links.forEach(function (a) {
      var on = a.dataset.target === secId || a.dataset.target === subId;
      a.classList.toggle("is-current", on);
      if (on) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
    });
  }

  function docsZoom(img) {
    var d = els.docsZoom;
    d.textContent = "";
    var big = el("img");
    big.src = img.src;
    big.alt = img.alt;
    d.appendChild(big);
    var cap = img.closest("figure") && img.closest("figure").querySelector("figcaption");
    if (cap) d.appendChild(el("p", "docs-zoom-cap", cap.textContent));
    d.appendChild(el("p", "docs-zoom-hint", "Click anywhere or press Esc to close"));
    d.showModal();
  }

  /* ---------- Intel feed (CVEs, campaigns, news) and the News reader ---------- */

  var INTEL_KINDS = [["all", "All"], ["cve", "CVEs"], ["campaign", "Campaigns"], ["news", "News"]];
  var INTEL_DAYS = [[1, "24 h"], [7, "7 days"], [30, "30 days"], [0, "All"]];
  var INTEL_HOW_ORDER = ["rule", "listed", "named", "inferred", "keyword", "actor", "follow-on"];
  var EMERGING_SIGMA = { url: "https://github.com/SigmaHQ/sigma", branch: "master", subdir: "rules-emerging-threats",
                         label: "SigmaHQ emerging threats (exploits by CVE)" };
  var intelJob = { timer: 0, running: false, autoDone: false, lastNote: "" };
  var iv = { built: false, filters: { kind: "all", days: 7, q: "", relevant: false, kev: false, unread: false, sort: "priority" },
             res: null, currentId: null, item: null, limit: 200, seq: 0, timer: 0 };
  var nv = { fetchErr: {}, built: false, filters: { kind: "news", days: 7, q: "", unread: false, source: "", sort: "newest" },
             res: null, currentId: null, item: null, feeds: [], limit: 200, seq: 0, timer: 0 };

  function intelAgo(iso) {
    if (!iso) return "never";
    var t = Date.parse(iso);
    if (!isFinite(t)) return String(iso).slice(0, 10);
    var s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 90) return "just now";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 86400 * 2) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " days ago";
  }

  function intelDate(iso) { return iso ? String(iso).slice(0, 10) : ""; }

  function intelScoreChip(score) {
    var c = el("span", "intel-score " + (score >= 70 ? "is-high" : score >= 45 ? "is-mid" : "is-low"), String(score));
    c.title = "Priority " + score + " of 100";
    return c;
  }

  function intelBadges(r) {
    var b = el("span", "intel-badges");
    function add(cls, text, title) { var x = el("span", "intel-badge " + cls, text); if (title) x.title = title; b.appendChild(x); }
    if (r.kev) add("is-kev", "KEV", "In CISA's Known Exploited Vulnerabilities catalog: exploited in the wild");
    if (r.ransomware) add("is-ransom", "Ransomware", "CISA: used in ransomware campaigns");
    if (r.epss !== null && r.epss !== undefined && r.epss >= 0.01) add("is-epss", "EPSS " + (r.epss * 100).toFixed(r.epss >= 0.1 ? 0 : 1) + "%", "Chance of exploitation in the next 30 days (FIRST EPSS)");
    if (r.cvss !== null && r.cvss !== undefined) add(r.cvss >= 9 ? "is-crit" : r.cvss >= 7 ? "is-high" : "", "CVSS " + r.cvss, "CVSS base score");
    if (r.rule) add("is-rule", "Sigma rule", "A Sigma rule is written for this CVE");
    if (r.ioc_count) add("is-ioc", r.ioc_count + " IOCs", "Indicators to sweep for");
    if (r.kind !== "cve" && r.actors && r.actors.length) add("is-actor", r.actors.join(", "), "Threat actors named");
    if (r.kind !== "cve" && r.techniques) add("", plural(r.techniques, "technique"), "ATT&CK techniques found");
    var mine = r.mine || {};
    if (mine.sectors && mine.sectors.length) add("is-mine", mine.sectors.join(", "), "About your industry");
    if (mine.places && mine.places.length) add("is-mine", mine.places.join(", "), "Mentions your country or region");
    return b;
  }

  function intelStatusLine(host, res, onRefresh) {
    host.textContent = "";
    var job = (res && res.job) || {};
    var line = el("p", "tool-note intel-status");
    if (job.running) {
      line.textContent = "Refreshing" + (job.label ? ": " + job.label : "") + (job.total ? " (" + (job.done + 1) + " of " + job.total + ")" : "") + "…";
      line.classList.add("is-busy");
    } else {
      line.textContent = "Updated " + intelAgo(res && res.last_refresh) +
        (res && res.new ? " · " + res.new + " new since your last visit" : "");
    }
    host.appendChild(line);
    var b = button("button-ghost", "retry", job.running ? "Refreshing…" : "Refresh now", onRefresh);
    b.disabled = !!job.running;
    b.classList.add("intel-refresh");
    host.appendChild(b);
  }

  function intelRefresh(only) {
    if (!hasApi("intel_refresh")) return;
    apiCall(function () { return state.api.intel_refresh(only || null); }, function (res) {
      if (!res.started && res.job && res.job.running) showToast("A refresh is already running");
      intelPollSoon(300);
      intelRefreshViews();
    }, "Couldn't start the refresh");
  }

  function intelPollSoon(ms) {
    clearTimeout(intelJob.timer);
    intelJob.timer = setTimeout(intelPoll, ms || 1000);
  }

  function intelPoll() {
    if (!hasApi("intel_progress")) return;
    Promise.resolve(state.api.intel_progress()).then(function (job) {
      if (!job) return;
      var was = intelJob.running;
      intelJob.running = !!job.running;
      if (job.running) {
        [iv, nv].forEach(function (v) { if (v.res) { v.res.job = job; if (v.statusHost) intelStatusLine(v.statusHost, v.res, function () { intelRefresh(); }); } });
        if (sw && sw.mode === "sources") renderIntelWin();
        intelPollSoon(1000);
        return;
      }
      if (was || job.finished) {
        var results = job.results || {};
        var added = 0, failed = [];
        Object.keys(results).forEach(function (k) { if (results[k].ok) added += results[k].added || 0; else failed.push(results[k].label); });
        if (was) {
          showToast("Intel feed refreshed: " + plural(added, "new item") +
            (failed.length ? "; couldn't reach " + failed.slice(0, 3).join(", ") + (failed.length > 3 ? " and " + (failed.length - 3) + " more" : "") : ""), failed.length > 0 && !added);
        }
        intelRefreshViews();
        if (sw) intelWinLoad();
      }
    }, function () {});
  }

  function intelRefreshViews() {
    if (iv.built && state.view === "intel") intelLoad(iv);
    else if (iv.built) iv.stale = true;
    if (nv.built && state.view === "news") intelLoad(nv);
    else if (nv.built) nv.stale = true;
  }

  function intelAutoStart() {
    if (intelJob.autoDone || !hasApi("intel_auto")) return;
    intelJob.autoDone = true;
    Promise.resolve(state.api.intel_auto()).then(function (res) {
      if (res && res.started) { intelJob.running = true; intelPollSoon(800); }
    }, function () {});
  }

  function intelLoad(v, keepSel) {
    var seq = ++v.seq;
    v.stale = false;
    Promise.resolve(state.api.intel_list(state.versionId, v.filters, 0, v.limit)).then(function (res) {
      if (seq !== v.seq) return;
      if (!res || res.error) { showToast("Couldn't load the feed: " + ((res && res.error) || "no answer"), true); return; }
      v.res = res;
      if (res.job && res.job.running && !intelJob.running) { intelJob.running = true; intelPollSoon(800); }
      if (v === iv) renderIntelSide(); else renderNewsSide();
      var ids = res.items.map(function (r) { return r.id; });
      if (!keepSel || ids.indexOf(v.currentId) < 0) {
        if (v.currentId && ids.indexOf(v.currentId) >= 0) { /* keep */ }
        else if (!v.item || ids.indexOf(v.currentId) < 0) v.currentId = ids[0] || null;
      }
      if (v.currentId) intelOpen(v, v.currentId, true); else { v.item = null; if (v === iv) renderIntelItem(); else renderNewsItem(); }
    }, function (err) { showToast("Couldn't load the feed: " + (err && err.message ? err.message : err), true); });
  }

  function intelOpen(v, id, quiet) {
    v.currentId = id;
    if (v === iv) renderIntelRows(); else renderNewsRows();
    apiCall(function () { return state.api.intel_get(id, state.versionId); }, function (res) {
      if (v.currentId !== id) return;
      v.item = res;
      if (v === iv) renderIntelItem(); else renderNewsItem();
      if (!res.read && hasApi("intel_mark_read")) {
        Promise.resolve(state.api.intel_mark_read([id], true)).then(function () {
          var r = v.res && v.res.items.filter(function (x) { return x.id === id; })[0];
          if (r) { r.read = true; var row = v.listEl && v.listEl.querySelector('[data-id="' + cssEscape(id) + '"]'); if (row) row.classList.remove("is-unread"); }
        }, function () {});
      }
    }, quiet ? "Couldn't open the item" : "Couldn't open the item");
  }

  function cssEscape(s) { return window.CSS && CSS.escape ? CSS.escape(s) : String(s).replace(/["\\]/g, "\\$&"); }

  function intelSeg(host, label, options, cur, onPick) {
    var seg = el("div", "camp-seg intel-seg");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", label);
    options.forEach(function (o) {
      var b = el("button", "camp-seg-item", o[1]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", String(o[0] === cur));
      b.addEventListener("click", function () { onPick(o[0]); });
      seg.appendChild(b);
    });
    host.appendChild(seg);
    return seg;
  }

  function intelToggle(host, label, on, title, onChange) {
    var b = el("button", "intel-toggle" + (on ? " is-on" : ""), label);
    b.type = "button";
    b.setAttribute("aria-pressed", String(!!on));
    if (title) b.title = title;
    b.addEventListener("click", function () { onChange(!on); });
    host.appendChild(b);
  }

  function intelSearch(v, placeholder, label) {
    var search = el("input", "input intel-search");
    search.type = "search";
    search.placeholder = placeholder;
    search.setAttribute("aria-label", label);
    search.value = v.filters.q;
    search.addEventListener("input", function () {
      v.filters.q = search.value;
      clearTimeout(v.timer);
      v.timer = setTimeout(function () { intelLoad(v); }, 250);
    });
    return search;
  }

  function intelEmpty(body, res, what) {
    var box = stateBox(res && res.empty ? "The feed is empty" : "Nothing matches",
      res && res.empty ? "Refresh to pull new CVEs, exploited vulnerabilities, campaigns and news. Choose sources and add API keys in Settings > Threat intel feeds."
        : "Widen the period or clear a filter to see more " + what + ".");
    if (res && res.empty) box.appendChild(button("button-primary", "retry", "Refresh now", function () { intelRefresh(); }));
    body.appendChild(box);
  }

  /* -- Intel tab -- */

  function buildIntelView() {
    var parts = toolLayout(els.intelView, { title: "Intel feed",
      sub: "New CVEs, exploited vulnerabilities, threat actor campaigns and security news, ranked for your environment." });
    iv.side = parts.side;
    iv.body = parts.body;
    iv.built = true;
    if (!hasApi("intel_list")) { desktopOnly(parts.body, "The Intel feed"); return; }
    iv.statusHost = el("div", "intel-status-row");
    parts.side.appendChild(iv.statusHost);
    parts.side.appendChild(intelSearch(iv, "CVE, product, actor or words", "Search the Intel feed"));
    iv.controls = el("div", "intel-controls");
    parts.side.appendChild(iv.controls);
    iv.listEl = el("div", "camp-list intel-list");
    iv.listEl.setAttribute("role", "list");
    parts.side.appendChild(iv.listEl);
    if (hasApi("intel_visit")) Promise.resolve(state.api.intel_visit()).then(function (r) { if (r && r.previous) iv.filters.since = r.previous; }, function () {});
    intelLoad(iv);
  }

  function intelMineToggles(tg, v) {
    var set = (v.res && v.res.mine_set) || {};
    var where = "Set it in Settings > Threat intel feeds > My environment";
    intelToggle(tg, "My industry", v.filters.industry,
      set.sectors ? "Items about the industries you chose in My environment" : "No industry chosen yet. " + where,
      function (on) { if (on && !set.sectors) { openIntelWin("env"); return; } v.filters.industry = on; intelLoad(v); });
    intelToggle(tg, "My region", v.filters.region,
      set.places ? "Items that mention your countries or regions" : "No country or region chosen yet. " + where,
      function (on) { if (on && !set.places) { openIntelWin("env"); return; } v.filters.region = on; intelLoad(v); });
  }

  function renderIntelSide() {
    intelStatusLine(iv.statusHost, iv.res, function () { intelRefresh(); });
    var c = iv.controls;
    c.textContent = "";
    var counts = (iv.res && iv.res.counts) || {};
    intelSeg(c, "Kind", INTEL_KINDS.map(function (k) { return [k[0], k[1] + (counts[k[0]] !== undefined ? " " + counts[k[0]] : "")]; }),
      iv.filters.kind, function (k) { iv.filters.kind = k; intelLoad(iv); });
    intelSeg(c, "Period", INTEL_DAYS, iv.filters.days, function (d) { iv.filters.days = d; intelLoad(iv); });
    var tg = el("div", "intel-toggles");
    intelToggle(tg, "Relevant to me", iv.filters.relevant, "High priority, or matches My environment (products and watched actors)",
      function (on) { iv.filters.relevant = on; intelLoad(iv); });
    intelToggle(tg, "Exploited (KEV)", iv.filters.kev, "In CISA KEV, or mentions a CVE that is", function (on) { iv.filters.kev = on; intelLoad(iv); });
    intelToggle(tg, "Unread", iv.filters.unread, "Items you haven't opened", function (on) { iv.filters.unread = on; intelLoad(iv); });
    intelMineToggles(tg, iv);
    c.appendChild(tg);
    if (aiReady() && hasApi("ai_briefing")) {
      c.appendChild(button("button-ghost", "file", "Write a briefing with AI", function () { openAiBriefing(); }));
    }
    intelSeg(c, "Sort", [["priority", "Priority"], ["newest", "Newest"]], iv.filters.sort, function (s) { iv.filters.sort = s; intelLoad(iv); });
    renderIntelRows();
  }

  function renderIntelRows() {
    var host = iv.listEl;
    if (!host) return;
    host.textContent = "";
    var res = iv.res;
    if (!res) return;
    if (!res.items.length) {
      host.appendChild(el("p", "tool-note", res.empty ? "Nothing pulled yet: refresh above." : "No item matches."));
      return;
    }
    res.items.forEach(function (r) {
      var b = el("button", "camp-item intel-item" + (r.id === iv.currentId ? " is-selected" : "") + (r.read ? "" : " is-unread"));
      b.type = "button";
      b.dataset.id = r.id;
      b.setAttribute("role", "listitem");
      var top = el("span", "intel-item-top");
      top.appendChild(intelScoreChip(r.score));
      top.appendChild(el("span", "camp-item-name", r.kind === "cve" && r.title.indexOf(r.id) < 0 ? r.id + " · " + r.title : r.title));
      b.appendChild(top);
      b.appendChild(el("span", "camp-item-meta", [({ cve: "CVE", campaign: "Campaign", news: "News" })[r.kind],
        r.kind === "cve" ? (r.vendor || "") : r.source_label, intelDate(r.date), r.new ? "new" : ""].filter(Boolean).join(" · ")));
      b.appendChild(intelBadges(r));
      b.addEventListener("click", function () { intelOpen(iv, r.id); });
      host.appendChild(b);
    });
    if (res.total > res.items.length) {
      var more = button("button-ghost", "plus", "Show " + Math.min(200, res.total - res.items.length) + " more of " + res.total, function () {
        iv.limit += 200; intelLoad(iv, true);
      });
      host.appendChild(more);
    }
  }

  function intelPlan(item) {
    setView("plans");
    runHypothesis({ ids: null, actor: null, intel: item.id, intelTitle: item.title });
  }

  function intelHuntIocs(item) {
    iocv.text = item.iocs || "";
    setView("iocs");
    if (iocv.input) iocv.input.value = iocv.text;
    runIocHunt();
  }

  function intelActions(item, host, opts) {
    var acts = el("div", "camp-actions intel-actions");
    var plan = button("button-primary", "zoom", "Build hunt plan", function () { intelPlan(item); });
    if (!item.can_plan || !hasApi("hypothesis_build")) {
      plan.disabled = true;
      plan.title = item.plan_note || "Nothing to hunt for yet";
    }
    acts.appendChild(plan);
    if (item.techniques.length && hasApi("campaign_save")) {
      acts.appendChild(button("", "plus", "Track as campaign", function () {
        apiCall(function () {
          return state.api.campaign_save({ name: String(item.title || item.id).slice(0, 120),
            actor: (item.actors || []).map(function (a) { return a.name; }).join(", ").slice(0, 200), reference: item.url || "",
            description: String(item.summary || "").slice(0, 2000),
            techniques: item.techniques.map(function (t) { return t.id; }) });
        }, function () { showToast("Campaign created: open the Campaigns tab to track it"); }, "Couldn't create the campaign");
      }));
    }
    if (hasApi("intel_case")) {
      acts.appendChild(button("", "file", "Save to case", function () {
        apiCall(function () { return state.api.intel_case(item.id, state.versionId); }, function (res) {
          showToast("Case opened: " + res.case.name + ". Find it in the Cases tab");
        }, "Couldn't open a case");
      }));
    }
    if (item.ioc_count) acts.appendChild(button("", "scan", "Hunt the " + plural(item.ioc_count, "IOC"), function () { intelHuntIocs(item); }));
    if (opts && opts.read && item.kind === "news") acts.appendChild(button("", "file", "Read article", function () { newsOpenFromIntel(item.id); }));
    if (opts && opts.intel) acts.appendChild(button("", "target", "Open in Intel feed", function () { intelOpenFromNews(item.id); }));
    if (aiReady() && hasApi("ai_draft_rule")) {
      acts.appendChild(button("", "edit", "Draft rule with AI", function () {
        openAiDraft({ intel_id: item.id }, "Draft a rule for " + String(item.title || item.id).slice(0, 80));
      }));
    }
    if (item.url && hasApi("intel_open_link")) {
      var vs = button(item.kind === "news" ? "" : "button-ghost", "send", "View source", function () {
        apiCall(function () { return state.api.intel_open_link(item.id, item.url); }, function () {}, "Couldn't open the source");
      });
      vs.classList.add("intel-view-source");
      vs.title = "Open " + item.url + " in your browser";
      acts.appendChild(vs);
    }
    host.appendChild(acts);
    if (!item.can_plan && item.plan_note) host.appendChild(el("p", "tool-note is-warning intel-plan-note", item.plan_note));
    return acts;
  }

  function intelSection(host, title, meta) {
    var sec = el("section", "hyp-section");
    var h = el("div", "case-sec-head");
    h.appendChild(el("h3", "hyp-h", title));
    if (meta) h.appendChild(el("span", "camp-item-meta", meta));
    sec.appendChild(h);
    host.appendChild(sec);
    return sec;
  }

  function intelTechniques(host, item) {
    var v = currentVersion();
    var sec = intelSection(host, "Techniques (" + item.techniques.length + ")",
      item.techniques.length ? item.huntable + " of " + item.techniques.length + " can be hunted on " + (v ? v.label : "this platform") : "");
    if (!item.techniques.length) {
      sec.appendChild(el("p", "tool-note", item.kind === "news" ? "No technique, keyword or threat actor that maps to ATT&CK was found in the text."
        : "No technique could be inferred."));
      return;
    }
    var groups = {};
    item.techniques.forEach(function (t) { (groups[t.how] = groups[t.how] || []).push(t); });
    INTEL_HOW_ORDER.forEach(function (how) {
      var ts = groups[how];
      if (!ts) return;
      var g = el("div", "intel-how");
      g.appendChild(el("p", "intel-how-label is-" + how, ts[0].how_label));
      var row = el("div", "intel-techs");
      ts.forEach(function (t) {
        var b = el("button", "actor-ttp intel-ttp" + (t.queries || t.via_queries ? " is-huntable" : ""));
        b.type = "button";
        b.appendChild(el("span", "detail-id", t.id));
        b.appendChild(el("span", "actor-ttp-name", t.name));
        b.appendChild(el("span", "actor-ttp-q", t.queries ? plural(t.queries, "query", "queries")
          : t.via_queries ? plural(t.via_queries, "query", "queries") + " via " + t.via.join(", ") : "no query"));
        b.title = t.why + (t.queries ? ". Open " + t.id + " and its queries" : "");
        b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.via && t.via.length && !t.queries ? t.via[0] : t.id, true); });
        row.appendChild(b);
      });
      g.appendChild(row);
      sec.appendChild(g);
    });
  }

  function intelRules(host, item) {
    var cves = item.kind === "cve" ? [item.id] : (item.cves || []);
    if (!cves.length) return;
    var sec = intelSection(host, "Sigma rules for " + (cves.length === 1 ? cves[0] : "its CVEs"), item.rules.length ? plural(item.rules.length, "rule") : "");
    if (!item.rules.length) {
      var p = el("p", "tool-note", "No Sigma rule names " + (cves.length === 1 ? "this CVE" : "these CVEs") + " yet. SigmaHQ keeps exploit rules by CVE in rules-emerging-threats; " +
        "add that folder as a repository and Artemis matches them here.");
      sec.appendChild(p);
      if (hasApi("sync_sources")) sec.appendChild(button("button-ghost", "retry", "Add SigmaHQ emerging-threat rules…", function () { openSync(null, Object.assign({}, EMERGING_SIGMA)); }));
      return;
    }
    var ul = el("ul", "intel-rules");
    item.rules.forEach(function (r) {
      var li = el("li", "intel-rule");
      li.appendChild(el("span", "intel-rule-title", r.title));
      li.appendChild(el("span", "camp-item-meta", [r.cve, r.level, r.source === "sigmahq" ? "SigmaHQ" : r.source === "mine" ? "your rule" : r.source,
        r.converts ? "runs on " + item.platform : (r.reason || "doesn't convert to " + item.platform)].filter(Boolean).join(" · ")));
      ul.appendChild(li);
    });
    sec.appendChild(ul);
  }

  function intelFacts(host, item) {
    var facts = el("dl", "case-kv actor-facts intel-facts");
    function add(k, v) { if (!v) return; facts.appendChild(el("dt", null, k)); facts.appendChild(el("dd", null, v)); }
    if (item.kev) {
      add("CISA KEV", "Added " + item.kev.date_added + (item.kev.due ? ", federal due date " + item.kev.due : "") +
        (String(item.kev.ransomware).toLowerCase() === "known" ? ". Used in ransomware campaigns." : "."));
      add("Required action", item.kev.action);
    }
    if (item.epss) add("EPSS", (item.epss.score * 100).toFixed(2) + "% chance of exploitation in 30 days; higher than " + Math.round(item.epss.percentile * 100) + "% of CVEs" + (item.epss.date ? " (" + item.epss.date + ")" : ""));
    if (item.cvss) add("CVSS " + (item.cvss.version || ""), item.cvss.score + " " + (item.cvss.severity || "") + (item.cvss.vector ? " · " + item.cvss.vector : ""));
    if (item.cwes && item.cwes.length) add("Weakness", item.cwes.join(", "));
    if (item.products && item.products.length) add("Affected", item.products.slice(0, 6).map(function (p) {
      var v = String(p[0] || ""), pr = String(p[1] || "");
      return v && pr.toLowerCase().split(" ")[0] === v.toLowerCase().split(" ")[0] ? pr : [v, pr].filter(Boolean).join(" ");
    }).join("; "));
    else if (item.vendor || item.product) add("Affected", [item.vendor, item.product].filter(Boolean).join(" "));
    if (item.first_seen || item.last_seen) add("Active", [item.first_seen, item.last_seen].filter(Boolean).join(" to "));
    add("Published", intelDate(item.published) + (item.updated && intelDate(item.updated) !== intelDate(item.published) ? ", updated " + intelDate(item.updated) : ""));
    if (item.author) add("Author", item.author);
    if (item.sector_labels && item.sector_labels.length) add("Industries", item.sector_labels.join(", "));
    if (item.country_names && item.country_names.length) add("Countries", item.country_names.slice(0, 12).join(", "));
    if (facts.children.length) host.appendChild(facts);
  }

  function intelPriority(host, item) {
    var box = el("div", "intel-priority");
    box.appendChild(intelScoreChip(item.score));
    var t = el("div", "intel-priority-text");
    t.appendChild(el("p", "intel-priority-title", item.score >= 70 ? "High priority" : item.score >= 45 ? "Medium priority" : "Low priority"));
    if (item.reasons && item.reasons.length) {
      var ul = el("ul", "intel-reasons");
      item.reasons.forEach(function (r) { ul.appendChild(el("li", null, r)); });
      t.appendChild(ul);
    } else t.appendChild(el("p", "tool-note", "Nothing marks it as urgent for your environment yet. Add your products in Settings > Threat intel feeds > My environment."));
    box.appendChild(t);
    host.appendChild(box);
  }

  function intelChips(host, item) {
    if (item.actors && item.actors.length) {
      var sa = intelSection(host, "Threat actors");
      var al = el("div", "actor-aliases");
      item.actors.forEach(function (a) {
        var b = el("button", "actor-alias intel-chip", a.name + (a.matched && a.matched !== a.name ? " (" + a.matched + ")" : ""));
        b.type = "button";
        b.title = "Open " + a.name + " in Threat actors";
        b.addEventListener("click", function () { av.currentId = a.id; setView("actors"); });
        al.appendChild(b);
      });
      sa.appendChild(al);
    }
    if (item.related && item.related.length) {
      var sr = intelSection(host, item.kind === "cve" ? "Reported in" : "CVEs it names");
      var ul = el("div", "actor-aliases");
      item.related.forEach(function (r) {
        var b = el("button", "actor-alias intel-chip" + (r.kev ? " is-kev" : ""), (r.kind === "cve" ? r.id + (r.title && r.title !== r.id ? " · " + r.title : "") : r.title) + (r.kev ? " · KEV" : ""));
        b.type = "button";
        if (r.kind === "cve" && !r.in_feed) { b.disabled = true; b.title = "Not in the feed (older than the CVE retention, or not pulled yet)"; }
        b.addEventListener("click", function () { if (r.kind === "news") newsOpenFromIntel(r.id); else { if (state.view !== "intel") setView("intel"); intelOpen(iv, r.id); } });
        ul.appendChild(b);
      });
      sr.appendChild(ul);
    }
    if (item.ioc_count) {
      var si = intelSection(host, "Indicators", plural(item.ioc_count, "IOC"));
      si.appendChild(el("p", "tool-note", Object.keys(item.ioc_counts || {}).map(function (k) {
        return item.ioc_counts[k] + " " + (IOC_KIND_LABELS[k] || k); }).join(" · ")));
    }
  }

  function renderIntelItem() {
    var body = iv.body;
    if (!body) return;
    body.textContent = "";
    var it = iv.item;
    if (!it) { intelEmpty(body, iv.res, "items"); return; }
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("p", "intel-kicker", [({ cve: "CVE", campaign: "Campaign", news: "News" })[it.kind],
      it.kind === "cve" ? it.id : it.source_label].filter(Boolean).join(" · ")));
    titles.appendChild(el("h2", "camp-name", it.title));
    head.appendChild(titles);
    body.appendChild(head);
    intelActions(it, body, { read: true });
    intelPriority(body, it);
    intelFacts(body, it);
    if (it.summary) body.appendChild(el("p", "actor-desc intel-summary", it.summary));
    intelRules(body, it);
    intelTechniques(body, it);
    intelChips(body, it);
  }

  EXTRA_VIEWS.intel = {
    key: "f",
    main: function () { return els.intelView; },
    show: function () { if (!iv.built) buildIntelView(); else if (iv.stale || !iv.res) intelLoad(iv, true); else { renderIntelSide(); renderIntelItem(); } },
    onVersion: function () { if (iv.built) intelLoad(iv, true); },
    onKey: function (e) { intelKey(iv, e); }
  };

  function intelKey(v, e) {
    if (isTyping(e.target) || !v.res || !v.res.items.length) return;
    if (e.key !== "j" && e.key !== "k" && e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !(v.listEl && v.listEl.contains(e.target))) return;
    e.preventDefault();
    var ids = v.res.items.map(function (r) { return r.id; });
    var i = ids.indexOf(v.currentId);
    i = Math.max(0, Math.min(ids.length - 1, i + (e.key === "j" || e.key === "ArrowDown" ? 1 : -1)));
    intelOpen(v, ids[i]);
    var row = v.listEl.querySelector('[data-id="' + cssEscape(ids[i]) + '"]');
    if (row) { row.scrollIntoView({ block: "nearest" }); if (v.listEl.contains(e.target)) row.focus(); }
  }

  /* -- News tab: read the articles, then hunt for what they describe -- */

  function buildNewsView() {
    var parts = toolLayout(els.newsView, { title: "News",
      sub: "Read security news and research. Artemis finds the techniques, actors, CVEs and IOCs in each article and builds the hunt plan." });
    nv.side = parts.side;
    nv.body = parts.body;
    nv.built = true;
    if (!hasApi("intel_list")) { desktopOnly(parts.body, "The News reader"); return; }
    nv.statusHost = el("div", "intel-status-row");
    parts.side.appendChild(nv.statusHost);
    parts.side.appendChild(intelSearch(nv, "Search the news", "Search the news"));
    nv.controls = el("div", "intel-controls");
    parts.side.appendChild(nv.controls);
    nv.listEl = el("div", "camp-list intel-list news-list");
    nv.listEl.setAttribute("role", "list");
    parts.side.appendChild(nv.listEl);
    if (hasApi("intel_info")) {
      Promise.resolve(state.api.intel_info()).then(function (r) { if (r && !r.error) { nv.feeds = r.feeds || []; if (nv.res) renderNewsSide(); } }, function () {});
    }
    intelLoad(nv);
  }

  function renderNewsSide() {
    intelStatusLine(nv.statusHost, nv.res, function () { intelRefresh(["rss"]); });
    var c = nv.controls;
    c.textContent = "";
    var sel = el("select", "input intel-feed-select");
    sel.setAttribute("aria-label", "Feed");
    var all = el("option", null, "All feeds");
    all.value = "";
    sel.appendChild(all);
    nv.feeds.filter(function (f) { return f.enabled; }).forEach(function (f) {
      var o = el("option", null, f.name);
      o.value = f.id;
      o.selected = nv.filters.source === f.id;
      sel.appendChild(o);
    });
    sel.addEventListener("change", function () { nv.filters.source = sel.value; intelLoad(nv); });
    c.appendChild(sel);
    intelSeg(c, "Period", INTEL_DAYS, nv.filters.days, function (d) { nv.filters.days = d; intelLoad(nv); });
    var tg = el("div", "intel-toggles");
    intelToggle(tg, "Unread", nv.filters.unread, "Articles you haven't opened", function (on) { nv.filters.unread = on; intelLoad(nv); });
    intelToggle(tg, "Huntable", !!nv.filters.huntable, "Only articles Artemis can build a hunt plan for", function (on) { nv.filters.huntable = on; renderNewsRows(); });
    intelMineToggles(tg, nv);
    c.appendChild(tg);
    renderNewsRows();
  }

  function newsHuntable(r) { return r.techniques > 0 || r.ioc_count > 0 || (r.cves && r.cves.length > 0); }

  function renderNewsRows() {
    var host = nv.listEl;
    if (!host) return;
    host.textContent = "";
    var res = nv.res;
    if (!res) return;
    var rows = res.items.filter(function (r) { return !nv.filters.huntable || newsHuntable(r); });
    if (!rows.length) { host.appendChild(el("p", "tool-note", res.empty ? "Nothing pulled yet: refresh above." : "No article matches.")); return; }
    rows.forEach(function (r) {
      var b = el("button", "camp-item intel-item news-item" + (r.id === nv.currentId ? " is-selected" : "") + (r.read ? "" : " is-unread"));
      b.type = "button";
      b.dataset.id = r.id;
      b.setAttribute("role", "listitem");
      b.appendChild(el("span", "camp-item-name news-item-title", r.title));
      b.appendChild(el("span", "camp-item-meta", [r.source_label, intelDate(r.date), r.new ? "new" : ""].filter(Boolean).join(" · ")));
      var bd = el("span", "intel-badges");
      if (newsHuntable(r)) { var hp = el("span", "intel-badge is-plan", "Hunt plan"); hp.title = "Artemis can build a hunt plan for this article"; bd.appendChild(hp); }
      if (r.cves && r.cves.length) bd.appendChild(el("span", "intel-badge", r.cves.length === 1 ? r.cves[0] : plural(r.cves.length, "CVE")));
      if (r.actors && r.actors.length) bd.appendChild(el("span", "intel-badge is-actor", r.actors.join(", ")));
      if (r.ioc_count) bd.appendChild(el("span", "intel-badge is-ioc", r.ioc_count + " IOCs"));
      var mine = r.mine || {};
      (mine.sectors || []).concat(mine.places || []).slice(0, 3).forEach(function (m) { bd.appendChild(el("span", "intel-badge is-mine", m)); });
      b.appendChild(bd);
      b.addEventListener("click", function () { intelOpen(nv, r.id); });
      host.appendChild(b);
    });
    if (res.total > res.items.length) host.appendChild(button("button-ghost", "plus", "Show more of " + res.total, function () { nv.limit += 200; intelLoad(nv, true); }));
  }

  function newsOpenFromIntel(id) {
    setView("news");
    nv.filters.days = 0;
    nv.filters.source = "";
    nv.currentId = id;
    if (nv.built) intelLoad(nv, true);
  }

  function intelOpenFromNews(id) {
    iv.filters.kind = "all";
    iv.filters.days = 0;
    iv.currentId = id;
    setView("intel");
    if (iv.built) intelLoad(iv, true);
  }

  function renderArticle(host, art) {
    var wrap = el("article", "news-article");
    (art.blocks || []).forEach(function (b) {
      var tag = b.t === "h" ? "h3" : b.t === "li" ? "p" : b.t === "pre" ? "pre" : b.t === "quote" ? "blockquote" : "p";
      var n = el(tag, "news-" + (b.t || "p"), b.text);
      wrap.appendChild(n);
    });
    host.appendChild(wrap);
  }

  function renderNewsItem() {
    var body = nv.body;
    if (!body) return;
    body.textContent = "";
    var it = nv.item;
    if (!it) { intelEmpty(body, nv.res, "articles"); return; }
    var read = el("div", "news-reader");
    read.appendChild(el("p", "intel-kicker", [it.source_label, intelDate(it.published), it.author].filter(Boolean).join(" · ")));
    read.appendChild(el("h2", "news-title", it.title));
    if (it.url) {
      var srcLine = el("p", "news-source");
      srcLine.appendChild(el("span", null, "Source: "));
      var sl = el("button", "link-button", it.url);
      sl.type = "button";
      sl.title = "View the original article in your browser";
      sl.addEventListener("click", function () { apiCall(function () { return state.api.intel_open_link(it.id, it.url); }, function () {}, "Couldn't open the source"); });
      srcLine.appendChild(sl);
      read.appendChild(srcLine);
    }
    intelActions(it, read, { intel: true });
    var found = el("div", "news-found");
    found.appendChild(el("p", "news-found-title", "Found in this article"));
    var chips = el("div", "actor-aliases");
    (it.techniques || []).slice(0, 14).forEach(function (t) {
      var b = el("button", "actor-alias intel-chip", t.id + " " + t.name);
      b.type = "button";
      b.title = t.how_label + ": " + t.why;
      b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.via && t.via.length && !t.queries ? t.via[0] : t.id, true); });
      chips.appendChild(b);
    });
    (it.actors || []).forEach(function (a) { chips.appendChild(el("span", "actor-alias is-tool", a.name)); });
    (it.related || []).forEach(function (r) { chips.appendChild(el("span", "actor-alias" + (r.kev ? " is-kev" : ""), r.id + (r.kev ? " · KEV" : ""))); });
    if (it.ioc_count) chips.appendChild(el("span", "actor-alias", plural(it.ioc_count, "IOC")));
    if (!chips.children.length) found.appendChild(el("p", "tool-note", "Nothing to hunt for was found in the text yet" +
      (it.article && !it.article.fetched && it.url ? ". The feed may carry only a summary: fetch the full article." : ".")));
    else found.appendChild(chips);
    if (it.reasons && it.reasons.length) found.appendChild(el("p", "tool-note", "Why it matters: " + it.reasons.join("; ")));
    read.appendChild(found);
    var art = it.article;
    var short = !art || !(art.blocks || []).length || (art.blocks || []).reduce(function (n, b) { return n + b.text.length; }, 0) < 1500;
    if (it.url && hasApi("intel_article") && (!art || !art.fetched)) {
      var fetchRow = el("div", "tool-actions news-fetch");
      var fb = button(short ? "" : "button-ghost", "download", "Fetch the full article", function () {
        fb.disabled = true;
        setButtonContent(fb, "download", "Fetching…");
        Promise.resolve(state.api.intel_article(it.id, true)).then(function (res) {
          if (!res || res.error) {
            nv.fetchErr[it.id] = (res && res.error) || "no answer";
            if (nv.item && nv.item.id === it.id) renderNewsItem();
            return;
          }
          delete nv.fetchErr[it.id];
          intelOpen(nv, it.id);
        }, function (err) { nv.fetchErr[it.id] = String(err && err.message || err); if (nv.item && nv.item.id === it.id) renderNewsItem(); });
      });
      var failed = nv.fetchErr[it.id];
      if (failed) setButtonContent(fb, "retry", "Try again");
      fetchRow.appendChild(fb);
      if (!failed) fetchRow.appendChild(el("span", "tool-note", short ? "The feed carries only a summary." : "Reads the page from " + (it.url.split("/")[2] || "the site") + "."));
      var fetchAt = read.childNodes.length;
      read.appendChild(fetchRow);
      if (failed) {
        var warn = el("div", "news-fetch-failed");
        warn.setAttribute("role", "alert");
        warn.appendChild(icon("alert"));
        var wt = el("div", "news-fetch-failed-text");
        wt.appendChild(el("strong", null, "Couldn't fetch the full article"));
        wt.appendChild(el("p", null, failed));
        warn.appendChild(wt);
        if (hasApi("intel_open_link")) {
          warn.appendChild(button("", "send", "View source", function () {
            apiCall(function () { return state.api.intel_open_link(it.id, it.url); }, function () {}, "Couldn't open the source");
          }));
        }
        read.insertBefore(warn, read.childNodes[fetchAt] || null);
      }
    }
    if (art && art.blocks && art.blocks.length) renderArticle(read, art);
    else if (it.summary) renderArticle(read, { blocks: [{ t: "p", text: it.summary }] });
    if (art && art.links && art.links.length && hasApi("intel_open_link")) {
      var refs = el("details", "news-links");
      refs.appendChild(el("summary", null, plural(art.links.length, "link") + " in the article"));
      var ul = el("ul");
      art.links.slice(0, 80).forEach(function (u) {
        var li = el("li");
        var a = el("button", "link-button", u);
        a.type = "button";
        a.addEventListener("click", function () { apiCall(function () { return state.api.intel_open_link(it.id, u); }, function () {}, "Couldn't open the link"); });
        li.appendChild(a);
        ul.appendChild(li);
      });
      refs.appendChild(ul);
      read.appendChild(refs);
    }
    body.appendChild(read);
  }

  EXTRA_VIEWS.news = {
    key: "n",
    main: function () { return els.newsView; },
    show: function () { if (!nv.built) buildNewsView(); else if (nv.stale || !nv.res) intelLoad(nv, true); else { renderNewsSide(); renderNewsItem(); } },
    onVersion: function () { if (nv.built && nv.item) intelOpen(nv, nv.currentId, true); },
    onKey: function (e) { intelKey(nv, e); }
  };

  /* -- Settings > Threat intel feeds: sources, keys, news feeds, My environment -- */

  var sw = null;

  function openIntelWin(mode, returnFocus) {
    if (!hasApi("intel_info")) return;
    closePopover(false);
    sw = { mode: mode || "sources", info: null, keys: {}, newFeed: { name: "", url: "" }, busy: false,
           returnFocus: returnFocus || document.activeElement };
    if (!els.intelWin._wired) {
      els.intelWin._wired = true;
      els.intelWin.addEventListener("cancel", function (e) { e.preventDefault(); if (sw && !sw.busy) closeIntelWin(); });
      els.intelWin.addEventListener("keydown", function (e) { if (e.key !== "Escape") trapTab(els.intelWin, e); });
    }
    showDialog(els.intelWin);
    renderIntelWin();
    intelWinLoad();
  }

  function intelWinLoad() {
    Promise.resolve(state.api.intel_info()).then(function (res) {
      if (!sw) return;
      if (!res || res.error) { showToast("Couldn't read the intel settings: " + ((res && res.error) || "no answer"), true); return; }
      sw.info = res;
      if (!sw.products) sw.products = (res.config.products || []).join("\n");
      if (!sw.actors) sw.actors = (res.config.watch_actors || []).join("\n");
      if (!sw.targets) sw.targets = { sectors: (res.config.sectors || []).slice(), regions: (res.config.regions || []).slice(),
                                      countries: (res.config.countries || []).slice() };
      renderIntelWin();
    });
  }

  function closeIntelWin() {
    if (!sw) return;
    var ret = sw.returnFocus;
    sw = null;
    hideDialog(els.intelWin);
    els.intelWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function intelSave(changes, done) {
    apiCall(function () { return state.api.intel_settings(changes); }, function (res) {
      if (sw) { sw.info = res; renderIntelWin(); }
      if (done) done(res);
      intelRefreshViews();
    }, "Couldn't save");
  }

  var INTEL_KEY_FIELDS = {
    nvd: [["nvd", "NVD API key", "Optional. Free from nvd.nist.gov; raises the limit from 5 to 50 requests per 30 seconds."]],
    otx: [["otx", "OTX API key", "From otx.alienvault.com > Settings."]],
    misp: [["misp_url", "MISP address", "https://misp.example.org"], ["misp", "MISP API key", "Your MISP automation key."]],
    gib: [["gib_user", "Group-IB user name (e-mail)", ""], ["gib", "Group-IB API key", "Profile > Security and Access > Personal token."]]
  };

  function renderIntelWin() {
    var d = els.intelWin;
    if (!sw) return;
    d.textContent = "";
    d.appendChild(modalHead("intel-win-title", "Threat intel feeds", sw.mode === "env" ? "My environment" : "Sources, news feeds and API keys",
      function () { if (!sw.busy) closeIntelWin(); }));
    var body = el("div", "modal-body intel-win-body");
    d.appendChild(body);
    var inf = sw.info;
    if (!inf) { body.appendChild(el("p", "tool-note", "Reading the settings…")); return; }
    if (sw.mode === "env") { renderIntelEnv(body, inf); return; }
    var job = inf.job || {};
    var top = el("div", "tool-actions");
    var rb = button("button-primary", "retry", job.running ? "Refreshing" + (job.label ? ": " + job.label : "") + "…" : "Refresh now", function () { intelRefresh(); setTimeout(intelWinLoad, 400); });
    rb.disabled = !!job.running;
    top.appendChild(rb);
    top.appendChild(el("span", "tool-note", "Last refresh " + intelAgo(inf.last_refresh) + ". Keys are kept for this session only, or read from environment variables; they are never saved."));
    body.appendChild(top);
    var list = el("div", "intel-sources");
    inf.sources.forEach(function (s) {
      var row = el("div", "intel-source" + (s.enabled ? " is-on" : ""));
      var lab = el("label", "intel-source-head");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = s.enabled;
      cb.addEventListener("change", function () { var ch = {}; ch[s.id] = cb.checked; intelSave({ sources: ch }); });
      lab.appendChild(cb);
      lab.appendChild(el("span", "intel-source-name", s.label));
      if (s.key) lab.appendChild(el("span", "intel-badge" + (s.key === "required" ? " is-kev" : ""), s.key === "required" ? "API key" : "key optional"));
      row.appendChild(lab);
      row.appendChild(el("p", "field-hint", s.about));
      if (s.fetched) row.appendChild(el("p", "tool-note" + (s.ok === false ? " is-warning" : ""), s.ok === false ? "Failed " + intelAgo(s.fetched) + ": " + s.error
        : "Pulled " + intelAgo(s.fetched) + (s.added ? ": " + s.added + " new" : "")));
      if (s.note && s.ok !== false) row.appendChild(el("p", "tool-note", s.note));
      (INTEL_KEY_FIELDS[s.id] || []).forEach(function (f) {
        var inp = el("input", "input intel-key");
        var secret = f[0] !== "misp_url" && f[0] !== "gib_user";
        inp.type = secret ? "password" : "text";
        inp.autocomplete = "off";
        inp.spellcheck = false;
        var src = inf.keys[f[0]];
        inp.placeholder = src === "environment" ? "Set by " + inf.env[f[0]] : src === "session" ? "Set for this session (type to replace)" : (f[0] === "misp_url" ? (inf.config.misp_url || f[2]) : "");
        if (f[0] === "misp_url" && !src && inf.config.misp_url) inp.value = inf.config.misp_url;
        inp.addEventListener("input", function () { sw.keys[f[0]] = inp.value; });
        row.appendChild(field(f[1], inp, f[0] === "misp_url" ? "" : f[2] + (src ? "" : " Or set " + inf.env[f[0]] + ".")));
      });
      if (INTEL_KEY_FIELDS[s.id]) {
        var kr = el("div", "tool-actions");
        kr.appendChild(button("", "check", "Use for this session", function () {
          var keys = {};
          INTEL_KEY_FIELDS[s.id].forEach(function (f) { if (sw.keys[f[0]] !== undefined) keys[f[0]] = sw.keys[f[0]]; });
          if (keys.misp_url) intelSave({ misp_url: keys.misp_url });
          apiCall(function () { return state.api.intel_set_keys(keys); }, function (res) {
            sw.info = res; sw.keys = {}; renderIntelWin(); showToast("Kept for this session");
          }, "Couldn't keep the key");
        }));
        if (INTEL_KEY_FIELDS[s.id].some(function (f) { return inf.keys[f[0]] === "session"; })) {
          kr.appendChild(button("button-ghost", "close", "Forget", function () {
            var keys = {};
            INTEL_KEY_FIELDS[s.id].forEach(function (f) { keys[f[0]] = ""; });
            apiCall(function () { return state.api.intel_set_keys(keys); }, function (res) { sw.info = res; renderIntelWin(); }, "Couldn't forget the key");
          }));
        }
        row.appendChild(kr);
      }
      list.appendChild(row);
    });
    body.appendChild(list);

    var fs = el("section", "intel-feeds");
    fs.appendChild(el("h3", "hyp-h", "News feeds (RSS and Atom)"));
    fs.appendChild(el("p", "field-hint", "Shown in the News tab and ranked in the Intel feed. Turn a feed off or add your own: a CERT, a vendor blog, your ISAC."));
    var fl = el("div", "intel-feed-list");
    inf.feeds.forEach(function (f, i) {
      var row = el("div", "intel-feed");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = f.enabled;
      cb.setAttribute("aria-label", "Use " + f.name);
      cb.addEventListener("change", function () {
        var feeds = inf.feeds.map(function (x) { return { id: x.id, name: x.name, url: x.url, enabled: x.id === f.id ? cb.checked : x.enabled }; });
        intelSave({ rss: feeds });
      });
      row.appendChild(cb);
      var t = el("div", "intel-feed-text");
      t.appendChild(el("span", "intel-source-name", f.name));
      t.appendChild(el("span", "camp-item-meta", f.url));
      if (f.fetched) t.appendChild(el("span", "camp-item-meta" + (f.ok === false ? " is-warning" : ""), f.ok === false ? "Failed: " + f.error : "Pulled " + intelAgo(f.fetched)));
      row.appendChild(t);
      if (!f.builtin) {
        row.appendChild(iconButton("trash", "Remove " + f.name, function () {
          intelSave({ rss: inf.feeds.filter(function (x) { return x.id !== f.id; }).map(function (x) { return { id: x.id, name: x.name, url: x.url, enabled: x.enabled }; }) });
        }));
      }
      fl.appendChild(row);
    });
    fs.appendChild(fl);
    var add = el("div", "intel-feed-add");
    var nn = el("input", "input");
    nn.placeholder = "Name";
    nn.value = sw.newFeed.name;
    nn.addEventListener("input", function () { sw.newFeed.name = nn.value; });
    var nu = el("input", "input");
    nu.placeholder = "https://example.org/feed.xml";
    nu.value = sw.newFeed.url;
    nu.addEventListener("input", function () { sw.newFeed.url = nu.value; });
    nn.setAttribute("aria-label", "Feed name");
    nu.setAttribute("aria-label", "Feed address");
    add.appendChild(nn);
    add.appendChild(nu);
    add.appendChild(button("", "plus", "Add feed", function () {
      var feeds = inf.feeds.map(function (x) { return { id: x.id, name: x.name, url: x.url, enabled: x.enabled }; });
      feeds.push({ name: sw.newFeed.name, url: sw.newFeed.url.trim(), enabled: true });
      intelSave({ rss: feeds }, function () { if (sw) { sw.newFeed = { name: "", url: "" }; renderIntelWin(); } });
    }));
    fs.appendChild(add);
    body.appendChild(fs);

    var ks = el("section", "intel-feeds");
    ks.appendChild(el("h3", "hyp-h", "Updates and storage"));
    var auto = el("label", "check-row");
    var ac = el("input");
    ac.type = "checkbox";
    ac.checked = inf.config.refresh_on_start;
    ac.addEventListener("change", function () { intelSave({ refresh_on_start: ac.checked }); });
    auto.appendChild(ac);
    auto.appendChild(el("span", null, "Refresh when Artemis starts, if the last refresh is more than 20 hours old"));
    ks.appendChild(auto);
    var grid = el("div", "intel-retention");
    [["cve", "Keep CVEs (days)"], ["news", "Keep news (days)"], ["campaign", "Keep campaigns (days)"]].forEach(function (r) {
      var n = el("input", "input");
      n.type = "number";
      n.min = 1;
      n.max = 3650;
      n.value = inf.config.retention[r[0]];
      n.addEventListener("change", function () { var ch = {}; ch[r[0]] = parseInt(n.value, 10) || 1; intelSave({ retention: ch }); });
      grid.appendChild(field(r[1], n));
    });
    var fd = el("input", "input");
    fd.type = "number";
    fd.min = 1;
    fd.max = 30;
    fd.value = inf.config.first_days;
    fd.addEventListener("change", function () { intelSave({ first_days: parseInt(fd.value, 10) || 3 }); });
    grid.appendChild(field("First refresh looks back (days)", fd));
    ks.appendChild(grid);
    ks.appendChild(el("p", "field-hint", "For a daily refresh without opening Artemis, schedule: python -m artemis --intel-refresh (Task Scheduler or cron). " +
      "Everything is kept in the data folder under intel/."));
    body.appendChild(ks);
  }

  function renderIntelEnv(body, inf) {
    body.appendChild(el("p", "field-hint", "Artemis ranks CVEs and news that name your products and the threat actors you watch first, and the Relevant to me filter shows them."));
    var pt = el("textarea", "input intel-env");
    pt.rows = 9;
    pt.spellcheck = false;
    pt.placeholder = "One product per line, vendor first, e.g.\nMicrosoft Exchange Server\nFortinet FortiOS\nPalo Alto Networks PAN-OS\nCitrix NetScaler";
    pt.value = sw.products || "";
    pt.addEventListener("input", function () { sw.products = pt.value; });
    body.appendChild(field("Products you run", pt, "A line matches when all its words appear in a CVE's vendor and product (CISA KEV, CVE List, NVD CPE) or in a news title."));
    if (hasApi("intel_products_csv")) {
      body.appendChild(button("button-ghost", "upload", "Add products from an asset inventory CSV…", function () {
        apiCall(function () { return state.api.intel_products_csv(); }, function (res) {
          var have = (sw.products || "").split(/\n/).map(function (x) { return x.trim().toLowerCase(); });
          var add = res.products.filter(function (p) { return have.indexOf(p.toLowerCase()) < 0; });
          sw.products = ((sw.products || "").trim() + "\n" + add.join("\n")).trim();
          renderIntelWin();
          showToast(plural(add.length, "product") + " added; save to keep them");
        }, "Couldn't read the CSV");
      }));
    }
    var at = el("textarea", "input intel-env");
    at.rows = 5;
    at.spellcheck = false;
    at.placeholder = "One threat actor per line, e.g.\nAPT28\nLazarus Group\nScattered Spider";
    at.value = sw.actors || "";
    at.addEventListener("input", function () { sw.actors = at.value; });
    body.appendChild(field("Threat actors to watch", at, "Names or aliases, as in the Threat actors tab."));
    intelTargetFields(body, inf);
    var row = el("div", "tool-actions");
    row.appendChild(button("button-primary", "check", "Save", function () {
      var ch = { products: sw.products || "", watch_actors: sw.actors || "" };
      if (sw.targets) { ch.sectors = sw.targets.sectors; ch.regions = sw.targets.regions; ch.countries = sw.targets.countries; }
      intelSave(ch, function (res) {
        showToast("Saved: " + plural((res.config.products || []).length, "product") + " and " + plural((res.config.watch_actors || []).length, "actor"));
        closeIntelWin();
      });
    }));
    row.appendChild(button("button-ghost", "close", "Cancel", closeIntelWin));
    body.appendChild(row);
  }

  function intelTargetFields(body, inf) {
    var cat = inf && inf.targets;
    if (!cat || !sw.targets) return;
    var tg = sw.targets;
    function checks(cls, list, key, idKey) {
      var box = el("div", "intel-target-checks " + cls);
      list.forEach(function (o) {
        var lab = el("label", "intel-target-check");
        var cb = el("input");
        cb.type = "checkbox";
        cb.value = o[idKey];
        cb.checked = tg[key].indexOf(o[idKey]) >= 0;
        cb.addEventListener("change", function () {
          var i = tg[key].indexOf(o[idKey]);
          if (cb.checked && i < 0) tg[key].push(o[idKey]);
          if (!cb.checked && i >= 0) tg[key].splice(i, 1);
        });
        lab.appendChild(cb);
        lab.appendChild(el("span", null, o.label || o.name));
        box.appendChild(lab);
      });
      return box;
    }
    body.appendChild(field("Your industry", checks("is-sectors", cat.sectors, "sectors", "id"),
      "News about these industries ranks higher, and the My industry filter shows only them."));
    body.appendChild(field("Your regions", checks("is-regions", cat.regions, "regions", "id"),
      "Any country in a region you choose counts."));
    var sel = el("select", "input intel-countries");
    sel.multiple = true;
    sel.size = 6;
    sel.setAttribute("aria-label", "Your countries");
    cat.countries.forEach(function (c) {
      var o = el("option", null, c.name);
      o.value = c.code;
      o.selected = tg.countries.indexOf(c.code) >= 0;
      sel.appendChild(o);
    });
    sel.addEventListener("change", function () {
      tg.countries = Array.prototype.filter.call(sel.options, function (o) { return o.selected; }).map(function (o) { return o.value; });
    });
    body.appendChild(field("Your countries", sel, "Hold Ctrl (Cmd on a Mac) to pick more than one. Articles that name them, or name a threat actor that targets them, match My region."));
  }

  function intelImportFiles() {
    apiCall(function () { return state.api.intel_import_files(); }, function (res) {
      var ok = res.files.filter(function (f) { return !f.error; });
      var bad = res.files.filter(function (f) { return f.error; });
      showToast((ok.length ? "Imported " + ok.map(function (f) { return f.name + (f.added ? " (" + f.added + " items)" : ""); }).join(", ") : "Nothing imported") +
        (bad.length ? ". Not read: " + bad.map(function (f) { return f.name + ": " + f.error; }).join("; ") : ""), bad.length > 0 && !ok.length);
      intelRefreshViews();
    }, "Import failed");
  }

  function intelDigest(fmt) {
    var f = state.view === "intel" ? iv.filters : {};
    apiCall(function () { return state.api.intel_digest(state.versionId, fmt, f, 40); }, function (res) {
      if (res.path) showToast("Saved " + res.path);
    }, "Couldn't save the digest");
  }

  function intelSettingsItems(item) {
    var out = [];
    if (!hasApi("intel_info")) return out;
    out.push(item("retry", "Refresh the intel feeds now", "Pull new CVEs, CISA KEV, EPSS, ATT&CK campaigns and news from every source that is on",
      function () { closePopover(true); intelRefresh(); }));
    out.push(item("target", "Choose sources, news feeds and API keys\u2026", "Turn sources on or off, add RSS feeds, enter NVD, OTX, MISP or Group-IB keys for this session",
      function () { closePopover(false); openIntelWin("sources", els.settingsButton); }));
    out.push(item("filter", "My environment: products and actors to watch\u2026", "Rank CVEs for the products you run and news about the actors you track first",
      function () { closePopover(false); openIntelWin("env", els.settingsButton); }));
    out.push(item("upload", "Import saved feed files (offline)\u2026", "KEV, EPSS, CVE, NVD, ATT&CK, RSS, OTX or MISP files, or an intel pack from another Artemis",
      function () { closePopover(true); intelImportFiles(); }));
    out.push(item("download", "Export the feed for an offline Artemis", "One .artemis-intel.gz file with every CVE, campaign and article (no keys)",
      function () { closePopover(true); apiCall(function () { return state.api.intel_pack_export(); }, function (res) { showToast("Saved " + res.path); }, "Export failed"); }));
    out.push(item("file", "Save the intel digest as PDF", "The 40 highest-priority items with why each matters",
      function () { closePopover(true); intelDigest("pdf"); }));
    out.push(item("file", "Save the intel digest as Markdown", "The same digest as a .md file to paste into a ticket or a chat",
      function () { closePopover(true); intelDigest("md"); }));
    return out;
  }

  /* ---------- Tool window: AI assistant, AI drafts and briefings, rule quality, backtest, rule health ---------- */
  var tw = null;   // the open tool window: { kind, title, kicker, render(body), busy, returnFocus }
  var ai = { info: null };

  function aiLoad() {
    if (!hasApi("ai_info")) return Promise.resolve(null);
    return Promise.resolve(state.api.ai_info()).then(function (res) {
      if (res && !res.error) ai.info = res;
      return ai.info;
    }, function () { return null; });
  }

  function aiReady() { return !!(ai.info && ai.info.ready); }

  function openToolWin(opts) {
    closePopover(false);
    tw = { kicker: opts.kicker || "", title: opts.title || "", render: opts.render, busy: false,
           returnFocus: opts.returnFocus || document.activeElement, data: opts.data || {} };
    var d = els.toolWin;
    if (!d._wired) {
      d._wired = true;
      d.addEventListener("cancel", function (e) { e.preventDefault(); if (tw && !tw.busy) closeToolWin(); });
      d.addEventListener("keydown", function (e) { if (e.key !== "Escape") trapTab(d, e); });
    }
    showDialog(d);
    renderToolWin();
  }

  function renderToolWin() {
    var d = els.toolWin;
    if (!tw) return;
    var keep = d.querySelector(".modal-body");
    var scroll = keep ? keep.scrollTop : 0;
    d.textContent = "";
    d.appendChild(modalHead("tool-win-title", tw.kicker, tw.title, function () { if (!tw.busy) closeToolWin(); }));
    var body = el("div", "modal-body tool-win-body");
    d.appendChild(body);
    tw.render(body, tw.data);
    body.scrollTop = scroll;
  }

  function closeToolWin() {
    if (!tw) return;
    var ret = tw.returnFocus;
    tw = null;
    hideDialog(els.toolWin);
    els.toolWin.textContent = "";
    if (ret && ret.focus && document.contains(ret)) ret.focus({ preventScroll: true });
  }

  function codeBox(label, text, langClass) {
    var wrap = el("div", "query-block");
    var bar = el("div", "query-bar");
    bar.appendChild(el("span", "lang-badge " + (langClass || ""), label));
    bar.appendChild(el("span", "query-meta", plural(text ? text.split("\n").length : 0, "line")));
    var copy = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(copy, text, "copy", "Copy"); });
    copy.setAttribute("aria-label", "Copy " + label);
    bar.appendChild(copy);
    wrap.appendChild(bar);
    var pre = el("pre", "query", text);
    pre.tabIndex = 0;
    wrap.appendChild(pre);
    return wrap;
  }

  function markdownBlocks(host, md) {
    var art = el("div", "ai-text");
    var list = null;
    String(md || "").split("\n").forEach(function (line) {
      var t = line.replace(/\*\*([^*]+)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1");
      if (/^\s*[-*]\s+/.test(t)) {
        if (!list) { list = el("ul", "ai-list"); art.appendChild(list); }
        list.appendChild(el("li", null, t.replace(/^\s*[-*]\s+/, "")));
        return;
      }
      list = null;
      if (/^#{1,4}\s+/.test(t)) art.appendChild(el("h4", "ai-h", t.replace(/^#{1,4}\s+/, "")));
      else if (/^\s*\d+[.)]\s+/.test(t)) art.appendChild(el("p", "ai-num", t.trim()));
      else if (t.trim()) art.appendChild(el("p", null, t.trim()));
    });
    host.appendChild(art);
  }

  /* -- Rule quality -- */
  function qualityPanel(host, q) {
    var box = el("div", "quality-panel is-" + String(q.grade || "").toLowerCase());
    var head = el("div", "quality-head");
    head.appendChild(el("span", "quality-score", String(q.score)));
    var t = el("div", "quality-titles");
    t.appendChild(el("p", "quality-grade", q.grade + " rule quality"));
    t.appendChild(el("p", "camp-item-meta", q.passed + " of " + q.total + " checks pass. The score comes from fixed checks, not from AI."));
    head.appendChild(t);
    box.appendChild(head);
    if (q.fixes && q.fixes.length) {
      box.appendChild(el("p", "quality-sub", "Suggested fixes"));
      var ul = el("ul", "quality-fixes");
      q.fixes.slice(0, 6).forEach(function (f) { ul.appendChild(el("li", null, f)); });
      box.appendChild(ul);
    }
    var det = el("details", "quality-checks");
    det.appendChild(el("summary", null, "All checks"));
    var ul2 = el("ul", null);
    (q.checks || []).forEach(function (c) {
      var li = el("li", c.ok ? "is-ok" : "is-bad");
      li.appendChild(icon(c.ok ? "check" : "alert"));
      li.appendChild(el("span", null, c.title + (c.detail ? " (" + c.detail + ")" : "")));
      ul2.appendChild(li);
    });
    det.appendChild(ul2);
    box.appendChild(det);
    host.appendChild(box);
  }

  function openQuality(text, targetId, title, event) {
    openToolWin({ kicker: "Rule quality", title: title || "Rule quality", render: function (body, dt) {
      if (!dt.res) { body.appendChild(el("p", "tool-note", "Scoring…")); return; }
      if (dt.res.error) { body.appendChild(el("p", "tool-note is-warning", dt.res.error)); return; }
      qualityPanel(body, dt.res);
    } });
    Promise.resolve(state.api.rule_quality(text, targetId || null, event || null)).then(function (res) {
      if (!tw) return;
      tw.data.res = res || { error: "no answer" };
      renderToolWin();
    });
  }

  /* -- Backtest -- */
  function backtestPanel(host, r, ctx) {
    var box = el("div", "backtest-panel is-" + r.verdict);
    box.appendChild(el("p", "backtest-summary", r.summary));
    var facts = el("dl", "case-kv intel-facts");
    [["Hits", (r.truncated ? "at least " : "") + r.count], ["Per day", perDay(r.per_day_avg)], ["Window", r.window_label]].forEach(function (f) {
      facts.appendChild(el("dt", null, f[0]));
      facts.appendChild(el("dd", null, f[1]));
    });
    box.appendChild(facts);
    if (r.per_day && r.per_day.length) {
      var max = Math.max.apply(null, r.per_day.map(function (d) { return d.count; }));
      var bars = el("div", "backtest-bars");
      bars.setAttribute("role", "img");
      bars.setAttribute("aria-label", "Hits per day");
      r.per_day.forEach(function (d) {
        var b = el("span", "backtest-bar");
        b.style.height = Math.max(4, Math.round(60 * d.count / max)) + "px";
        b.title = d.day + ": " + d.count;
        bars.appendChild(b);
      });
      box.appendChild(bars);
    }
    if (r.exclusions && r.exclusions.length) {
      box.appendChild(el("p", "quality-sub", "Exclusions to review (add them only if the value is known good)"));
      r.exclusions.forEach(function (x) {
        var row = el("div", "backtest-excl");
        row.appendChild(el("span", null, x.column + " = " + x.value + "  \u00b7  " + x.count + " hits (" + Math.round(100 * x.share) + "%)"));
        row.appendChild(codeBox("Exclusion", x.clause, "lang-generic"));
        box.appendChild(row);
      });
    }
    if (r.noisy && r.noisy.length) {
      var det = el("details", "quality-checks");
      det.appendChild(el("summary", null, "Noisiest values by column"));
      var tbl = el("table", "backtest-table");
      r.noisy.forEach(function (n) {
        var tr = el("tr");
        tr.appendChild(el("th", null, n.column));
        tr.appendChild(el("td", null, n.values.map(function (v) { return v.value + " (" + v.count + ")"; }).join(", ")));
        tbl.appendChild(tr);
      });
      det.appendChild(tbl);
      box.appendChild(det);
    }
    host.appendChild(box);
    aiTuneBox(box, r, ctx);
  }

  function runBacktest(targetId, query, done) {
    Promise.resolve(state.api.backtest(targetId, query, 30)).then(function (res) { done(res || { error: "no answer" }); },
      function (err) { done({ error: String(err && err.message || err) }); });
  }

  function openBacktest(targetId, query, title) {
    openToolWin({ kicker: "Backtest", title: title || "Backtest", render: function (body, dt) {
      body.appendChild(el("p", "field-hint", "Runs the query read-only over the last 30 days on your connected platform (up to 1,000 rows), then shows how often it would have fired and which values make most of the hits."));
      if (!dt.res) { body.appendChild(el("p", "tool-note", "Running the backtest…")); return; }
      if (dt.res.error) {
        body.appendChild(el("p", "tool-note is-warning", dt.res.error));
        if (dt.res.need) body.appendChild(button("button-primary", "plug", "Connect " + livePlatform(dt.res.need).label + "\u2026", function () {
          closeToolWin(); openLive({ mode: "connections", platform: dt.res.need });
        }));
        return;
      }
      dt.tune = dt.tune || { targetId: targetId, query: query, res: null };
      backtestPanel(body, dt.res, dt.tune);
    } });
    liveInfo(false).then(function () {
      runBacktest(targetId, query, function (res) { if (tw) { tw.data.res = res; renderToolWin(); } });
    });
  }

  /* -- Rule health (monitor deployed rules) -- */
  var RH_STATUS = { noisy: ["Noisy", "is-bad"], fp: ["Many false positives", "is-bad"], tune: ["Tune", "is-warn"],
                    ok: ["Healthy", "is-ok"], silent: ["Silent", "is-muted"] };

  function openRuleHealth() {
    openToolWin({ kicker: "SIEM and EDR connections", title: "Monitor deployed rules", data: { days: 30 }, render: renderRuleHealth });
    liveInfo(true).then(function () { if (tw) renderToolWin(); });
  }

  function perDay(n) { n = Number(n) || 0; return n >= 100 ? String(Math.round(n)) : n >= 1 ? n.toFixed(1) : n > 0 ? "under 1" : "0"; }

  function renderRuleHealth(body, dt) {
    body.appendChild(el("p", "field-hint", "How often each deployed rule fired, how many of its closed alerts were false positives (where the platform records a verdict), and exclusions to review when one host, user or process makes most of its alerts. Read-only."));
    var conns = (live.info && live.info.connections) || {};
    var row = el("div", "tool-actions");
    var sel = el("select", "input select");
    sel.setAttribute("aria-label", "Period");
    [[7, "Last 7 days"], [30, "Last 30 days"], [90, "Last 90 days"]].forEach(function (o) {
      var op = el("option", null, o[1]);
      op.value = o[0];
      op.selected = dt.days === o[0];
      sel.appendChild(op);
    });
    sel.addEventListener("change", function () { dt.days = parseInt(sel.value, 10) || 30; });
    row.appendChild(sel);
    Object.keys(conns).forEach(function (p) {
      row.appendChild(button("button-primary", "retry", "Read alerts from " + conns[p].label, function () {
        dt.res = null; dt.loading = true; renderToolWin();
        Promise.resolve(state.api.rule_health_live(p, dt.days)).then(function (res) { if (tw) { dt.loading = false; dt.res = res; renderToolWin(); } });
      }));
    });
    row.appendChild(button("", "upload", "Import an alert export (CSV)\u2026", function () {
      Promise.resolve(state.api.rule_health_import(dt.days)).then(function (res) {
        if (!tw || !res || res.cancelled) return;
        dt.res = res; renderToolWin();
      });
    }));
    if (!Object.keys(conns).length) row.appendChild(button("button-ghost", "plug", "Connect a platform\u2026", function () { closeToolWin(); openLive({ mode: "connections" }); }));
    body.appendChild(row);
    if (dt.loading) { body.appendChild(el("p", "tool-note", "Reading alerts…")); return; }
    var res = dt.res;
    if (!res) { body.appendChild(el("p", "tool-note", "Connect Splunk, Elastic, QRadar, Defender XDR or Sentinel, or import a CSV with one row per alert (rule name, and optionally time, verdict, host and user).")); return; }
    if (res.error) { body.appendChild(el("p", "tool-note is-warning", res.error)); return; }
    var rules = res.rules || [];
    var counts = {};
    rules.forEach(function (r) { counts[r.status] = (counts[r.status] || 0) + 1; });
    body.appendChild(el("p", "camp-item-meta", res.source + " \u00b7 " + plural(rules.length, "rule") + " \u00b7 " +
      Object.keys(RH_STATUS).filter(function (k) { return counts[k]; }).map(function (k) { return counts[k] + " " + RH_STATUS[k][0].toLowerCase(); }).join(", ")));
    var list = el("div", "rh-list");
    rules.forEach(function (r) {
      var card = el("div", "rh-rule");
      var top = el("div", "rh-top");
      var st = RH_STATUS[r.status] || ["", ""];
      top.appendChild(el("span", "intel-badge rh-status " + st[1], st[0]));
      top.appendChild(el("span", "rh-name", r.name));
      card.appendChild(top);
      var bits = [plural(r.fires, "alert"), perDay(r.per_day_avg) + " a day"];
      if (r.fp_rate !== null && r.fp_rate !== undefined) bits.push(Math.round(100 * r.fp_rate) + "% false or benign (" + r.fp + " of " + (r.fp + r.tp) + " closed)");
      if (r.last) bits.push("last " + intelDate(r.last));
      card.appendChild(el("p", "camp-item-meta", bits.join(" \u00b7 ")));
      if (r.suggestions && r.suggestions.length) {
        var ul = el("ul", "quality-fixes");
        r.suggestions.forEach(function (s) { ul.appendChild(el("li", null, s.text)); });
        card.appendChild(ul);
      }
      var tops = (r.top || []).filter(function (t) { return t.share >= 0.2; });
      if (tops.length) card.appendChild(el("p", "field-hint", "Most alerts from: " + tops.slice(0, 3).map(function (t) { return t.field + " " + t.value + " (" + Math.round(100 * t.share) + "%)"; }).join(", ")));
      list.appendChild(card);
    });
    body.appendChild(list);
  }

  /* -- AI assistant settings -- */
  function openAiSettings() {
    openToolWin({ kicker: "AI assistant (optional)", title: "AI providers and keys", data: { keys: {}, models: {} }, render: renderAiSettings });
    aiLoad().then(function () { if (tw) renderToolWin(); });
  }

  function renderAiSettings(body, dt) {
    body.appendChild(el("p", "field-hint", "AI is optional: every other feature works without it. With a provider, Artemis can draft a Sigma rule from a CVE, a news article or IOCs, and write a threat briefing from the Intel feed. Nothing is sent until you ask, and you see what will be sent first. Keys are kept for this session only, or read from environment variables; they are never saved."));
    var inf = ai.info;
    if (!inf) { body.appendChild(el("p", "tool-note", "Reading the settings…")); return; }
    var list = el("div", "intel-sources");
    var off = el("label", "intel-source-head ai-off");
    var r0 = el("input");
    r0.type = "radio"; r0.name = "ai-provider"; r0.checked = !inf.provider;
    r0.addEventListener("change", function () { aiSave({ provider: "" }); });
    off.appendChild(r0);
    off.appendChild(el("span", "intel-source-name", "Off (no AI)"));
    var offRow = el("div", "intel-source" + (!inf.provider ? " is-on" : ""));
    offRow.appendChild(off);
    list.appendChild(offRow);
    inf.providers.forEach(function (p) {
      var on = inf.provider === p.id;
      var row = el("div", "intel-source" + (on ? " is-on" : ""));
      var lab = el("label", "intel-source-head");
      var r = el("input");
      r.type = "radio"; r.name = "ai-provider"; r.checked = on;
      r.addEventListener("change", function () { aiSave({ provider: p.id }); });
      lab.appendChild(r);
      lab.appendChild(el("span", "intel-source-name", p.label));
      if (p.key) lab.appendChild(el("span", "intel-badge is-plan", p.key === "session" ? "key for this session" : "key from " + p.env));
      row.appendChild(lab);
      if (on) {
        if (p.needs_key) {
          var k = el("input", "input");
          k.type = "password";
          k.autocomplete = "off";
          k.placeholder = p.key ? "A key is set: paste a new one to replace it" : "Paste the API key";
          k.value = dt.keys[p.id] || "";
          k.addEventListener("input", function () { dt.keys[p.id] = k.value; });
          row.appendChild(field(p.label + " API key", k, p.key_hint + " Or set " + p.env + "."));
          var kr = el("div", "tool-actions");
          kr.appendChild(button("", "check", "Use for this session", function () {
            apiCall(function () { return state.api.ai_set_key(p.id, dt.keys[p.id] || ""); }, function (res) {
              ai.info = res; dt.keys[p.id] = ""; renderToolWin(); aiChanged(); showToast("Key kept in memory for this session");
            }, "Couldn't set the key");
          }));
          if (p.key === "session") kr.appendChild(button("button-ghost", "close", "Forget the key", function () {
            apiCall(function () { return state.api.ai_set_key(p.id, ""); }, function (res) { ai.info = res; renderToolWin(); aiChanged(); }, "Couldn't forget the key");
          }));
          row.appendChild(kr);
        } else {
          var u = el("input", "input");
          u.value = inf.local_url;
          u.spellcheck = false;
          u.addEventListener("change", function () { aiSave({ local_url: u.value }); });
          row.appendChild(field("Server address", u, p.key_hint + " http is allowed only for this computer (localhost)."));
        }
        var m = el("input", "input");
        m.value = p.model || "";
        m.spellcheck = false;
        m.placeholder = "Model name";
        m.setAttribute("list", "ai-models-" + p.id);
        var dl = el("datalist");
        dl.id = "ai-models-" + p.id;
        (dt.models[p.id] || []).forEach(function (x) { var o = el("option"); o.value = x; dl.appendChild(o); });
        m.addEventListener("change", function () { var ch = { models: {} }; ch.models[p.id] = m.value; aiSave(ch); });
        var mf = field("Model", m, "Pick from the list after Check key and list models, or type the model name.");
        mf.appendChild(dl);
        row.appendChild(mf);
        var lr = el("div", "tool-actions");
        lr.appendChild(button("button-ghost", "retry", "Check key and list models", function () {
          apiCall(function () { return state.api.ai_models(p.id); }, function (res) {
            dt.models[p.id] = res.models || [];
            renderToolWin();
            showToast(res.models && res.models.length ? plural(res.models.length, "model") + " available" : "The key works; no model list was returned");
          }, "Check failed");
        }));
        row.appendChild(lr);
      }
      list.appendChild(row);
    });
    body.appendChild(list);
    var envBox = el("div", "ai-env " + (inf.share_environment ? "is-on" : "is-off"));
    var envLab = el("label", "ai-env-head");
    var envCb = el("input");
    envCb.type = "checkbox"; envCb.id = "ai-share-env"; envCb.checked = !!inf.share_environment;
    envCb.addEventListener("change", function () { aiSave({ share_environment: envCb.checked }); });
    envLab.appendChild(envCb);
    envLab.appendChild(el("span", "ai-env-title", "Let AI see my environment (SIEM and EDR logs, hits, live connections, deployed detections)"));
    envLab.appendChild(el("span", "intel-badge " + (inf.share_environment ? "is-warn" : "is-plan"), inf.share_environment ? "On" : "Off"));
    envBox.appendChild(envLab);
    envBox.appendChild(el("p", "field-hint", inf.share_environment
      ? "On: AI triage of live-run hits, false positive tuning from backtests, case evidence and your live connections can be sent to the AI provider. You still see what will be sent before anything goes."
      : "Off (the default): no log rows, hits, case evidence, live connection details or deployed detections are ever sent to the AI. AI still helps with everything else in Artemis: explaining and fixing queries, hunt plans, threat reports, case notes, coverage and the Intel feed."));
    body.appendChild(envBox);
    body.appendChild(el("p", inf.ready ? "tool-note" : "tool-note is-warning",
      inf.ready ? "Ready: " + inf.label + " (" + inf.model + ")." : inf.provider ? "Add the key and the model to use " + inf.label + "." : "AI is off."));
  }

  function aiSave(changes) {
    apiCall(function () { return state.api.ai_settings(changes); }, function (res) {
      ai.info = res;
      renderToolWin();
      aiChanged();
    }, "Couldn't save");
  }

  function aiChanged() {
    if (state.view === "home") renderHome();
    if (state.view === "intel" && iv.built) { renderIntelSide(); renderIntelItem(); }
    if (state.view === "news" && nv.built) renderNewsItem();
    if (iocv.built) renderIocResults();
    if (state.view === "plans" && hyp.built) renderHypothesisSide();
    if (lw && typeof renderLive === "function") renderLive();
  }

  /* -- AI rule draft -- */
  function openAiDraft(source, title) {
    openToolWin({ kicker: "AI rule draft", title: title || "Draft a detection rule", data: { source: source, stage: "preview" }, render: renderAiDraft });
    Promise.resolve(state.api.ai_material(state.versionId, source)).then(function (res) {
      if (!tw) return;
      tw.data.material = res || { error: "no answer" };
      renderToolWin();
    });
  }

  function renderAiDraft(body, dt) {
    var m = dt.material;
    if (!m) { body.appendChild(el("p", "tool-note", "Preparing…")); return; }
    if (m.error) { body.appendChild(el("p", "tool-note is-warning", m.error)); return; }
    if (dt.stage === "preview") {
      body.appendChild(el("p", "field-hint", "This text goes to " + (m.provider || "your AI provider") + (m.model ? " (" + m.model + ")" : "") +
        ". The answer is a draft: Artemis checks it, scores it and converts it for " + ((currentVersion() || {}).label || "your platform") + ", and nothing is saved until you save it."));
      var det = el("details", "quality-checks");
      det.appendChild(el("summary", null, "What will be sent (" + m.chars.toLocaleString() + " characters)"));
      det.appendChild(el("pre", "query ai-material", m.material));
      body.appendChild(det);
      var row = el("div", "tool-actions");
      var go = button("button-primary", "send", "Send to " + (m.provider || "AI"), function () {
        dt.stage = "running"; tw.busy = true; renderToolWin();
        Promise.resolve(state.api.ai_draft_rule(state.versionId, dt.source)).then(function (res) {
          if (!tw) return;
          tw.busy = false; dt.stage = "done"; dt.res = res || { error: "no answer" }; renderToolWin();
        }, function (err) { if (tw) { tw.busy = false; dt.stage = "done"; dt.res = { error: String(err && err.message || err) }; renderToolWin(); } });
      });
      go.disabled = !m.ready;
      row.appendChild(go);
      if (!m.ready) row.appendChild(button("button-ghost", "gear", "Set up a provider\u2026", function () { closeToolWin(); openAiSettings(); }));
      body.appendChild(row);
      return;
    }
    if (dt.stage === "running") { body.appendChild(el("p", "tool-note", "Waiting for " + (m.provider || "the model") + "… this can take a minute.")); return; }
    var r = dt.res;
    if (r.error) {
      body.appendChild(el("p", "tool-note is-warning", r.error));
      body.appendChild(button("", "retry", "Try again", function () { dt.stage = "preview"; renderToolWin(); }));
      return;
    }
    body.appendChild(el("p", "camp-item-meta", "Drafted by " + r.provider + " (" + r.model + "). Review it before you deploy it."));
    if (r.quality) qualityPanel(body, r.quality);
    var errs = (r.lint || []).filter(function (i) { return i.level === "error"; });
    if (errs.length) body.appendChild(el("p", "tool-note is-warning", "Sigma check: " + errs.map(function (i) { return "line " + i.line + ": " + i.message; }).join("; ")));
    body.appendChild(codeBox("Sigma", r.sigma, "lang-sigma"));
    var v = currentVersion();
    if (r.query) body.appendChild(codeBox((v && v.label) || "Query", r.query, "lang-generic"));
    else if (r.unavailable_reason) body.appendChild(el("p", "tool-note", "No " + ((v && v.label) || "platform") + " query: " + r.unavailable_reason));
    var row2 = el("div", "tool-actions");
    if (hasApi("save_sigma")) row2.appendChild(button("button-primary", "edit", "Open in the Sigma editor", function () {
      var techs = tagIds(r.sigma);
      closeToolWin();
      openSigmaEditor({ rule: { text: r.sigma, techniques: techs }, technique: { id: techs[0] || "", name: "" }, asCopy: true });
    }));
    if (r.query && hasApi("backtest")) row2.appendChild(button("", "zoom", "Backtest the query (30 days)", function () {
      openBacktest(state.versionId, r.query, "Backtest: " + (dt.material.title || "AI draft"));
    }));
    body.appendChild(row2);
    if (r.notes) markdownBlocks(body, r.notes);
  }

  /* -- AI briefing -- */
  function openAiBriefing() {
    openToolWin({ kicker: "AI threat briefing", title: "Today's briefing", data: {}, render: function (body, dt) {
      if (!dt.res) {
        body.appendChild(el("p", "field-hint", "Sends the 25 highest-priority items of the Intel feed (with the tab's filters: titles, summaries, why each matters, techniques and links) and your products and watched actors to " + ((ai.info && ai.info.label) || "your AI provider") + ", and shows the briefing it writes."));
        var row = el("div", "tool-actions");
        var go = button("button-primary", "send", dt.loading ? "Writing…" : "Write the briefing", function () {
          dt.loading = true; tw.busy = true; renderToolWin();
          Promise.resolve(state.api.ai_briefing(state.versionId, iv.filters, 25)).then(function (res) {
            if (!tw) return;
            tw.busy = false; dt.loading = false; dt.res = res || { error: "no answer" }; renderToolWin();
          });
        });
        go.disabled = !!dt.loading || !aiReady();
        row.appendChild(go);
        body.appendChild(row);
        return;
      }
      if (dt.res.error) { body.appendChild(el("p", "tool-note is-warning", dt.res.error)); return; }
      body.appendChild(el("p", "camp-item-meta", "Written by " + dt.res.provider + " (" + dt.res.model + ") from " + plural(dt.res.items, "item") + ". Check facts against the sources."));
      var row2 = el("div", "tool-actions");
      var cp = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(cp, dt.res.markdown, "copy", "Copy"); });
      row2.appendChild(cp);
      row2.appendChild(button("button-ghost", "download", "Save as Markdown", function () {
        apiCall(function () { return state.api.save_text("threat-briefing-" + new Date().toISOString().slice(0, 10) + ".md", dt.res.markdown); },
          function (res) { showToast("Saved " + (res.path || "")); }, "Couldn't save");
      }));
      body.appendChild(row2);
      markdownBlocks(body, dt.res.markdown);
    } });
  }

  /* -- More AI helpers (all optional) and the environment safeguard -- */

  function aiEnvShared() { return !!(ai.info && ai.info.share_environment); }

  function aiEnvNote(host, needs) {
    var on = aiEnvShared();
    var p = el("p", "ai-env " + (on ? "is-on" : "is-off"));
    p.appendChild(icon(on ? "alert" : "check"));
    p.appendChild(el("span", null, on ? "Environment shared: SIEM and EDR results in this window can be sent to " + ((ai.info && ai.info.label) || "your AI provider") + "."
      : needs ? "Off: 'Let AI see my environment' is off, so SIEM and EDR results stay on this computer." : "Environment not shared: no SIEM or EDR logs, hits or connections are sent."));
    var ch = el("button", "link-button", "Change");
    ch.type = "button";
    ch.addEventListener("click", function () { closeToolWin(); openAiSettings(); });
    p.appendChild(ch);
    host.appendChild(p);
  }

  function aiByLine(host, res, extra) {
    host.appendChild(el("p", "camp-item-meta", "By " + res.provider + " (" + res.model + ")" + (extra ? ". " + extra : ". Check it before you act on it.")));
  }

  function aiError(host, res) {
    host.appendChild(el("p", "tool-note is-warning", res.error));
    if (res.env_off) host.appendChild(button("", "gear", "Open AI settings", function () { closeToolWin(); openAiSettings(); }));
  }

  // One request, then its result: { kicker, title, intro, sendLabel, call(), render(body, res), material? }
  function openAiTask(o) {
    openToolWin({ kicker: o.kicker, title: o.title, data: {}, render: function (body, dt) {
      if (!dt.res) {
        if (o.intro) body.appendChild(el("p", "field-hint", o.intro));
        if (o.material) {
          var det = el("details", "ai-sent");
          det.appendChild(el("summary", null, "What will be sent (" + o.material.length.toLocaleString("en-US") + " characters)"));
          det.appendChild(el("pre", "ai-material", o.material));
          body.appendChild(det);
        }
        aiEnvNote(body, false);
        var row = el("div", "tool-actions");
        var go = button("button-primary", "send", dt.loading ? "Asking " + ((ai.info && ai.info.label) || "AI") + "\u2026" : o.sendLabel || "Send to " + ((ai.info && ai.info.label) || "AI"), function () {
          dt.loading = true; tw.busy = true; renderToolWin();
          Promise.resolve(o.call()).then(function (res) {
            if (!tw) return;
            tw.busy = false; dt.loading = false; dt.res = res || { error: "no answer" }; renderToolWin();
          }, function (err) { if (tw) { tw.busy = false; dt.loading = false; dt.res = { error: String(err && err.message || err) }; renderToolWin(); } });
        });
        go.disabled = !!dt.loading || !aiReady();
        row.appendChild(go);
        body.appendChild(row);
        return;
      }
      if (dt.res.error) { aiError(body, dt.res); return; }
      o.render(body, dt.res);
    } });
    if (o.auto && aiReady()) {
      var b = els.toolWin.querySelector(".tool-actions .button-primary");
      if (b) b.click();
    }
  }

  function aiMarkdownResult(body, res, fileStem) {
    aiByLine(body, res);
    var row = el("div", "tool-actions");
    var cp = button("button-ghost copy-button", "copy", "Copy", function () { copyWithFeedback(cp, res.markdown, "copy", "Copy"); });
    row.appendChild(cp);
    if (fileStem && hasApi("save_text")) row.appendChild(button("button-ghost", "download", "Save as Markdown", function () {
      apiCall(function () { return state.api.save_text(fileStem + ".md", res.markdown); }, function (r) { showToast("Saved " + (r.path || "")); }, "Couldn't save");
    }));
    body.appendChild(row);
    markdownBlocks(body, res.markdown);
  }

  /* 1. Explain a query */
  function openAiExplain(targetId, query, title) {
    var v = findVersion(targetId);
    openAiTask({ kicker: "Explain with AI", title: title || "Explain this query", auto: true,
      intro: "Sends this query and the platform name (" + (v ? v.label : targetId) + ") and nothing else.",
      material: query, sendLabel: "Explain",
      call: function () { return state.api.ai_explain_query(targetId, query, title || ""); },
      render: function (body, res) { aiMarkdownResult(body, res, null); body.appendChild(codeBox(v ? v.label : "Query", query, "")); } });
  }

  function aiExplainButton(bar, card, version) {
    if (!aiReady() || !hasApi("ai_explain_query") || !card.query || !version) return;
    var b = button("button-ghost", "info", "Explain", function () { openAiExplain(version.id, card.query, card.title); });
    b.title = "Explain this query in plain language with " + ((ai.info && ai.info.label) || "AI");
    b.setAttribute("aria-label", "Explain query with AI: " + card.title);
    bar.appendChild(b);
  }

  /* 2. Hunt plan from a question */
  function aiHuntBox(f) {
    if (!aiReady() || !hasApi("ai_hunt_question")) return;
    var box = el("div", "ai-hunt-box");
    box.appendChild(el("p", "popover-label", "Or ask AI"));
    var ta = el("textarea", "input");
    ta.rows = 3;
    ta.placeholder = "e.g. Is anyone dumping credentials from LSASS after a phishing email?";
    ta.value = hyp.aiQuestion || "";
    ta.addEventListener("input", function () { hyp.aiQuestion = ta.value; });
    box.appendChild(field("Hunt question", ta, "Only the question is sent. Artemis keeps the ATT&CK techniques it knows and builds the plan."));
    var go = button("", "send", hyp.aiBusy ? "Thinking\u2026" : "Plan it with AI", function () {
      if (!String(hyp.aiQuestion || "").trim()) { showToast("Type a question first", true); return; }
      hyp.aiBusy = true; renderHypothesisSide();
      Promise.resolve(state.api.ai_hunt_question(state.versionId, hyp.aiQuestion)).then(function (res) {
        hyp.aiBusy = false;
        if (!res || res.error) { hyp.aiNote = null; renderHypothesisSide(); showToast("AI couldn't plan it: " + ((res && res.error) || "no answer"), true); return; }
        hyp.aiNote = res;
        hyp.mode = "techniques";
        hyp.text = res.techniques.map(function (t) { return t.id; }).join(", ");
        renderHypothesisSide();
        runHypothesis({ ids: res.techniques.map(function (t) { return t.id; }), actor: null, intel: null, statement: res.hypothesis });
      });
    });
    go.disabled = !!hyp.aiBusy;
    box.appendChild(go);
    var n = hyp.aiNote;
    if (n) {
      var ul = el("ul", "ai-list ai-hunt-why");
      n.techniques.forEach(function (t) { ul.appendChild(el("li", null, t.id + " " + t.name + (t.why ? ": " + t.why : ""))); });
      box.appendChild(ul);
      if (n.notes) box.appendChild(el("p", "field-hint", n.notes));
      if (n.unknown && n.unknown.length) box.appendChild(el("p", "field-hint", "Left out (not ATT&CK ids Artemis knows): " + n.unknown.join(", ")));
      box.appendChild(el("p", "camp-item-meta", "Suggested by " + n.provider + " (" + n.model + ")."));
    }
    f.appendChild(box);
  }

  /* 3. Triage live-run hits (needs the environment safeguard) */
  function aiTriageBox(res) {
    var box = el("div", "ai-triage");
    if (!aiReady() || !hasApi("ai_triage") || !res.rows || !res.rows.length) return box;
    var t = lw.triage;
    if (!aiEnvShared()) {
      var off = el("p", "tool-note ai-env is-off");
      off.appendChild(icon("block"));
      off.appendChild(el("span", null, "AI triage is off: these hits are SIEM or EDR data, and 'Let AI see my environment' is off. "));
      var ch = el("button", "link-button", "Change in AI settings");
      ch.type = "button";
      ch.addEventListener("click", function () { closeLive(); openAiSettings(); });
      off.appendChild(ch);
      box.appendChild(off);
      return box;
    }
    if (!t || t === "running") {
      var b = button("", "send", t === "running" ? "Triaging\u2026" : "Triage hits with AI", function () {
        lw.triage = "running"; renderLive();
        Promise.resolve(state.api.ai_triage(lw.version ? lw.version.id : state.versionId,
          { columns: res.columns, rows: res.rows.slice(0, 60), query: res.query }, lw.card ? lw.card.title : "")).then(function (r) {
          if (!lw) return;
          lw.triage = r || { error: "no answer" }; renderLive();
        });
      });
      b.disabled = t === "running";
      b.title = "Sends up to 60 rows and the query to " + ((ai.info && ai.info.label) || "your AI provider") + " (environment sharing is on)";
      box.appendChild(b);
      return box;
    }
    if (t.error) { box.appendChild(el("p", "tool-note is-warning", "Triage: " + t.error)); return box; }
    box.appendChild(el("p", "ai-triage-sum", t.summary));
    var labels = { likely_tp: ["Likely malicious", "is-bad"], likely_fp: ["Likely benign", "is-ok"], unclear: ["Unclear", "is-muted"] };
    var ul = el("ul", "ai-triage-rows");
    t.rows.forEach(function (r) {
      var li = el("li");
      var l = labels[r.verdict];
      li.appendChild(el("span", "intel-badge rh-status " + l[1], "Row " + r.row + ": " + l[0]));
      li.appendChild(el("span", null, r.reason));
      ul.appendChild(li);
    });
    box.appendChild(ul);
    if (t.next_steps && t.next_steps.length) {
      var ns = el("ul", "quality-fixes");
      t.next_steps.forEach(function (s) { ns.appendChild(el("li", null, s)); });
      box.appendChild(el("p", "quality-sub", "Next steps"));
      box.appendChild(ns);
    }
    box.appendChild(el("p", "camp-item-meta", "By " + t.provider + " (" + t.model + ") from " + plural(t.sent_rows, "row") + ". A suggestion, not a verdict: tag the evidence yourself."));
    return box;
  }

  /* 4. Draft the case report */
  function openAiCaseReport(c) {
    Promise.resolve(state.api.ai_case_material(c.id)).then(function (m) {
      if (!m || m.error) { showToast("Couldn't read the case: " + ((m && m.error) || "no answer"), true); return; }
      openAiTask({ kicker: "Case report with AI", title: "Draft the report for " + c.name,
        intro: "Sends the case name, summary, queries, your notes and the timeline. " + (m.evidence_total ?
          (m.evidence_shared ? plural(m.evidence_shared, "evidence row") + " are included (environment sharing is on)."
            : "Its " + plural(m.evidence_total, "evidence row") + " are SIEM or EDR data and are not sent.") : ""),
        material: m.material, sendLabel: "Draft the report",
        call: function () { return state.api.ai_case_report(c.id); },
        render: function (body, res) {
          aiMarkdownResult(body, res, "case-report-" + c.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 40));
          var sum = (res.markdown.split(/^##\s+Summary\s*$/m)[1] || "").split(/^##\s/m)[0].trim();
          if (sum && hasApi("case_save")) {
            body.insertBefore(button("", "check", "Use the summary as the case summary", function () {
              apiCall(function () { return state.api.case_save({ id: c.id, summary: sum.slice(0, 4000) }); }, function () {
                showToast("Case summary updated"); if (typeof caseRefresh === "function") caseRefresh();
              }, "Couldn't update the case");
            }), body.querySelector(".ai-text"));
          }
        } });
    });
  }

  /* 5. Read a threat report */
  function openAiReadReport() {
    openToolWin({ kicker: "Read a threat report with AI", title: "Read a threat report", data: { text: "", url: "" }, render: function (body, dt) {
      if (dt.res && !dt.res.error) { renderAiReport(body, dt.res); return; }
      body.appendChild(el("p", "field-hint", "Open a PDF or text file, paste a link or paste the text. " + ((ai.info && ai.info.label) || "The AI provider") +
        " reads it and lists the techniques, IOCs and hunt ideas; Artemis keeps the ATT&CK techniques it knows and the IOCs that appear in the report."));
      aiEnvNote(body, false);
      var row = el("div", "tool-actions");
      var file = button("button-primary", "upload", dt.loading ? "Reading\u2026" : "Open a PDF or text file\u2026", function () { send({}); });
      file.disabled = !!dt.loading || !aiReady();
      row.appendChild(file);
      body.appendChild(row);
      var u = el("input", "input");
      u.type = "url"; u.placeholder = "https://"; u.value = dt.url;
      u.addEventListener("input", function () { dt.url = u.value; });
      body.appendChild(field("Or a link", u, "Artemis downloads the page and sends its text."));
      var ta = el("textarea", "input");
      ta.rows = 6; ta.value = dt.text;
      ta.addEventListener("input", function () { dt.text = ta.value; });
      body.appendChild(field("Or paste the text", ta));
      var r2 = el("div", "tool-actions");
      var go = button("", "send", "Read it", function () {
        if (String(dt.url).trim()) send({ url: dt.url.trim() });
        else if (String(dt.text).trim()) send({ text: dt.text });
        else showToast("Paste a link or the text, or open a file", true);
      });
      go.disabled = !!dt.loading || !aiReady();
      r2.appendChild(go);
      body.appendChild(r2);
      if (dt.res && dt.res.error) aiError(body, dt.res);
      function send(src) {
        dt.loading = true; tw.busy = true; dt.res = null; renderToolWin();
        Promise.resolve(state.api.ai_read_report(state.versionId, src)).then(function (res) {
          if (!tw) return;
          tw.busy = false; dt.loading = false;
          dt.res = res && res.cancelled ? null : res || { error: "no answer" };
          renderToolWin();
        });
      }
    } });
  }

  function renderAiReport(body, res) {
    body.appendChild(el("h3", "ai-h", res.title));
    aiByLine(body, res, "From " + res.source + ". Check it against the report.");
    if (res.summary) body.appendChild(el("p", "ai-text", res.summary));
    var row = el("div", "tool-actions");
    if (res.techniques.length) row.appendChild(button("button-primary", "zoom", "Build hunt plan (" + plural(res.techniques.length, "technique") + ")", function () {
      var ids = res.techniques.map(function (t) { return t.id; });
      closeToolWin();
      setView("plans");
      hyp.mode = "techniques"; hyp.text = ids.join(", ");
      runHypothesis({ ids: ids, actor: null, intel: null, statement: res.summary });
    }));
    if (res.iocs.length) row.appendChild(button("", "scan", "Hunt the " + plural(res.iocs.length, "IOC"), function () {
      closeToolWin();
      iocv.text = res.iocs.join("\n");
      setView("iocs");
      if (iocv.input) iocv.input.value = iocv.text;
      runIocHunt();
    }));
    body.appendChild(row);
    if (res.actors.length) body.appendChild(el("p", "camp-item-meta", "Threat actors: " + res.actors.join(", ")));
    if (res.techniques.length) {
      var ul = el("ul", "ai-list");
      res.techniques.forEach(function (t) { ul.appendChild(el("li", null, t.id + " " + t.name + (t.why ? ": " + t.why : ""))); });
      body.appendChild(el("p", "quality-sub", "Techniques"));
      body.appendChild(ul);
    }
    if (res.iocs.length) body.appendChild(codeBox("IOCs", res.iocs.join("\n"), "lang-generic"));
    if (res.hunts.length) {
      var hl = el("ul", "ai-list");
      res.hunts.forEach(function (h) { hl.appendChild(el("li", null, h)); });
      body.appendChild(el("p", "quality-sub", "Hunt ideas"));
      body.appendChild(hl);
    }
  }

  /* 6. Fix a broken query or Sigma rule */
  function openAiFix(targetId, text, error, event, apply) {
    var v = targetId === "sigma" ? null : findVersion(targetId);
    openAiTask({ kicker: "Fix with AI", title: v ? "Fix the " + v.label + " query" : "Fix the Sigma rule",
      intro: "Sends the " + (v ? "query" : "rule") + " and the error. Artemis checks the fix before you use it.",
      material: "Error: " + error + "\n\n" + text, sendLabel: "Fix it",
      call: function () { return state.api.ai_fix_query(targetId, text, error, event || null); },
      render: function (body, res) {
        aiByLine(body, res);
        body.appendChild(el("p", res.ok ? "tool-note" : "tool-note is-warning", res.ok ? "Artemis reads the fixed " + (v ? "query" : "rule") + " without errors."
          : "Still not right: " + (res.still || (res.issues || []).filter(function (i) { return i.level === "error"; }).map(function (i) { return "line " + i.line + ": " + i.message; }).join("; "))));
        body.appendChild(codeBox(v ? v.label : "Sigma", res.fixed, v ? "" : "lang-sigma"));
        if (apply) {
          var row = el("div", "tool-actions");
          row.appendChild(button("button-primary", "check", "Use the fixed version", function () { closeToolWin(); apply(res.fixed); }));
          body.appendChild(row);
        }
        if (res.notes) markdownBlocks(body, res.notes);
      } });
  }

  /* 7. Tuning suggestions from a backtest (needs the environment safeguard) */
  function aiTuneBox(host, r, ctx) {
    if (!ctx || !aiReady() || !hasApi("ai_tune") || !r.count) return;
    var box = el("div", "ai-tune");
    host.appendChild(box);
    function draw() {
      box.textContent = "";
      if (!aiEnvShared()) {
        box.appendChild(el("p", "tool-note ai-env is-off", "AI tuning suggestions are off: the backtest values are SIEM or EDR data, and 'Let AI see my environment' is off (Settings > AI assistant)."));
        return;
      }
      if (!ctx.res || ctx.res === "running") {
        var b = button("", "send", ctx.res === "running" ? "Asking\u2026" : "Suggest tuning with AI", function () {
          ctx.res = "running"; draw();
          Promise.resolve(state.api.ai_tune(ctx.targetId, ctx.query, r)).then(function (res) { ctx.res = res || { error: "no answer" }; draw(); });
        });
        b.disabled = ctx.res === "running";
        box.appendChild(b);
        return;
      }
      if (ctx.res.error) { box.appendChild(el("p", "tool-note is-warning", ctx.res.error)); return; }
      aiByLine(box, ctx.res, "Add an exclusion only if the value is known good.");
      markdownBlocks(box, ctx.res.markdown);
    }
    draw();
  }

  /* 8. Chat about coverage, cases and the Intel feed */
  function openAiChat() {
    ai.chat = ai.chat || [];
    openToolWin({ kicker: "Ask AI", title: "Ask AI about anything in Artemis", data: { text: "" }, render: function (body, dt) {
      body.appendChild(el("p", "field-hint", "Ask anything about Artemis: how to use a feature, your hunts, rules and cases, or threat hunting in general. Each question sends the Artemis user guide, your query coverage for " + ((currentVersion() || {}).label || "this platform") +
        ", your case names and summaries, and the top of the Intel feed" + (aiEnvShared() ? ", plus deployed detections, live connection names and case evidence (environment sharing is on)." : ".")));
      aiEnvNote(body, false);
      var log = el("div", "ai-chat-log");
      log.setAttribute("aria-live", "polite");
      if (!ai.chat.length) log.appendChild(el("p", "tool-note", "Try: Which tactics have the fewest hunt queries? What should I hunt first this week? Summarise my open cases."));
      ai.chat.forEach(function (m) {
        var b = el("div", "ai-chat-msg is-" + m.role);
        if (m.role === "assistant") markdownBlocks(b, m.content); else b.appendChild(el("p", null, m.content));
        log.appendChild(b);
      });
      if (dt.loading) log.appendChild(el("p", "tool-note", "Thinking\u2026"));
      body.appendChild(log);
      var ta = el("textarea", "input ai-chat-input");
      ta.rows = 3; ta.value = dt.text;
      ta.placeholder = "Ask a question";
      ta.setAttribute("aria-label", "Question");
      ta.addEventListener("input", function () { dt.text = ta.value; });
      ta.addEventListener("keydown", function (e) { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });
      body.appendChild(ta);
      var row = el("div", "tool-actions");
      var go = button("button-primary", "send", "Send", send);
      go.disabled = !!dt.loading || !aiReady();
      row.appendChild(go);
      if (ai.chat.length) row.appendChild(button("button-ghost", "close", "Clear the conversation", function () { ai.chat = []; renderToolWin(); }));
      body.appendChild(row);
      if (dt.error) body.appendChild(el("p", "tool-note is-warning", dt.error));
      setTimeout(function () { log.scrollTop = log.scrollHeight; if (!dt.loading) ta.focus({ preventScroll: true }); }, 0);
      function send() {
        var q = String(dt.text || "").trim();
        if (!q || dt.loading) return;
        ai.chat.push({ role: "user", content: q });
        dt.text = ""; dt.loading = true; dt.error = null; tw.busy = true; renderToolWin();
        Promise.resolve(state.api.ai_chat(state.versionId, ai.chat.slice(-20))).then(function (res) {
          if (!tw) return;
          tw.busy = false; dt.loading = false;
          if (!res || res.error) { ai.chat.pop(); dt.text = q; dt.error = (res && res.error) || "no answer"; }
          else ai.chat.push({ role: "assistant", content: res.text });
          renderToolWin();
        });
      }
    } });
  }

  function aiSettingsItems(item) {
    var out = [];
    if (!hasApi("ai_info")) return out;
    out.push(item("gear", "Choose an AI provider and key\u2026", "Optional: Claude, ChatGPT, Gemini, Grok or a local model. Keys stay in memory for this session",
      function () { closePopover(false); openAiSettings(); }));
    out.push(item("file", "Write a threat briefing with AI\u2026", "A briefing from the top of the Intel feed, written by your AI provider",
      function () { closePopover(false); if (aiReady()) openAiBriefing(); else openAiSettings(); }));
    out.push(item("edit", "Draft a rule with AI from a description\u2026", "Describe the behaviour or paste a report: get a Sigma rule, its query, a quality score",
      function () { closePopover(false); openAiFromText(); }));
    out.push(item("send", "Ask AI about your coverage, cases and intel\u2026", "A chat that knows your hunt coverage, case notes and the Intel feed. SIEM and EDR data only if you allow it",
      function () { closePopover(false); if (aiReady()) openAiChat(); else openAiSettings(); }));
    out.push(item("upload", "Read a threat report with AI (PDF, link or text)\u2026", "Pulls out techniques, IOCs and hunt ideas, then builds a hunt plan",
      function () { closePopover(false); if (aiReady()) openAiReadReport(); else openAiSettings(); }));
    return out;
  }

  function openAiFromText() {
    openToolWin({ kicker: "AI rule draft", title: "Draft a rule from a description", data: { text: "" }, render: function (body, dt) {
      var ta = el("textarea", "input");
      ta.rows = 10;
      ta.placeholder = "Describe the behaviour to detect, or paste part of a threat report.";
      ta.value = dt.text;
      ta.addEventListener("input", function () { dt.text = ta.value; });
      body.appendChild(field("What to detect", ta));
      var row = el("div", "tool-actions");
      row.appendChild(button("button-primary", "send", "Continue", function () {
        if (!dt.text.trim()) { showToast("Describe what to detect first", true); return; }
        var text = dt.text;
        closeToolWin();
        openAiDraft({ text: text }, "Draft a rule from a description");
      }));
      body.appendChild(row);
    } });
  }

  /* ---------- Settings (gear) menu ---------- */

  // The gear menu: related features grouped under one heading each, opened as a sub-menu. Every title says
  // what the feature does; the line under it says how.
  function settingsGroups() {
    function item(iconName, label, sub, run) { return { icon: iconName, label: label, sub: sub, run: run }; }
    var groups = [];
    var share = [];
    if (hasApi("export_hunts")) {
      share.push(item("download", "Export my hunts to a file", "Save your hunts with their YARA and Sigma rules as one .artemis-hunts.yaml file",
        function () { closePopover(true); runExport(); }));
      share.push(item("upload", "Import hunts from a file\u2026", "Load an .artemis-hunts.yaml file and choose what happens to hunts you already have",
        function () { renderSettingsMenu("import"); focusMenuItem(0); }, true));
    }
    if (hasApi("bulk_parse")) {
      share.push(item("upload", "Bulk import hunts and rules\u2026", "Many at once from a spreadsheet, a folder, pasted text or Artemis files",
        function () { closePopover(false); openImport(els.settingsButton); }));
    }
    if (hasApi("pack_contents")) {
      share.push(item("send", "Share a hunt pack with your team\u2026", "Export or install hunts, rules, SIEM environments and campaigns as one pack",
        function () { closePopover(false); openPack("export", els.settingsButton); }));
    }
    share = share.concat(opsSettingsItems(item, "share"));
    if (share.length) {
      groups.push({ key: "share", icon: "send", title: "Import, export and share hunts",
                    sub: "Move your hunts and rules in and out of Artemis, or share them with your team", items: share });
    }
    var conn = [];
    if (hasApi("siem_info")) {
      conn.push(item("target", "Map SIEM fields and log sources\u2026", "Read your Splunk, QRadar or Elastic indexes, log sources and field names so queries fit them",
        function () { closePopover(false); openSiem(els.settingsButton); }));
    }
    if (hasApi("live_info")) {
      conn.push(item("play", "Run and export hunts on live platforms\u2026", "Connect Splunk, QRadar, Elastic, Defender XDR or Sentinel for this session",
        function () { closePopover(false); openLive({ mode: "connections", returnFocus: els.settingsButton }); }));
    }
    if (hasApi("rule_health_import")) {
      conn.push(item("scan", "Monitor deployed rules\u2026", "How often each deployed rule fires, its false-positive rate and suggested exclusions",
        function () { closePopover(false); openRuleHealth(); }));
    }
    conn = conn.concat(opsSettingsItems(item, "connect"));
    if (conn.length) {
      groups.push({ key: "connect", icon: "target", title: "SIEM and EDR connections",
                    sub: "Fit queries to your data, then run and export hunts on your platforms", items: conn });
    }
    var rules = [];
    if (hasApi("sigma_lint")) {
      rules.push(item("scan", "Test a Sigma rule on sample logs\u2026", "Lint a rule and test it on EVTX, XML or JSON logs before you deploy it",
        function () {
          closePopover(false);
          openSigmaEditor({ technique: findTechnique(state.techniqueId) || { id: "", name: "" }, returnFocus: els.settingsButton });
        }));
    }
    if (hasApi("sync_sources")) {
      rules.push(item("retry", "Update Sigma rules from SigmaHQ or Git\u2026", "See the new, changed and removed rules before you install them",
        function () { closePopover(false); openSync(els.settingsButton); }));
    }
    if (hasApi("yara_sync_check")) {
      rules.push(item("retry", "Update YARA rules from YARA Forge\u2026", "Download the latest core, extended or full release",
        function () { closePopover(false); openYaraSync(els.settingsButton); }));
    }
    if (hasApi("import_sigma")) {
      rules.push(item("folder", SESSION_IMPORT_LABEL, "Convert a folder of Sigma rules until you close Artemis; nothing is saved",
        function () { closePopover(true); importSigma(); }));
    }
    if (rules.length) {
      groups.push({ key: "rules", icon: "scan", title: "Sigma and YARA rules",
                    sub: "Test Sigma rules and keep Sigma and YARA rules up to date", items: rules });
    }
    var intel = intelSettingsItems(item);
    if (intel.length) {
      groups.push({ key: "intel", icon: "target", title: "Threat intel feeds",
                    sub: "Daily CVEs, exploited vulnerabilities, campaigns and news: sources, keys, My environment", items: intel });
    }
    var team = moreSettingsItems(item).concat(opsSettingsItems(item, "team"));
    if (team.length) {
      groups.push({ key: "team", icon: "users", title: "Team, Git and customer reports",
                    sub: "Team sharing, roles and audit log, manager dashboard, detection-as-code, POC reports and enrichment keys", items: team });
    }
    var aiItems = aiSettingsItems(item);
    if (aiItems.length) {
      groups.push({ key: "ai", icon: "edit", title: "AI assistant (optional)",
                    sub: "Claude, ChatGPT, Gemini, Grok or a local model: rule drafts and threat briefings", items: aiItems });
    }
    return groups;
  }

  function focusMenuItem(i) {
    var items = popoverItems(els.settingsMenu);
    if (items[i]) items[i].focus();
  }

  function menuBack(onPick) {
    els.settingsMenu.appendChild(el("div", "popover-sep"));
    els.settingsMenu.appendChild(menuItem("chevron", "Back", onPick, "is-back"));
  }

  function renderSettingsMenu(view) {
    var menu = els.settingsMenu;
    menu.textContent = "";
    var groups = settingsGroups();
    if (view === "import") {
      menu.appendChild(el("p", "popover-label", "Import hunts: when a hunt in the file is already yours"));
      [["keep_both", "Keep both", "Add the file's copy next to yours"],
       ["replace", "Replace", "The file's copy wins"],
       ["skip", "Skip", "Keep yours, ignore the file's copy"]].forEach(function (o) {
        var item = menuItem(o[0] === "replace" ? "retry" : o[0] === "skip" ? "block" : "copy", o[1], function () {
          closePopover(true);
          runImport(o[0]);
        });
        item.appendChild(el("span", "popover-sub", o[2]));
        menu.appendChild(item);
      });
      menuBack(function () { renderSettingsMenu("share"); focusMenuItem(1); });
      return;
    }
    if (view === "theme") {
      menu.appendChild(el("p", "popover-label popover-group-title", "Appearance"));
      THEMES.forEach(function (t) {
        var b = menuItem(t.id === state.theme ? "check" : "blank", t.label, function () {
          setTheme(t.id);
          renderSettingsMenu("theme");
          focusMenuItem(THEMES.indexOf(t));
        }, "theme-option");
        b.setAttribute("role", "menuitemradio");
        b.setAttribute("aria-checked", t.id === state.theme ? "true" : "false");
        b.dataset.theme = t.id;
        var sw = el("span", "theme-swatch");
        sw.setAttribute("aria-hidden", "true");
        t.sw.forEach(function (c) { var dot = el("span", "theme-swatch-dot"); dot.style.background = c; sw.appendChild(dot); });
        b.appendChild(sw);
        b.appendChild(el("span", "popover-sub", t.sub));
        menu.appendChild(b);
      });
      menuBack(function () { renderSettingsMenu(); focusMenuItem(groups.length); });
      return;
    }
    var open = groups.filter(function (g) { return g.key === view; })[0];
    if (open) {
      menu.appendChild(el("p", "popover-label popover-group-title", open.title));
      open.items.forEach(function (it) {
        var b = menuItem(it.icon, it.label, it.run);
        b.appendChild(el("span", "popover-sub", it.sub));
        menu.appendChild(b);
      });
      var at = groups.indexOf(open);
      menuBack(function () { renderSettingsMenu(); focusMenuItem(at); });
      return;
    }
    groups.forEach(function (g, i) {
      var b = menuItem(g.icon, g.title, function () { renderSettingsMenu(g.key); focusMenuItem(0); }, "has-sub");
      b.setAttribute("aria-haspopup", "menu");
      b.dataset.group = g.key;
      b.appendChild(icon("chevron"));
      b.appendChild(el("span", "popover-sub", g.sub));
      menu.appendChild(b);
    });
    var cur = themeById(state.theme);
    var look = menuItem("palette", "Appearance", function () { renderSettingsMenu("theme"); focusMenuItem(THEMES.indexOf(cur)); }, "has-sub");
    look.setAttribute("aria-haspopup", "menu");
    look.dataset.group = "theme";
    look.appendChild(icon("chevron"));
    look.appendChild(el("span", "popover-sub", "Colour theme: " + cur.label));
    menu.appendChild(look);
    if (groups.length) menu.appendChild(el("div", "popover-sep"));
    if (hasApi("export_hunts")) {
      var folder = menuItem("folder", "Open data folder", function () { closePopover(true); runOpenFolder(); });
      folder.appendChild(el("span", "popover-sub", "Where your hunts, rules, cases, campaigns and SIEM environments are kept (never tokens)"));
      menu.appendChild(folder);
      menu.appendChild(el("div", "popover-sep"));
    }
    menu.appendChild(zoomRow());
  }

  /* ---------- Zoom ---------- */

  function clampZoom(v) {
    var n = Math.round(Number(v) * 10) / 10;
    if (!isFinite(n)) return 1;
    return Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, n));
  }

  function zoomText(v) { return Math.round(v * 100) + " %"; }

  function zoomStep(cls, iconName, label, onPick) {
    var b = el("button", "zoom-step " + cls);
    b.type = "button";
    b.setAttribute("role", "menuitem");
    b.setAttribute("aria-label", label);
    b.title = label;
    b.tabIndex = -1;
    if (iconName) b.appendChild(icon(iconName));
    // Stays open: the stepper is pressed several times in a row.
    b.addEventListener("click", function (e) { e.stopPropagation(); onPick(); });
    return b;
  }

  function zoomRow() {
    var row = el("div", "zoom-row");
    row.appendChild(icon("zoom"));
    var label = el("span", "zoom-label");
    label.appendChild(el("span", null, "Zoom"));
    label.appendChild(el("span", "zoom-keys", "Ctrl + / − / 0"));
    row.appendChild(label);
    var stepper = el("div", "zoom-stepper");
    stepper.setAttribute("role", "group");
    stepper.setAttribute("aria-label", "Zoom");
    var out = zoomStep("zoom-out", "minus", "Zoom out", function () { setZoom(state.zoom - ZOOM_STEP, true); });
    var value = zoomStep("zoom-value", null, "Reset zoom to 100 %", function () { setZoom(1, true); });
    var inn = zoomStep("zoom-in", "plus", "Zoom in", function () { setZoom(state.zoom + ZOOM_STEP, true); });
    stepper.appendChild(out);
    stepper.appendChild(value);
    stepper.appendChild(inn);
    row.appendChild(stepper);
    els.zoomOut = out;
    els.zoomValue = value;
    els.zoomIn = inn;
    renderZoom();
    return row;
  }

  function renderZoom() {
    if (!els.zoomValue) return;
    els.zoomValue.textContent = zoomText(state.zoom);
    // Disabled steps stay focusable through their neighbours only; keep focus inside the menu.
    var focused = document.activeElement;
    els.zoomOut.disabled = state.zoom <= ZOOM_MIN + 1e-9;
    els.zoomIn.disabled = state.zoom >= ZOOM_MAX - 1e-9;
    if ((focused === els.zoomOut || focused === els.zoomIn) && focused.disabled) els.zoomValue.focus();
  }

  function applyZoom(v) {
    state.zoom = clampZoom(v);
    document.documentElement.style.setProperty("--zoom", String(state.zoom));
    renderZoom();
    updateLayoutClasses();
  }

  /* html.narrow (technique list is a drawer) and html.stack (panes stack) from the zoom-adjusted width,
     so 150 % zoom on a 1366 px window lays out like a 910 px one. */
  // When the brand, the view tabs and the platform picker do not fit on one line, the tabs move to a second
  // header row of their own (html.tabs-row), so nothing is cut off or overlaps.
  // Before that, the header tightens in steps (hdr-1: no "Platform" label or Ctrl K hint; hdr-2: Find and Ask AI
  // as icons, slimmer section tabs; hdr-3: the short name), so laptops from about 1000 px keep one header row.
  var HDR_STEPS = ["hdr-1", "hdr-2", "hdr-3"];
  function fitTopbar() {
    var root = document.documentElement;
    var bar = document.querySelector(".topbar");
    if (!bar) return;
    root.classList.remove("tabs-row");
    HDR_STEPS.forEach(function (c) { root.classList.remove(c); });
    var mark = bar.querySelector(".wordmark");
    var pick = els.platformButton || document.getElementById("platform-button");
    var u = parseFloat(getComputedStyle(root).getPropertyValue("--u")) || 1;
    var tight = function () {
      return bar.scrollWidth > bar.clientWidth + 1 ||
        (mark && mark.offsetParent && mark.scrollWidth > mark.clientWidth + 1) ||
        (pick && pick.getBoundingClientRect().width < 190 * u);
    };
    for (var i = 0; i < HDR_STEPS.length && tight(); i++) root.classList.add(HDR_STEPS[i]);
    root.classList.toggle("tabs-row", !!tight());
  }

  var layoutFrame = 0;
  function scheduleLayout() {   // one layout pass per frame while the window is being resized
    if (layoutFrame) return;
    layoutFrame = requestAnimationFrame(function () { layoutFrame = 0; updateLayoutClasses(); });
  }

  function updateLayoutClasses() {
    var root = document.documentElement;
    var effective = (window.innerWidth || root.clientWidth || 0) / (state.zoom || 1);
    root.classList.toggle("narrow", effective < NARROW_BELOW);
    root.classList.toggle("stack", effective < STACK_BELOW);
    root.classList.toggle("tabs-compact", effective < 1900);   // thirteen view tabs: tighter below this width
    fitTopbar();
    positionViewIntro();
    if (state.drawerOpen && !drawerMode() && els.drawerButton) setDrawer(false);
    rulesOnResize();
    if (imp && imp.dom && imp.dom.canvas && els.importWin && els.importWin.open) renderImportRows();
  }

  function themeById(id) { return THEMES.filter(function (t) { return t.id === id; })[0] || THEMES[0]; }

  function storedTheme(payload) {
    if (payload && payload.settings && typeof payload.settings === "object") {
      return themeById(payload.settings.theme).id;
    }
    try { return themeById(window.localStorage ? window.localStorage.getItem(THEME_STORAGE_KEY) : null).id; }
    catch (e) { return THEMES[0].id; }
  }

  function applyTheme(id) {
    state.theme = themeById(id).id;
    if (state.theme === "dark") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", state.theme);
    if (els.viewIntro) updateLayoutClasses();   // a theme can change font widths in the header
  }

  function setTheme(id) {
    applyTheme(id);
    showToast("Theme: " + themeById(id).label);
    if (hasApi("save_setting")) {
      Promise.resolve().then(function () { return state.api.save_setting("theme", state.theme); }).then(function (res) {
        if (res && res.error) showToast("Couldn't remember the theme: " + res.error, true);
      }, function () { showToast("Couldn't remember the theme", true); });
      return;
    }
    try { if (window.localStorage) window.localStorage.setItem(THEME_STORAGE_KEY, state.theme); } catch (e) { /* private mode */ }
  }

  function storedZoom(payload) {
    // Desktop: settings.json, sent in the payload. Exported page: this browser's localStorage.
    if (payload && payload.settings && typeof payload.settings === "object") {
      return typeof payload.settings.zoom === "number" ? payload.settings.zoom : 1;
    }
    try {
      var v = window.localStorage ? window.localStorage.getItem(ZOOM_STORAGE_KEY) : null;
      return v === null ? 1 : Number(v);
    } catch (e) {
      return 1;
    }
  }

  function saveZoom() {
    clearTimeout(saveZoom._timer);
    saveZoom._timer = setTimeout(function () {
      var v = state.zoom;
      if (hasApi("save_setting")) {
        Promise.resolve().then(function () { return state.api.save_setting("zoom", v); }).then(function (res) {
          if (res && res.error) showToast("Couldn't remember the zoom: " + res.error, true);
        }, function () { showToast("Couldn't remember the zoom", true); });
        return;
      }
      try { if (window.localStorage) window.localStorage.setItem(ZOOM_STORAGE_KEY, String(v)); } catch (e) { /* private mode */ }
    }, 250);
  }

  function setZoom(v, announce) {
    var next = clampZoom(v);
    if (next === state.zoom) {
      if (announce) showToast("Zoom " + zoomText(next));
      return;
    }
    applyZoom(next);
    saveZoom();
    if (announce) showToast("Zoom " + zoomText(next));
    syncSelection(true);
  }

  function zoomKey(e) {
    if (!(e.ctrlKey || e.metaKey) || e.altKey) return 0;
    var k = e.key, c = e.code;
    if (k === "+" || k === "=" || c === "NumpadAdd") return 1;
    if (k === "-" || k === "_" || c === "NumpadSubtract") return -1;
    if (k === "0" || c === "Numpad0" || c === "Digit0") return 2;
    return 0;
  }

  /* ---------- Technique drawer (below 1100 px) ---------- */

  function drawerMode() { return document.documentElement.classList.contains("narrow"); }

  function setDrawer(open, focusAfter) {
    open = !!open && drawerMode();
    state.drawerOpen = open;
    document.documentElement.classList.toggle("drawer-open", open);
    els.drawerButton.setAttribute("aria-expanded", open ? "true" : "false");
    els.drawerButton.setAttribute("aria-label", open ? "Hide techniques" : "Show techniques");
    els.content.inert = open;
    if (open) {
      var row = els.techniques.querySelector(".technique.is-selected");
      (row && !row.closest("[hidden]") ? row : els.search).focus({ preventScroll: false });
    } else if (focusAfter) {
      focusAfter.focus({ preventScroll: true });
    }
  }

  function apiCall(fn, onOk, failText) {
    Promise.resolve().then(fn).then(function (res) {
      if (!res || res.cancelled) return;
      if (res.error) { showToast(failText + ": " + res.error, true); return; }
      onOk(res);
    }, function (err) { showToast(failText + ": " + (err && err.message ? err.message : err), true); });
  }

  function runExport() {
    apiCall(function () { return state.api.export_hunts(); }, function (res) {
      var parts = [plural(res.count || 0, "hunt")];
      if (res.yara_count) parts.push(plural(res.yara_count, "YARA rule"));
      showToast("Exported " + parts.join(" and ") + (res.path ? " to " + res.path : ""));
    }, "Export failed");
  }

  // Api.import_hunts returns duplicates and yara_duplicates as lists (ids / rule names).
  function countOf(x) { return Array.isArray(x) ? x.length : 0; }

  function runImport(mode) {
    apiCall(function () { return state.api.import_hunts(mode); }, function (res) {
      if (res.payload) setPayload(res.payload);
      var parts = ["Imported " + plural(res.imported || 0, "hunt")];
      if (res.yara_imported) parts.push(plural(res.yara_imported, "YARA rule"));
      var msg = parts.join(" and ");
      var notes = [];
      var dup = countOf(res.duplicates);
      if (dup) {
        notes.push(plural(dup, "duplicate hunt") +
          (mode === "skip" ? " skipped" : mode === "replace" ? " replaced" : " kept as copies"));
      }
      var ydup = countOf(res.yara_duplicates);
      if (ydup) {
        // A YARA rule name is unique per technique: replace overwrites yours, otherwise yours is kept.
        notes.push(plural(ydup, "duplicate YARA rule") + (mode === "replace" ? " replaced" : " skipped, yours kept"));
      }
      if (notes.length) msg += " (" + notes.join(", ") + ")";
      var errs = res.errors || [];
      if (errs.length) msg += ". " + plural(errs.length, "entry", "entries") + " not imported: " + errs[0];
      showToast(msg, errs.length > 0);
    }, "Import failed");
  }

  function runOpenFolder() {
    apiCall(function () { return state.api.open_data_folder(); }, function () {
      showToast("Opened your Artemis data folder");
    }, "Couldn't open the data folder");
  }

  /* ---------- State changes ---------- */

  function selectTechnique(id, scroll, rowIndex) {
    if (rowIndex !== undefined) state.cursor = rowIndex;
    if (id === state.techniqueId) { syncSelection(scroll); return; }
    state.techniqueId = id;
    syncSelection(scroll);
    renderDetail();
    els.content.scrollTop = 0;
  }

  function moveSelection(step) {
    var vis = [];
    list.rows.forEach(function (r, i) { if (rowVisible(r)) vis.push(i); });
    if (!vis.length) return;
    var pos = vis.indexOf(state.cursor);
    var next = pos === -1 ? (step > 0 ? 0 : vis.length - 1) : Math.max(0, Math.min(vis.length - 1, pos + step));
    var idx = vis[next];
    selectTechnique(list.rows[idx].t.id, true, idx);
  }

  function setVersion(id) {
    enterRuleView(null);   // picking a platform always shows its queries
    state.versionId = id;
    renderPlatformButton();
    renderStatus();
    applyCoverage();
    syncSelection(false);
    renderDetail();
    rulesOnVersion();
    extraViewsNotify("onVersion");
  }

  function initialTechnique() {
    if (findTechnique(state.techniqueId)) return state.techniqueId;
    for (var i = 0; i < list.rows.length; i++) if (list.rows[i].kind === "curated") return list.rows[i].t.id;
    return list.rows.length ? list.rows[0].t.id : null;
  }

  function setPayload(payload) {
    state.payload = payload;
    live.info = null;   // targets may have changed (a new Connect SIEM environment): re-read on the next card
    state.cache = {};
    state.yaraCache = {};
    state.sigmaCache = {};
    state.generation++;
    var vs = versions();
    if (!vs.some(function (v) { return v.id === state.versionId; })) {
      var firstSupported = vs.filter(function (v) { return v.supported; })[0] || vs[0];
      state.versionId = firstSupported ? firstSupported.id : null;
    }
    renderVersions();
    renderBanner();
    buildList();
    var keep = state.techniqueId;
    state.techniqueId = initialTechnique();
    if (keep !== state.techniqueId) state.cursor = null;
    syncSelection(true);
    renderDetail();
    rulesOnPayload();
    extraViewsNotify("onPayload");
  }

  /* ---------- Wiring ---------- */

  function isTyping(target) {
    if (!target) return false;
    var tag = target.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable;
  }

  function onMenuKey(e) {
    var opts = menuOptions();
    if (e.key === "ArrowDown") { e.preventDefault(); setMenuActive(state.menuIndex + 1); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setMenuActive(state.menuIndex - 1); }
    else if (e.key === "Home") { e.preventDefault(); setMenuActive(0); }
    else if (e.key === "End") { e.preventDefault(); setMenuActive(opts.length - 1); }
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (opts[state.menuIndex]) chooseOption(opts[state.menuIndex]);
    } else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeMenu(true); }
    else if (e.key === "Tab") closeMenu(false);
    else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      typeahead(e.key, opts);
    }
  }

  function typeahead(ch, opts) {
    var now = Date.now();
    var c = ch.toLowerCase();
    state.typeBuf = (now - (state.typeAt || 0) < 700 ? (state.typeBuf || "") : "") + c;
    state.typeAt = now;
    var buf = state.typeBuf;
    // One letter, or the same letter repeated, cycles through options starting with it (native select parity).
    var cycling = buf.split("").every(function (x) { return x === c; });
    var prefix = cycling ? c : buf;
    var start = cycling ? state.menuIndex + 1 : state.menuIndex;
    for (var k = 0; k < opts.length; k++) {
      var idx = (start + k + opts.length) % opts.length;
      var label = opts[idx].querySelector(".menu-option-label").textContent.toLowerCase();
      if (label.indexOf(prefix) === 0) { setMenuActive(idx); return; }
    }
  }

  function bindOnce() {
    if (bindOnce.done) return;
    bindOnce.done = true;
    ["version", "status", "banner", "search", "techniques", "detail", "toast", "summary", "filters",
     "content", "about"].forEach(function (id) { els[id] = document.getElementById(id); });
    els.platformButton = document.getElementById("platform-button");
    els.platformMenu = document.getElementById("platform-menu");
    els.platformLang = document.getElementById("platform-lang");
    els.platformName = document.getElementById("platform-name");
    els.aboutButton = document.getElementById("about-button");
    els.brandMark = document.querySelector(".brand-mark");
    els.editor = document.getElementById("editor");
    els.yaraEditor = document.getElementById("yara-editor");
    els.sigmaEditor = document.getElementById("sigma-editor");
    els.importWin = document.getElementById("import-window");
    els.siemWin = document.getElementById("siem-window");
    els.syncWin = document.getElementById("sync-window");
    els.liveWin = document.getElementById("live-window");
    els.packWin = document.getElementById("pack-window");
    els.yaraSyncWin = document.getElementById("yara-sync-window");
    els.casesView = document.getElementById("cases-view");
    els.actorsView = document.getElementById("actors-view");
    els.gibWin = document.getElementById("gib-window");
    els.settings = document.getElementById("settings");
    els.settingsButton = document.getElementById("settings-button");
    els.settingsMenu = document.getElementById("settings-menu");
    els.viewIntro = document.getElementById("view-intro");
    els.homeView = document.getElementById("home-view");
    els.drawerButton = document.getElementById("drawer-button");
    els.drawerScrim = document.getElementById("drawer-scrim");
    els.layout = document.getElementById("techniques-view");
    els.rulesView = document.getElementById("rules-view");
    els.viewTechniques = document.getElementById("view-techniques");
    els.viewRules = document.getElementById("view-rules");
    els.viewDocs = document.getElementById("view-docs");
    els.docsView = document.getElementById("docs-view");
    els.iocsView = document.getElementById("iocs-view");
    els.convertView = document.getElementById("convert-view");
    els.vendorView = document.getElementById("vendor-view");
    els.intelView = document.getElementById("intel-view");
    els.newsView = document.getElementById("news-view");
    els.malwareView = document.getElementById("malware-view");
    els.playbooksView = document.getElementById("playbooks-view");
    els.intelWin = document.getElementById("intel-window");
    els.toolWin = document.getElementById("tool-window");
    els.campaignsView = document.getElementById("campaigns-view");
    els.plansView = document.getElementById("plans-view");
    els.coverageView = document.getElementById("coverage-view");
    els.scheduleView = document.getElementById("schedule-view");
    els.simulateView = document.getElementById("simulate-view");
    els.docsZoom = document.getElementById("docs-zoom");
    els.content.tabIndex = -1;
    viewTabs().forEach(function (b, i, tabs) {
      b.addEventListener("click", function () { setView(b.dataset.view); });
      b.addEventListener("keydown", function (e) {
        if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
        e.preventDefault();
        var vis = tabs.filter(function (t) { return !t.hidden; });
        var k = vis.indexOf(b);
        var other = vis[(k + (e.key === "ArrowRight" ? 1 : vis.length - 1)) % vis.length];
        setView(other.dataset.view);
        other.focus();
      });
    });
    wireSections();

    updateLayoutClasses();
    window.addEventListener("resize", scheduleLayout);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(updateLayoutClasses);
    els.drawerButton.addEventListener("click", function () { setDrawer(!state.drawerOpen, els.drawerButton); });
    els.drawerScrim.addEventListener("click", function () { setDrawer(false, els.drawerButton); });

    // Zoom: Ctrl + / Ctrl - / Ctrl 0 and Ctrl + wheel, everywhere (also over dialogs), instead of browser zoom.
    document.addEventListener("keydown", function (e) {
      var z = zoomKey(e);
      if (!z) return;
      e.preventDefault();
      e.stopPropagation();
      setZoom(z === 2 ? 1 : state.zoom + z * ZOOM_STEP, true);
    }, true);
    var wheelAcc = 0;
    document.addEventListener("wheel", function (e) {
      if (!e.ctrlKey) return;
      e.preventDefault();
      wheelAcc += e.deltaY;
      if (Math.abs(wheelAcc) < 100) return;
      setZoom(state.zoom + (wheelAcc < 0 ? 1 : -1) * ZOOM_STEP, true);
      wheelAcc = 0;
    }, { passive: false });

    renderSettingsMenu();
    wirePopover(els.settingsButton, els.settingsMenu);
    document.addEventListener("mousedown", function (e) {
      var p = state.popover;
      if (p && !p.menu.contains(e.target) && !p.trigger.contains(e.target)) closePopover(false);
    });
    [[els.editor, function () { requestCloseEditor(); }], [els.yaraEditor, requestCloseYara],
     [els.sigmaEditor, requestCloseSigma], [els.importWin, requestCloseImport],
     [els.siemWin, requestCloseSiem]].forEach(function (pair) {
      var d = pair[0];
      d.addEventListener("keydown", function (e) {
        if (e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          pair[1]();
        } else {
          trapTab(d, e);
        }
      });
      // Esc reaches some engines as a dialog cancel only: same path, never a silent close.
      d.addEventListener("cancel", function (e) { e.preventDefault(); pair[1](); });
    });

    // Safety net: if the engine closes the Import window anyway (an Esc it wouldn't let us cancel), a running
    // import reopens it at once; otherwise the normal close path runs (ask about a changed preview, clean up).
    els.importWin.addEventListener("close", function () {
      if (!imp) return;
      if (imp.running) { showDialog(els.importWin); keepImportFocus(); return; }
      var touched = imp.phase === "preview" && Object.keys(imp.res).some(function (k) { return imp.res[k] && imp.res[k].touched; });
      if (touched) { showDialog(els.importWin); imp.dom.discard.hidden = true; requestCloseImport(); return; }
      closeImport();
    });

    els.version.addEventListener("change", function () { setVersion(els.version.value); });

    els.platformButton.addEventListener("click", function () {
      if (els.platformMenu.hidden) openMenu(); else closeMenu(true);
    });
    els.platformButton.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); openMenu(); }
    });
    els.platformMenu.addEventListener("keydown", onMenuKey);
    els.platformMenu.addEventListener("click", function (e) {
      var opt = e.target.closest ? e.target.closest("[role=option]") : null;
      if (opt) chooseOption(opt);
    });
    els.platformMenu.addEventListener("mousemove", function (e) {
      var opt = e.target.closest ? e.target.closest("[role=option]") : null;
      if (!opt) return;
      var idx = menuOptions().indexOf(opt);
      if (idx !== state.menuIndex) setMenuActive(idx);
    });
    document.addEventListener("mousedown", function (e) {
      if (!els.platformMenu.hidden && !document.getElementById("platform").contains(e.target)) closeMenu(false);
    });

    els.aboutButton.addEventListener("click", openAbout);
    els.about.addEventListener("click", function (e) { if (e.target === els.about) closeAbout(); });
    els.about.addEventListener("cancel", function (e) { e.preventDefault(); closeAbout(); });

    els.techniques.addEventListener("click", function (e) {
      var head = e.target.closest ? e.target.closest(".tactic-head") : null;
      if (head) { toggleTactic(head.dataset.tactic); return; }
      var row = e.target.closest ? e.target.closest(".technique") : null;
      if (row) {
        selectTechnique(row.dataset.id, false, Number(row.dataset.row));
        if (state.drawerOpen) setDrawer(false, els.content);
      }
    });
    els.filters.addEventListener("click", function (e) {
      var chip = e.target.closest ? e.target.closest(".chip") : null;
      if (!chip || chip.dataset.filter === state.filter) return;
      state.filter = chip.dataset.filter;
      applyFilter();
      syncSelection(false);
    });
    els.search.addEventListener("input", function () {
      state.query = els.search.value;
      applyFilter();
      syncSelection(false);
    });
    els.search.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && els.search.value) {
        e.preventDefault();
        els.search.value = "";
        state.query = "";
        applyFilter();
        syncSelection(true);
      } else if (e.key === "Enter") {
        var cur = list.rows[state.cursor];
        if (!cur || !rowVisible(cur)) moveSelection(1);
        if (state.drawerOpen) setDrawer(false, els.content);
      }
    });
    document.addEventListener("keydown", function (e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === "k" || e.key === "K")) {
        if (modalOpen() && !(tw && els.toolWin.querySelector(".finder-input"))) return;
        e.preventDefault();
        if (!(tw && els.toolWin.querySelector(".finder-input"))) openFinder(document.activeElement);
        return;
      }
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (!els.platformMenu.hidden || (els.about && els.about.open) || modalOpen() || state.popover) return;
      // g t / g r / g d: switch view (a two-key sequence, like a list app's go-to keys).
      if (!isTyping(e.target) && !e.shiftKey) {
        var gView = { t: "techniques", r: "rules", d: "docs" };
        Object.keys(EXTRA_VIEWS).forEach(function (id) { gView[EXTRA_VIEWS[id].key] = id; });
        if (state.gAt && Date.now() - state.gAt < 1200 && gView[e.key]) {
          e.preventDefault();
          state.gAt = 0;
          setView(gView[e.key]);
          if (state.view === "techniques") {
            (drawerMode() ? els.content : els.techniques.querySelector(".technique.is-selected") || els.search).focus({ preventScroll: true });
          }
          return;
        }
        state.gAt = e.key === "g" ? Date.now() : 0;
        if (e.key === "g") return;
      }
      if (state.view === "rules") { rulesKey(e); return; }
      if (EXTRA_VIEWS[state.view]) { if (EXTRA_VIEWS[state.view].onKey) EXTRA_VIEWS[state.view].onKey(e); return; }
      if (state.view === "docs") {
        if (e.key === "/" && !isTyping(e.target)) { e.preventDefault(); docs.input.focus(); docs.input.select(); }
        return;
      }
      if (e.key === "Escape" && state.drawerOpen && !e.defaultPrevented) {
        e.preventDefault();
        setDrawer(false, els.drawerButton);
        return;
      }
      if (e.key === "/" && !isTyping(e.target)) {
        e.preventDefault();
        if (drawerMode() && !state.drawerOpen) setDrawer(true);
        els.search.focus();
        els.search.select();
        return;
      }
      if ((e.key === "ArrowDown" || e.key === "ArrowUp") &&
          (!isTyping(e.target) || e.target === els.search) &&
          !(e.target && e.target.classList && e.target.classList.contains("query"))) {
        e.preventDefault();
        moveSelection(e.key === "ArrowDown" ? 1 : -1);
      }
    });
  }

  /* ---------- Shared bits for the features below ---------- */

  function mBadge(text, cls) { return el("span", "intel-badge" + (cls ? " " + cls : ""), text); }

  function mSelect(options, value, label) {
    var s = el("select", "input select");
    options.forEach(function (o) {
      var op = el("option", null, o[1]);
      op.value = o[0];
      s.appendChild(op);
    });
    s.value = value;
    if (label) s.setAttribute("aria-label", label);
    return s;
  }

  function mInput(value, placeholder, type) {
    var i = el("input", "input");
    i.type = type || "text";
    i.value = value || "";
    if (placeholder) i.placeholder = placeholder;
    return i;
  }

  function mWhen(iso) {
    if (!iso) return "";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  }

  function mTable(columns, rows, cls) {
    var wrap = el("div", "live-table-wrap" + (cls ? " " + cls : ""));
    wrap.tabIndex = 0;
    var table = el("table", "live-table");
    var tr = el("tr");
    columns.forEach(function (c) { tr.appendChild(el("th", null, c)); });
    var thead = el("thead");
    thead.appendChild(tr);
    table.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (v) {
        var td = el("td");
        if (v && v.nodeType) td.appendChild(v); else td.textContent = v === null || v === undefined ? "" : String(v);
        row.appendChild(td);
      });
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  function mSaved(res, what) {
    if (res && res.cancelled) return;
    showToast(what + " saved" + (res && res.path ? ": " + res.path : ""));
  }

  // Web pages of the services Artemis links to (VirusTotal, AbuseIPDB, Shodan, Atomic Red Team) open in the browser.
  function mOpenLink(url) {
    if (!hasApi("more_open_link")) { window.open(url, "_blank", "noopener"); return; }
    Promise.resolve(state.api.more_open_link(url)).then(function (res) {
      if (res && res.error) showToast("Couldn't open the link: " + res.error, true);
    });
  }

  function mLink(label, url) {
    var b = button("button-ghost", "chevron", label, function () { mOpenLink(url); });
    b.title = url;
    return b;
  }

  function supportedVersions() { return versions().filter(function (v) { return v.supported; }); }

  /* ---------- Scheduled hunts: nightly runs and the morning summary ---------- */

  var sch = { built: false, data: null, timer: 0, busy: {} };
  var SCH_DAYS = [["mon", "Mon"], ["tue", "Tue"], ["wed", "Wed"], ["thu", "Thu"], ["fri", "Fri"], ["sat", "Sat"], ["sun", "Sun"]];
  var SCH_WINDOWS = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"]];

  function buildScheduleView() {
    var parts = toolLayout(els.scheduleView, { title: "Scheduled hunts",
      sub: "Saved hunts run every night on your connected platform. Each morning you see only the hits that are new." });
    sch.side = parts.side;
    sch.body = parts.body;
    sch.built = true;
    if (!hasApi("schedule_list")) { desktopOnly(parts.body, "Scheduled hunts"); return; }
    var acts = el("div", "tool-actions");
    acts.appendChild(button("button-primary", "plus", "Schedule a hunt", function () { openScheduleEditor({}); }));
    acts.appendChild(button("", "play", "Run due hunts now", function () { scheduleTick(true); }));
    parts.side.appendChild(acts);
    sch.sideInfo = el("div", "sch-side");
    parts.side.appendChild(sch.sideInfo);
    scheduleLoad();
  }

  function scheduleLoad() {
    apiCall(function () { return state.api.schedule_list(); }, function (res) {
      sch.data = res;
      renderSchedule();
    }, "Couldn't read the scheduled hunts");
  }

  function scheduleTick(manual) {
    if (!hasApi("schedule_tick")) return;
    Promise.resolve(state.api.schedule_tick()).then(function (res) {
      if (!res || res.error) { if (manual) showToast("Couldn't run the hunts: " + ((res && res.error) || "no answer"), true); return; }
      if (manual) {
        showToast(res.started ? "Running " + plural(res.started, "due hunt") + " in the background"
          : res.running ? "Scheduled hunts are running" : res.waiting && res.waiting.length
            ? plural(res.waiting.length, "due hunt") + " wait for a connection: connect the platform first"
            : "No hunt is due now");
      }
      if (res.running || res.started) {
        clearTimeout(sch.poll);
        sch.poll = setTimeout(function () { scheduleTick(false); }, 4000);
      }
      if (state.view === "schedule" && sch.built) scheduleLoad();
      if (state.view === "home") renderHome();
    }, function () {});
  }

  function scheduleStartTimer() {
    if (sch.timer || !hasApi("schedule_tick")) return;
    // Every minute while Artemis is open: due hunts whose platform is connected run in the background.
    sch.timer = setInterval(function () { scheduleTick(false); }, 60000);
    setTimeout(function () { scheduleTick(false); }, 5000);
  }

  function renderSchedule() {
    var d = sch.data;
    if (!d || !sch.body) return;
    var side = sch.sideInfo;
    side.textContent = "";
    var s = d.summary || {};
    var tiles = el("div", "sch-tiles");
    [[s.new_hits || 0, "new hits"], [s.with_new || 0, "hunts with new hits"], [s.failed || 0, "failed"]].forEach(function (t) {
      var b = el("div", "sch-tile" + (t[1] === "new hits" && t[0] ? " is-hot" : ""));
      b.appendChild(el("span", "sch-tile-num", String(t[0])));
      b.appendChild(el("span", "sch-tile-label", t[1]));
      tiles.appendChild(b);
    });
    side.appendChild(el("h3", "sch-h", "Morning summary"));
    side.appendChild(el("p", "tool-note", "Runs since " + mWhen(s.since) + " (" + plural(s.runs || 0, "run") + ")."));
    side.appendChild(tiles);
    var sa = el("div", "tool-actions");
    sa.appendChild(button("button-ghost", "check", "Mark as read", function () {
      apiCall(function () { return state.api.schedule_mark_read(); }, function () { scheduleLoad(); }, "Couldn't mark the summary as read");
    }));
    sa.appendChild(button("button-ghost", "download", "Summary (PDF)", function () {
      apiCall(function () { return state.api.schedule_summary_export("pdf"); }, function (r) { mSaved(r, "Summary"); }, "Couldn't save the summary");
    }));
    sa.appendChild(button("button-ghost", "download", "Summary (Markdown)", function () {
      apiCall(function () { return state.api.schedule_summary_export("md"); }, function (r) { mSaved(r, "Summary"); }, "Couldn't save the summary");
    }));
    side.appendChild(sa);
    var how = el("details", "sch-how");
    how.appendChild(el("summary", null, "Run them when Artemis is closed"));
    how.appendChild(el("p", "tool-note", "While Artemis is open, due hunts run on their own (a hunt that was due while it was closed runs " +
      "when you open it). To run them every night without the window, add a scheduled task. It connects with environment " +
      "variables: " + (d.env || []).join(", ") + "."));
    if (d.task && d.task.windows) how.appendChild(codeBox("Windows Task Scheduler", d.task.windows));
    if (d.task && d.task.cron) how.appendChild(codeBox("Linux or macOS cron", d.task.cron));
    side.appendChild(how);

    var body = sch.body;
    body.textContent = "";
    if (d.running) body.appendChild(el("p", "tool-note is-warning", "Scheduled hunts are running now\u2026"));
    var lines = s.lines || [];
    var head = el("div", "cards-head");
    head.appendChild(el("h2", "section-title", "New since you last looked"));
    head.appendChild(el("span", "cards-sub", lines.length ? plural(lines.length, "hunt") + " ran" : "Nothing ran yet"));
    body.appendChild(head);
    if (lines.length) {
      var ul = el("div", "sch-lines");
      lines.forEach(function (x) {
        var row = el("div", "sch-line" + (x.new ? " is-new" : x.status === "error" ? " is-failed" : ""));
        var t = el("div", "sch-line-text");
        t.appendChild(el("span", "sch-line-title", x.title));
        var meta = (x.target_id && (findVersion(x.target_id) || {}).label || x.target_id) + " \u00b7 " + mWhen(x.started) +
          (x.runs > 1 ? " \u00b7 " + plural(x.runs, "run") : "");
        t.appendChild(el("span", "tool-note", meta));
        if (x.status !== "ok") t.appendChild(el("span", "tool-note is-warning", (x.status === "error" ? "Failed: " : "Skipped: ") + (x.error || "")));
        row.appendChild(t);
        row.appendChild(mBadge(x.new ? plural(x.new, "new hit") : x.status === "ok" ? "no new hits" : x.status, x.new ? "is-crit" : ""));
        var ref = x.new_file || x.file;
        if (ref) row.appendChild(button("button-ghost", "chevron", "Open", function () { openScheduleRun(ref); }));
        ul.appendChild(row);
      });
      body.appendChild(ul);
    } else {
      body.appendChild(el("p", "tool-note", "Each morning this lists every hunt that ran overnight, hunts with new hits first."));
    }
    var h2 = el("div", "cards-head");
    h2.appendChild(el("h2", "section-title", "Your scheduled hunts"));
    h2.appendChild(el("span", "cards-sub", "Schedule a hunt here, or with Schedule next to Copy on any query"));
    body.appendChild(h2);
    var hunts = d.hunts || [];
    if (!hunts.length) {
      body.appendChild(stateBox("No scheduled hunt yet", "Open a technique, then press Schedule next to Copy on a query, or press " +
        "Schedule a hunt to paste your own. Runs are read-only: the same single search as Run."));
      return;
    }
    var list = el("div", "sch-list");
    hunts.forEach(function (h) {
      var card = el("div", "sch-item" + (h.enabled ? "" : " is-paused"));
      var top = el("div", "sch-item-top");
      top.appendChild(el("span", "sch-item-title", h.title));
      if (h.technique_id) top.appendChild(mBadge(h.technique_id));
      top.appendChild(mBadge(h.connected ? "connected" : "not connected", h.connected ? "is-rule" : "is-high"));
      if (!h.enabled) top.appendChild(mBadge("paused"));
      card.appendChild(top);
      var days = h.days && h.days.length === 7 ? "every day" : (h.days || []).map(function (x) { return x.charAt(0).toUpperCase() + x.slice(1); }).join(", ");
      card.appendChild(el("p", "tool-note", h.label + " \u00b7 " + h.time + " " + days + " \u00b7 searches the " +
        (SCH_WINDOWS.filter(function (w) { return w[0] === h.window; })[0] || ["", h.window])[1].toLowerCase() +
        (h.next_run ? " \u00b7 next: " + h.next_run : "")));
      if (h.last_run) {
        card.appendChild(el("p", "tool-note" + (h.last_status === "error" ? " is-warning" : ""), "Last run " + mWhen(h.last_run) + ": " +
          (h.last_status === "ok" ? plural(h.last_count || 0, "row") + ", " + (h.last_new || 0) + " new" : (h.last_error || h.last_status))));
      }
      var acts = el("div", "tool-actions");
      var run = button("button-ghost", "play", sch.busy[h.id] ? "Running\u2026" : "Run now", function () {
        sch.busy[h.id] = true;
        renderSchedule();
        Promise.resolve(state.api.schedule_run_now(h.id)).then(function (res) {
          sch.busy[h.id] = false;
          if (!res || res.error) {
            showToast("Couldn't run it: " + ((res && res.error) || "no answer"), true);
            if (res && res.need) openLive({ mode: "connections", returnFocus: els.scheduleView });
            renderSchedule();
            return;
          }
          showToast(res.run.status === "ok" ? plural(res.run.count, "row") + ", " + res.run.new + " new" : "Failed: " + res.run.error, res.run.status !== "ok");
          scheduleLoad();
        });
      });
      run.disabled = !!sch.busy[h.id];
      acts.appendChild(run);
      acts.appendChild(button("button-ghost", "edit", "Edit", function () { openScheduleEditor(h); }));
      acts.appendChild(button("button-ghost", h.enabled ? "block" : "play", h.enabled ? "Pause" : "Resume", function () {
        var copy = {};
        Object.keys(h).forEach(function (k) { copy[k] = h[k]; });
        copy.enabled = !h.enabled;
        apiCall(function () { return state.api.schedule_save(copy); }, function () { scheduleLoad(); }, "Couldn't save the schedule");
      }));
      var cq = button("button-ghost", "copy", "Copy query", function () { copyWithFeedback(cq, h.query, "copy", "Copy query"); });
      acts.appendChild(cq);
      acts.appendChild(button("button-ghost", "trash", "Delete", function () {
        if (!window.confirm("Delete the scheduled hunt \u201c" + h.title + "\u201d? Its past runs stay in the summary.")) return;
        apiCall(function () { return state.api.schedule_delete(h.id); }, function () { scheduleLoad(); }, "Couldn't delete it");
      }));
      card.appendChild(acts);
      list.appendChild(card);
    });
    body.appendChild(list);
  }

  function openScheduleEditor(h) {
    if (!hasApi("schedule_save")) return;
    var vs = supportedVersions();
    var dt = { id: h.id || null, title: h.title || "", query: h.query || "", target_id: h.target_id || state.versionId || (vs[0] && vs[0].id),
               window: h.window || "24h", time: h.time || "02:00", days: (h.days || SCH_DAYS.map(function (x) { return x[0]; })).slice(),
               technique_id: h.technique_id || "", limit: h.limit || 500, enabled: h.enabled !== false, note: h.note || "" };
    openToolWin({ kicker: "Scheduled hunts", title: dt.id ? "Edit scheduled hunt" : "Schedule a hunt", data: dt, render: function (body) {
      var name = mInput(dt.title, "e.g. Encoded PowerShell on servers");
      name.maxLength = 200;
      name.addEventListener("input", function () { dt.title = name.value; });
      body.appendChild(field("Name", name));
      var plat = mSelect(vs.map(function (v) { return [v.id, v.label]; }), dt.target_id, "Platform");
      plat.addEventListener("change", function () { dt.target_id = plat.value; });
      body.appendChild(field("Platform", plat, "Runs on the connection for this platform (Run and export hunts on live platforms)."));
      var q = el("textarea", "input sch-query");
      q.value = dt.query;
      q.spellcheck = false;
      q.addEventListener("input", function () { dt.query = q.value; });
      body.appendChild(field("Query", q));
      var row = el("div", "sch-row");
      var win = mSelect(SCH_WINDOWS, dt.window, "Search window");
      win.addEventListener("change", function () { dt.window = win.value; });
      row.appendChild(field("Search", win));
      var at = mInput(dt.time, "02:00", "time");
      at.addEventListener("input", function () { dt.time = at.value; });
      row.appendChild(field("Time (your clock)", at));
      var tid = mInput(dt.technique_id, "T1059.001");
      tid.addEventListener("input", function () { dt.technique_id = tid.value; });
      row.appendChild(field("Technique (optional)", tid));
      body.appendChild(row);
      var days = el("div", "sch-days");
      days.setAttribute("role", "group");
      days.setAttribute("aria-label", "Days");
      SCH_DAYS.forEach(function (x) {
        var lab = el("label", "cov-check");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = dt.days.indexOf(x[0]) >= 0;
        cb.addEventListener("change", function () {
          dt.days = SCH_DAYS.map(function (y) { return y[0]; }).filter(function (k) { return k === x[0] ? cb.checked : dt.days.indexOf(k) >= 0; });
        });
        lab.appendChild(cb);
        lab.appendChild(document.createTextNode(" " + x[1]));
        days.appendChild(lab);
      });
      body.appendChild(days);
      body.appendChild(el("p", "tool-note", "Read-only: one search with a row cap, like Run. A row the hunt has not returned before counts as new."));
      var err = el("p", "tool-note is-warning");
      err.hidden = true;
      body.appendChild(err);
      var acts = el("div", "tool-actions");
      acts.appendChild(button("button-primary", "check", "Save schedule", function () {
        Promise.resolve(state.api.schedule_save(dt)).then(function (res) {
          if (!res || res.error) { err.hidden = false; err.textContent = (res && res.error) || "Couldn't save it"; return; }
          closeToolWin();
          showToast("Scheduled: " + res.hunt.title + " at " + res.hunt.time);
          if (state.view === "schedule") scheduleLoad(); else setView("schedule");
        });
      }));
      acts.appendChild(button("", "close", "Cancel", closeToolWin));
      body.appendChild(acts);
      setTimeout(function () { (dt.title ? q : name).focus(); }, 0);
    } });
  }

  function openScheduleRun(ref) {
    apiCall(function () { return state.api.schedule_run_get(ref); }, function (res) {
      var run = res.run;
      var newOnly = { on: !!(run.new_rows && run.new_rows.length) };
      openToolWin({ kicker: "Scheduled hunt run", title: run.title, data: newOnly, render: function (body, dt) {
        body.appendChild(el("p", "tool-note", ((findVersion(run.target_id) || {}).label || run.target_id) + " \u00b7 " + mWhen(run.started) +
          " \u00b7 " + plural(run.count, "row") + ", " + run.new + " new" + (run.truncated ? " (row cap reached)" : "")));
        if (run.status !== "ok") body.appendChild(el("p", "tool-note is-warning", "Failed: " + (run.error || run.status)));
        body.appendChild(codeBox("Query", run.query));
        var rows = run.rows || [];
        if (rows.length) {
          var lab = el("label", "cov-check");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = dt.on;
          cb.addEventListener("change", function () { dt.on = cb.checked; renderToolWin(); });
          lab.appendChild(cb);
          lab.appendChild(document.createTextNode(" Show only the new rows"));
          body.appendChild(lab);
          var shown = dt.on ? (run.new_rows || []).map(function (i) { return rows[i]; }).filter(Boolean) : rows;
          body.appendChild(mTable(run.columns || [], shown.map(function (r) { return r.map(String); })));
        }
        var acts = el("div", "tool-actions");
        if (hasApi("schedule_to_case") && rows.length) {
          acts.appendChild(button("button-primary", "briefcase", dt.on ? "Save new rows to a new case" : "Save all rows to a new case", function () {
            apiCall(function () { return state.api.schedule_to_case(ref, null, dt.on); }, function (r) {
              closeToolWin();
              showToast("Saved to the case " + r.case.name);
              setView("cases");
              if (typeof caseRefresh === "function") caseRefresh(r.case.id);
            }, "Couldn't save the rows to a case");
          }));
        }
        acts.appendChild(button("", "close", "Close", closeToolWin));
        body.appendChild(acts);
      } });
    }, "Couldn't open the run");
  }

  function scheduleButton(bar, card, version, technique) {
    if (!hasApi("schedule_save") || !version || !card.query || !version.supported) return;
    var b = button("button-ghost", "clock", "Schedule", function () {
      openScheduleEditor({ title: ((technique && technique.id ? technique.id + " " : "") + card.title).slice(0, 200), query: card.query,
                           target_id: version.id, technique_id: technique && technique.id ? technique.id : "" });
    });
    b.title = "Run this query every night on " + version.label + " and see new hits each morning";
    b.setAttribute("aria-label", "Schedule query: " + card.title);
    bar.appendChild(b);
  }

  EXTRA_VIEWS.schedule = {
    key: "s",
    main: function () { return els.scheduleView; },
    show: function () { if (!sch.built) buildScheduleView(); else if (hasApi("schedule_list")) scheduleLoad(); }
  };

  /* ---------- Attack simulation: Atomic Red Team tests linked to hunts ---------- */

  var atm = { built: false, tid: "", os: "", res: null, overview: null };
  var ATM_RESULTS = [["caught", "Caught"], ["partial", "Partly caught"], ["missed", "Missed"]];

  function buildSimulateView() {
    var parts = toolLayout(els.simulateView, { title: "Attack simulation",
      sub: "Prove a hunt catches its technique: run an Atomic Red Team test in a lab, then check the hunt over that time." });
    atm.side = parts.side;
    atm.body = parts.body;
    atm.built = true;
    if (!hasApi("atomic_tests")) { desktopOnly(parts.body, "Attack simulation"); return; }
    var inp = mInput(atm.tid, "Technique ID, e.g. T1003.001");
    inp.id = "atomic-technique";
    inp.setAttribute("aria-label", "Technique ID");
    inp.addEventListener("keydown", function (e) { if (e.key === "Enter") { atm.tid = inp.value; atomicLoad(); } });
    atm.input = inp;
    parts.side.appendChild(inp);
    var os = mSelect([["", "Any operating system"], ["windows", "Windows"], ["linux", "Linux"], ["macos", "macOS"]], atm.os, "Test platform");
    os.addEventListener("change", function () { atm.os = os.value; if (atm.tid) atomicLoad(); });
    parts.side.appendChild(os);
    var acts = el("div", "tool-actions");
    acts.appendChild(button("button-primary", "flask", "Show tests", function () { atm.tid = inp.value; atomicLoad(); }));
    if (state.techniqueId) {
      acts.appendChild(button("", "target", state.techniqueId, function () { inp.value = state.techniqueId; atm.tid = state.techniqueId; atomicLoad(); }));
    }
    parts.side.appendChild(acts);
    atm.overviewHost = el("div", "atm-overview");
    parts.side.appendChild(atm.overviewHost);
    atomicOverview();
    if (atm.tid) atomicLoad(); else renderAtomic();
  }

  function atomicOverview() {
    if (!hasApi("atomic_overview")) return;
    apiCall(function () { return state.api.atomic_overview(state.versionId); }, function (res) {
      atm.overview = res;
      var host = atm.overviewHost;
      host.textContent = "";
      host.appendChild(el("h3", "sch-h", "Checked on " + ((currentVersion() || {}).label || "this platform")));
      var tiles = el("div", "sch-tiles");
      [[res.caught, "caught"], [res.missed, "missed"], [res.rows.length, "techniques checked"]].forEach(function (t) {
        var b = el("div", "sch-tile");
        b.appendChild(el("span", "sch-tile-num", String(t[0])));
        b.appendChild(el("span", "sch-tile-label", t[1]));
        tiles.appendChild(b);
      });
      host.appendChild(tiles);
      var ul = el("ul", "atm-checked");
      res.rows.slice(0, 40).forEach(function (r) {
        var li = el("li");
        var b = el("button", "atm-checked-item", r.technique_id + " " + r.name);
        b.type = "button";
        b.addEventListener("click", function () { atm.tid = r.technique_id; atm.input.value = r.technique_id; atomicLoad(); });
        li.appendChild(b);
        li.appendChild(mBadge(r.result, r.result === "caught" ? "is-rule" : r.result === "missed" ? "is-crit" : "is-high"));
        ul.appendChild(li);
      });
      host.appendChild(ul);
      var ix = res.index || {};
      host.appendChild(el("p", "tool-note", "Atomic Red Team index: " + plural(ix.techniques || 0, "technique") + ", " + plural(ix.tests || 0, "test") +
        (ix.built ? ", built " + mWhen(ix.built) : "") + (ix.updated_copy ? " (updated copy)" : " (shipped with Artemis)") + "."));
      var up = button("button-ghost", "retry", "Update the test index from GitHub", function () {
        up.disabled = true;
        apiCall(function () { return state.api.atomic_update(); }, function (r) {
          showToast("Atomic index updated: " + plural(r.techniques, "technique") + ", " + plural(r.tests, "test"));
          atomicOverview();
          if (atm.tid) atomicLoad();
        }, "Couldn't update the index");
      });
      host.appendChild(up);
      host.appendChild(el("p", "tool-note", "Atomic Red Team by Red Canary, MIT licence."));
    }, "Couldn't read the checks");
  }

  function atomicLoad() {
    var tid = (atm.tid || "").trim().toUpperCase();
    atm.tid = tid;
    if (!tid) { atm.res = null; renderAtomic(); return; }
    var vid = state.versionId;
    Promise.resolve(state.api.atomic_tests(tid, vid, atm.os || null)).then(function (res) {
      if (!res || res.error) { atm.res = { error: (res && res.error) || "no answer" }; renderAtomic(); return; }
      res.versionId = vid;
      atm.res = res;
      renderAtomic();
    });
  }

  function renderAtomic() {
    var body = atm.body;
    if (!body) return;
    body.textContent = "";
    var res = atm.res;
    var v = currentVersion();
    if (!res) {
      body.appendChild(stateBox("Pick a technique", "Type an ATT&CK technique ID, or press Simulate on a technique in Techniques. " +
        "Artemis lists the Atomic Red Team tests for it and the hunts it has for " + (v ? v.label : "your platform") +
        ". Artemis never runs a test itself: you run it in a lab, then check the hunt here."));
      return;
    }
    if (res.error) { body.appendChild(stateBox("No tests to show", res.error, true)); return; }
    if (res.versionId !== state.versionId) { atomicLoad(); return; }
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode(res.technique_id + " " + res.name));
    head.appendChild(h);
    head.appendChild(el("span", "cards-sub", plural(res.count, "Atomic test") + " \u00b7 " + plural(res.cards.length, "hunt") + " on " + (v ? v.label : "")));
    body.appendChild(head);
    var steps = el("ol", "atm-steps");
    ["Pick a test below and run it on a lab machine your " + (v ? v.label : "platform") + " collects from (Invoke-AtomicTest commands shown).",
     "Note when you ran it, then press Check my hunt on the test.",
     "Artemis runs the hunt over the time since the test (read-only), or you record the result yourself. Caught techniques count as validated in Coverage and reports."]
      .forEach(function (t) { steps.appendChild(el("li", null, t)); });
    body.appendChild(steps);
    if (!res.cards.length) body.appendChild(el("p", "tool-note is-warning", "No hunt query for this technique on " + (v ? v.label : "this platform") +
      " yet: switch platform, or add your own hunt first."));
    if (res.checks && res.checks.length) {
      body.appendChild(el("h3", "sch-h", "Checks so far"));
      body.appendChild(mTable(["When", "Test", "Platform", "Result", "Hits", "How", ""], res.checks.map(function (c) {
        var del = button("button-ghost", "trash", "Delete", function () {
          apiCall(function () { return state.api.atomic_delete(c.id); }, function () { atomicLoad(); atomicOverview(); }, "Couldn't delete the check");
        });
        return [mWhen(c.checked_at), c.test_name || "", (findVersion(c.target_id) || {}).label || c.target_id || "",
                mBadge(c.result, c.result === "caught" ? "is-rule" : c.result === "missed" ? "is-crit" : "is-high"),
                c.hits === null || c.hits === undefined ? "" : c.hits, c.mode === "live" ? "Ran the hunt" : "Recorded", del];
      })));
    }
    if (!res.groups.length) {
      body.appendChild(stateBox("No Atomic test for this technique", res.parent_has_tests ? "Its parent technique has tests: try " + res.technique_id.split(".")[0] + "." :
        "Atomic Red Team has no test for it" + (atm.os ? " on that operating system" : "") + " yet."));
      return;
    }
    res.groups.forEach(function (g) {
      if (res.groups.length > 1) body.appendChild(el("h3", "sch-h", g.technique_id + " " + g.name));
      g.tests.forEach(function (t) {
        var card = el("div", "atm-test");
        var top = el("div", "sch-item-top");
        top.appendChild(el("span", "sch-item-title", "#" + t.n + " " + t.name));
        t.platform_labels.forEach(function (p) { top.appendChild(mBadge(p)); });
        if (t.elevation) top.appendChild(mBadge("admin", "is-high"));
        card.appendChild(top);
        if (t.description) card.appendChild(el("p", "tool-note", t.description));
        var det = el("details", "atm-cmds");
        det.appendChild(el("summary", null, "Commands"));
        det.appendChild(codeBox("Invoke-AtomicTest", [t.invoke.prereqs, t.invoke.run, t.invoke.cleanup].join("\n")));
        if (t.command) det.appendChild(codeBox((t.executor || "command") + " (what the test runs)", t.command));
        if (t.cleanup) det.appendChild(codeBox("Cleanup", t.cleanup));
        card.appendChild(det);
        var acts = el("div", "tool-actions");
        var chk = button("button-primary", "flask", "Check my hunt", function () { openAtomicCheck(res, t, chk); });
        chk.disabled = !res.cards.length;
        acts.appendChild(chk);
        acts.appendChild(mLink("Test details", t.source));
        card.appendChild(acts);
        body.appendChild(card);
      });
    });
  }

  function localInputValue(d) {
    function p(n) { return (n < 10 ? "0" : "") + n; }
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) + "T" + p(d.getHours()) + ":" + p(d.getMinutes());
  }

  function openAtomicCheck(res, test, from) {
    var v = currentVersion();
    var dt = { card: 0, ran: localInputValue(new Date(Date.now() - 15 * 60000)), result: "caught", note: "", out: null, busy: false };
    openToolWin({ kicker: "Attack simulation", title: "Check a hunt against \u201c" + test.name + "\u201d", returnFocus: from, data: dt, render: function (body) {
      var pick = mSelect(res.cards.map(function (c, i) { return [String(i), c.title]; }), String(dt.card), "Hunt");
      pick.addEventListener("change", function () { dt.card = +pick.value; renderToolWin(); });
      body.appendChild(field("Hunt on " + (v ? v.label : ""), pick));
      var card = res.cards[dt.card];
      if (card) body.appendChild(codeBox(langOf(v), card.query));
      var ran = mInput(dt.ran, "", "datetime-local");
      ran.addEventListener("input", function () { dt.ran = ran.value; });
      body.appendChild(field("When did the test run? (your clock)", ran, "The hunt searches from about then until now."));
      function entry(mode) {
        var when = new Date(dt.ran);
        return { mode: mode, technique_id: test.technique_id || res.technique_id, target_id: v && v.id, hunt_title: card && card.title,
                 query: card && card.query, test_guid: test.guid, test_name: test.name,
                 ran_at: isNaN(when.getTime()) ? null : when.toISOString().slice(0, 19) + "Z", result: dt.result, note: dt.note };
      }
      var acts = el("div", "tool-actions");
      var live = button("button-primary", "play", dt.busy ? "Running the hunt\u2026" : "Run the hunt now and record the result", function () {
        dt.busy = true;
        renderToolWin();
        Promise.resolve(state.api.atomic_check(entry("live"))).then(function (r) {
          dt.busy = false;
          if (!r || r.error) {
            dt.out = { error: (r && r.error) || "no answer", need: r && r.need };
          } else dt.out = r;
          renderToolWin();
          if (r && !r.error) { atomicLoad(); atomicOverview(); }
        });
      });
      live.disabled = dt.busy || !card;
      acts.appendChild(live);
      body.appendChild(acts);
      if (dt.out && dt.out.error) {
        body.appendChild(el("p", "tool-note is-warning", dt.out.error));
        if (dt.out.need) body.appendChild(button("", "plug", "Connect a platform", function () { closeToolWin(); openLive({ mode: "connections" }); }));
      } else if (dt.out && dt.out.check) {
        var ok = dt.out.check.result === "caught";
        body.appendChild(el("p", "atm-verdict " + (ok ? "is-caught" : "is-missed"), ok ? "Caught: the hunt found " + plural(dt.out.check.hits || 0, "row") + " since the test ran."
          : "Missed: the hunt found nothing since the test ran. Check the data source is collected, or tune the hunt."));
        if (dt.out.run && dt.out.run.rows && dt.out.run.rows.length) {
          body.appendChild(mTable(dt.out.run.columns || [], dt.out.run.rows.slice(0, 20).map(function (r) { return r.map(String); })));
        }
      }
      var man = el("details", "atm-manual");
      man.appendChild(el("summary", null, "Or record the result yourself (no connection needed)"));
      var resSel = mSelect(ATM_RESULTS, dt.result, "Result");
      resSel.addEventListener("change", function () { dt.result = resSel.value; });
      man.appendChild(field("Result", resSel));
      var note = mInput(dt.note, "What you saw, e.g. 3 events from LAB-WS01");
      note.addEventListener("input", function () { dt.note = note.value; });
      man.appendChild(field("Note", note));
      man.appendChild(button("", "check", "Record result", function () {
        apiCall(function () { return state.api.atomic_check(entry("manual")); }, function () {
          closeToolWin();
          showToast("Check recorded");
          atomicLoad();
          atomicOverview();
        }, "Couldn't record the check");
      }));
      body.appendChild(man);
    } });
  }

  function simulateButton(bar, card, version, technique) {
    if (!hasApi("atomic_tests") || !technique || !technique.id || card.source === "ioc" || !card.query) return;
    var b = button("button-ghost", "flask", "Simulate", function () { openSimulate(technique.id); });
    b.title = "Atomic Red Team tests for " + technique.id + ": prove this hunt catches the technique";
    b.setAttribute("aria-label", "Simulate the attack: " + card.title);
    bar.appendChild(b);
  }

  function openSimulate(tid) {
    atm.tid = tid;
    if (atm.input) atm.input.value = tid;
    setView("simulate");
    if (atm.built && hasApi("atomic_tests")) atomicLoad();
  }

  EXTRA_VIEWS.simulate = {
    key: "x",
    main: function () { return els.simulateView; },
    show: function () { if (!atm.built) buildSimulateView(); else if (hasApi("atomic_overview")) atomicOverview(); },
    onVersion: function () { if (!atm.built || !hasApi("atomic_tests")) return; atomicOverview(); if (atm.tid) atomicLoad(); }
  };

  /* ---------- Coverage over time (the Coverage tab's "Over time" mode) ---------- */

  var cot = { res: null, seq: 0, versionId: null };

  function renderCoverageHistory(body, side, v) {
    if (!v) return;
    side.appendChild(el("p", "tool-note", "Artemis keeps one coverage snapshot a month (the latest of the month wins), so you can show progress over time."));
    var acts = el("div", "tool-actions");
    acts.appendChild(button("button-ghost", "retry", "Take today's snapshot", function () {
      apiCall(function () { return state.api.coverage_snapshot(); }, function (r) { showToast("Snapshot saved for " + r.month); cot.res = null; renderCoverage(); },
        "Couldn't take the snapshot");
    }));
    side.appendChild(acts);
    var head = el("div", "cards-head");
    var h = el("h2", "section-title");
    h.appendChild(document.createTextNode("Coverage over time for "));
    h.appendChild(el("span", "section-target", v.label));
    head.appendChild(h);
    var ra = el("div", "tool-actions");
    [["pdf", "Report (PDF)"], ["md", "Report (Markdown)"], ["csv", "Numbers (CSV)"]].forEach(function (f) {
      ra.appendChild(button("button-ghost", "download", f[1], function () {
        apiCall(function () { return state.api.coverage_report(v.id, f[0]); }, function (r) { mSaved(r, "Coverage report"); }, "Couldn't save the report");
      }));
    });
    head.appendChild(ra);
    body.appendChild(head);
    var host = el("div", "cot-host");
    body.appendChild(host);
    if (cot.res && cot.versionId === v.id) { drawCoverageHistory(host, cot.res); return; }
    host.appendChild(el("p", "tool-note", "Loading\u2026"));
    var seq = ++cot.seq;
    Promise.resolve(state.api.coverage_history(v.id, true)).then(function (res) {
      if (seq !== cot.seq) return;
      if (!res || res.error) { host.textContent = ""; host.appendChild(stateBox("Couldn't read the history", (res && res.error) || "", true)); return; }
      cot.res = res;
      cot.versionId = v.id;
      host.textContent = "";
      drawCoverageHistory(host, res);
    });
  }

  function drawCoverageHistory(host, res) {
    var ms = res.months || [];
    if (!ms.length) { host.appendChild(stateBox("No snapshot yet", "Press Take today's snapshot. Artemis then adds one each month you open it.")); return; }
    var first = ms[0], last = ms[ms.length - 1];
    var tiles = el("div", "sch-tiles cot-tiles");
    [[last.covered, "techniques you can hunt"], [(last.covered - first.covered >= 0 ? "+" : "") + (last.covered - first.covered), "since " + first.month],
     [last.validated, "proven by attack simulation"], [Math.round(100 * last.covered / Math.max(res.catalog_size, 1)) + " %", "of ATT&CK"]].forEach(function (t) {
      var b = el("div", "sch-tile");
      b.appendChild(el("span", "sch-tile-num", String(t[0])));
      b.appendChild(el("span", "sch-tile-label", t[1]));
      tiles.appendChild(b);
    });
    host.appendChild(tiles);
    var wrap = el("div", "cot-wrap");
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Coverage by tactic and month");
    var table = el("table", "cot-table");
    var tr = el("tr");
    tr.appendChild(el("th", null, "Tactic"));
    ms.forEach(function (m) { tr.appendChild(el("th", null, m.month)); });
    var thead = el("thead");
    thead.appendChild(tr);
    table.appendChild(thead);
    var tbody = el("tbody");
    res.tactics.forEach(function (tac) {
      var row = el("tr");
      row.appendChild(el("th", "cot-tactic", tac));
      var total = res.tactic_totals[tac] || 0;
      ms.forEach(function (m) {
        var n = m.by_tactic[tac] || 0;
        var pct = total ? n / total : 0;
        var lvl = !n ? 0 : pct < 0.15 ? 1 : pct < 0.35 ? 2 : pct < 0.6 ? 3 : 4;
        var td = el("td", "cot-cell cov-l" + lvl, Math.round(100 * pct) + "%");
        td.title = tac + ", " + m.month + ": " + n + " of " + total;
        row.appendChild(td);
      });
      tbody.appendChild(row);
    });
    [["Techniques", "covered"], ["Proven (caught)", "validated"], ["In your rule library", "library"]].forEach(function (r) {
      var row = el("tr", "cot-total");
      row.appendChild(el("th", "cot-tactic", r[0]));
      ms.forEach(function (m) { row.appendChild(el("td", null, String(m[r[1]]))); });
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    host.appendChild(wrap);
    if (last.new && last.new.length) {
      host.appendChild(el("h3", "sch-h", "New in " + last.month));
      host.appendChild(el("p", "tool-note mono", last.new.slice(0, 60).join("  ") + (last.new.length > 60 ? "  and " + (last.new.length - 60) + " more" : "")));
    }
    if (last.lost && last.lost.length) host.appendChild(el("p", "tool-note is-warning", "No longer huntable in " + last.month + ": " + last.lost.join(", ")));
  }

  /* ---------- Team sharing (shared folder or Git) ---------- */

  function openTeam() {
    if (!hasApi("team_info")) return;
    var dt = { info: null, busy: false, folder: "", name: "", mode: "folder", kinds: null, resolve: {}, out: null };
    function load() {
      apiCall(function () { return state.api.team_info(); }, function (res) {
        dt.info = res;
        var c = res.config || {};
        dt.folder = c.folder || dt.folder;
        dt.name = c.name || dt.name;
        dt.mode = c.mode || dt.mode;
        dt.kinds = (c.kinds && c.kinds.length ? c.kinds : res.kinds.map(function (k) { return k.id; })).slice();
        renderToolWin();
      }, "Couldn't read the team settings");
    }
    openToolWin({ kicker: "Team sharing", title: "Share cases and rules with your team", data: dt, render: function (body) {
      if (!dt.info) { body.appendChild(el("p", "tool-note", "Loading\u2026")); return; }
      var c = dt.info.config || {};
      if (!c.folder) {
        body.appendChild(el("p", "tool-note", "Pick a folder every analyst can reach (a network share, a synced drive, or a Git working copy). " +
          "Sync publishes your changes and pulls your teammates'. Every change is written to HISTORY.jsonl in that folder."));
        var row = el("div", "m-inline");
        var f = mInput(dt.folder, "Shared folder path");
        f.addEventListener("input", function () { dt.folder = f.value; });
        row.appendChild(f);
        row.appendChild(button("", "folder", "Choose\u2026", function () {
          apiCall(function () { return state.api.team_choose_folder(); }, function (r) { if (r.folder) { dt.folder = r.folder; renderToolWin(); } }, "Couldn't open the folder picker");
        }));
        body.appendChild(field("Shared folder", row));
        var nm = mInput(dt.name, "Your name, shown in the history");
        nm.addEventListener("input", function () { dt.name = nm.value; });
        body.appendChild(field("Your name", nm));
        var md = mSelect([["folder", "Shared folder"], ["git", "Git working copy (pull, commit; push when you press it)"]], dt.mode, "Mode");
        md.addEventListener("change", function () { dt.mode = md.value; });
        body.appendChild(field("Mode", md));
        var kinds = el("div", "sch-days");
        dt.info.kinds.forEach(function (k) {
          var lab = el("label", "cov-check");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = dt.kinds.indexOf(k.id) >= 0;
          cb.addEventListener("change", function () {
            dt.kinds = dt.info.kinds.map(function (x) { return x.id; }).filter(function (id) { return id === k.id ? cb.checked : dt.kinds.indexOf(id) >= 0; });
          });
          lab.appendChild(cb);
          lab.appendChild(document.createTextNode(" " + k.label));
          kinds.appendChild(lab);
        });
        body.appendChild(field("Share", kinds));
        body.appendChild(button("button-primary", "users", "Join the team folder", function () {
          apiCall(function () { return state.api.team_setup(dt.folder, dt.name, dt.mode, dt.kinds); }, function (r) { dt.info = r; renderToolWin(); },
            "Couldn't set up team sharing");
        }));
        return;
      }
      body.appendChild(el("p", "tool-note", (c.mode === "git" ? "Git working copy: " : "Shared folder: ") + c.folder + " \u00b7 you are " + c.name +
        (c.last_sync ? " \u00b7 last sync " + mWhen(c.last_sync) : " \u00b7 not synced yet")));
      if (dt.info.plan_error) body.appendChild(el("p", "tool-note is-warning", dt.info.plan_error));
      var p = dt.info.plan;
      if (p) {
        var tiles = el("div", "sch-tiles");
        [[p.publish.length, "to publish"], [p.pull.length, "to pull"], [p.conflicts.length, "changed on both sides"], [p.same, "in sync"]].forEach(function (t) {
          var b = el("div", "sch-tile" + (t[1] === "changed on both sides" && t[0] ? " is-hot" : ""));
          b.appendChild(el("span", "sch-tile-num", String(t[0])));
          b.appendChild(el("span", "sch-tile-label", t[1]));
          tiles.appendChild(b);
        });
        body.appendChild(tiles);
        if (p.conflicts.length) {
          body.appendChild(el("h3", "sch-h", "Changed by you and by a teammate: pick which copy wins"));
          p.conflicts.forEach(function (it) {
            var key = it.kind + "/" + it.file;
            var row = el("div", "sch-line");
            row.appendChild(el("span", "sch-line-title", it.kind_label + ": " + it.title));
            var s = mSelect([["", "Decide later"], ["mine", "Keep mine"], ["theirs", "Take theirs"]], dt.resolve[key] || "", "Which copy wins");
            s.addEventListener("change", function () { if (s.value) dt.resolve[key] = s.value; else delete dt.resolve[key]; });
            row.appendChild(s);
            body.appendChild(row);
          });
        }
        var lists = [["Will publish", p.publish], ["Will pull", p.pull]];
        lists.forEach(function (l) {
          if (!l[1].length) return;
          var d = el("details", "sch-how");
          d.appendChild(el("summary", null, l[0] + " (" + l[1].length + ")"));
          var ul = el("ul", "atm-checked");
          l[1].slice(0, 200).forEach(function (it) { ul.appendChild(el("li", null, it.kind_label + ": " + it.title)); });
          d.appendChild(ul);
          body.appendChild(d);
        });
      }
      var acts = el("div", "tool-actions");
      acts.appendChild(button("button-primary", "retry", dt.busy ? "Syncing\u2026" : "Sync now", function () {
        dt.busy = true;
        renderToolWin();
        Promise.resolve(state.api.team_sync(dt.resolve)).then(function (r) {
          dt.busy = false;
          if (!r || r.error) { showToast("Couldn't sync: " + ((r && r.error) || "no answer"), true); renderToolWin(); return; }
          if (r.payload) setPayload(r.payload);
          dt.resolve = {};
          dt.info = r.info;
          showToast("Published " + r.published.length + ", pulled " + r.pulled.length + (r.conflicts.length ? ", " + r.conflicts.length + " left to decide" : ""));
          renderToolWin();
        });
      }));
      if (c.mode === "git") {
        acts.appendChild(button("", "send", "Push to the remote", function () {
          apiCall(function () { return state.api.team_push(); }, function (r) { showToast(r.step && r.step.ok ? "Pushed" : "Push failed: " + (r.step && r.step.output), !(r.step && r.step.ok)); },
            "Couldn't push");
        }));
      }
      acts.appendChild(button("button-ghost", "close", "Leave team sharing", function () {
        if (!window.confirm("Stop syncing with this folder? Nothing is deleted, here or in the folder.")) return;
        apiCall(function () { return state.api.team_leave(); }, function (r) { dt.info = r; renderToolWin(); }, "Couldn't leave");
      }));
      body.appendChild(acts);
      var hist = dt.info.history || [];
      body.appendChild(el("h3", "sch-h", "Change history"));
      if (!hist.length) body.appendChild(el("p", "tool-note", "No change yet."));
      else body.appendChild(mTable(["When", "Who", "What", "Item"], hist.slice(0, 100).map(function (e) {
        return [mWhen(e.at), e.who || "", e.action + " " + (e.kind_label || e.kind), e.title || e.file];
      })));
      if (dt.info.git_log && dt.info.git_log.length) {
        body.appendChild(el("h3", "sch-h", "Git commits"));
        body.appendChild(mTable(["Commit", "Who", "When", "Message"], dt.info.git_log.map(function (g) { return [g.commit, g.who, mWhen(g.at), g.message]; })));
      }
      if (dt.info.git_error) body.appendChild(el("p", "tool-note is-warning", dt.info.git_error));
    } });
    load();
  }

  /* ---------- Detection-as-code: export rules to a Git repository with tests and CI ---------- */

  function openDac() {
    if (!hasApi("dac_export")) return;
    var dt = { src: null, folder: "", library: true, sigma: true, hunts: {}, author: "", out: null, busy: false, message: "Update detections from Artemis" };
    openToolWin({ kicker: "Detection-as-code", title: "Export detections to a Git repository", data: dt, render: function (body) {
      if (!dt.src) { body.appendChild(el("p", "tool-note", "Loading\u2026")); return; }
      body.appendChild(el("p", "tool-note", "Writes one YAML file per detection (detections/<platform>/), your Sigma rules, a test script " +
        "(tests/check_detections.py) and CI pipelines for GitHub Actions and GitLab, so every change is checked before it is deployed."));
      var row = el("div", "m-inline");
      var f = mInput(dt.folder, "Repository folder (a Git working copy, or any folder)");
      f.addEventListener("input", function () { dt.folder = f.value; });
      row.appendChild(f);
      row.appendChild(button("", "folder", "Choose\u2026", function () {
        apiCall(function () { return state.api.dac_choose_folder(); }, function (r) { if (r.folder) { dt.folder = r.folder; renderToolWin(); } }, "Couldn't open the folder picker");
      }));
      body.appendChild(field("Folder", row));
      function check(label, on, set) {
        var lab = el("label", "cov-check");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = on;
        cb.addEventListener("change", function () { set(cb.checked); });
        lab.appendChild(cb);
        lab.appendChild(document.createTextNode(" " + label));
        return lab;
      }
      var n = dt.src.library.reduce(function (a, x) { return a + x.count; }, 0);
      var what = el("div", "dac-what");
      what.appendChild(check("Rule library (" + plural(n, "rule") + ")", dt.library, function (x) { dt.library = x; }));
      what.appendChild(check("My Sigma rules (" + dt.src.sigma + ")", dt.sigma, function (x) { dt.sigma = x; }));
      body.appendChild(field("Export", what));
      if (dt.src.hunt_files) {
        var hs = el("div", "sch-days");
        dt.src.targets.forEach(function (t) {
          hs.appendChild(check(t.label, !!dt.hunts[t.id], function (x) { if (x) dt.hunts[t.id] = 1; else delete dt.hunts[t.id]; }));
        });
        body.appendChild(field("My hunts, written for", hs, plural(dt.src.hunt_files, "hunt file") + ": pick the platforms to write them for."));
      }
      var au = mInput(dt.author, "Author (optional)");
      au.addEventListener("input", function () { dt.author = au.value; });
      body.appendChild(field("Author", au));
      var acts = el("div", "tool-actions");
      acts.appendChild(button("button-primary", "branch", dt.busy ? "Exporting\u2026" : "Export and check", function () {
        dt.busy = true;
        renderToolWin();
        Promise.resolve(state.api.dac_export(dt.folder, { library: dt.library, sigma: dt.sigma, hunt_targets: Object.keys(dt.hunts), author: dt.author }))
          .then(function (r) { dt.busy = false; dt.out = r || { error: "no answer" }; renderToolWin(); });
      }));
      body.appendChild(acts);
      var o = dt.out;
      if (o && o.error) body.appendChild(el("p", "tool-note is-warning", o.error));
      else if (o) {
        body.appendChild(el("p", "tool-note", plural(o.detections, "detection") + " and " + plural(o.sigma, "Sigma rule") + " in " + o.folder + ": " +
          o.written.length + " written, " + o.unchanged + " unchanged."));
        if (o.problems && o.problems.length) {
          body.appendChild(el("p", "tool-note is-warning", "The checks found " + plural(o.problems.length, "problem") + ":"));
          var ul = el("ul", "atm-checked");
          o.problems.slice(0, 50).forEach(function (p) { ul.appendChild(el("li", "mono", p)); });
          body.appendChild(ul);
        } else body.appendChild(el("p", "atm-verdict is-caught", "All checks pass (the same checks the CI pipeline runs)."));
        if (o.stale && o.stale.length) body.appendChild(el("p", "tool-note is-warning", plural(o.stale.length, "file") + " from an earlier export no longer match a rule: " +
          o.stale.slice(0, 10).join(", ") + ". Delete them in the repository if the rules are gone."));
        if (o.git) {
          var msg = mInput(dt.message, "Commit message");
          msg.addEventListener("input", function () { dt.message = msg.value; });
          body.appendChild(field("Commit message", msg));
          var ga = el("div", "tool-actions");
          ga.appendChild(button("", "check", "Commit", function () {
            apiCall(function () { return state.api.dac_commit(o.folder, dt.message, dt.author); }, function (r) {
              showToast(r.committed ? "Committed" : r.nothing ? "Nothing to commit" : "Commit failed", !r.committed && !r.nothing);
            }, "Couldn't commit");
          }));
          ga.appendChild(button("", "send", "Push", function () {
            if (!window.confirm("Push the commits to the repository's remote? Your CI pipeline runs on them.")) return;
            apiCall(function () { return state.api.dac_push(o.folder); }, function (r) { showToast(r.ok ? "Pushed" : "Push failed: " + r.output, !r.ok); }, "Couldn't push");
          }));
          body.appendChild(ga);
        } else body.appendChild(el("p", "tool-note", "This folder is not a Git working copy: commit it with your own Git tool, or clone your repository there first."));
      }
    } });
    apiCall(function () { return state.api.dac_sources(); }, function (r) {
      if (!tw) return;
      tw.data.src = r;
      tw.data.folder = tw.data.folder || r.folder || "";
      renderToolWin();
    }, "Couldn't read what can be exported");
  }

  /* ---------- Customer POC report ---------- */

  function openPoc() {
    if (!hasApi("poc_report")) return;
    var dt = { info: null, customer: "", target_id: state.versionId, sectors: [], countries: [], neutral: true, preview: null, busy: false };
    openToolWin({ kicker: "Customer POC", title: "Build a demo report for a customer", data: dt, render: function (body) {
      if (!dt.info) { body.appendChild(el("p", "tool-note", "Loading\u2026")); return; }
      body.appendChild(el("p", "tool-note", "One report from the customer's platform (or their mapped SIEM fields), their sector and country: what " +
        "they can hunt today, the gaps, the threat actors that target them and the hunts to run first, with queries."));
      var nm = mInput(dt.customer, "Customer name");
      nm.maxLength = 80;
      nm.addEventListener("input", function () { dt.customer = nm.value; });
      body.appendChild(field("Customer", nm));
      var plat = mSelect(dt.info.targets.map(function (t) { return [t.id, t.label + (t.environment ? " (mapped environment)" : "")]; }), dt.target_id, "Platform");
      plat.addEventListener("change", function () { dt.target_id = plat.value; });
      body.appendChild(field("Their platform", plat, "A mapped SIEM environment counts only what their SIEM collects."));
      var sec = el("select", "input select poc-multi");
      sec.multiple = true;
      sec.size = 5;
      dt.info.catalog.sectors.forEach(function (s) { var o = el("option", null, s.label); o.value = s.id; o.selected = dt.sectors.indexOf(s.id) >= 0; sec.appendChild(o); });
      sec.addEventListener("change", function () { dt.sectors = Array.prototype.filter.call(sec.options, function (o) { return o.selected; }).map(function (o) { return o.value; }); });
      body.appendChild(field("Sector (Ctrl+click for more)", sec));
      var ctr = el("select", "input select poc-multi");
      ctr.multiple = true;
      ctr.size = 5;
      dt.info.catalog.countries.forEach(function (c) { var o = el("option", null, c.name); o.value = c.code; o.selected = dt.countries.indexOf(c.code) >= 0; ctr.appendChild(o); });
      ctr.addEventListener("change", function () { dt.countries = Array.prototype.filter.call(ctr.options, function (o) { return o.selected; }).map(function (o) { return o.value; }); });
      body.appendChild(field("Country", ctr));
      var lab = el("label", "cov-check");
      var cb = el("input");
      cb.type = "checkbox";
      cb.checked = dt.neutral;
      cb.addEventListener("change", function () { dt.neutral = cb.checked; });
      lab.appendChild(cb);
      lab.appendChild(document.createTextNode(" Neutral wording: don't name their platform on the cover"));
      body.appendChild(lab);
      function opts() { return { customer: dt.customer || "Customer", target_id: dt.target_id, sectors: dt.sectors, countries: dt.countries, neutral: dt.neutral }; }
      var acts = el("div", "tool-actions");
      acts.appendChild(button("", "zoom", "Preview", function () {
        apiCall(function () { return state.api.poc_preview(opts()); }, function (r) { dt.preview = r; renderToolWin(); }, "Couldn't build the preview");
      }));
      acts.appendChild(button("button-primary", "download", "Save report (PDF)", function () {
        apiCall(function () { return state.api.poc_report(opts(), "pdf"); }, function (r) { mSaved(r, "POC report"); }, "Couldn't build the report");
      }));
      acts.appendChild(button("", "download", "Save report (Markdown)", function () {
        apiCall(function () { return state.api.poc_report(opts(), "md"); }, function (r) { mSaved(r, "POC report"); }, "Couldn't build the report");
      }));
      body.appendChild(acts);
      if (dt.preview) {
        var s = dt.preview.summary || {};
        var tiles = el("div", "sch-tiles");
        [[s.huntable, "techniques they can hunt"], [s.gaps === null || s.gaps === undefined ? "\u2013" : s.gaps, "detection gaps"],
         [s.actors, "threat actors that target them"], [s.queries, "hunts to run first"]].forEach(function (t) {
          var b = el("div", "sch-tile");
          b.appendChild(el("span", "sch-tile-num", String(t[0])));
          b.appendChild(el("span", "sch-tile-label", t[1]));
          tiles.appendChild(b);
        });
        body.appendChild(tiles);
        var md = el("div", "poc-preview");
        pocMarkdown(md, dt.preview.markdown);
        body.appendChild(md);
      }
    } });
    apiCall(function () { return state.api.poc_info(); }, function (r) {
      if (!tw) return;
      tw.data.info = r;
      if (r.mine) { tw.data.sectors = (r.mine.sectors || []).slice(); tw.data.countries = (r.mine.countries || []).slice(); }
      if (!r.targets.some(function (t) { return t.id === tw.data.target_id; }) && r.targets[0]) tw.data.target_id = r.targets[0].id;
      renderToolWin();
    }, "Couldn't read the POC options");
  }

  // The report preview: Markdown text with tables (rows that start with "|") shown as tables.
  function pocMarkdown(host, md) {
    var lines = String(md || "").split("\n"), text = [], i = 0;
    function flush() { if (text.length) { markdownBlocks(host, text.join("\n")); text = []; } }
    function cells(line) { return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(function (c) { return c.trim().replace(/\*\*/g, ""); }); }
    while (i < lines.length) {
      if (/^\s*\|/.test(lines[i])) {
        flush();
        var rows = [];
        while (i < lines.length && /^\s*\|/.test(lines[i])) { if (!/^\s*\|[\s:|-]+\|\s*$/.test(lines[i])) rows.push(cells(lines[i])); i++; }
        if (rows.length) host.appendChild(mTable(rows[0], rows.slice(1)));
        continue;
      }
      text.push(lines[i]);
      i++;
    }
    flush();
  }

  /* ---------- IOC enrichment: VirusTotal, AbuseIPDB, Shodan (optional, keyed) ---------- */

  var enr = { info: null, job: null, poll: 0 };

  function enrichLoad() {
    if (!hasApi("enrich_info")) return Promise.resolve(null);
    return Promise.resolve(state.api.enrich_info()).then(function (r) { if (r && !r.error) enr.info = r; return enr.info; }, function () { return null; });
  }

  function enrichReady() { return !!(enr.info && enr.info.providers.some(function (p) { return p.key; })); }

  function openEnrichKeys(after) {
    if (!hasApi("enrich_set_key")) return;
    var dt = { keys: {}, err: "" };
    enrichLoad().then(function () {
      openToolWin({ kicker: "IOC enrichment (optional)", title: "VirusTotal, AbuseIPDB and Shodan keys", data: dt, render: function (body) {
        body.appendChild(el("p", "tool-note", "Optional. With a key, Enrich on the IOCs tab looks up each indicator. Keys stay in memory until you " +
          "close Artemis (or set the environment variable to keep one). Private and internal IP addresses are never sent."));
        (enr.info ? enr.info.providers : []).forEach(function (p) {
          var row = el("div", "m-inline");
          var k = mInput(dt.keys[p.id] || "", p.key === "session" ? "Key set for this session" : p.key === "environment" ? "Key from " + p.env : "API key", "password");
          k.autocomplete = "off";
          k.addEventListener("input", function () { dt.keys[p.id] = k.value; });
          row.appendChild(k);
          row.appendChild(button("", "check", "Save", function () {
            apiCall(function () { return state.api.enrich_set_key(p.id, dt.keys[p.id] || ""); }, function (r) {
              enr.info = r;
              dt.keys[p.id] = "";
              showToast(p.label + (r.providers.filter(function (x) { return x.id === p.id; })[0].key ? " key set" : " key removed"));
              renderToolWin();
              if (state.view === "iocs") renderIocResults();
            }, "Couldn't keep the key");
          }));
          body.appendChild(field(p.label + (p.key ? " \u2713" : ""), row, "Looks up: " + p.kinds.join(", ") + " \u00b7 " + p.free_limit + " \u00b7 or set " + p.env));
        });
        var acts = el("div", "tool-actions");
        acts.appendChild(button("button-primary", "check", "Done", function () { closeToolWin(); if (after && enrichReady()) after(); }));
        body.appendChild(acts);
      } });
    });
  }

  function enrichButton(head) {
    if (!hasApi("enrich_start")) return;
    head.appendChild(button("button-ghost", "zoom", "Enrich", function () {
      enrichLoad().then(function () { if (enrichReady()) startEnrich(); else openEnrichKeys(startEnrich); });
    }));
  }

  function startEnrich() {
    apiCall(function () { return state.api.enrich_start(iocv.text || ""); }, function (r) {
      enr.job = r;
      openEnrichWin();
      pollEnrich();
    }, "Couldn't start the lookups");
  }

  function pollEnrich() {
    clearTimeout(enr.poll);
    Promise.resolve(state.api.enrich_progress()).then(function (r) {
      enr.job = r;
      if (tw && tw.data && tw.data.enrich) renderToolWin();
      if (r && r.running) enr.poll = setTimeout(pollEnrich, 1000);
    });
  }

  var ENR_VERDICTS = { malicious: "is-crit", suspicious: "is-high", error: "is-high", info: "", unknown: "", clean: "is-rule", "private": "" };

  function openEnrichWin() {
    openToolWin({ kicker: "IOC enrichment", title: "What VirusTotal, AbuseIPDB and Shodan say", data: { enrich: true }, render: function (body) {
      var j = enr.job || {};
      if (j.running) {
        body.appendChild(el("p", "tool-note", "Looking up " + j.done + " of " + j.total + "\u2026 (VirusTotal's free API allows 4 lookups a minute)"));
        var bar = el("div", "cov-tactic-bar enr-bar");
        var fill = el("span", "cov-tactic-fill");
        fill.style.width = (100 * j.done / Math.max(j.total, 1)) + "%";
        bar.appendChild(fill);
        body.appendChild(bar);
        return;
      }
      if (j.error) { body.appendChild(el("p", "tool-note is-warning", j.error)); return; }
      var r = j.result;
      if (!r) return;
      var c = r.counts || {};
      var tiles = el("div", "sch-tiles");
      [[c.malicious || 0, "malicious"], [c.suspicious || 0, "suspicious"], [c.clean || 0, "clean"], [(c.unknown || 0) + (c.info || 0), "unknown or info"]].forEach(function (t) {
        var b = el("div", "sch-tile" + (t[1] === "malicious" && t[0] ? " is-hot" : ""));
        b.appendChild(el("span", "sch-tile-num", String(t[0])));
        b.appendChild(el("span", "sch-tile-label", t[1]));
        tiles.appendChild(b);
      });
      body.appendChild(tiles);
      if (r.skipped) body.appendChild(el("p", "tool-note is-warning", plural(r.skipped, "indicator") + " not looked up: at most " + ((enr.info && enr.info.max_per_run) || 25) + " per run."));
      var list = el("div", "sch-lines");
      r.results.forEach(function (x) {
        var row = el("div", "enr-row");
        var top = el("div", "sch-item-top");
        top.appendChild(mBadge(x.verdict, ENR_VERDICTS[x.verdict]));
        top.appendChild(el("span", "mono enr-value", x.value));
        top.appendChild(el("span", "tool-note", IOC_KIND_LABELS[x.kind] || x.kind));
        row.appendChild(top);
        if (x.note) row.appendChild(el("p", "tool-note", x.note));
        Object.keys(x.lookups || {}).forEach(function (p) {
          var l = x.lookups[p];
          var line = el("div", "enr-lookup");
          var label = ((enr.info && enr.info.providers.filter(function (q) { return q.id === p; })[0]) || { label: p }).label;
          line.appendChild(el("span", "enr-provider", label));
          line.appendChild(el("span", "tool-note", (l.summary || l.verdict) + (l.cached ? " (cached)" : "")));
          if (l.link) line.appendChild(mLink("Open", l.link));
          row.appendChild(line);
        });
        list.appendChild(row);
      });
      body.appendChild(list);
      body.appendChild(copyAllButton(function () {
        return r.results.map(function (x) { return [x.value, x.verdict].concat(Object.keys(x.lookups || {}).map(function (p) { return p + ": " + (x.lookups[p].summary || ""); })).join("\t"); }).join("\n");
      }, "Copy results"));
    } });
  }

  /* ---------- Home and Settings entries for these features ---------- */

  function moreSettingsItems(item) {
    var out = [];
    if (hasApi("team_info")) out.push(item("users", "Team sharing (shared folder or Git)\u2026", "Share cases, hunts and rules with your team, with a change history",
      function () { closePopover(false); openTeam(); }));
    if (hasApi("dac_export")) out.push(item("branch", "Detection-as-code: export to Git\u2026", "Rules as files with tests and CI pipelines, ready to deploy",
      function () { closePopover(false); openDac(); }));
    if (hasApi("poc_report")) out.push(item("briefcase", "Customer POC report\u2026", "One click: a tailored demo report from a customer's platform, sector and gaps",
      function () { closePopover(false); openPoc(); }));
    if (hasApi("enrich_set_key")) out.push(item("zoom", "IOC enrichment keys (optional)\u2026", "VirusTotal, AbuseIPDB and Shodan lookups on the IOCs tab",
      function () { closePopover(false); openEnrichKeys(); }));
    return out;
  }

  /* ---------- Malware: analysis reports (imported, public research, abuse.ch, Group-IB) and their hunt plans ---------- */

  var mw = { built: false, list: [], q: "", src: "all", currentId: null, rep: null, job: { running: false }, timer: null, seq: 0 };

  function buildMalwareView() {
    var parts = toolLayout(els.malwareView, { title: "Malware analysis",
      sub: "Sandbox reports you import, public malware research and Group-IB malware profiles. Each report gives its IOCs, artifacts and a hunt plan." });
    mw.side = parts.side;
    mw.body = parts.body;
    mw.built = true;
    if (!hasApi("malware_list")) { desktopOnly(parts.body, "Malware analysis reports"); return; }
    var bar = el("div", "tool-actions mw-bar");
    mw.refreshBtn = button("button-primary", "retry", "Refresh", function () { malwareRefresh(); });
    mw.refreshBtn.title = "Read new reports from the public malware research feeds, abuse.ch and Group-IB (when connected)";
    bar.appendChild(mw.refreshBtn);
    bar.appendChild(button("", "upload", "Import reports\u2026", function () {
      apiCall(function () { return state.api.malware_import_files(); }, malwareImported, "Couldn't import the reports");
    }));
    bar.appendChild(button("button-ghost", "plus", "Paste a report\u2026", function (e) { openMalwarePaste(e.currentTarget); }));
    parts.side.appendChild(bar);
    if (hasApi("malware_analyze_files")) {
      var sb = button("", "scan", "Analyze a file (static)\u2026", function () {
        apiCall(function () { return state.api.malware_analyze_files(); }, malwareImported, "Couldn't analyze the file");
      });
      sb.classList.add("mw-static-button");
      sb.title = "Static analysis of any file (EXE, DLL, Office, PDF, RTF, LNK, scripts, archives, ELF): nothing is run";
      parts.side.appendChild(sb);
    }
    if (hasApi("malware_analyze_archive")) {
      var ab = button("button-ghost", "folder", "Password-protected archive\u2026", function (e) { openMalwareArchive(e.currentTarget); });
      ab.classList.add("mw-static-button");
      ab.title = "A ZIP, 7z or RAR holding the sample (password \"infected\" or your own): opened in memory, every file inside is analyzed";
      parts.side.appendChild(ab);
    }
    var bar2 = el("div", "tool-actions mw-bar");
    var gb = button("button-ghost", "target", "Group-IB\u2026", function () { openGib(gb); });
    gb.title = "Connect Group-IB Threat Intelligence: Refresh then also pulls its malware profiles and C2 servers";
    bar2.appendChild(gb);
    bar2.appendChild(button("button-ghost", "gear", "Sources\u2026", function (e) { openMalwareSources(e.currentTarget); }));
    parts.side.appendChild(bar2);
    mw.status = el("p", "tool-note mw-status");
    parts.side.appendChild(mw.status);
    var search = el("input", "input mw-search");
    search.type = "search";
    search.placeholder = "Family, file name or hash";
    search.setAttribute("aria-label", "Search malware reports");
    search.addEventListener("input", function () { mw.q = search.value; renderMalwareList(); });
    parts.side.appendChild(search);
    mw.seg = el("div", "camp-seg actor-src");
    mw.seg.setAttribute("role", "radiogroup");
    mw.seg.setAttribute("aria-label", "Source");
    parts.side.appendChild(mw.seg);
    mw.listEl = el("div", "camp-list mw-list");
    mw.listEl.setAttribute("role", "list");
    parts.side.appendChild(mw.listEl);
    malwareLoad();
  }

  var MW_SOURCES = { all: "All", upload: "Imported", rss: "Public research", abusech: "abuse.ch", gib: "Group-IB" };

  function malwareLoad(selectId) {
    var seq = ++mw.seq;
    Promise.resolve(state.api.malware_list(state.versionId, "", "all")).then(function (res) {
      if (seq !== mw.seq) return;
      if (!res || res.error) { showToast("Couldn't load malware reports: " + ((res && res.error) || "no answer"), true); return; }
      mw.list = res.reports || [];
      mw.last = res.last_refresh || "";
      mw.job = res.job || { running: false };
      if (selectId) mw.currentId = selectId;
      if (!mw.list.some(function (r) { return r.id === mw.currentId; })) mw.currentId = mw.list.length ? mw.list[0].id : null;
      renderMalwareStatus();
      renderMalwareList();
      if (mw.currentId) malwareOpen(mw.currentId); else { mw.rep = null; renderMalware(); }
      if (mw.job.running) malwarePollSoon(800);
    });
  }

  function renderMalwareStatus() {
    if (!mw.status) return;
    var j = mw.job || {};
    mw.status.textContent = j.running ? "Refreshing" + (j.total ? " " + (j.done + 1) + " of " + j.total : "") + (j.label ? ": " + j.label : "") + "\u2026" :
      mw.last ? "Last refresh " + mw.last.replace("T", " ").slice(0, 16) + " UTC \u00b7 " + plural(mw.list.length, "report") :
      plural(mw.list.length, "report") + " \u00b7 press Refresh for public malware research";
    mw.refreshBtn.disabled = !!j.running;
    setButtonContent(mw.refreshBtn, "retry", j.running ? "Refreshing\u2026" : "Refresh");
  }

  function malwareRefresh(only) {
    apiCall(function () { return state.api.malware_refresh(only || null); }, function (res) {
      mw.job = res.job || { running: true };
      if (!res.started) showToast("A refresh is already running");
      renderMalwareStatus();
      malwarePollSoon(300);
    }, "Couldn't start the refresh");
  }

  function malwarePollSoon(ms) { clearTimeout(mw.timer); mw.timer = setTimeout(malwarePoll, ms || 1000); }

  function malwarePoll() {
    Promise.resolve(state.api.malware_progress()).then(function (job) {
      if (!job) return;
      var was = mw.job && mw.job.running;
      mw.job = job;
      renderMalwareStatus();
      if (job.running) { malwarePollSoon(1000); return; }
      if (was) {
        var res = job.results || {}, added = 0, failed = [];
        Object.keys(res).forEach(function (k) { if (res[k].ok) added += res[k].added || 0; else failed.push(res[k].label); });
        showToast("Malware reports refreshed: " + plural(added, "new report") +
          (failed.length ? "; couldn't read " + failed.slice(0, 3).join(", ") + (failed.length > 3 ? " and " + (failed.length - 3) + " more" : "") : ""),
          failed.length > 0 && !added);
        malwareLoad();
      }
    }, function () {});
  }

  function malwareImported(res) {
    var n = (res.added || []).length;
    showToast("Imported " + plural(n, "report") + ((res.errors || []).length ? "; " + res.errors.join("; ") : ""), !n);
    if (tw && tw.data && tw.data.mwPaste) closeToolWin();
    malwareLoad(n ? res.added[0].id : null);
  }

  function renderMalwareList() {
    if (!mw.seg) return;
    var have = { all: true };
    mw.list.forEach(function (r) { have[r.source] = true; });
    if (!have[mw.src]) mw.src = "all";
    mw.seg.textContent = "";
    Object.keys(MW_SOURCES).forEach(function (s) {
      if (!have[s]) return;
      var b = el("button", "camp-seg-item", MW_SOURCES[s]);
      b.type = "button";
      b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", mw.src === s ? "true" : "false");
      b.addEventListener("click", function () { mw.src = s; renderMalwareList(); });
      mw.seg.appendChild(b);
    });
    var q = mw.q.trim().toLowerCase();
    var host = mw.listEl;
    host.textContent = "";
    var shown = mw.list.filter(function (r) {
      if (mw.src !== "all" && r.source !== mw.src) return false;
      return !q || [r.title, r.family, r.source_label, r.id].some(function (x) { return String(x || "").toLowerCase().indexOf(q) >= 0; });
    });
    if (!shown.length) {
      host.appendChild(el("p", "tool-note", mw.list.length ? "No report matches." :
        "No malware report yet. Import a sandbox report (CAPE, VirusTotal, Hybrid Analysis, ANY.RUN, Joe Sandbox, STIX) or press Refresh."));
      return;
    }
    shown.slice(0, 500).forEach(function (r) {
      var b = el("button", "camp-item mw-item" + (r.id === mw.currentId ? " is-selected" : ""));
      b.type = "button";
      b.setAttribute("role", "listitem");
      var top = el("span", "camp-item-name", r.family || r.title);
      top.appendChild(el("span", "actor-src-pill", MW_SOURCES[r.source] || r.source));
      b.appendChild(top);
      if (r.family && r.title !== r.family) b.appendChild(el("span", "mw-item-title", r.title));
      b.appendChild(el("span", "camp-item-meta", [intelDate(r.published), plural(r.techniques, "technique"),
        r.ioc_count ? plural(r.ioc_count, "IOC") : "", r.huntable ? r.huntable + " huntable here" : ""].filter(Boolean).join(" \u00b7 ")));
      b.addEventListener("click", function () { mw.currentId = r.id; renderMalwareList(); malwareOpen(r.id); });
      host.appendChild(b);
    });
  }

  function malwareOpen(id) {
    apiCall(function () { return state.api.malware_get(id, state.versionId); }, function (res) { mw.rep = res; renderMalware(); },
      "Couldn't open the report");
  }

  function malwarePlan(r) {
    setView("plans");
    runHypothesis({ ids: null, actor: null, malware: r.id });
  }

  function mwSection(title, meta) {
    var sec = el("section", "hyp-section");
    var h = el("div", "case-sec-head");
    h.appendChild(el("h3", "hyp-h", title));
    if (meta) h.appendChild(meta);
    sec.appendChild(h);
    return sec;
  }

  var MW_IOC_LABELS = { sha256: "SHA256", sha1: "SHA1", md5: "MD5", ip: "IP addresses", domain: "Domains", url: "URLs" };
  var MW_ART_LABELS = { commands: "Command lines", files: "Files written", registry: "Registry keys", mutexes: "Mutexes", pipes: "Named pipes" };

  function renderMalware() {
    var body = mw.body;
    if (!body) return;
    body.textContent = "";
    var r = mw.rep;
    if (!r) { body.appendChild(stateBox("No report selected", "Pick a report on the left, import one, or press Refresh.")); return; }
    var v = currentVersion();
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("p", "intel-kicker", [r.source_label, intelDate(r.published), r.format].filter(Boolean).join(" \u00b7 ")));
    titles.appendChild(el("h2", "camp-name", r.family ? r.family : r.title));
    if (r.family && r.title !== r.family) titles.appendChild(el("p", "camp-sub", r.title));
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    if (hasApi("hypothesis_build")) acts.appendChild(button("button-primary", "zoom", "Build hunt plan", function () { malwarePlan(r); }));
    if (hasApi("ai_malware_analysis") && aiReady()) {
      var aib = button("", "send", "Analyze with AI", function () { openMalwareAi(r); });
      aib.title = "The AI analysis assistant explains what the sample does, its family, techniques, what to hunt and a YARA draft";
      acts.appendChild(aib);
    }
    if (r.iocs) acts.appendChild(copyAllButton(function () { return r.iocs; }, "Copy IOCs"));
    if (r.iocs && els.iocsView) {
      acts.appendChild(button("button-ghost", "scan", "Hunt IOCs", function () {
        setView("iocs");
        var ta = document.querySelector("#iocs-view textarea");
        if (ta) { ta.value = r.iocs; ta.dispatchEvent(new Event("input", { bubbles: true })); }
      }));
    }
    var rp = button("", "download", "Report (PDF)", function () {
      apiCall(function () { return state.api.malware_report(r.id, state.versionId, "pdf"); },
        function (res) { if (res.path) showToast("Saved " + res.path); }, "Couldn't save the report");
    });
    rp.title = "Malware analysis report with every finding" + (r.static ? ", the file's structure, decoded payloads, strings" : "") +
      ", indicators and the hunt plan" + (r.ai_analysis ? ", and the AI analysis" : "");
    acts.appendChild(rp);
    acts.appendChild(button("button-ghost", "download", "Report (Markdown)", function () {
      apiCall(function () { return state.api.malware_report(r.id, state.versionId, "md"); },
        function (res) { if (res.path) showToast("Saved " + res.path); }, "Couldn't save the report");
    }));
    if (r.source === "upload") {
      acts.appendChild(button("button-ghost", "trash", "Delete", function () {
        apiCall(function () { return state.api.malware_delete(r.id); }, function () { mw.currentId = null; malwareLoad(); showToast("Report deleted"); },
          "Couldn't delete the report");
      }));
    }
    head.appendChild(acts);
    body.appendChild(head);
    if (r.url) {
      var srcLine = el("p", "news-source");
      srcLine.appendChild(el("span", null, "Source: "));
      var sl = el("button", "link-button", r.url);
      sl.type = "button";
      sl.title = "View the original in your browser";
      sl.addEventListener("click", function () { apiCall(function () { return state.api.malware_open_link(r.id, r.url); }, function () {}, "Couldn't open the source"); });
      srcLine.appendChild(sl);
      body.appendChild(srcLine);
    }
    if (r.aliases && r.aliases.length) {
      var al = el("div", "actor-aliases");
      r.aliases.slice(0, 20).forEach(function (x) { al.appendChild(el("span", "actor-alias", x)); });
      body.appendChild(al);
    }
    var s = r.sample || {};
    var facts = el("dl", "case-kv actor-facts mw-facts");
    [["Category", r.category], ["Platforms", (r.platforms || []).join(", ")], ["Actors", (r.actors || []).map(function (a) { return a.name; }).join(", ")],
     ["File name", s.name], ["File type", s.type], ["SHA256", s.sha256], ["SHA1", s.sha1], ["MD5", s.md5], ["Verdict", s.verdict],
     ["CVEs", (r.cves || []).join(", ")]].forEach(function (f) {
      if (!f[1]) return;
      facts.appendChild(el("dt", null, f[0]));
      facts.appendChild(el("dd", /^(SHA|MD5)/.test(f[0]) ? "mono" : null, f[1]));
    });
    if (facts.children.length) body.appendChild(facts);
    if (r.summary) body.appendChild(el("p", "actor-desc", r.summary));
    if (r.static) renderStatic(body, r);

    var tsec = mwSection("Techniques (" + (r.techniques || []).length + ")",
      el("span", "camp-item-meta", (r.huntable || 0) + " of " + (r.techniques || []).length + " have queries on " + (v ? v.label : "this platform")));
    if (!(r.techniques || []).length) tsec.appendChild(el("p", "tool-note", "No ATT&CK technique was found in this report. The hunt plan uses its IOCs and artifacts."));
    var chips = el("div", "actor-aliases");
    (r.techniques || []).forEach(function (t) {
      var b = el("button", "actor-alias intel-chip" + (t.queries || (t.via && t.via.length) ? " is-huntable" : ""), t.id + " " + t.name);
      b.type = "button";
      b.title = (t.how_label || "") + (t.why ? ": " + t.why : "");
      b.addEventListener("click", function () { setView("techniques"); selectTechnique(t.via && t.via.length && !t.queries ? t.via[0] : t.id, true); });
      chips.appendChild(b);
    });
    tsec.appendChild(chips);
    body.appendChild(tsec);

    var kinds = Object.keys(r.ioc_values || {});
    if (kinds.length) {
      var isec = mwSection("Indicators (" + (r.ioc_count || 0) + ")", copyAllButton(function () { return r.iocs; }, "Copy all"));
      kinds.forEach(function (k) {
        isec.appendChild(codeBox(MW_IOC_LABELS[k] || k, r.ioc_values[k].join("\n"), "lang-ioc"));
      });
      body.appendChild(isec);
    }
    var beh = r.behaviour || {};
    var artKeys = Object.keys(MW_ART_LABELS).filter(function (k) { return beh[k] && beh[k].length; });
    if (artKeys.length) {
      var asec = mwSection("Behaviour artifacts", el("span", "camp-item-meta", "Dropped files, autostart keys and pipes become hunt queries in the plan"));
      artKeys.forEach(function (k) { asec.appendChild(codeBox(MW_ART_LABELS[k], beh[k].join("\n"), "lang-ioc")); });
      body.appendChild(asec);
    }
    if (r.article && r.article.blocks && r.article.blocks.length) {
      var rsec = mwSection("Report text", r.source === "rss" && r.url ? button("button-ghost", "download", "Read the full article", function () {
        apiCall(function () { return state.api.malware_article(r.id); }, function (res) { mw.rep = res; renderMalware(); }, "Couldn't read the article");
      }) : null);
      renderArticle(rsec, r.article);
      body.appendChild(rsec);
    } else if (r.source === "rss" && r.url) {
      var fsec = mwSection("Report text", null);
      fsec.appendChild(button("", "download", "Read the full article", function () {
        apiCall(function () { return state.api.malware_article(r.id); }, function (res) { mw.rep = res; renderMalware(); }, "Couldn't read the article");
      }));
      body.appendChild(fsec);
    }
  }

  var MW_SEV = { high: "is-bad", medium: "is-warn", low: "is-low", info: "is-info" };

  function renderStatic(body, r) {
    var st = r.static;
    var sec = mwSection("Static analysis", el("span", "camp-item-meta", st.type_label + " \u00b7 " + st.size.toLocaleString("en-US") + " bytes \u00b7 entropy " + st.entropy));
    var v = el("div", "mw-verdict " + (st.score >= 60 ? "is-bad" : st.score >= 25 ? "is-warn" : "is-ok"));
    v.appendChild(el("strong", "mw-score", st.score + "/100"));
    v.appendChild(el("span", null, st.verdict + ". Static heuristics only: the file was never run."));
    sec.appendChild(v);
    if (st.archive) {
      sec.appendChild(el("p", "tool-note mw-archive", "From the " + st.archive.format + " archive " + st.archive.name +
        (st.archive.protected ? " (password-protected)" : "") + (st.archive.members && st.archive.members.length > 1 ?
        ", which holds " + plural(st.archive.members.length, "file") + ": " + st.archive.members.slice(0, 8).join(", ") : "") + "."));
    }
    if (st.findings && st.findings.length) {
      var ul = el("ul", "mw-findings");
      st.findings.forEach(function (f) {
        var li = el("li", "mw-finding");
        li.appendChild(el("span", "mw-sev " + (MW_SEV[f.severity] || ""), f.severity));
        var t = el("span", "mw-finding-text");
        t.appendChild(el("strong", null, f.title));
        if (f.detail) t.appendChild(el("span", "mw-finding-detail", " " + f.detail));
        li.appendChild(t);
        if (f.technique) {
          var tb = el("button", "actor-alias intel-chip", f.technique);
          tb.type = "button";
          tb.addEventListener("click", function () { setView("techniques"); selectTechnique(f.technique, true); });
          li.appendChild(tb);
        }
        ul.appendChild(li);
      });
      sec.appendChild(ul);
    }
    var pe = st.pe;
    if (pe) {
      var facts = el("dl", "case-kv actor-facts mw-facts");
      [["Machine", pe.machine + (pe.pe64 ? " (PE32+)" : " (PE32)")], ["Kind", pe.dll ? "DLL" : "Executable"], ["Subsystem", pe.subsystem],
       ["Compiled", pe.compiled], ["Import hash", pe.imphash], ["Signed", pe.signed ? "Authenticode signature present" : "no"],
       [".NET", pe.dotnet ? "yes" : "no"], ["Overlay", pe.overlay ? pe.overlay + " bytes" : ""], ["Exports", (pe.exports || []).slice(0, 12).join(", ")]].forEach(function (f) {
        if (!f[1]) return;
        facts.appendChild(el("dt", null, f[0]));
        facts.appendChild(el("dd", f[0] === "Import hash" ? "mono" : null, f[1]));
      });
      sec.appendChild(facts);
      var table = el("table", "hyp-table mw-sections");
      var hr = el("tr");
      ["Section", "Virtual size", "Raw size", "Entropy", "Flags"].forEach(function (h) { hr.appendChild(el("th", null, h)); });
      var th = el("thead");
      th.appendChild(hr);
      table.appendChild(th);
      var tb2 = el("tbody");
      pe.sections.forEach(function (x) {
        var row = el("tr", x.exec && x.write ? "is-warn" : x.entropy >= 7.2 ? "is-warn" : "");
        [x.name, String(x.vsize), String(x.rsize), String(x.entropy), (x.read ? "R" : "") + (x.write ? "W" : "") + (x.exec ? "X" : "")].forEach(function (c) { row.appendChild(el("td", "mono", c)); });
        tb2.appendChild(row);
      });
      table.appendChild(tb2);
      sec.appendChild(table);
    }
    if (st.imports && Object.keys(st.imports).length) {
      var det = el("details", "mw-details");
      det.appendChild(el("summary", null, "Imports (" + Object.keys(st.imports).length + " DLLs)"));
      det.appendChild(codeBox("Imports", Object.keys(st.imports).map(function (d) { return d + ": " + st.imports[d].join(", "); }).join("\n"), "lang-ioc"));
      sec.appendChild(det);
    }
    ["entries", "external", "uris"].forEach(function (k) {
      if (st[k] && st[k].length) sec.appendChild(codeBox(k === "entries" ? "Files inside" : k === "external" ? "External links" : "Links", st[k].join("\n"), "lang-ioc"));
    });
    (st.inner || []).forEach(function (x) {
      sec.appendChild(el("p", "tool-note", "Inside: " + x.name + " \u00b7 " + x.type + " \u00b7 score " + x.score + "/100 \u00b7 " + x.sha256));
    });
    (st.decoded || []).forEach(function (d, i) { sec.appendChild(codeBox("Decoded payload " + (i + 1), d, "lang-ioc")); });
    if (st.strings && st.strings.length) {
      var sd = el("details", "mw-details");
      sd.appendChild(el("summary", null, "Strings (" + st.strings_total + ", the most telling first)"));
      sd.appendChild(codeBox("Strings", st.strings.join("\n"), "lang-ioc"));
      sec.appendChild(sd);
    }
    body.appendChild(sec);
  }

  function openMalwareAi(r) {
    Promise.resolve(state.api.malware_ai_material(r.id)).then(function (m) {
      if (!m || m.error) { showToast("Couldn't prepare the analysis: " + ((m && m.error) || "no answer"), true); return; }
      openAiTask({ kicker: "AI analysis assistant", title: "Analyze " + (r.family || r.title).slice(0, 80),
        intro: "Sends the analysis results below (findings, structure, strings sample, indicators). The file itself and your SIEM or EDR data are never sent.",
        material: m.material, sendLabel: "Analyze",
        call: function () { return state.api.ai_malware_analysis(r.id, ""); },
        render: function (body, res) { aiMarkdownResult(body, res, "malware-ai-analysis-" + String(r.family || "sample").toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 40)); } });
    });
  }

  function openMalwareArchive(from) {
    openToolWin({ kicker: "Malware", title: "Analyze a password-protected archive", returnFocus: from, data: { pw: "infected", show: false },
      render: function (body, d) {
        body.appendChild(el("p", "tool-note", "Malware samples are shared in password-protected archives so nothing scans or opens them by accident. " +
          "Artemis opens the archive in memory and runs the static analysis on every file inside (up to 20). Nothing is run, and the sample is not written to disk."));
        var row = el("div", "m-inline");
        var pw = mInput(d.pw, "Archive password", d.show ? "text" : "password");
        pw.setAttribute("aria-label", "Archive password");
        pw.addEventListener("input", function () { d.pw = pw.value; });
        row.appendChild(pw);
        row.appendChild(button("button-ghost", d.show ? "block" : "zoom", d.show ? "Hide" : "Show", function () { d.show = !d.show; renderToolWin(); }));
        body.appendChild(field("Password", row, "If it does not open, Artemis also tries infected, malware and virus. The password is used once and never saved."));
        var ul = el("ul", "gap-formats");
        ["ZIP with a classic password (MalwareBazaar, VirusTotal and most sandboxes) or AES-128/256 (7-Zip's ZIP AES)",
         "7z and RAR: need 7-Zip installed on this computer"].forEach(function (t) { ul.appendChild(el("li", null, t)); });
        body.appendChild(ul);
        var go = el("div", "tool-actions");
        go.appendChild(button("button-primary", "scan", "Choose the archive and analyze\u2026", function () {
          var pass = d.pw;
          apiCall(function () { return state.api.malware_analyze_archive(pass); }, function (res) { closeToolWin(); malwareImported(res); }, "Couldn't open the archive");
        }));
        body.appendChild(go);
      } });
  }

  function openMalwarePaste(from) {
    openToolWin({ kicker: "Malware", title: "Paste a malware analysis report", returnFocus: from, data: { mwPaste: true, text: "", name: "" },
      render: function (body, d) {
        body.appendChild(el("p", "field-hint", "Paste sandbox JSON (CAPE, Cuckoo, VirusTotal, Hybrid Analysis, ANY.RUN, Joe Sandbox, Triage), " +
          "a STIX 2.1 bundle, or the text of a malware write-up. Artemis finds the family, hashes, ATT&CK techniques, IOCs and artifacts."));
        var nm = el("input", "input");
        nm.placeholder = "Name (optional), e.g. invoice sample 23 Dec";
        nm.value = d.name;
        nm.addEventListener("input", function () { d.name = nm.value; });
        body.appendChild(field("Name", nm));
        var ta = el("textarea", "input mw-paste");
        ta.rows = 12;
        ta.spellcheck = false;
        ta.value = d.text;
        ta.setAttribute("aria-label", "Report");
        ta.addEventListener("input", function () { d.text = ta.value; });
        body.appendChild(ta);
        var row = el("div", "tool-actions");
        row.appendChild(button("button-primary", "plus", "Add report", function () {
          apiCall(function () { return state.api.malware_import_text(d.text, d.name); }, malwareImported, "Couldn't read the report");
        }));
        body.appendChild(row);
      } });
  }

  function openMalwareSources(from) {
    openToolWin({ kicker: "Malware", title: "Malware report sources", returnFocus: from, data: { info: null, key: "", feed: { name: "", url: "" } },
      render: function (body, d) {
        if (!d.info) {
          body.appendChild(el("p", "tool-note", "Loading\u2026"));
          Promise.resolve(state.api.malware_info()).then(function (res) { if (tw && res && !res.error) { d.info = res; renderToolWin(); } });
          return;
        }
        var info = d.info, st = info.sources || {};
        var save = function (changes) {
          apiCall(function () { return state.api.malware_settings(changes); }, function (res) { d.info = res; renderToolWin(); }, "Couldn't save");
        };
        body.appendChild(el("p", "field-hint", "Refresh reads these. Each source fails on its own, so one unreachable feed never stops the others."));
        body.appendChild(el("h3", "hyp-h", "Public malware research (RSS)"));
        var list = el("div", "pack-items mw-feeds");
        info.config.feeds.forEach(function (f) {
          var lab = el("label", "pack-item");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = f.enabled;
          cb.addEventListener("change", function () { var c = {}; c[f.id] = cb.checked; save({ feeds: c }); });
          lab.appendChild(cb);
          var txt = el("span", "pack-item-text");
          txt.appendChild(el("span", "pack-item-name", f.name));
          var s = st["rss:" + f.id];
          txt.appendChild(el("span", "pack-item-meta", f.url + (s ? " \u00b7 " + (s.ok ? "ok, " + plural(s.added || 0, "new report") : "failed: " + s.error) : "")));
          lab.appendChild(txt);
          if (!f.builtin) {
            var rm = button("button-ghost", "close", "Remove", function (e) { e.preventDefault(); save({ remove_feed: f.id }); });
            lab.appendChild(rm);
          }
          list.appendChild(lab);
        });
        body.appendChild(list);
        var add = el("div", "live-form");
        var fn = el("input", "input");
        fn.placeholder = "Name";
        fn.value = d.feed.name;
        fn.addEventListener("input", function () { d.feed.name = fn.value; });
        var fu = el("input", "input");
        fu.placeholder = "https://\u2026/feed/";
        fu.value = d.feed.url;
        fu.addEventListener("input", function () { d.feed.url = fu.value; });
        add.appendChild(field("Add a feed", fn));
        add.appendChild(field("Address", fu, "RSS or Atom, https only."));
        body.appendChild(add);
        var ar = el("div", "tool-actions");
        ar.appendChild(button("", "plus", "Add feed", function () { save({ add_feed: d.feed }); d.feed = { name: "", url: "" }; }));
        body.appendChild(ar);
        body.appendChild(el("h3", "hyp-h", "abuse.ch MalwareBazaar and ThreatFox"));
        var ab = el("label", "pack-opt");
        var abc = el("input");
        abc.type = "checkbox";
        abc.checked = info.config.abusech;
        abc.addEventListener("change", function () { save({ abusech: abc.checked }); });
        ab.appendChild(abc);
        ab.appendChild(el("span", null, "New samples and C2 indicators of the last day, grouped by malware family (free Auth-Key from auth.abuse.ch)"));
        body.appendChild(ab);
        var k = el("input", "input");
        k.type = "password";
        k.autocomplete = "off";
        k.placeholder = info.keys.abusech ? "Key set (" + info.keys.abusech + ")" : "Auth-Key";
        k.addEventListener("input", function () { d.key = k.value; });
        body.appendChild(field("abuse.ch Auth-Key", k, "Kept in memory for this session only, or set ARTEMIS_ABUSECH_KEY. Never saved."));
        var kr = el("div", "tool-actions");
        kr.appendChild(button("", "check", "Use key", function () {
          apiCall(function () { return state.api.malware_set_key("abusech", d.key); }, function (res) { d.key = ""; d.info = res; renderToolWin(); }, "Couldn't set the key");
        }));
        body.appendChild(kr);
        body.appendChild(el("h3", "hyp-h", "Group-IB Threat Intelligence"));
        var gl = el("label", "pack-opt");
        var gc = el("input");
        gc.type = "checkbox";
        gc.checked = info.config.gib;
        gc.addEventListener("change", function () { save({ gib: gc.checked }); });
        gl.appendChild(gc);
        gl.appendChild(el("span", null, "Malware profiles (malware/malware) and C2 servers (malware/cnc) " +
          (info.gib && info.gib.connected ? "\u00b7 connected as " + info.gib.user : "\u00b7 not connected: use Group-IB\u2026 on the Malware tab")));
        body.appendChild(gl);
        var gs = st.gib;
        if (gs) body.appendChild(el("p", "tool-note" + (gs.ok ? "" : " is-warning"), gs.ok ? "Last pull: " + plural(gs.added || 0, "new profile") + (gs.note ? ". " + gs.note : "") : "Last pull failed: " + gs.error));
      } });
  }

  EXTRA_VIEWS.malware = {
    key: "w",
    main: function () { return els.malwareView; },
    show: function () { if (!mw.built) buildMalwareView(); else malwareLoad(); },
    onVersion: function () { if (mw.built && mw.currentId) malwareOpen(mw.currentId); }
  };

  /* ---------- Hunt playbooks: several hunts chained into one guided flow ---------- */

  var pbv = { built: false, list: [], runs: [], outcomes: [], currentId: null, runId: null, run: null, verdict: "", plans: {}, open: {}, seq: 0 };

  function buildPlaybooksView() {
    var parts = toolLayout(els.playbooksView, { title: "Hunt playbooks",
      sub: "Several hunts chained into one guided flow, such as ransomware precursors. Run each stage, record what you found, then save the report." });
    pbv.side = parts.side;
    pbv.body = parts.body;
    pbv.built = true;
    if (!hasApi("playbook_list")) { desktopOnly(parts.body, "Hunt playbooks"); return; }
    var bar = el("div", "tool-actions");
    bar.appendChild(button("button-ghost", "plus", "New playbook\u2026", function (e) { openPlaybookEditor(null, e.currentTarget); }));
    parts.side.appendChild(bar);
    pbv.listEl = el("div", "camp-list pb-list");
    pbv.listEl.setAttribute("role", "list");
    parts.side.appendChild(pbv.listEl);
    pbv.runsHead = el("h3", "pb-side-h", "Runs");
    parts.side.appendChild(pbv.runsHead);
    pbv.runsEl = el("div", "camp-list pb-runs");
    parts.side.appendChild(pbv.runsEl);
    playbooksLoad();
  }

  function playbooksLoad(then) {
    var seq = ++pbv.seq;
    Promise.resolve(state.api.playbook_list()).then(function (res) {
      if (seq !== pbv.seq) return;
      if (!res || res.error) { showToast("Couldn't load playbooks: " + ((res && res.error) || "no answer"), true); return; }
      pbv.list = res.playbooks || [];
      pbv.runs = res.runs || [];
      pbv.outcomes = res.outcomes || [];
      if (!pbv.list.some(function (p) { return p.id === pbv.currentId; })) pbv.currentId = pbv.list.length ? pbv.list[0].id : null;
      renderPlaybookSide();
      if (then) then(); else renderPlaybook();
    });
  }

  function renderPlaybookSide() {
    var host = pbv.listEl;
    host.textContent = "";
    pbv.list.forEach(function (p) {
      var b = el("button", "camp-item" + (p.id === pbv.currentId && !pbv.runId ? " is-selected" : ""));
      b.type = "button";
      b.setAttribute("role", "listitem");
      var top = el("span", "camp-item-name", p.name);
      if (!p.builtin) top.appendChild(el("span", "actor-src-pill", "Yours"));
      b.appendChild(top);
      b.appendChild(el("span", "camp-item-meta", plural(p.stages.length, "stage") + " \u00b7 " +
        plural(p.stages.reduce(function (n, s) { return n + s.techniques.length; }, 0), "technique")));
      b.addEventListener("click", function () { pbv.currentId = p.id; pbv.runId = null; pbv.run = null; pbv.plans = {}; pbv.open = {}; renderPlaybookSide(); renderPlaybook(); });
      host.appendChild(b);
    });
    pbv.runsEl.textContent = "";
    pbv.runsHead.hidden = !pbv.runs.length;
    pbv.runs.slice(0, 50).forEach(function (r) {
      var b = el("button", "camp-item" + (r.id === pbv.runId ? " is-selected" : ""));
      b.type = "button";
      b.appendChild(el("span", "camp-item-name", r.name));
      b.appendChild(el("span", "camp-item-meta", [r.target_label, intelDate(r.started), r.done + " of " + r.stages + " done",
        r.hits ? plural(r.hits, "stage") + " with hits" : ""].filter(Boolean).join(" \u00b7 ")));
      b.addEventListener("click", function () { playbookOpenRun(r.id); });
      pbv.runsEl.appendChild(b);
    });
  }

  function playbookOpenRun(rid) {
    apiCall(function () { return state.api.playbook_run_get(rid); }, function (res) {
      pbv.runId = rid;
      pbv.run = res.run;
      pbv.verdict = res.verdict;
      pbv.currentId = res.run.playbook;
      pbv.plans = {};
      pbv.open = {};
      renderPlaybookSide();
      renderPlaybook();
    }, "Couldn't open the run");
  }

  function currentPlaybook() {
    if (pbv.run) return pbv.run.snapshot;
    return pbv.list.filter(function (p) { return p.id === pbv.currentId; })[0] || null;
  }

  function renderPlaybook() {
    var body = pbv.body;
    if (!body) return;
    body.textContent = "";
    var p = currentPlaybook();
    if (!p) { body.appendChild(stateBox("No playbook", "Create one with New playbook.")); return; }
    var v = currentVersion();
    var run = pbv.run;
    var head = el("div", "camp-head");
    var titles = el("div", "camp-titles");
    titles.appendChild(el("h2", "camp-name", p.name));
    titles.appendChild(el("p", "camp-sub", run ? "Run on " + run.target_label + " \u00b7 started " + mWhen(run.started) + (run.analyst ? " by " + run.analyst : "")
      : plural(p.stages.length, "stage") + " \u00b7 on " + (v ? v.label : "")));
    head.appendChild(titles);
    var acts = el("div", "camp-actions");
    if (!run) {
      acts.appendChild(button("button-primary", "play", "Start a run", function () {
        apiCall(function () { return state.api.playbook_start(p.id, state.versionId, ""); }, function (res) {
          pbv.seq++;
          playbooksLoad(function () { playbookOpenRun(res.run.id); });
        }, "Couldn't start the run");
      }));
      acts.appendChild(button("button-ghost", "edit", p.builtin ? "Copy and edit\u2026" : "Edit\u2026", function (e) { openPlaybookEditor(p, e.currentTarget); }));
      if (!p.builtin) acts.appendChild(button("button-ghost", "trash", "Delete", function () {
        apiCall(function () { return state.api.playbook_delete(p.id); }, function () { pbv.currentId = null; playbooksLoad(); }, "Couldn't delete the playbook");
      }));
    } else {
      acts.appendChild(button("", "download", "Report (PDF)", function () {
        apiCall(function () { return state.api.playbook_report(run.id, "pdf"); }, function (r) { mSaved(r, "Playbook report"); }, "Couldn't save the report");
      }));
      acts.appendChild(button("button-ghost", "download", "Report (Markdown)", function () {
        apiCall(function () { return state.api.playbook_report(run.id, "md"); }, function (r) { mSaved(r, "Playbook report"); }, "Couldn't save the report");
      }));
      acts.appendChild(button("button-ghost", "trash", "Delete run", function () {
        apiCall(function () { return state.api.playbook_run_delete(run.id); }, function () { pbv.runId = null; pbv.run = null; playbooksLoad(); }, "Couldn't delete the run");
      }));
    }
    head.appendChild(acts);
    body.appendChild(head);
    if (p.summary) body.appendChild(el("p", "pb-summary", p.summary));
    if (run) {
      var hits = run.stages.filter(function (s) { return s.outcome === "hits"; }).length;
      var tiles = el("div", "sch-tiles");
      [[run.stages.length, "stages", false], [run.stages.filter(function (s) { return s.outcome; }).length, "done", false],
       [hits, "with hits", hits > 0], [run.stages.filter(function (s) { return s.outcome === "no_data"; }).length, "data missing", false]].forEach(function (t) {
        var d = el("div", "sch-tile" + (t[2] ? " is-hot" : ""));
        d.appendChild(el("span", "sch-tile-num", String(t[0])));
        d.appendChild(el("span", "sch-tile-label", t[1]));
        tiles.appendChild(d);
      });
      body.appendChild(tiles);
      body.appendChild(el("p", "tool-note" + (hits ? " is-warning" : ""), pbv.verdict));
      if (v && v.id !== run.target_id) body.appendChild(el("p", "tool-note", "This run is on " + run.target_label + "; the queries below are for it."));
    } else {
      body.appendChild(el("p", "tool-note", "Start a run to record an outcome for each stage. You can open each stage's hunt plan now; it follows the platform in the header."));
    }
    var anyHits = run && run.stages.some(function (s) { return s.outcome === "hits"; });
    var ol = el("ol", "pb-stages");
    p.stages.forEach(function (s, i) {
      var li = el("li", "pb-stage");
      var rs = run ? run.stages[i] : null;
      if (rs && rs.outcome) li.classList.add("is-" + rs.outcome);
      var top = el("div", "pb-stage-head");
      top.appendChild(el("span", "hyp-step-num", String(i + 1)));
      var tt = el("div", "pb-stage-titles");
      tt.appendChild(el("h3", "pb-stage-title", s.title));
      if (s.goal) tt.appendChild(el("p", "pb-stage-goal", s.goal));
      var meta = el("p", "pb-stage-meta");
      s.techniques.forEach(function (t) {
        var c = el("button", "pb-tech", t);
        c.type = "button";
        c.title = (findTechnique(t) || { name: t }).name + ": open the technique";
        c.addEventListener("click", function () { selectTechnique(t); setView("techniques"); });
        meta.appendChild(c);
      });
      if (s.gate === "if_hits") meta.appendChild(el("span", "pb-gate" + (run && !anyHits ? " is-dim" : ""), "Worth running when an earlier stage found something"));
      tt.appendChild(meta);
      top.appendChild(tt);
      if (rs && rs.outcome) top.appendChild(el("span", "hyp-pill " + (rs.outcome === "hits" ? "is-no" : rs.outcome === "nothing" ? "is-yes" : ""),
        (pbv.outcomes.filter(function (o) { return o.id === rs.outcome; })[0] || { label: rs.outcome }).label));
      li.appendChild(top);
      var tb = el("div", "tool-actions pb-stage-actions");
      var openB = button(pbv.open[i] ? "" : "button-primary", pbv.open[i] ? "minus" : "steps", pbv.open[i] ? "Hide queries" : "Show the hunt queries", function () {
        pbv.open[i] = !pbv.open[i];
        if (pbv.open[i] && !pbv.plans[i]) playbookStagePlan(p, i); else renderPlaybook();
      });
      tb.appendChild(openB);
      tb.appendChild(button("button-ghost", "steps", "Open in Hunt plan", function () {
        runHypothesis({ ids: s.techniques, actor: null, statement: s.goal || null });
        setView("plans");
      }));
      li.appendChild(tb);
      if (run) {
        var rec = el("div", "pb-record");
        var note = el("input", "input pb-note");
        note.placeholder = "Note: what you found, hosts, accounts, or why data is missing";
        note.value = rs.note || "";
        note.setAttribute("aria-label", "Note for stage " + (i + 1));
        var seg = el("div", "camp-seg pb-outcomes");
        seg.setAttribute("role", "radiogroup");
        seg.setAttribute("aria-label", "Outcome of stage " + (i + 1));
        pbv.outcomes.forEach(function (o) {
          var b = el("button", "camp-seg-item" + (o.id === "hits" ? " is-findings" : o.id === "nothing" ? " is-clean" : ""), o.label);
          b.type = "button";
          b.setAttribute("role", "radio");
          b.setAttribute("aria-checked", rs.outcome === o.id ? "true" : "false");
          b.addEventListener("click", function () {
            var val = rs.outcome === o.id ? "" : o.id;
            apiCall(function () { return state.api.playbook_record(run.id, i, val, note.value); }, function (res) {
              pbv.run = res.run;
              pbv.verdict = res.verdict;
              renderPlaybook();
              playbooksRunsRefresh();
            }, "Couldn't record the outcome");
          });
          seg.appendChild(b);
        });
        note.addEventListener("change", function () {
          if (!rs.outcome) return;
          apiCall(function () { return state.api.playbook_record(run.id, i, rs.outcome, note.value); }, function (res) { pbv.run = res.run; }, "Couldn't save the note");
        });
        rec.appendChild(seg);
        rec.appendChild(note);
        li.appendChild(rec);
      }
      if (pbv.open[i]) {
        var plan = pbv.plans[i];
        var box = el("div", "pb-plan");
        if (!plan) box.appendChild(el("p", "tool-note", "Building the plan\u2026"));
        else if (plan.error) box.appendChild(el("p", "tool-note is-warning", plan.error));
        else {
          var pv = findVersion(plan.platform.id) || v;
          box.appendChild(copyAllButton(function () { return plan.steps.map(function (x) { return x.card.query; }).join("\n\n"); }, "Copy all queries"));
          var cards = el("div", "cards hyp-steps");
          plan.steps.forEach(function (st) {
            var step = el("div", "hyp-step");
            var lab = el("p", "hyp-step-label");
            lab.appendChild(el("span", "detail-id", st.technique_id));
            lab.appendChild(el("span", null, st.technique_name));
            step.appendChild(lab);
            step.appendChild(renderCard(st.card, pv, (pv && pv.caveats) || [], findTechnique(st.technique_id)));
            cards.appendChild(step);
          });
          box.appendChild(cards);
          if (plan.no_query.length) box.appendChild(el("p", "tool-note", "No query on " + plan.platform.label + " for: " +
            plan.no_query.map(function (t) { return t.id + " " + t.name; }).join(", ") + "."));
        }
        li.appendChild(box);
      }
      ol.appendChild(li);
    });
    body.appendChild(ol);
  }

  function playbookStagePlan(p, i) {
    var target = pbv.run ? pbv.run.target_id : state.versionId;
    pbv.plans[i] = null;
    renderPlaybook();
    Promise.resolve(state.api.playbook_stage_plan(p.id, i, target, pbv.runId || "")).then(function (res) {
      pbv.plans[i] = res || { error: "no answer" };
      renderPlaybook();
    });
  }

  function playbooksRunsRefresh() {
    Promise.resolve(state.api.playbook_list()).then(function (res) {
      if (res && !res.error) { pbv.runs = res.runs || []; renderPlaybookSide(); }
    });
  }

  function openPlaybookEditor(p, from) {
    var dt = { name: p ? p.name + (p.builtin ? " (my copy)" : "") : "", id: p && !p.builtin ? p.id : "", summary: p ? p.summary : "",
               stages: p ? p.stages.map(function (s) { return { title: s.title, goal: s.goal, techniques: s.techniques.join(", "), gate: s.gate }; })
                         : [{ title: "", goal: "", techniques: "", gate: "always" }] };
    openToolWin({ kicker: "Hunt playbooks", title: p && !p.builtin ? "Edit playbook" : "New playbook", returnFocus: from, data: dt, render: function (body) {
      var nm = mInput(dt.name, "e.g. Phishing follow-up");
      nm.addEventListener("input", function () { dt.name = nm.value; });
      body.appendChild(field("Name", nm));
      var sm = el("textarea", "input");
      sm.rows = 2;
      sm.value = dt.summary;
      sm.addEventListener("input", function () { dt.summary = sm.value; });
      body.appendChild(field("What it is for", sm));
      dt.stages.forEach(function (s, i) {
        var box = el("fieldset", "pb-edit-stage");
        box.appendChild(el("legend", null, "Stage " + (i + 1)));
        var t = mInput(s.title, "Title");
        t.addEventListener("input", function () { s.title = t.value; });
        t.setAttribute("aria-label", "Stage " + (i + 1) + " title");
        box.appendChild(t);
        var g = mInput(s.goal, "What to look for");
        g.addEventListener("input", function () { s.goal = g.value; });
        g.setAttribute("aria-label", "Stage " + (i + 1) + " goal");
        box.appendChild(g);
        var te = mInput(s.techniques, "ATT&CK technique ids, e.g. T1003.001, T1558.003");
        te.addEventListener("input", function () { s.techniques = te.value; });
        te.setAttribute("aria-label", "Stage " + (i + 1) + " techniques");
        box.appendChild(te);
        var gate = mSelect([["always", "Always run it"], ["if_hits", "Worth running when an earlier stage found something"]], s.gate, "Stage " + (i + 1) + " when");
        gate.addEventListener("change", function () { s.gate = gate.value; });
        box.appendChild(gate);
        if (dt.stages.length > 1) box.appendChild(button("button-ghost", "trash", "Remove stage", function () { dt.stages.splice(i, 1); renderToolWin(); }));
        body.appendChild(box);
      });
      var row = el("div", "tool-actions");
      row.appendChild(button("button-ghost", "plus", "Add stage", function () { dt.stages.push({ title: "", goal: "", techniques: "", gate: "always" }); renderToolWin(); }));
      row.appendChild(button("button-primary", "check", "Save playbook", function () {
        var pb = { id: dt.id || undefined, name: dt.name, summary: dt.summary, stages: dt.stages.map(function (s) {
          return { title: s.title, goal: s.goal, gate: s.gate, techniques: String(s.techniques).split(/[\s,;]+/).filter(Boolean) };
        }) };
        apiCall(function () { return state.api.playbook_save(pb); }, function (res) {
          closeToolWin();
          pbv.currentId = res.playbook.id;
          pbv.runId = null;
          pbv.run = null;
          playbooksLoad();
          showToast("Playbook saved");
        }, "Couldn't save the playbook");
      }));
      body.appendChild(row);
    } });
  }

  EXTRA_VIEWS.playbooks = {
    key: "p",
    main: function () { return els.playbooksView; },
    show: function () { if (!pbv.built) buildPlaybooksView(); else playbooksLoad(); },
    onVersion: function () { if (pbv.built && !pbv.run) { pbv.plans = {}; renderPlaybook(); } }
  };

  /* ---------- Settings windows: drift alerts, manager dashboard, offline bundle, roles and audit log ---------- */

  function opsSettingsItems(item, group) {
    var out = [];
    if (group === "connect" && hasApi("drift_info")) out.push(item("alert", "Detection drift alerts\u2026",
      "Warn when a log source or field your hunts depend on stops sending data", function () { closePopover(false); openDrift(); }));
    if (group === "share" && hasApi("offline_export")) out.push(item("download", "Offline bundle for air-gapped SOCs\u2026",
      "Pack Sigma, YARA, Intel, malware reports and threat actors on a connected machine; apply them offline", function () { closePopover(false); openOffline(); }));
    if (group === "team" && hasApi("dashboard_start")) out.push(item("heat", "Read-only dashboard for managers\u2026",
      "Coverage, gaps, activity and data source health on a private link or one HTML file", function () { closePopover(false); openDashboard(); }));
    if (group === "team" && hasApi("roles_info")) out.push(item("person", "Analyst roles and audit log\u2026",
      "Who may change what, and a tamper-evident log of every change", function () { closePopover(false); openRoles(); }));
    return out;
  }

  var driftState = { alerts: 0 };

  function driftBanner() {
    if (!hasApi("drift_info")) return;
    Promise.resolve(state.api.drift_info()).then(function (res) {
      if (!res || res.error) return;
      driftState.alerts = res.alerts || 0;
      var b = document.getElementById("drift-alert");
      if (!driftState.alerts) { if (b) b.remove(); return; }
      if (!b) {
        b = el("button", "drift-alert");
        b.id = "drift-alert";
        b.type = "button";
        b.addEventListener("click", function () { openDrift(); });
        var find = document.getElementById("find-button");
        if (find && find.parentNode) find.parentNode.insertBefore(b, find);
      }
      setButtonContent(b, "alert", plural(driftState.alerts, "drift alert"));
      b.title = "A log source or field your hunts depend on stopped or dropped: open Detection drift alerts";
    });
  }

  function openDrift() {
    var dt = { info: null, pick: null, mode: "import", result: null, inv: null, url: "", token: "", busy: false };
    function load() {
      apiCall(function () { return state.api.drift_info(); }, function (res) {
        dt.info = res;
        if (!dt.pick && res.environments.length) dt.pick = res.environments[0].id;
        renderToolWin();
      }, "Couldn't read the environments");
    }
    function check(inv) {
      dt.inv = inv;
      apiCall(function () { return state.api.drift_check(dt.pick, inv); }, function (res) {
        dt.result = res; dt.busy = false; renderToolWin(); load(); driftBanner();
      }, "Couldn't check for drift");
    }
    openToolWin({ kicker: "SIEM and EDR connections", title: "Detection drift alerts", data: dt, render: function (body) {
      if (!dt.info) { body.appendChild(el("p", "tool-note", "Loading\u2026")); return; }
      body.appendChild(el("p", "tool-note", "Compares a fresh discovery of your SIEM with the one the environment was built from. " +
        "It warns when a log source stops, drops under a fifth of its usual rate, or loses a field your hunts use, and names the hunts and scheduled hunts that depend on it."));
      if (!dt.info.environments.length) {
        body.appendChild(stateBox("No SIEM environment yet", "Map your SIEM first: Settings \u203a SIEM and EDR connections \u203a Map SIEM fields and log sources. That discovery becomes the baseline."));
        return;
      }
      var envs = dt.info.environments;
      var sel = mSelect(envs.map(function (e) { return [e.id, e.label + (e.last ? (e.last.ok ? " \u00b7 healthy" : " \u00b7 drift") : " \u00b7 not checked")]; }), dt.pick, "Environment");
      sel.addEventListener("change", function () { dt.pick = sel.value; dt.result = null; renderToolWin(); });
      body.appendChild(field("Environment", sel));
      var env = envs.filter(function (e) { return e.id === dt.pick; })[0];
      var platform = env ? env.platform : "";
      var row = el("div", "tool-actions");
      row.appendChild(button("button-primary", "upload", "Check from exported results\u2026", function () {
        apiCall(function () { return state.api.siem_import(platform, null, env.target); }, function (res) { check(res.inventory); }, "Couldn't read the results");
      }));
      row.appendChild(button("", "play", "Check live (read-only)\u2026", function () { dt.mode = dt.mode === "live" ? "import" : "live"; renderToolWin(); }));
      body.appendChild(row);
      if (dt.mode === "live") {
        var u = mInput(dt.url, "https://splunk.example:8089");
        u.addEventListener("input", function () { dt.url = u.value; });
        body.appendChild(field("URL", u));
        var tk = mInput(dt.token, "Token (used for this check only)", "password");
        tk.addEventListener("input", function () { dt.token = tk.value; });
        body.appendChild(field("Token", tk));
        body.appendChild(button("button-primary", "play", "Run the check", function () {
          var o = { url: dt.url, token: dt.token };
          dt.token = "";
          apiCall(function () { return state.api.siem_discover(platform, o, env.target); }, function (res) { check(res.inventory); }, "Couldn't reach the SIEM");
        }));
      }
      body.appendChild(el("p", "field-hint", "Exported results: run the same discovery queries as in Map SIEM fields (Settings \u203a SIEM and EDR connections) and choose the files. Nothing is changed in your SIEM."));
      var r = dt.result || (env && env.last);
      if (r) {
        var tiles = el("div", "sch-tiles");
        [[r.counts.stopped, "stopped", r.counts.stopped > 0], [r.counts.dropped, "dropped", r.counts.dropped > 0],
         [r.counts.field, "fields gone", r.counts.field > 0], [r.counts["new"], "new sources", false]].forEach(function (t) {
          var d = el("div", "sch-tile" + (t[2] ? " is-hot" : ""));
          d.appendChild(el("span", "sch-tile-num", String(t[0])));
          d.appendChild(el("span", "sch-tile-label", t[1]));
          tiles.appendChild(d);
        });
        body.appendChild(tiles);
        body.appendChild(el("p", "tool-note" + (r.ok ? "" : " is-warning"), (r.ok ? "Healthy: no source or field your hunts depend on has stopped." : "Drift found.") +
          " Checked " + mWhen(r.checked) + (r.baseline_built ? " against the baseline of " + mWhen(r.baseline_built) : "") + "."));
        if (r.findings.length) {
          body.appendChild(mTable(["", "What changed", "Depends on it"], r.findings.map(function (f) {
            var pill = el("span", "hyp-pill " + (f.level === "stopped" ? "is-no" : f.level === "new" ? "is-yes" : ""), f.level);
            return [pill, f.text, [f.hunts ? plural(f.hunts, "hunt") : "", f.scheduled && f.scheduled.length ? "scheduled: " + f.scheduled.join(", ") : ""].filter(Boolean).join(" \u00b7 ")];
          }), "drift-table"));
        }
        var acts = el("div", "tool-actions");
        acts.appendChild(button("button-ghost", "download", "Save as Markdown", function () {
          apiCall(function () { return state.api.drift_report(dt.pick); }, function (res) { mSaved(res, "Drift report"); }, "Couldn't save the report");
        }));
        if (dt.inv && !r.ok) acts.appendChild(button("button-ghost", "check", "Accept as the new baseline", function () {
          apiCall(function () { return state.api.drift_set_baseline(dt.pick, dt.inv); }, function () { showToast("Baseline updated: the next check compares with this one"); }, "Couldn't update the baseline");
        }));
        body.appendChild(acts);
      }
    } });
    load();
  }

  function openDashboard() {
    var dt = { info: null, org: "", lan: false };
    function opts() { return { target_id: state.versionId, org: dt.org, lan: dt.lan }; }
    function load() { Promise.resolve(state.api.dashboard_info()).then(function (r) { dt.info = r || { running: false }; renderToolWin(); }); }
    openToolWin({ kicker: "Team, Git and customer reports", title: "Read-only dashboard for managers", data: dt, render: function (body) {
      body.appendChild(el("p", "tool-note", "One page with coverage per platform and tactic, the top detection gaps with D3FEND mitigations, hunting activity, " +
        "data source health and coverage over time. It holds no query, log, indicator or credential, and has no script."));
      var org = mInput(dt.org, "Team or customer name (optional)");
      org.addEventListener("input", function () { dt.org = org.value; });
      body.appendChild(field("Shown as", org));
      var row = el("div", "tool-actions");
      row.appendChild(button("button-primary", "download", "Save as an HTML file\u2026", function () {
        apiCall(function () { return state.api.dashboard_save(opts()); }, function (r) { mSaved(r, "Dashboard"); }, "Couldn't save the dashboard");
      }));
      body.appendChild(row);
      body.appendChild(el("h3", "hyp-h", "Private link"));
      if (dt.info && dt.info.running) {
        body.appendChild(el("p", "tool-note", "Running " + (dt.info.lan ? "on your local network" : "on this computer only") + " since " + mWhen(dt.info.started) +
          " \u00b7 " + plural(dt.info.views || 0, "view") + ". The numbers refresh on every page load; the link stops when you stop it or close Artemis."));
        body.appendChild(codeBox("Link", dt.info.url, ""));
        var r2 = el("div", "tool-actions");
        r2.appendChild(button("", "send", "Open in browser", function () { apiCall(function () { return state.api.open_link(dt.info.url); }, function () {}, "Couldn't open the browser"); }));
        r2.appendChild(button("button-ghost", "close", "Stop the link", function () { apiCall(function () { return state.api.dashboard_stop(); }, function () { load(); }, "Couldn't stop"); }));
        body.appendChild(r2);
      } else {
        var lab = el("label", "cov-check");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = dt.lan;
        cb.addEventListener("change", function () { dt.lan = cb.checked; });
        lab.appendChild(cb);
        lab.appendChild(document.createTextNode(" Reachable from the local network (otherwise this computer only)"));
        body.appendChild(lab);
        body.appendChild(el("p", "field-hint", "The link has a random 128-bit path and only answers page views. Anyone with the link on the network can read the page."));
        body.appendChild(button("button-primary", "play", "Start the link", function () {
          apiCall(function () { return state.api.dashboard_start(opts()); }, function (r) { dt.info = r; renderToolWin(); }, "Couldn't start the link");
        }));
      }
    } });
    load();
  }

  function openOffline() {
    var dt = { info: null, parts: {}, pass: "", note: "", opened: null, apply: {}, done: null };
    apiCall(function () { return state.api.offline_info(); }, function (res) {
      dt.info = res.parts;
      Object.keys(res.parts).forEach(function (k) { dt.parts[k] = res.parts[k].files > 0; });
      renderToolWin();
    }, "Couldn't read the content");
    function kb(n) { return n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB"; }
    openToolWin({ kicker: "Import, export and share hunts", title: "Offline bundle for air-gapped SOCs", data: dt, render: function (body) {
      body.appendChild(el("p", "tool-note", "On a machine with internet, sync Sigma, YARA Forge, the Intel feed and malware reports, then pack them into one .zip. " +
        "Carry it across and apply it on the machine with no internet. Every file is hashed; a shared passphrase also signs the bundle. No key, token or password is ever packed."));
      var pass = mInput(dt.pass, "Shared passphrase (optional, signs and verifies the bundle)", "password");
      pass.addEventListener("input", function () { dt.pass = pass.value; });
      body.appendChild(field("Passphrase", pass));
      body.appendChild(el("h3", "hyp-h", "Pack (connected machine)"));
      if (!dt.info) body.appendChild(el("p", "tool-note", "Loading\u2026"));
      else {
        var box = el("div", "sch-days off-parts");
        Object.keys(dt.info).forEach(function (k) {
          var p = dt.info[k];
          var lab = el("label", "cov-check");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = !!dt.parts[k];
          cb.disabled = !p.files;
          cb.addEventListener("change", function () { dt.parts[k] = cb.checked; });
          lab.appendChild(cb);
          lab.appendChild(document.createTextNode(" " + p.label + (p.files ? " (" + plural(p.files, "file") + ", " + kb(p.bytes) + ")" : " (nothing synced yet)")));
          box.appendChild(lab);
        });
        body.appendChild(box);
        var note = mInput(dt.note, "Note for the other side, e.g. content of 19 December");
        note.addEventListener("input", function () { dt.note = note.value; });
        body.appendChild(field("Note", note));
        body.appendChild(button("button-primary", "download", "Build the bundle\u2026", function () {
          var parts = Object.keys(dt.parts).filter(function (k) { return dt.parts[k]; });
          apiCall(function () { return state.api.offline_export(parts, dt.pass, dt.note); }, function (r) { mSaved(r, "Offline bundle"); }, "Couldn't build the bundle");
        }));
      }
      body.appendChild(el("h3", "hyp-h", "Apply (air-gapped machine)"));
      body.appendChild(button("", "upload", "Open a bundle\u2026", function () {
        apiCall(function () { return state.api.offline_open(dt.pass); }, function (r) {
          dt.opened = r; dt.done = null; dt.apply = {};
          Object.keys(r.parts).forEach(function (k) { dt.apply[k] = true; });
          renderToolWin();
        }, "Couldn't open the bundle");
      }));
      if (dt.opened) {
        var o = dt.opened;
        body.appendChild(el("p", "tool-note", o.name + ": built " + mWhen(o.manifest.created) + (o.manifest.note ? " \u00b7 " + o.manifest.note : "") +
          " \u00b7 every file matches its SHA-256" + (o.verified ? " \u00b7 signature verified" : o.signed ? " \u00b7 signed (enter the passphrase to verify)" : " \u00b7 not signed")));
        var box2 = el("div", "sch-days");
        Object.keys(o.parts).forEach(function (k) {
          var lab = el("label", "cov-check");
          var cb = el("input");
          cb.type = "checkbox";
          cb.checked = !!dt.apply[k];
          cb.addEventListener("change", function () { dt.apply[k] = cb.checked; });
          lab.appendChild(cb);
          lab.appendChild(document.createTextNode(" " + o.parts[k].label + " (" + plural(o.parts[k].files, "file") + ")"));
          box2.appendChild(lab);
        });
        body.appendChild(box2);
        body.appendChild(button("button-primary", "check", "Apply the chosen content", function () {
          var parts = Object.keys(dt.apply).filter(function (k) { return dt.apply[k]; });
          apiCall(function () { return state.api.offline_apply(parts, dt.pass); }, function (r) {
            if (r.payload) setPayload(r.payload);
            dt.done = r; dt.opened = null; renderToolWin();
            showToast("Offline content applied");
          }, "Couldn't apply the bundle");
        }));
      }
      if (dt.done) body.appendChild(el("p", "tool-note", "Applied: " + Object.keys(dt.done.applied).map(function (k) {
        var v = dt.done.applied[k]; return k + (typeof v === "number" ? " (" + plural(v, "file") + ")" : "");
      }).join(", ") + "."));
    } });
  }

  function openRoles() {
    var dt = { info: null, log: null, q: "", name: "", add: { name: "", role: "analyst" } };
    function load() {
      apiCall(function () { return state.api.roles_info(); }, function (r) { dt.info = r; dt.name = r.me; renderToolWin(); }, "Couldn't read the roles");
      Promise.resolve(state.api.audit_list(dt.q, 300)).then(function (r) { if (r && !r.error) { dt.log = r; renderToolWin(); } });
    }
    function update(changes) {
      apiCall(function () { return state.api.roles_update(changes); }, function (r) { dt.info = r; renderToolWin(); load(); }, "Couldn't change the roles");
    }
    openToolWin({ kicker: "Team, Git and customer reports", title: "Analyst roles and audit log", data: dt, render: function (body) {
      if (!dt.info) { body.appendChild(el("p", "tool-note", "Loading\u2026")); return; }
      var i = dt.info;
      var me = el("div", "m-inline");
      var nm = mInput(dt.name, "Your name");
      nm.addEventListener("input", function () { dt.name = nm.value; });
      me.appendChild(nm);
      me.appendChild(button("", "check", "This is me", function () {
        apiCall(function () { return state.api.roles_whoami(dt.name); }, function (r) { dt.info = r; renderToolWin(); load(); }, "Couldn't save your name");
      }));
      body.appendChild(field("At this computer", me, "Your role: " + (i.roles.filter(function (r) { return r.id === i.my_role; })[0] || {}).label +
        (i.enabled ? "" : " (roles are off: everyone may do everything)")));
      body.appendChild(el("h3", "hyp-h", "Roles"));
      body.appendChild(mTable(["Role", "May"], i.roles.map(function (r) { return [r.label, r.hint]; }), "roles-table"));
      body.appendChild(el("p", "field-hint", (i.team ? "The roster lives in the team folder, so the whole team shares it. " : "") +
        "Roles are a guard rail for a shared workstation or team folder; anyone who can edit the files can change them."));
      if (!i.enabled) {
        body.appendChild(button("button-primary", "person", "Turn roles on (you become admin)", function () { update({ enabled: true }); }));
      } else {
        body.appendChild(mTable(["Person", "Role", ""], i.people.map(function (p) {
          var s = mSelect(i.roles.map(function (r) { return [r.id, r.label]; }), p.role, "Role of " + p.name);
          s.addEventListener("change", function () { update({ people: [{ name: p.name, role: s.value }] }); });
          var rm = button("button-ghost", "trash", "Remove", function () { update({ people: [{ name: p.name, remove: true }] }); });
          return [p.name, s, rm];
        }), "roles-people"));
        var add = el("div", "m-inline");
        var an = mInput(dt.add.name, "Name of a teammate");
        an.addEventListener("input", function () { dt.add.name = an.value; });
        var ar = mSelect(i.roles.map(function (r) { return [r.id, r.label]; }), dt.add.role, "Role");
        ar.addEventListener("change", function () { dt.add.role = ar.value; });
        add.appendChild(an);
        add.appendChild(ar);
        add.appendChild(button("", "plus", "Add", function () { update({ people: [{ name: dt.add.name, role: dt.add.role }] }); dt.add.name = ""; }));
        body.appendChild(field("Add someone", add));
        body.appendChild(button("button-ghost", "block", "Turn roles off", function () { update({ enabled: false }); }));
      }
      body.appendChild(el("h3", "hyp-h", "Audit log"));
      var lg = dt.log;
      if (lg) {
        body.appendChild(el("p", "tool-note" + (lg.verify.ok ? "" : " is-warning"), lg.verify.ok ?
          plural(lg.verify.entries, "entry", "entries") + ", hash chain intact" + (lg.team ? " (team log)" : "") :
          "The log was changed: line " + lg.verify.broken_at + " does not follow from the one before it (" + lg.verify.why + ")."));
        var q = el("input", "input");
        q.type = "search";
        q.placeholder = "Filter by person, action or target";
        q.value = dt.q;
        q.setAttribute("aria-label", "Filter the audit log");
        q.addEventListener("change", function () { dt.q = q.value; load(); });
        body.appendChild(q);
        body.appendChild(mTable(["When", "Who", "Role", "Action", "Target", ""], lg.entries.slice(0, 300).map(function (e) {
          return [mWhen(e.at), e.user, e.role, e.action.replace(/_/g, " "), e.target || e.detail, e.ok ? "" : "refused"];
        }), "audit-table"));
        var acts = el("div", "tool-actions");
        acts.appendChild(button("button-ghost", "download", "Export CSV\u2026", function () {
          apiCall(function () { return state.api.audit_export(); }, function (r) { mSaved(r, "Audit log"); }, "Couldn't export the log");
        }));
        body.appendChild(acts);
      } else body.appendChild(el("p", "tool-note", "Loading\u2026"));
    } });
    load();
  }

  /* ---------- Sections: Home, Hunt, Detect, Intel, Investigate (each holds a few view tabs) ---------- */

  var SECTIONS = [
    { id: "home", label: "Home", views: ["home"] },
    { id: "hunt", label: "Hunt", views: ["techniques", "plans", "playbooks", "iocs", "campaigns", "schedule"] },
    { id: "detect", label: "Detect", views: ["rules", "vendor", "convert", "coverage", "simulate"] },
    { id: "intel", label: "Intel", views: ["intel", "news", "malware", "actors"] },
    { id: "investigate", label: "Investigate", views: ["cases"] },
    { id: "help", label: "Docs", views: ["docs"], hiddenSection: true }
  ];
  var sectionLast = {};

  function viewSection(view) {
    return SECTIONS.filter(function (s) { return s.views.indexOf(view) >= 0; })[0] || SECTIONS[1];
  }

  function renderSections() {
    var sec = viewSection(state.view);
    sectionLast[sec.id] = state.view;
    Array.prototype.forEach.call(document.querySelectorAll("#section-switch .section-tab"), function (b) {
      var on = b.dataset.section === sec.id;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on || (sec.hiddenSection && b.dataset.section === "home") ? 0 : -1;
    });
    viewTabs().forEach(function (b) { b.hidden = sec.views.indexOf(b.dataset.view) < 0; });
    var help = document.getElementById("help-button");
    if (help) help.setAttribute("aria-pressed", state.view === "docs" ? "true" : "false");
    document.documentElement.classList.toggle("view-home", state.view === "home");
  }

  function openSection(id) {
    var s = SECTIONS.filter(function (x) { return x.id === id; })[0];
    if (!s) return;
    setView(sectionLast[id] || s.views[0]);
  }

  function wireSections() {
    var tabs = Array.prototype.slice.call(document.querySelectorAll("#section-switch .section-tab"));
    tabs.forEach(function (b, i) {
      b.addEventListener("click", function () { openSection(b.dataset.section); });
      b.addEventListener("keydown", function (e) {
        if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
        e.preventDefault();
        var other = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        openSection(other.dataset.section);
        other.focus();
      });
    });
    var help = document.getElementById("help-button");
    if (help) help.addEventListener("click", function () { setView("docs"); });
    var find = document.getElementById("find-button");
    if (find) find.addEventListener("click", function () { openFinder(find); });
  }

  /* ---------- Home: what do you want to do? ---------- */

  var home = { built: false };

  function homeActions() {
    var out = [
      { icon: "grid", title: "Hunt a technique", sub: "Pick an ATT&CK technique and copy ready-made queries for your platform.", view: "techniques",
        run: function () { setView("techniques"); els.search.focus(); } },
      { icon: "person", title: "Hunt a threat actor", sub: "Look up a group's TTPs and build a hunt plan against it.", view: "actors" },
      { icon: "scan", title: "Hunt IOCs", sub: "Paste hashes, IPs, domains or URLs and get queries for them.", view: "iocs" },
      { icon: "steps", title: "Build a hunt plan", sub: "From techniques, a group or a question: data you need and queries in order.", view: "plans" },
      { icon: "steps", title: "Run a hunt playbook", sub: "Several hunts in one guided flow, such as ransomware precursors.", view: "playbooks" },
      { icon: "scan", title: "Hunt a malware family", sub: "Import a sandbox report or read public malware research, then hunt it.", view: "malware" },
      { icon: "target", title: "See what's new in intel", sub: "New CVEs, exploited vulnerabilities, campaigns and news, ranked for you.", view: "intel" },
      { icon: "briefcase", title: "Work a case", sub: "Evidence, verdicts, notes, timeline and the hunt report.", view: "cases" },
      { icon: "swap", title: "Convert a query", sub: "Paste a query for one platform and get it for every other one.", view: "convert" },
      { icon: "heat", title: "Check my coverage", sub: "Which techniques each platform can hunt, and the gaps.", view: "coverage" },
      { icon: "clock", title: "Schedule nightly hunts", sub: "Saved hunts run every night; each morning shows only the new hits.", view: "schedule" },
      { icon: "flask", title: "Prove a hunt works", sub: "Run an Atomic Red Team test in a lab and check the hunt catches it.", view: "simulate" }
    ];
    if (hasApi("poc_report")) {
      out.push({ icon: "briefcase", title: "Build a customer POC report", sub: "A tailored demo report from a customer's platform, sector and gaps.",
        run: function () { openPoc(); } });
    }
    if (hasApi("ai_chat")) {
      out.push({ icon: "send", title: "Ask AI", sub: "Optional: help with anything in Artemis. Your SIEM and EDR only if you allow it.",
        run: function () { if (aiReady()) openAiChat(); else openAiSettings(); } });
    }
    return out.filter(function (a) { return !a.view || a.view === "techniques" || EXTRA_VIEWS[a.view]; });
  }

  function renderHome() {
    var main = els.homeView;
    if (!main) return;
    main.textContent = "";
    var wrap = el("div", "home-wrap");
    main.appendChild(wrap);
    var head = el("div", "home-head");
    head.appendChild(el("h1", "home-title", "What do you want to do?"));
    var findRow = el("button", "home-find");
    findRow.type = "button";
    findRow.appendChild(icon("zoom"));
    findRow.appendChild(el("span", null, "Find a feature by name\u2026"));
    findRow.appendChild(el("kbd", "find-kbd", "Ctrl K"));
    findRow.addEventListener("click", function () { openFinder(findRow); });
    head.appendChild(findRow);
    wrap.appendChild(head);
    var grid = el("div", "home-grid");
    homeActions().forEach(function (a) {
      var b = el("button", "home-card");
      b.type = "button";
      var ic = el("span", "home-card-icon");
      ic.appendChild(icon(a.icon));
      b.appendChild(ic);
      var t = el("span", "home-card-text");
      t.appendChild(el("span", "home-card-title", a.title));
      t.appendChild(el("span", "home-card-sub", a.sub));
      b.appendChild(t);
      b.addEventListener("click", a.run || function () { setView(a.view); });
      grid.appendChild(b);
    });
    wrap.appendChild(grid);
    wrap.appendChild(el("h2", "home-sub", "Your setup"));
    var st = el("div", "home-status");
    wrap.appendChild(st);
    function tile(label, value, hint, action, run) {
      var d = el("div", "home-tile");
      d.appendChild(el("span", "home-tile-label", label));
      d.appendChild(el("span", "home-tile-value", value));
      if (hint) d.appendChild(el("span", "home-tile-hint", hint));
      if (action) d.appendChild(button("button-ghost", "chevron", action, run));
      st.appendChild(d);
      return d;
    }
    var v = currentVersion() || {};
    tile("Platform", v.label || "None", "Queries are written for this platform.", "Change", function () { els.platformButton.click(); });
    if (hasApi("live_info")) {
      var lt = tile("Live connections", "\u2026", "", "Manage", function () { openLive({ mode: "connections", returnFocus: els.homeView }); });
      liveInfo(false).then(function (info) {
        var n = ((info && info.platforms) || []).filter(function (p) { return p.connected; }).length;
        lt.querySelector(".home-tile-value").textContent = n ? plural(n, "platform") + " connected" : "None";
        lt.querySelector(".home-tile-value").insertAdjacentElement("afterend", el("span", "home-tile-hint", n ? "Run and export hunts from Artemis." : "Copy works without one."));
      });
    }
    if (hasApi("ai_info")) {
      var inf = ai.info;
      var keyed = inf && !inf.ready && (inf.providers || []).filter(function (p) { return p.key; })[0];
      tile("AI assistant", !inf ? "\u2026" : inf.ready ? inf.label : keyed ? keyed.label + " key found" : "Off", inf && inf.ready
        ? (inf.share_environment ? "Can see your SIEM and EDR results." : "Can't see your SIEM or EDR (safeguard).")
        : keyed ? "Choose the provider and model to finish setting it up." : "Optional: everything works without it.",
        inf && inf.ready ? "Settings" : "Set up", openAiSettings);
    }
    if (hasApi("schedule_summary")) {
      var sc = tile("Scheduled hunts", "\u2026", "", "Open", function () { setView("schedule"); });
      Promise.resolve(state.api.schedule_summary()).then(function (res) {
        var s = res && !res.error && res.summary;
        sc.querySelector(".home-tile-value").textContent = !s ? "Not available" : !s.schedules ? "None yet"
          : s.new_hits ? plural(s.new_hits, "new hit") : plural(s.enabled, "hunt") + " scheduled";
        sc.querySelector(".home-tile-value").insertAdjacentElement("afterend", el("span", "home-tile-hint",
          !s || !s.schedules ? "Press Schedule next to Copy on a query." : s.new_hits ? "From " + plural(s.with_new, "hunt") + " since you last looked." : "No new hits since you last looked."));
      });
    }
    if (hasApi("intel_info")) {
      var it = tile("Intel feed", "\u2026", "", "Open", function () { setView("intel"); });
      Promise.resolve(state.api.intel_info()).then(function (res) {
        if (!res || res.error) { it.querySelector(".home-tile-value").textContent = "Not set up"; return; }
        it.querySelector(".home-tile-value").textContent = res.last_refresh ? "Updated " + intelAgo(res.last_refresh) : "Not refreshed yet";
      });
    }
    var start = el("label", "home-start");
    var cb = el("input");
    cb.type = "checkbox";
    cb.checked = state.startView !== "techniques";
    cb.addEventListener("change", function () {
      state.startView = cb.checked ? "home" : "techniques";
      if (hasApi("save_setting")) Promise.resolve(state.api.save_setting("start", state.startView));
    });
    start.appendChild(cb);
    start.appendChild(el("span", null, "Open Artemis on this page (otherwise on Techniques)"));
    if (hasApi("save_setting")) wrap.appendChild(start);
    home.built = true;
  }

  EXTRA_VIEWS.home = {
    key: "o",
    main: function () { return els.homeView; },
    show: function () { renderHome(); }
  };

  /* ---------- Find a feature (Ctrl+K) ---------- */

  function finderEntries() {
    var out = [];
    SECTIONS.forEach(function (s) {
      s.views.forEach(function (v) {
        var tab = document.getElementById("view-" + v);
        if (v !== "home" && !tab) return;
        out.push({ label: v === "home" ? "Home" : tab.textContent, where: s.id === "help" ? "Docs" : s.label + " tab",
                   sub: VIEW_INTROS[v] || "", run: function () { setView(v); } });
      });
    });
    settingsGroups().forEach(function (g) {
      g.items.forEach(function (it) {
        out.push({ label: it.label.replace(/\u2026$/, ""), where: "Settings \u203a " + g.title, sub: it.sub, run: it.run });
      });
    });
    // Features that live inside a tab: opening the entry goes to that tab, and the line says where to click.
    [["Backtest a query (30 days)", "detect", "vendor", "Rule library: Backtest on a card, or Export > Backtest first, on a connected platform"],
     ["Rule quality score", "detect", "vendor", "Rule library: Quality on a card; also shown for AI rule drafts"],
     ["Detection gaps", "detect", "coverage", "Coverage tab: switch the mode to Detection gaps"],
     ["Compare platforms", "detect", "coverage", "Coverage tab: compare what two platforms can hunt"],
     ["ATT&CK Navigator layer", "detect", "coverage", "Coverage tab: export the heatmap as a Navigator layer"],
     ["Convert all of my queries", "detect", "vendor", "Rule library: Convert all of yours to another platform"],
     ["Run a hunt on my SIEM or EDR", "hunt", "techniques", "Techniques: Run next to Copy on a query, once a platform is connected"],
     ["Export hunt sheet", "hunt", "techniques", "Techniques: export the queries of a technique or of all techniques"],
     ["Explain a query with AI", "hunt", "techniques", "Techniques: Explain next to Copy (needs an AI provider)"],
     ["Hunt plan from a question (AI)", "hunt", "plans", "Hunt plan tab: Or ask AI, then Plan it with AI"],
     ["Hunt report (PDF or Markdown)", "investigate", "cases", "Cases: Report (PDF) or Report (Markdown) on a case"],
     ["Draft a case report with AI", "investigate", "cases", "Cases: Draft report with AI on a case"],
     ["Group-IB threat actors", "intel", "actors", "Threat actors tab: Group-IB Threat Intelligence"],
     ["Malware analysis reports", "intel", "malware", "Malware tab: Import reports, or Refresh for public research"],
     ["Group-IB malware profiles", "intel", "malware", "Malware tab: Group-IB, then Refresh"],
     ["Malware hunt plan", "intel", "malware", "Malware tab: Build hunt plan on a report"],
     ["Static malware analysis of a file", "intel", "malware", "Malware tab: Analyze a file (static), works without AI"],
     ["Analyze a password-protected archive (infected)", "intel", "malware", "Malware tab: Password-protected archive, then choose the ZIP, 7z or RAR"],
     ["AI malware analysis assistant", "intel", "malware", "Malware tab: Analyze with AI on a report (needs an AI provider)"],
     ["Ransomware precursors playbook", "hunt", "playbooks", "Playbooks tab: pick a playbook, then Start a run"],
     ["D3FEND mitigations for gaps", "detect", "coverage", "Coverage tab: Detection gaps mode lists MITRE D3FEND countermeasures under the grid"],
     ["Build a hunt plan from news", "intel", "news", "News tab: Build hunt plan on an article"],
     ["Draft a Sigma rule with AI from intel", "intel", "intel", "Intel feed or News: Draft rule with AI on an item"],
     ["Write a threat briefing with AI", "intel", "intel", "Intel feed: Write a briefing with AI"],
     ["Coverage over time (monthly heatmap)", "detect", "coverage", "Coverage tab: switch the mode to Over time, then save the management report"],
     ["Enrich IOCs (VirusTotal, AbuseIPDB, Shodan)", "hunt", "iocs", "IOCs tab: Enrich above the queries (needs a key in Settings)"],
     ["Schedule a query to run every night", "hunt", "techniques", "Techniques: Schedule next to Copy on a query"],
     ["Atomic Red Team test for a hunt", "detect", "simulate", "Attack simulation tab, or Simulate next to Copy on a query"],
     ["Linux, macOS and cloud hunts", "hunt", "techniques", "Techniques: search for Linux, macOS, AWS, Entra ID or Okta"]].forEach(function (f) {
      if (!document.getElementById("view-" + f[2])) return;
      var sec = SECTIONS.filter(function (x) { return x.id === f[1]; })[0];
      out.push({ label: f[0], where: sec.label + " \u203a " + document.getElementById("view-" + f[2]).textContent, sub: f[3],
                 run: function () { setView(f[2]); showToast(f[3]); } });
    });
    out.push({ label: "Appearance and colour theme", where: "Settings", sub: "Dark, light, black and red, terminal green and more",
               run: function () { els.settingsButton.click(); renderSettingsMenu("theme"); focusMenuItem(0); } });
    if (hasApi("ai_chat")) out.push({ label: "Ask AI", where: "Header", sub: "Help with anything in Artemis (optional)",
               run: function () { if (aiReady()) openAiChat(); else openAiSettings(); } });
    return out;
  }

  function openFinder(from) {
    var all = finderEntries();
    openToolWin({ kicker: "Find", title: "Find a feature", returnFocus: from, data: { q: "", at: 0 }, render: function (body, dt) {
      var inp = el("input", "input finder-input");
      inp.type = "text";
      inp.placeholder = "Type what you want to do, e.g. convert, backtest, Group-IB, theme";
      inp.setAttribute("aria-label", "Find a feature");
      inp.value = dt.q;
      body.appendChild(inp);
      inp.focus();
      var list = el("ul", "finder-list");
      list.setAttribute("role", "listbox");
      body.appendChild(list);
      function matches() {
        var words = dt.q.toLowerCase().split(/\s+/).filter(Boolean);
        return all.filter(function (e) {
          var hay = (e.label + " " + e.where + " " + e.sub).toLowerCase();
          return words.every(function (w) { return hay.indexOf(w) >= 0; });
        }).sort(function (a, b) {
          var q = dt.q.toLowerCase();
          return (b.label.toLowerCase().indexOf(q) === 0) - (a.label.toLowerCase().indexOf(q) === 0);
        });
      }
      function go(e) { closeToolWin(); setTimeout(e.run, 0); }
      function draw() {
        list.textContent = "";
        var m = matches();
        dt.at = Math.min(dt.at, Math.max(0, m.length - 1));
        if (!m.length) { list.appendChild(el("li", "tool-note", "Nothing matches. Try another word, or open Docs.")); return; }
        m.slice(0, 40).forEach(function (e, i) {
          var li = el("li", "finder-item" + (i === dt.at ? " is-active" : ""));
          li.setAttribute("role", "option");
          li.setAttribute("aria-selected", i === dt.at ? "true" : "false");
          var top = el("span", "finder-top");
          top.appendChild(el("span", "finder-label", e.label));
          top.appendChild(el("span", "finder-where", e.where));
          li.appendChild(top);
          if (e.sub) li.appendChild(el("span", "finder-sub", e.sub));
          li.addEventListener("click", function () { go(e); });
          list.appendChild(li);
        });
        var act = list.querySelector(".is-active");
        if (act && act.scrollIntoView) act.scrollIntoView({ block: "nearest" });
      }
      inp.addEventListener("input", function () { dt.q = inp.value; dt.at = 0; draw(); });
      inp.addEventListener("keydown", function (e) {
        var m = matches();
        if (e.key === "ArrowDown") { e.preventDefault(); dt.at = Math.min(dt.at + 1, m.length - 1); draw(); }
        else if (e.key === "ArrowUp") { e.preventDefault(); dt.at = Math.max(dt.at - 1, 0); draw(); }
        else if (e.key === "Enter" && m[dt.at]) { e.preventDefault(); go(m[dt.at]); }
      });
      draw();
      setTimeout(function () { inp.focus(); }, 0);
    } });
  }

  function init(payload, api) {
    bindOnce();
    state.api = api || null;
    if (!state.zoomReady) {
      state.zoomReady = true;
      applyTheme(storedTheme(payload));
      applyZoom(storedZoom(payload));
    }
    if (!state.ruleViewReady) {
      state.ruleViewReady = true;
      state.ruleView = storedRuleView(payload);
      syncRuleViewClass();
    }
    // Desktop-only items need the API; the exported page's gear menu holds Zoom only.
    if (!(state.popover && state.popover.menu === els.settingsMenu)) renderSettingsMenu();
    setPayload(payload || null);
    resumeImport();
    intelAutoStart();
    scheduleStartTimer();
    enrichLoad();
    driftBanner();
    // The Home page is drawn before the AI settings arrive: redraw it once they do, so its AI tile is right.
    aiLoad().then(function (info) {
      if (info && info.ready) aiChanged();
      else if (state.view === "home") renderHome();
    });
    var askAi = document.getElementById("ask-ai-button");
    if (askAi && hasApi("ai_chat") && !askAi._wired) {
      askAi._wired = true;
      askAi.hidden = false;
      askAi.addEventListener("click", function () { if (aiReady()) openAiChat(); else openAiSettings(); });
    }
    if (!state.startReady) {
      state.startReady = true;
      // The desktop app opens on Home unless the user chose Techniques; an exported page opens on Techniques.
      var st = payload && payload.settings && payload.settings.start;
      state.startView = !hasApi("save_setting") || st === "techniques" ? "techniques" : "home";
      setView(state.startView);
    } else if (state.view === "home") renderHome();
  }

  window.Artemis = { init: init, renderTime: function () { return state.lastRenderMs; } };

  function boot() {
    var payload = window.__ARTEMIS_PAYLOAD__;
    var api = (window.pywebview && window.pywebview.api) || null;
    init(payload, api);
    // Late web fonts change row metrics; keep the selected row in view once they settle.
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { syncSelection(true); });
    // In the desktop window, pywebview injects its API a little later.
    window.addEventListener("pywebviewready", function () {
      init(state.payload || payload, (window.pywebview && window.pywebview.api) || null);
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
