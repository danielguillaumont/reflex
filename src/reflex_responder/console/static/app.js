// Arc, the console (BUILD_PLAN 24). Reads one bundle and draws it. No dependencies, no requests
// but the bundle, no writes anywhere. Text is only ever set with textContent: the bundle holds
// log text an attacker can write. Every action is a command for a human to copy.
"use strict";
(function () {
  var NS = "http://www.w3.org/2000/svg";
  var VIEWS = [
    { id: "arc", key: "1", name: "Arc", hint: "The incident as the reflex arc runs" },
    { id: "timeline", key: "2", name: "Timeline", hint: "Attacker, logs and Reflex in lanes" },
    { id: "blast", key: "3", name: "Blast", hint: "The leaked credential and what it made" },
    { id: "queue", key: "4", name: "Queue", hint: "Actions, countdowns and the caps" },
    { id: "gaps", key: "5", name: "Gaps", hint: "What was read, and what wasn't" },
    { id: "asks", key: "6", name: "Asks", hint: "What waits for a human" },
    { id: "outbreak", key: "7", name: "Outbreak", hint: "Every exposed credential, wave by wave" },
    { id: "vendor", key: "8", name: "Vendor", hint: "Third parties: what they hold, what was taken" },
    { id: "agents", key: "9", name: "Agents", hint: "AI agents: what they hold, who can steer them" },
    { id: "sessions", key: "0", name: "Sessions", hint: "Phished people: what the attacker holds, and the order to evict it" },
    { id: "trust", key: "t", name: "Trust", hint: "GitHub trusts: what each role accepts, who minted, and the order to close it" }
  ];
  var B = null;
  var current = "arc";
  var main, nav, palette, help, tip, toast;
  var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // -- Small helpers ---------------------------------------------------------------------------

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]);
    return parent;
  }
  function s(tag, attrs, text) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) if (Object.prototype.hasOwnProperty.call(attrs, k)) e.setAttribute(k, String(attrs[k]));
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function ms(iso) { var t = Date.parse(iso || ""); return isNaN(t) ? null : t; }
  function clock(iso) { return iso ? String(iso).slice(11, 19) + "Z" : "-"; }
  function dur(sec) {
    if (sec === null || sec === undefined || isNaN(sec)) return "-";
    sec = Math.round(sec);
    if (sec < 0) return "-" + dur(-sec);
    if (sec < 120) return sec + "s";
    var m = Math.floor(sec / 60), r = sec % 60;
    if (m < 120) return m + "m" + (r ? " " + r + "s" : "");
    var h = Math.floor(m / 60);
    return h + "h " + (m % 60) + "m";
  }
  function short(id) {
    id = String(id || "");
    return id.length > 22 ? id.slice(0, 10) + "…" + id.slice(-8) : id;
  }
  function count(list, f) { var n = 0; (list || []).forEach(function (x) { if (f(x)) n++; }); return n; }
  function stateDir() {
    var r = (B.read || []).filter(function (x) { return x.kind === "actions" || x.kind === "asks"; })[0];
    if (!r) return ".reflex";
    var parts = String(r.file).split("/");
    parts.pop();
    return parts.length ? parts.join("/") : ".";
  }
  function cmd(verb, id) { return "reflex " + verb + " " + id + " --state " + stateDir(); }
  function dirOf(kind) {
    var r = (B.read || []).filter(function (x) { return x.kind === kind; })[0];
    if (!r) return stateDir();
    var parts = String(r.file).split("/");
    parts.pop();
    return parts.length ? parts.join("/") : ".";
  }
  function grouped(list) {
    var seen = {}, order = [];
    (list || []).forEach(function (x) { if (!seen[x]) { seen[x] = 0; order.push(x); } seen[x]++; });
    return order.map(function (x) { return seen[x] > 1 ? seen[x] + " × " + x : x; }).join("; ");
  }

  // -- Copy, toast, tooltip --------------------------------------------------------------------

  function notify(text) {
    toast.textContent = text;
    toast.classList.add("on");
    clearTimeout(notify.t);
    notify.t = setTimeout(function () { toast.classList.remove("on"); }, 1800);
  }
  function copy(text) {
    function fallback() {
      var ta = el("textarea", "offscreen");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); notify("Copied"); } catch (e) { notify("Select and copy it by hand"); }
      ta.remove();
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(function () { notify("Copied: " + text); }, fallback);
    } else fallback();
  }
  function command(text, note) {
    var row = el("div", "cmd");
    var code = el("code", null, text);
    var b = el("button", "copy", "Copy");
    b.type = "button";
    b.title = "Copy the command. Arc runs nothing: you do.";
    b.addEventListener("click", function () { copy(text); });
    add(row, code, b);
    if (note) row.appendChild(el("span", "cmd-note", note));
    return row;
  }
  function tipOn(target, lines) {
    target.addEventListener("mouseenter", function () {
      tip.replaceChildren();
      lines.forEach(function (l, i) { tip.appendChild(el("div", i ? "tip-line" : "tip-head", l)); });
      tip.classList.add("on");
    });
    target.addEventListener("mousemove", function (e) {
      var x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 8);
      var y = Math.min(e.clientY + 14, window.innerHeight - tip.offsetHeight - 8);
      tip.style.left = x + "px";
      tip.style.top = y + "px";
    });
    target.addEventListener("mouseleave", function () { tip.classList.remove("on"); });
  }

  // -- Shell -----------------------------------------------------------------------------------

  function mark() {
    var m = s("svg", { viewBox: "0 0 64 64", "class": "mark", "aria-hidden": "true" });
    add(m,
      s("rect", { width: 64, height: 64, rx: 14, "class": "mark-bg" }),
      s("path", { d: "M9 37H22", "class": "mark-calm" }),
      s("path", { d: "M22 37L29 11", "class": "mark-heat" }),
      s("path", { d: "M29 11L36 50L41 37", "class": "mark-ice" }),
      s("path", { d: "M41 37H55", "class": "mark-after" }));
    return m;
  }

  function exposure() {
    var arc = {};
    (B.arc || []).forEach(function (a) { arc[a.stage] = a; });
    var start = ms((arc["first use"] || {}).at), stop = ms((arc.contain || {}).at);
    var vh = (B.vendor || {}).hits || [];
    if (start === null && vh.some(function (h) { return h.grade === "confirmed"; })) return { text: "Vendor activity seen", cls: "hot" };
    var ag = B.agents;
    if (start === null && ag && ag.source === "files" && count(ag.agents, function (a) { return a.injectable; })) return { text: count(ag.agents, function (a) { return a.injectable; }) + " injectable agent(s)", cls: "amber" };
    var se = B.sessions;
    if (start === null && se && se.source === "files" && (se.people || []).length) return se.over ? { text: "Evicted, and proved", cls: "cold" } : { text: se.people.length + " people phished", cls: "hot" };
    if (start === null) return { text: "No attacker activity read", cls: "calm" };
    if (stop === null) return { text: "Exposed, not contained", cls: "hot" };
    return { text: "Exposed " + dur((stop - start) / 1000), cls: "cold" };
  }

  function shell() {
    var app = document.getElementById("app");
    var ex = exposure();
    var top = el("header", "top " + ex.cls);
    var brand = el("div", "brand");
    add(brand, mark(), el("span", "brand-name", "ARC"), el("span", "brand-by", "by Reflex"));
    var title = el("div", "incident");
    add(title, el("div", "incident-title", B.title));
    var meta = el("div", "incident-meta");
    if (B.simulated) meta.appendChild(el("span", "badge amber", "Simulated"));
    meta.appendChild(el("span", "badge", "Read-only"));
    meta.appendChild(el("span", "badge", "Reflex " + B.reflex_version));
    title.appendChild(meta);
    var clockBox = el("div", "exposure " + ex.cls);
    add(clockBox, el("span", "exposure-k", "Exposure"), el("span", "exposure-v", ex.text));
    var keys = el("button", "keys", "Ctrl K");
    keys.type = "button";
    keys.title = "Command palette";
    keys.addEventListener("click", openPalette);
    var home = document.documentElement.dataset.home;
    if (home && /^[A-Za-z0-9._\/-]+$/.test(home) && home.indexOf("//") < 0) {
      var back = el("a", "home", "Showroom");
      back.href = home;
      brand.appendChild(back);
    }
    add(top, brand, title, clockBox, keys);

    nav = el("nav", "rail");
    VIEWS.forEach(function (v) {
      var a = el("button", "rail-item");
      a.type = "button";
      a.dataset.view = v.id;
      add(a, el("span", "rail-key", v.key), el("span", "rail-name", v.name), el("span", "rail-count", badgeFor(v.id)));
      a.title = v.hint + " (" + v.key + ")";
      a.addEventListener("click", function () { go(v.id); });
      nav.appendChild(a);
    });
    var foot = el("div", "rail-foot");
    add(foot, el("div", null, "Arc changes nothing."), el("div", null, "Press ? for keys."));
    nav.appendChild(foot);

    main = el("main", "view");
    tip = el("div", "tip");
    toast = el("div", "toast");
    toast.setAttribute("role", "status");
    palette = buildPalette();
    help = buildHelp();
    var body = el("div", "frame");
    add(body, nav, main);
    app.replaceChildren(top, body, tip, toast, palette, help);
  }

  function badgeFor(id) {
    if (id === "asks") { var n = openAsks().length; return n ? String(n) : ""; }
    if (id === "gaps") { var g = (B.not_read || []).length; return g ? String(g) : ""; }
    if (id === "queue") { var q = (B.actions || []).length; return q ? String(q) : ""; }
    if (id === "timeline") return String((B.timeline || []).length || "");
    if (id === "blast") return String(((B.lineage || {}).nodes || []).length || "");
    if (id === "vendor") { var vv = B.vendor; return vv ? String(vv.source === "race" ? (vv.outcome || {}).loot_used || "" : count(vv.hits, function (x) { return x.grade === "confirmed"; }) + count(vv.loot, function (x) { return x.grade === "confirmed"; }) || "") : ""; }
    if (id === "agents") { var ga = B.agents; return ga ? String(ga.source === "race" ? (ga.outcome || {}).keys_used || "" : count(ga.agents, function (a) { return a.injectable; }) || "") : ""; }
    if (id === "sessions") { var gs = B.sessions; return gs ? String(gs.source === "race" ? (gs.outcome || {}).phished || "" : count(gs.steps, function (x) { return !x.done_at || x.reopened; }) || "") : ""; }
    if (id === "trust") { var gt = B.trust; return gt ? String(gt.source === "race" ? (gt.outcome || {}).roles_reached || "" : count(gt.trusts, function (x) { return (x.fails || []).length; }) || "") : ""; }
    if (id === "outbreak") { var o = B.outbreak; return o ? String(count(o.tiles, function (x) { return OB_OPEN[x.state]; }) || "") : ""; }
    return "";
  }

  function go(id) {
    if (!VIEWS.some(function (v) { return v.id === id; })) id = "arc";
    current = id;
    if (location.hash !== "#" + id) history.replaceState(null, "", "#" + id);
    Array.prototype.forEach.call(nav.querySelectorAll(".rail-item"), function (b) {
      b.classList.toggle("on", b.dataset.view === id);
      if (b.dataset.view === id) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    });
    stopPlay();
    main.replaceChildren();
    ({ arc: viewArc, timeline: viewTimeline, blast: viewBlast, queue: viewQueue, gaps: viewGaps, asks: viewAsks, outbreak: viewOutbreak, vendor: viewVendor, agents: viewAgents, sessions: viewSessions, trust: viewTrust })[id]();
    main.focus({ preventScroll: true });
  }

  function heading(title, sub) {
    var h = el("div", "view-head");
    add(h, el("h1", null, title), sub ? el("p", "sub", sub) : null);
    return h;
  }
  function tile(k, v, cls, note) {
    var t = el("div", "tile " + (cls || ""));
    add(t, el("div", "tile-k", k), el("div", "tile-v", v), note ? el("div", "tile-n", note) : null);
    return t;
  }
  function empty(text) { return el("p", "empty", text); }

  // -- Arc -------------------------------------------------------------------------------------

  function viewArc() {
    main.appendChild(heading("The arc", "Leak to dark, as the reflex arc runs. Solid is seen in the data; dashed amber is unknown."));
    var stages = B.arc || [];
    var W = 1000, H = 250, base = 150, x0 = 70, x1 = 930;
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, "class": "arc-svg", role: "img", "aria-label": "The incident's arc" });
    var times = stages.map(function (a) { return ms(a.at); });
    var known = times.filter(function (t) { return t !== null; });
    var lo = known.length ? Math.min.apply(null, known) : 0, hi = known.length ? Math.max.apply(null, known) : 1;
    // Even spacing reads better than true scale; the true gaps are written on the segments.
    var xs = stages.map(function (_, i) { return x0 + (x1 - x0) * (stages.length > 1 ? i / (stages.length - 1) : 0); });
    var containAt = times[3];
    for (var i = 0; i < stages.length - 1; i++) {
      var a = times[i], b = times[i + 1];
      var hot = containAt === null || (b !== null && b <= containAt) || i < 3;
      var cls = "arc-seg " + (hot ? "hot" : "cold") + (a === null || b === null ? " unknown" : "");
      var midx = (xs[i] + xs[i + 1]) / 2;
      var d = i === 2 && times[2] !== null
        ? "M" + xs[i] + " " + base + "L" + (midx - 18) + " " + base + "L" + (midx - 4) + " " + (base - 70) + "L" + (midx + 10) + " " + (base + 36) + "L" + (midx + 22) + " " + base + "L" + xs[i + 1] + " " + base
        : "M" + xs[i] + " " + base + "L" + xs[i + 1] + " " + base;
      var seg = s("path", { d: d, "class": cls });
      svg.appendChild(seg);
      var gap = a !== null && b !== null ? dur((b - a) / 1000) : "?";
      svg.appendChild(s("text", { x: midx, y: base + 58, "class": "arc-gap", "text-anchor": "middle" }, gap));
    }
    stages.forEach(function (st, i) {
      var g = s("g", { "class": "arc-node " + st.grade + " n" + i });
      add(g,
        s("circle", { cx: xs[i], cy: base, r: 13, "class": "arc-dot" }),
        s("text", { x: xs[i], y: base - 34, "text-anchor": "middle", "class": "arc-name" }, st.stage.charAt(0).toUpperCase() + st.stage.slice(1)),
        s("text", { x: xs[i], y: base + 34, "text-anchor": "middle", "class": "arc-at" }, st.at ? clock(st.at) : "unknown"));
      tipOn(g, [st.stage, st.at ? st.at : "Unknown", st.note]);
      svg.appendChild(g);
    });
    var wrap = el("div", "panel arc-panel" + (reduced ? "" : " animate"));
    wrap.appendChild(svg);
    main.appendChild(wrap);

    var tiles = el("div", "tiles");
    var o = B.race ? B.race.outcome || {} : null;
    var arc = {};
    stages.forEach(function (a) { arc[a.stage] = a; });
    function since(st) {
      var f = ms((arc["first use"] || {}).at), t = ms((arc[st] || {}).at);
      return f !== null && t !== null ? dur((t - f) / 1000) : "-";
    }
    add(tiles,
      tile("First use to alert", since("alert"), arc.alert && arc.alert.at ? "amber" : "hot", "Logs in transit count here"),
      tile("First use to contain", since("contain"), arc.contain && arc.contain.at ? "cold" : "hot", "Includes the ratify window"));
    if (o) {
      add(tiles,
        tile("Attacker objective calls", String(o.objective_calls), o.objective_calls ? "hot" : "cold", "Working calls toward its goal"),
        tile("Still working at the end", String((o.survived || []).length), (o.survived || []).length ? "hot" : "cold", grouped(o.survived_kinds) || "Nothing it held"));
    } else {
      add(tiles,
        tile("Alerts", String((B.alerts || []).length), (B.alerts || []).length ? "amber" : "", "Read from alerts.jsonl"),
        tile("Actions applied", String(count(B.actions, function (a) { return a.status === "applied"; })), "cold", "From React state"));
    }
    tiles.appendChild(tile("Open asks", String(openAsks().length), openAsks().length ? "amber" : "", "Steps only a human takes"));
    main.appendChild(tiles);

    var story = el("div", "panel");
    story.appendChild(el("h2", null, B.race ? "How the race ended" : "What the folder says"));
    var list = el("ul", "story");
    if (o) {
      list.appendChild(el("li", o.winner === "reflex" ? "cold" : "hot", (o.winner === "reflex" ? "Reflex won. " : "The attacker won. ") + "It reached " + o.stage_reached + "; " + B.race.finished + "."));
      (o.reasons || []).forEach(function (r) { list.appendChild(el("li", null, r)); });
    } else {
      (B.alerts || []).slice(0, 8).forEach(function (a) {
        list.appendChild(el("li", a.severity === "critical" ? "hot" : "amber", a.severity + " · " + (a.detectors || []).join(", ") + " · " + short(a.credential)));
      });
      if (!(B.alerts || []).length) list.appendChild(el("li", null, "No alert in this folder."));
    }
    story.appendChild(list);
    main.appendChild(story);
  }

  // -- Timeline --------------------------------------------------------------------------------

  var play = { timer: null, at: null };
  var zoom = { span: 0 };
  var ZOOMS = [["All", 0], ["5 min", 300000], ["15 min", 900000], ["1 hour", 3600000]];
  function stopPlay() { if (play.timer) { clearInterval(play.timer); play.timer = null; } }

  function viewTimeline() {
    main.appendChild(heading("Timeline", "Every attacker call is drawn from when it happened to when its log could be read. The gap is where a responder loses the race."));
    var tl = B.timeline || [];
    if (!tl.length) { main.appendChild(empty("Nothing with a time in this folder.")); return; }
    var times = [];
    tl.forEach(function (e) { var t = ms(e.t), d = ms(e.d); if (t !== null) times.push(t); if (d !== null) times.push(d); });
    var lo = Math.min.apply(null, times), full = Math.max.apply(null, times);
    if (B.race && ms(B.race.end) !== null) full = Math.min(full, ms(B.race.end));
    if (full <= lo) full = lo + 60000;
    var hi = lo + Math.min(full - lo, zoom.span || full - lo);
    var W = 1100, L = 110, R = 24, H = 300;
    var Y = { attacker: 70, logs: 150, reflex: 230 };
    function x(t) { return L + (W - L - R) * (t - lo) / (hi - lo); }

    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, "class": "tl-svg", role: "img", "aria-label": "Timeline" });
    var ticks = 8;
    for (var i = 0; i <= ticks; i++) {
      var tt = lo + (hi - lo) * i / ticks;
      svg.appendChild(s("line", { x1: x(tt), x2: x(tt), y1: 30, y2: H - 30, "class": "tl-grid" }));
      svg.appendChild(s("text", { x: x(tt), y: H - 10, "text-anchor": "middle", "class": "tl-tick" }, new Date(tt).toISOString().slice(11, hi - lo < 1800000 ? 19 : 16)));
    }
    [["attacker", "Attacker"], ["logs", "Logs readable"], ["reflex", "Reflex"]].forEach(function (l) {
      svg.appendChild(s("line", { x1: L, x2: W - R, y1: Y[l[0]], y2: Y[l[0]], "class": "tl-lane " + l[0] }));
      svg.appendChild(s("text", { x: 10, y: Y[l[0]] + 4, "class": "tl-lane-name" }, l[1]));
    });
    var items = [];
    tl.forEach(function (e) {
      var t = ms(e.t);
      if (t === null || t > hi) return;
      if (e.lane === "attacker") {
        var d = ms(e.d);
        var g = s("g", { "class": "tl-item" });
        if (d !== null && d <= hi) {
          g.appendChild(s("line", { x1: x(t), y1: Y.attacker, x2: x(d), y2: Y.logs, "class": "tl-transit" }));
          g.appendChild(s("circle", { cx: x(d), cy: Y.logs, r: 2.6, "class": "tl-arrive" }));
        } else if (e.d === null && B.race) {
          g.appendChild(s("line", { x1: x(t), y1: Y.attacker, x2: x(t) + 8, y2: Y.attacker + 26, "class": "tl-lost" }));
        }
        g.appendChild(s("circle", { cx: x(t), cy: Y.attacker, r: e.made ? 6 : 4, "class": "tl-call " + (e.what === "refused" ? "refused" : "ok") + (e.made ? " made" : "") }));
        tipOn(g, [clock(e.t) + " · " + (e.op || e.what), (e.what === "refused" ? "Refused" : "Worked") + " · " + short(e.credential),
          e.made ? "Made " + e.made : "", e.d ? "Log readable at " + clock(e.d) + " (" + dur((d - t) / 1000) + " later)" : (B.race ? "Its log was never delivered" : "")].filter(Boolean));
        svg.appendChild(g);
        items.push({ t: t, node: g });
      } else {
        var kind = e.what === "alert" ? "alert" : (e.what === "capped" || e.what === "suppressed") ? "held" : "act";
        var g2 = s("g", { "class": "tl-item" });
        var cx = x(t), cy = Y.reflex;
        g2.appendChild(kind === "alert"
          ? s("path", { d: "M" + cx + " " + (cy - 8) + "L" + (cx + 8) + " " + cy + "L" + cx + " " + (cy + 8) + "L" + (cx - 8) + " " + cy + "Z", "class": "tl-alert" })
          : s("rect", { x: cx - 5, y: cy - 5, width: 10, height: 10, rx: 2, "class": "tl-act " + kind + " " + String(e.what || "") }));
        tipOn(g2, [clock(e.t) + " · " + e.what, short(e.credential), e.detail || ""].filter(Boolean));
        svg.appendChild(g2);
        items.push({ t: t, node: g2 });
      }
    });
    var cursor = s("line", { x1: L, x2: L, y1: 30, y2: H - 30, "class": "tl-cursor" });
    svg.appendChild(cursor);

    var bar = el("div", "tl-bar");
    var btn = el("button", "play", "Play");
    btn.type = "button";
    var range = el("input");
    range.type = "range"; range.min = "0"; range.max = "1000"; range.value = "1000";
    range.setAttribute("aria-label", "Replay position");
    var now = el("span", "tl-now", clock(new Date(hi).toISOString()));
    function show(pos) {
      var at = lo + (hi - lo) * pos / 1000;
      items.forEach(function (it) { it.node.classList.toggle("future", it.t > at); });
      cursor.setAttribute("x1", x(at)); cursor.setAttribute("x2", x(at));
      now.textContent = clock(new Date(at).toISOString());
      range.value = String(pos);
    }
    range.addEventListener("input", function () { stopPlay(); btn.textContent = "Play"; show(+range.value); });
    btn.addEventListener("click", function () {
      if (play.timer) { stopPlay(); btn.textContent = "Play"; return; }
      var pos = +range.value >= 1000 ? 0 : +range.value;
      btn.textContent = "Pause";
      play.timer = setInterval(function () {
        pos += reduced ? 50 : 4;
        if (pos >= 1000) { pos = 1000; stopPlay(); btn.textContent = "Play"; }
        show(pos);
      }, 30);
    });
    play.toggle = function () { btn.click(); };
    play.step = function (dx) { stopPlay(); btn.textContent = "Play"; show(Math.max(0, Math.min(1000, +range.value + dx))); };
    var zooms = el("div", "zooms");
    zooms.setAttribute("role", "group");
    zooms.setAttribute("aria-label", "Zoom");
    ZOOMS.forEach(function (z) {
      var zb = el("button", "zoom" + (zoom.span === z[1] ? " on" : ""), z[0]);
      zb.type = "button";
      zb.title = z[1] ? "The first " + z[0] + " from the first event" : "The whole incident";
      zb.addEventListener("click", function () { zoom.span = z[1]; go("timeline"); });
      zooms.appendChild(zb);
    });
    add(bar, btn, range, now, zooms);
    var panel = el("div", "panel");
    add(panel, bar, svg);
    main.appendChild(panel);

    var legend = el("div", "legend");
    [["dot ok", "Attacker call worked"], ["dot refused", "Refused"], ["line transit", "Record in transit"], ["dot arrive", "Readable"], ["diamond", "Alert"], ["square act", "Reflex queued, applied"], ["square held", "Capped or held"]].forEach(function (l) {
      var item = el("span", "lg");
      add(item, el("i", "sw " + l[0]), el("span", null, l[1]));
      legend.appendChild(item);
    });
    main.appendChild(legend);
    var hint = el("p", "sub", "Space plays and pauses; the arrow keys step.");
    main.appendChild(hint);
  }

  // -- Blast -----------------------------------------------------------------------------------

  function viewBlast() {
    main.appendChild(heading("Blast radius", "The leaked credential at the centre, what the attacker held or made around it, footholds outside. Heat still works; ice is contained; amber waits for a human."));
    var nodes = (B.lineage || {}).nodes || [], edges = (B.lineage || {}).edges || [];
    if (!nodes.length) { main.appendChild(empty("No lineage in this folder: no race, decisions or asks that name a parent.")); return; }
    var W = 640, H = 540, cx = W / 2, cy = H / 2;
    var ring = { leaked: 0, held: 130, made: 130, foothold: 225 };
    var groups = { leaked: [], held: [], made: [], foothold: [] };
    nodes.forEach(function (n) { (groups[n.kind] || groups.made).push(n); });
    var pos = {};
    groups.leaked.forEach(function (n, i) { pos[n.id] = [cx + i * 30, cy]; });
    var inner = groups.held.concat(groups.made).filter(function (n) { return !pos[n.id]; });
    inner.forEach(function (n, i) {
      var a = -Math.PI / 2 + 2 * Math.PI * i / Math.max(inner.length, 1);
      pos[n.id] = [cx + ring.made * Math.cos(a), cy + ring.made * Math.sin(a)];
    });
    groups.foothold.forEach(function (n, i) {
      var a = -Math.PI / 4 + 2 * Math.PI * i / Math.max(groups.foothold.length, 1);
      pos[n.id] = [cx + ring.foothold * Math.cos(a), cy + ring.foothold * 0.82 * Math.sin(a)];
    });
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, "class": "blast-svg", role: "img", "aria-label": "Blast radius" });
    svg.appendChild(s("circle", { cx: cx, cy: cy, r: ring.made, "class": "blast-ring" }));
    svg.appendChild(s("ellipse", { cx: cx, cy: cy, rx: ring.foothold, ry: ring.foothold * 0.82, "class": "blast-ring outer" }));
    edges.forEach(function (e) {
      var a = pos[e.from], b = pos[e.to];
      if (!a || !b) return;
      svg.appendChild(s("line", { x1: a[0], y1: a[1], x2: b[0], y2: b[1], "class": "blast-edge" }));
    });
    var detail = el("div", "panel blast-detail");
    function pick(n) {
      detail.replaceChildren(el("h2", null, n.kind === "leaked" ? "The leaked credential" : n.kind === "foothold" ? "A foothold" : n.kind === "made" ? "Made by the attacker" : "Held by the attacker"));
      add(detail, el("code", "big", n.id), el("p", "state " + n.state, stateText(n.state)));
      var made = edges.filter(function (e) { return e.to === n.id; });
      made.forEach(function (e) { detail.appendChild(el("p", "sub", "Made with " + (e.op || "?") + " by " + short(e.from))); });
      var acts = (B.actions || []).filter(function (a) { return a.credential === n.id; });
      acts.forEach(function (a) {
        detail.appendChild(el("p", null, a.action + " · " + a.status + (a.applied_at ? " at " + clock(a.applied_at) : "")));
        if (a.status === "applied") detail.appendChild(command(cmd("undo", a.id), "Only if this was a mistake"));
        if (a.status === "pending") { detail.appendChild(command(cmd("approve", a.id))); detail.appendChild(command(cmd("veto", a.id))); }
      });
      var asks = (B.asks || []).filter(function (k) { return k.credential === n.id && !k.done_at; });
      asks.forEach(function (k) { detail.appendChild(command(cmd("done", k.id) + " --reason \"…\"", "After you take the step")); });
      if (n.state === "live" && !acts.length) detail.appendChild(el("p", "hot", "Nothing in this folder contains it."));
    }
    nodes.forEach(function (n) {
      var p = pos[n.id];
      if (!p) return;
      var g = s("g", { "class": "blast-node " + n.kind + " " + n.state, tabindex: 0, role: "button", "aria-label": n.kind + " " + n.id + ", " + n.state });
      var r = n.kind === "leaked" ? 26 : 14;
      if (n.kind === "foothold") {
        g.appendChild(s("path", { d: "M" + p[0] + " " + (p[1] - 15) + "L" + (p[0] + 15) + " " + p[1] + "L" + p[0] + " " + (p[1] + 15) + "L" + (p[0] - 15) + " " + p[1] + "Z", "class": "shape" }));
      } else if (n.kind === "held") {
        g.appendChild(s("rect", { x: p[0] - 12, y: p[1] - 12, width: 24, height: 24, rx: 4, "class": "shape" }));
      } else {
        if (n.state === "live" && !reduced) g.appendChild(s("circle", { cx: p[0], cy: p[1], r: r + 8, "class": "halo" }));
        g.appendChild(s("circle", { cx: p[0], cy: p[1], r: r, "class": "shape" }));
      }
      var label = n.kind === "foothold" ? String(n.id).split(":").slice(1).join(":") : short(n.id);
      g.appendChild(s("text", { x: p[0], y: p[1] + r + 18, "text-anchor": "middle", "class": "blast-label" }, label));
      g.addEventListener("click", function () { pick(n); });
      g.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(n); } });
      tipOn(g, [n.id, n.kind + " · " + stateText(n.state)]);
      svg.appendChild(g);
    });
    var grid = el("div", "split");
    var left = el("div", "panel");
    left.appendChild(svg);
    add(grid, left, detail);
    main.appendChild(grid);
    var leaked = nodes.filter(function (n) { return n.kind === "leaked"; })[0] || nodes[0];
    pick(leaked);
    var legend = el("div", "legend");
    [["dot live", "Still works"], ["dot contained", "Contained"], ["dot asked", "Waits for a human"], ["shape-sq", "Held (also leaked)"], ["shape-di", "Foothold"]].forEach(function (l) {
      var item = el("span", "lg");
      add(item, el("i", "sw " + l[0]), el("span", null, l[1]));
      legend.appendChild(item);
    });
    main.appendChild(legend);
  }
  function stateText(st) {
    return ({ live: "Still works, as far as this folder shows", contained: "Contained", asked: "Waits for a human", done: "A human marked it done", unknown: "Unknown" })[st] || st;
  }

  // -- Queue -----------------------------------------------------------------------------------

  function viewQueue() {
    main.appendChild(heading("Queue", "What Reflex queued, when it was due, and what it did. The ratify window is the wait between queued and due: time for a human to veto."));
    var acts = (B.actions || []).slice().sort(function (a, b) { return String(a.queued_at).localeCompare(String(b.queued_at)); });
    var caps = B.caps;
    var held = (B.timeline || []).filter(function (e) { return e.lane === "reflex" && (e.what === "capped" || e.what === "suppressed"); });
    (B.decisions || []).forEach(function (d) { if (d.outcome === "capped") held.push({ t: d.fires_at, credential: d.credential, detail: d.action + ": " + (d.guard || "capped"), what: "capped" }); });

    var meter = el("div", "panel");
    meter.appendChild(el("h2", null, "Caps"));
    if (!caps) {
      meter.appendChild(el("p", "amber", "No policy read: give --policy to see its caps. Gap, not quiet."));
    } else {
      var applied = acts.map(function (a) { return ms(a.applied_at); }).filter(function (t) { return t !== null; }).sort();
      var busiest = 0;
      applied.forEach(function (t) { var n = count(applied, function (u) { return u >= t && u < t + 3600000; }); if (n > busiest) busiest = n; });
      var reserve = caps.reserve_critical || 0, per = caps.per_hour || 0;
      var slots = el("div", "slots");
      for (var i = 0; i < per; i++) {
        var cls = "slot" + (i < busiest ? " used" : "") + (i >= per - reserve ? " reserve" : "");
        var slot = el("div", cls);
        slot.title = i >= per - reserve ? "Kept for critical alerts" : "Any severity";
        slots.appendChild(slot);
      }
      add(meter, slots,
        el("p", "sub", busiest + " of " + per + " used in the busiest hour; " + reserve + " kept for critical alerts (amber edge). " + (caps.per_day ? caps.per_day + " a day. " : "") + "Order: " + (caps.order || "time") + "."));
      if (held.length) meter.appendChild(el("p", "amber", held.length + " decision(s) held back by a cap or suppressed. They are listed below."));
    }
    main.appendChild(meter);

    var table = el("div", "panel");
    table.appendChild(el("h2", null, "Actions"));
    if (!acts.length) table.appendChild(empty("No React state in this folder."));
    var span = 0;
    acts.forEach(function (a) { var q = ms(a.queued_at), e = ms(a.applied_at || a.due_at); if (q !== null && e !== null) span = Math.max(span, e - q); });
    acts.forEach(function (a) {
      var row = el("div", "act-row " + a.status);
      var who = el("div", "act-who");
      add(who, el("span", "sev " + (a.severity || ""), a.severity || "?"), el("code", null, short(a.credential)), el("span", "sub", a.action));
      var q = ms(a.queued_at), due = ms(a.due_at), done = ms(a.applied_at || a.undone_at);
      var track = el("div", "track");
      if (q !== null && due !== null && span) {
        var w = el("div", "window");
        w.style.width = Math.max(2, 100 * (due - q) / span) + "%";
        track.appendChild(w);
        if (done !== null) {
          var m = el("div", "done-at");
          m.style.left = Math.min(100, 100 * (done - q) / span) + "%";
          track.appendChild(m);
        }
      }
      var when = el("div", "act-when", "queued " + clock(a.queued_at) + " · due " + clock(a.due_at) + (a.applied_at ? " · applied " + clock(a.applied_at) : ""));
      var st = el("span", "status " + a.status, a.status);
      add(row, who, track, when, st);
      if (a.status === "pending") { row.appendChild(command(cmd("veto", a.id), "Cancel it")); row.appendChild(command(cmd("approve", a.id), "Make it due now")); }
      if (a.status === "applied") row.appendChild(command(cmd("undo", a.id), "Only if it was wrong"));
      tipOn(row, [a.id, a.policy, a.principal || ""].filter(Boolean));
      table.appendChild(row);
    });
    main.appendChild(table);

    if (held.length) {
      var h = el("div", "panel");
      h.appendChild(el("h2", null, "Held back"));
      held.forEach(function (e) {
        var r = el("div", "held-row");
        add(r, el("span", "mono", clock(e.t)), el("code", null, short(e.credential)), el("span", null, e.detail || e.what));
        h.appendChild(r);
      });
      main.appendChild(h);
    }
  }

  // -- Gaps ------------------------------------------------------------------------------------

  function viewGaps() {
    main.appendChild(heading("Gaps", "What this folder holds and what it doesn't. A missing source is a gap, not quiet."));
    var names = { alerts: "Sense alerts", decisions: "Shadow decisions", actions: "React actions", asks: "Asks", ledger: "Ledger", cases: "Cases", debt: "Debt page", race: "A race" };
    var grid = el("div", "cards");
    (B.not_read || []).forEach(function (k) {
      var c = el("div", "card gap");
      add(c, el("div", "card-k", "Not read"), el("div", "card-v", names[k] || k), el("div", "sub", "Gap, not quiet."));
      grid.appendChild(c);
    });
    (B.read || []).forEach(function (r) {
      var c = el("div", "card " + (r.error ? "gap" : "ok"));
      add(c, el("div", "card-k", r.error ? "Could not read" : "Read"), el("div", "card-v", names[r.kind] || r.kind), el("code", "sub", r.file), el("div", "sub", r.error ? r.error : (r.count + " item(s)")));
      grid.appendChild(c);
    });
    main.appendChild(grid);
    var imp = (B.alerts || []).filter(function (a) { return (a.detectors || []).indexOf("RFX-S-010") >= 0; });
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "Defences impaired"));
    if (imp.length) imp.forEach(function (a) { p.appendChild(el("p", "hot", clock(a.first_event) + " · " + short(a.credential) + " · " + (a.reasons || []).join(" "))); });
    else if (B.race && B.race.outcome && B.race.outcome.contested && B.race.outcome.contested.trail_stopped) p.appendChild(el("p", "hot", "The attacker stopped the trail at " + clock(B.race.outcome.contested.trail_stopped) + ". Nothing it did after was logged."));
    else p.appendChild(el("p", "sub", (B.not_read || []).indexOf("alerts") >= 0 && !B.race ? "Unknown: no alerts read." : "No RFX-S-010 alert in what was read."));
    main.appendChild(p);
    var l = el("div", "panel");
    l.appendChild(el("h2", null, "Ledger"));
    var lg = B.ledger || {};
    if (lg.entries) {
      add(l, el("p", null, lg.entries + " entries; head"), el("code", "big", lg.head || "-"));
      l.appendChild(command("reflex verify " + dirOf("ledger") + " --expect " + (lg.head || "<head>"), "Check nobody rewrote it"));
    } else l.appendChild(el("p", "amber", "No ledger read."));
    main.appendChild(l);
    var u = el("p", "sub untrusted", B.untrusted_note);
    main.appendChild(u);
  }

  // -- Outbreak (v5.0) -------------------------------------------------------------------------

  var OB_OPEN = { open: true, live: true, "at risk": true };
  var OB_TEXT = {
    open: "Open", live: "Still works", "at risk": "At risk", contained: "Contained", marked: "Marked rotated",
    dead: "Proven dead", rotated: "Rotated"
  };
  var OB_CLASS = { open: "amber", live: "hot", "at risk": "amber", contained: "cold", marked: "cold", dead: "cold", rotated: "cold" };

  function viewOutbreak() {
    var o = B.outbreak;
    main.appendChild(heading("Outbreak", "Many credentials stolen at once. Rotate readers first: a credential still live in an earlier wave can read the new value of a later one."));
    if (!o) { main.appendChild(empty("No outbreak in this folder: no exposure.json, plan.json or outbreak race. Run reflex outbreak scope, then plan.")); return; }
    var tiles = o.tiles || [];
    var open = count(tiles, function (x) { return OB_OPEN[x.state]; });
    var row = el("div", "tiles");
    var oc = o.outcome;
    if (oc) {
      add(row,
        tile("Stolen", String(oc.stolen) + " / " + oc.credentials, "hot", "credentials the worm took"),
        tile("Re-stolen", String(oc.re_stolen), oc.re_stolen ? "hot" : "cold", "rotated values taken again"),
        tile("Repositories pushed to", String(oc.repos_infected), "amber", "by the worm, with stolen tokens"),
        tile("All dead", oc.minutes_to_all_dead === null ? "never" : dur(oc.minutes_to_all_dead * 60), oc.minutes_to_all_dead === null ? "hot" : "cold", "after the IOC" + (oc.minutes_to_all_dead === null ? ": something still works at 48 h" : "")));
    } else {
      add(row,
        tile("Exposed", String(tiles.length), "hot", o.name || ""),
        tile("Open", String(open), open ? "amber" : "cold", "not proven dead or marked"),
        tile("Waves", String((o.waves || []).length), null, "readers first"));
    }
    main.appendChild(row);

    var meter = el("div", "panel");
    meter.appendChild(el("h2", null, "Completeness"));
    var bar = el("div", "ob-meter");
    var order = ["dead", "marked", "contained", "rotated", "open", "at risk", "live"];
    order.forEach(function (k) {
      var n = (o.meter || {})[k] || 0;
      if (!n) return;
      var seg = el("span", "ob-seg " + (OB_CLASS[k] || ""));
      seg.style.flexGrow = String(n);
      seg.title = (OB_TEXT[k] || k) + ": " + n;
      bar.appendChild(seg);
    });
    meter.appendChild(bar);
    var legend = el("div", "legend");
    order.forEach(function (k) { var n = (o.meter || {})[k]; if (n) legend.appendChild(el("span", "ob-key " + (OB_CLASS[k] || ""), (OB_TEXT[k] || k) + " " + n)); });
    meter.appendChild(legend);
    if (o.source === "files") {
      meter.appendChild(el("p", open ? "amber" : "sub", open ? open + " still open: reflex outbreak status exits 9 until each is proven dead or marked." : "Every exposed credential is proven dead or marked rotated."));
      meter.appendChild(command("reflex outbreak status --dir " + (dirOf("plan") || "outbreak") + " --heal heal --state " + stateDir(), "Is it over? Exit 0 only when it is"));
    }
    main.appendChild(meter);

    var grid = el("div", "panel");
    grid.appendChild(el("h2", null, "Each credential"));
    var cells = el("div", "ob-grid");
    tiles.slice().sort(function (a, b) { return (a.wave || 99) - (b.wave || 99) || String(a.id).localeCompare(String(b.id)); }).forEach(function (x) {
      var c = el("div", "ob-cell " + (OB_CLASS[x.state] || ""));
      add(c, el("div", "ob-state", OB_TEXT[x.state] || x.state), el("code", null, short(x.id)), el("div", "sub", (x.label || x.kind || "") + (x.wave ? " · wave " + x.wave : "") + " · " + x.grade));
      if (x.re_stolen) c.appendChild(el("div", "hot", "re-stolen " + x.re_stolen + "×"));
      c.title = x.id;
      cells.appendChild(c);
    });
    grid.appendChild(cells);
    main.appendChild(grid);

    var w = el("div", "panel");
    w.appendChild(el("h2", null, "Waves"));
    if (!(o.waves || []).length) w.appendChild(el("p", "amber", "No waves: no plan.json. Run reflex outbreak plan with a reach file."));
    (o.waves || []).forEach(function (wave) {
      var box = el("div", "ob-wave");
      box.appendChild(el("div", "ob-wave-n", "Wave " + wave.wave));
      var list = el("div", "ob-wave-list");
      (wave.credentials || []).forEach(function (c) {
        if (o.source === "files") {
          var line = el("div", "ob-do");
          add(line, el("code", null, c.credential), el("div", "sub", c.do || ""));
          list.appendChild(line);
          list.appendChild(command("reflex outbreak mark " + c.credential + " --reason \"…\" --dir " + (dirOf("plan") || "outbreak"), "If Reflex can't prove it dead"));
        } else {
          list.appendChild(add(el("div", "ob-do"), el("code", null, c.credential), el("span", "sub", " " + c.do)));
        }
      });
      box.appendChild(list);
      w.appendChild(box);
    });
    main.appendChild(w);

    var sp = o.spread || [];
    if (sp.length > 1) main.appendChild(spreadChart(sp, o));
    if (o.declaration) {
      var d = el("div", "panel");
      d.appendChild(el("h2", null, "Outbreak mode"));
      add(d, el("p", null, o.declaration.id + " · " + (o.declaration.reason || "")), el("p", "sub", "Declared " + clock(o.declaration.declared_at) + ", " + (o.declaration.ended_at ? "ended " + clock(o.declaration.ended_at) : "expires " + clock(o.declaration.expires_at))));
      d.appendChild(command("reflex outbreak end --state " + stateDir() + " --reason \"…\"", "Stop it now"));
      main.appendChild(d);
    }
    if ((o.gaps || []).length) {
      var g = el("div", "panel");
      g.appendChild(el("h2", null, "Gaps"));
      o.gaps.forEach(function (x) { g.appendChild(el("p", "amber", x)); });
      main.appendChild(g);
    }
  }

  function spreadChart(sp, o) {
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "Spread over time"));
    var W = 900, H = 220, L = 40, R = 12, T = 12, Bm = 26;
    var t0 = ms(sp[0].at), t1 = ms(sp[sp.length - 1].at);
    var keys = o.source === "race" ? [["stolen", "var(--heat)", "Stolen so far"], ["live", "var(--amber)", "Still working"], ["pushed", "var(--ice)", "Pushed workflows"]] : [["exposed", "var(--heat)", "Exposed so far"]];
    var top = 1;
    sp.forEach(function (pt) { keys.forEach(function (k) { top = Math.max(top, pt[k[0]] || 0); }); });
    function x(at) { return L + (W - L - R) * ((ms(at) - t0) / Math.max(1, t1 - t0)); }
    function y(v) { return T + (H - T - Bm) * (1 - v / top); }
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "ob-svg", role: "img", "aria-label": "Spread over time" });
    [0, Math.round(top / 2), top].forEach(function (v) {
      svg.appendChild(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: "tl-grid" }));
      svg.appendChild(s("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", class: "tl-tick" }, v));
    });
    if (o.ioc) {
      var xi = x(o.ioc);
      svg.appendChild(s("line", { x1: xi, x2: xi, y1: T, y2: H - Bm, class: "tl-now" }));
      svg.appendChild(s("text", { x: xi + 4, y: T + 12, class: "tl-tick" }, "IOC public"));
    }
    keys.forEach(function (k) {
      var d = sp.map(function (pt, i) { return (i ? "L" : "M") + x(pt.at).toFixed(1) + " " + y(pt[k[0]] || 0).toFixed(1); }).join(" ");
      svg.appendChild(s("path", { d: d, fill: "none", stroke: k[1], "stroke-width": 2 }));
    });
    svg.appendChild(s("text", { x: L, y: H - 6, class: "tl-tick" }, clock(sp[0].at)));
    svg.appendChild(s("text", { x: W - R, y: H - 6, "text-anchor": "end", class: "tl-tick" }, dur((t1 - t0) / 1000) + " later"));
    p.appendChild(svg);
    var lg = el("div", "legend");
    keys.forEach(function (k) { var sw = el("span", "ob-key"); sw.style.borderColor = k[1]; sw.textContent = k[2]; lg.appendChild(sw); });
    p.appendChild(lg);
    return p;
  }

  // -- Vendor (v6.0) ---------------------------------------------------------------------------

  var REACH_ORDER = ["admin", "write", "read-all", "unknown", "read"];
  var REACH_CLASS = { admin: "hot", write: "hot", "read-all": "amber", unknown: "amber", read: "cold" };
  var REACH_TEXT = { admin: "Admin", write: "Write", "read-all": "Reads everything", unknown: "Unknown reach", read: "Reads some" };

  function viewVendor() {
    var v = B.vendor;
    main.appendChild(heading("Vendor", "A third party holds tokens into your tenant. When it is breached, its tokens are yours to kill: block the grant first, then rotate what it could read."));
    if (!v) { main.appendChild(empty("No third party in this folder: no grants.json, hunt.json, loot.jsonl or vendor race. Run reflex vendor grants.")); return; }
    if (v.source === "race") { vendorRace(v); return; }
    var grants = v.grants || [];
    var hits = v.hits || [];
    var loot = v.loot || [];
    var risky = count(grants, function (g) { return (g.risks || []).length; });
    var row = el("div", "tiles");
    add(row,
      tile("Grants", String(grants.length), null, (v.microsoft_apps ? v.microsoft_apps + " Microsoft apps counted, not listed" : "apps and installations")),
      tile("Admin or write", String(count(grants, function (g) { return g.reach === "admin" || g.reach === "write"; })), "hot", "can change things"),
      tile("Standing risks", String(risky), risky ? "amber" : "cold", "before any breach"),
      tile("Seen in your logs", String(count(hits, function (h) { return h.grade === "confirmed"; })), hits.length ? "hot" : "cold", hits.length ? "Confirmed, from the advisory" : (v.name ? "nothing matched" : "no hunt run")),
      tile("Keys in what was taken", String(count(loot, function (x) { return x.grade === "confirmed"; })), loot.length ? "hot" : "cold", count(loot, function (x) { return x.grade !== "confirmed"; }) + " possible passwords"));
    main.appendChild(row);

    var gp = el("div", "panel");
    gp.appendChild(el("h2", null, "Who holds what"));
    var bar = el("div", "ob-meter");
    var legend = el("div", "legend");
    REACH_ORDER.forEach(function (k) {
      var n = count(grants, function (g) { return g.reach === k; });
      if (!n) return;
      var seg = el("span", "ob-seg " + REACH_CLASS[k]);
      seg.style.flexGrow = String(n);
      seg.title = REACH_TEXT[k] + ": " + n;
      bar.appendChild(seg);
      legend.appendChild(el("span", "ob-key " + REACH_CLASS[k], REACH_TEXT[k] + " " + n));
    });
    add(gp, bar, legend);
    var cells = el("div", "ob-grid");
    grants.slice().sort(function (a, b) { return REACH_ORDER.indexOf(a.reach) - REACH_ORDER.indexOf(b.reach) || String(a.name).localeCompare(String(b.name)); }).forEach(function (g) {
      var c = el("div", "ob-cell " + (REACH_CLASS[g.reach] || ""));
      add(c, el("div", "ob-state", REACH_TEXT[g.reach] || g.reach), el("code", null, g.name || g.id), el("div", "sub", g.platform + " · " + (g.owner || "owner unknown") + (g.enabled === false ? " · disabled" : "")));
      (g.risks || []).forEach(function (r) { c.appendChild(el("div", "amber", r)); });
      tipOn(c, [g.id, g.why || "", g.last_used ? "last used " + g.last_used.slice(0, 10) : "never seen used"].filter(Boolean));
      cells.appendChild(c);
    });
    gp.appendChild(cells);
    if (!grants.length) gp.appendChild(empty("No grants.json read."));
    main.appendChild(gp);

    var hp = el("div", "panel");
    hp.appendChild(el("h2", null, "Hunt" + (v.name ? ": " + v.name : "")));
    if (!hits.length) hp.appendChild(empty(v.name ? "Nothing in the logs read matched the advisory. Logs not read are gaps, below." : "No hunt.json read."));
    hits.forEach(function (h) {
      var line = el("div", "ob-do");
      add(line, el("span", "status " + (h.grade === "confirmed" ? "applied" : "pending"), h.grade), el("code", null, " " + h.credential), el("div", "sub", (h.why || []).join("; ") + " · " + h.events + " events, " + clock(h.first) + " to " + clock(h.last) + " " + String(h.first || "").slice(0, 10)));
      hp.appendChild(line);
    });
    if (hits.length) hp.appendChild(command("reflex vendor scope --advisory advisory.yaml --grants " + (dirOf("grants") || "vendor") + " --loot " + (dirOf("loot") || "vendor") + " --out outbreak", "Scope it, then plan with reflex outbreak plan"));
    main.appendChild(hp);

    var lp = el("div", "panel");
    lp.appendChild(el("h2", null, "Loot: credentials in what was taken"));
    lp.appendChild(el("p", "sub", "Values are never kept: a key ID, a hashed token or a fingerprint, and where it was."));
    if (!loot.length) lp.appendChild(empty("No loot.jsonl read, or it found nothing."));
    loot.forEach(function (x) {
      var line = el("div", "ob-do");
      add(line, el("span", "status " + (x.grade === "confirmed" ? "applied" : "pending"), x.grade), el("code", null, " " + x.shown), el("span", null, " " + x.label), el("div", "sub", x.where + (x.count > 1 ? " and " + (x.count - 1) + " more" : "")));
      lp.appendChild(line);
    });
    if (loot.length) lp.appendChild(command("reflex sense LOGS --leaks " + (dirOf("loot") || "vendor") + "/loot.jsonl --out sense", "Let React contain the AWS keys before they're used"));
    main.appendChild(lp);
    vendorGaps(v);
  }

  function vendorGaps(v) {
    if (!(v.gaps || []).length) return;
    var g = el("div", "panel");
    g.appendChild(el("h2", null, "Gaps"));
    v.gaps.forEach(function (x) { g.appendChild(el("p", "amber", x)); });
    main.appendChild(g);
  }

  function vendorRace(v) {
    var oc = v.outcome || {};
    var row = el("div", "tiles");
    add(row,
      tile("Records taken", Number(oc.records_taken || 0).toLocaleString("en-US"), "hot", (oc.mail_taken ? Number(oc.mail_taken).toLocaleString("en-US") + " of them mail" : "rows from Salesforce")),
      tile("Keys from the loot used", (oc.loot_used || 0) + " / " + (oc.loot || 0), oc.loot_used ? "hot" : "cold", oc.loot_used ? "before anything stopped them: a loss" : "none used"),
      tile("Salesforce alert", v.first_alert ? clock(v.first_alert) : "none", v.first_alert ? "amber" : "hot", v.first_alert ? "a pull or sweep in its event logs" : "waited for the vendor's notice"),
      tile("All dead", oc.minutes_to_all_dead === null || oc.minutes_to_all_dead === undefined ? "never" : dur(oc.minutes_to_all_dead * 60), oc.minutes_to_all_dead === null || oc.minutes_to_all_dead === undefined ? "hot" : "cold", "after the theft"));
    main.appendChild(row);

    var lanes = (v.grants || []).map(function (g) { return { id: g.name, from: B.arc[0].at, end: g.blocked, used: null, cls: "hot" }; }).concat((v.keys || []).filter(function (k) { return k.stolen; }).map(function (k) {
      return { id: k.id + " · " + k.kind, from: k.stolen, end: k.dead, used: k.used, cls: k.used ? "hot" : "amber", how: k.how };
    }));
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "How long each one worked"));
    var times = [ms(B.arc[0].at)];
    lanes.forEach(function (l) { [l.end, l.used].forEach(function (at) { if (at) times.push(ms(at)); }); });
    if (v.first_alert) times.push(ms(v.first_alert));
    var open = lanes.some(function (l) { return !l.end; });
    if (open && v.notice) times.push(ms(v.notice));
    var t0 = times[0], t1 = Math.max.apply(null, times.filter(function (x) { return x !== null; }));
    t1 += (t1 - t0) * 0.04;
    var W = 900, L = 210, R = 16, RH = 22, H = 30 + RH * lanes.length;
    function x(at) { return L + (W - L - R) * ((ms(at) - t0) / Math.max(1, t1 - t0)); }
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "ob-svg", role: "img", "aria-label": "How long each grant and stolen key worked" });
    [["first_alert", "alert"], ["notice", "notice"]].forEach(function (m) {
      if (!v[m[0]] || ms(v[m[0]]) > t1) return;
      var xi = x(v[m[0]]);
      svg.appendChild(s("line", { x1: xi, x2: xi, y1: 4, y2: H - 18, class: "tl-now" }));
      svg.appendChild(s("text", { x: xi + 4, y: H - 6, class: "tl-tick" }, m[1] + " " + clock(v[m[0]])));
    });
    lanes.forEach(function (l, i) {
      var y = 10 + i * RH;
      svg.appendChild(s("text", { x: L - 8, y: y + 11, "text-anchor": "end", class: "tl-tick" }, l.id.length > 30 ? l.id.slice(0, 29) + "…" : l.id));
      var a = x(l.from), b = l.end ? x(l.end) : W - R;
      svg.appendChild(s("rect", { x: a, y: y + 2, width: Math.max(2, b - a), height: 12, rx: 3, fill: l.cls === "hot" ? "var(--heat)" : "var(--amber)", opacity: l.end ? 0.85 : 0.45 }));
      if (l.used) svg.appendChild(s("circle", { cx: x(l.used), cy: y + 8, r: 4, fill: "var(--ice)" }));
    });
    p.appendChild(svg);
    if (v.notice && ms(v.notice) > t1) p.appendChild(el("p", "sub", "The vendor's notice came " + dur((ms(v.notice) - t0) / 1000) + " after the theft, off the right of this chart."));
    var lg = el("div", "legend");
    add(lg, el("span", "ob-key hot", "Working, then blocked or switched off"), el("span", "ob-key amber", "Stolen, never used"), el("span", "ob-key cold", "Dot: used by the attacker"));
    p.appendChild(lg);
    main.appendChild(p);

    var tl = el("div", "panel");
    tl.appendChild(el("h2", null, "What happened"));
    (v.events || []).forEach(function (e) {
      tl.appendChild(add(el("div", "ob-do"), el("code", null, clock(e.at) + " " + String(e.at || "").slice(5, 10)), el("span", e.who === "attacker" ? "hot" : e.who === "reflex" ? "cold" : "sub", "  " + e.who + ": "), el("span", null, e.what)));
    });
    main.appendChild(tl);
  }

  // -- Agents (v7.0) ---------------------------------------------------------------------------

  function viewAgents() {
    var v = B.agents;
    main.appendChild(heading("Agents", "AI agents hold real credentials. Who can steer each one, and what it would hand over: an agent anyone can start with a comment is a key anyone can borrow."));
    if (!v) { main.appendChild(empty("No agents in this folder: no agents.json or agent race. Run reflex agents inventory.")); return; }
    if (v.source === "race") { agentRace(v); return; }
    var agents = v.agents || [];
    var inj = count(agents, function (a) { return a.injectable; });
    var plain = count(agents, function (a) { return (a.risks || []).some(function (r) { return r.kind === "plaintext"; }); });
    var held = {};
    agents.forEach(function (a) { (a.holds || []).forEach(function (h) { if (h.label !== "the workflow's GITHUB_TOKEN") held[h.shown] = true; }); });
    var row = el("div", "tiles");
    add(row,
      tile("Agents", String(agents.length), null, count(agents, function (a) { return a.source === "workflow"; }) + " in workflows"),
      tile("Injectable", String(inj), inj ? "hot" : "cold", inj ? "anyone can steer them, and they hold secrets" : "none"),
      tile("In plain text", String(plain), plain ? "hot" : "cold", "configs with a credential written in"),
      tile("Credentials held", String(Object.keys(held).length), null, "by key ID, hashed token or fingerprint"),
      tile("Gaps", String((v.gaps || []).length), (v.gaps || []).length ? "amber" : "cold", "inputs not given"));
    main.appendChild(row);

    var p = el("div", "panel");
    p.appendChild(el("h2", null, "Who can steer what"));
    var cells = el("div", "ob-grid");
    agents.forEach(function (a) {
      var risky = (a.risks || []).length;
      var c = el("div", "ob-cell " + (a.injectable ? "hot" : risky ? "amber" : "cold"));
      add(c, el("div", "ob-state", a.injectable ? "Injectable" : a.source === "workflow" ? "Members only" : "On a machine"), el("code", null, a.where), el("div", "sub", a.steered_by + (a.triggers.length ? " · " + a.triggers.join(", ") : "")));
      (a.holds || []).forEach(function (h) { c.appendChild(el("div", h.literal ? "hot" : "sub", (h.literal ? "in the file: " : "") + h.label + " " + h.shown + " (" + h.grade + ")")); });
      (a.risks || []).forEach(function (r) { c.appendChild(el("div", "amber", r.kind + ": " + r.text)); });
      tipOn(c, [a.id].concat((a.refs || []).map(function (x) { return "reference " + x; })));
      cells.appendChild(c);
    });
    p.appendChild(cells);
    if (!agents.length) p.appendChild(empty("No agent found in what was read."));
    var dir = dirOf("agents");
    p.appendChild(command("reflex agents harden --agents " + dir + " --out " + dir, "The change for each risk, as a snippet. Reflex edits nothing."));
    p.appendChild(command("reflex agents check --agents " + dir, "For CI: fails while an agent is injectable or in plain text"));
    main.appendChild(p);
    vendorGaps(v);
  }

  function agentRace(v) {
    var oc = v.outcome || {};
    var dead = oc.seconds_to_all_dead;
    var row = el("div", "tiles");
    add(row,
      tile("Credentials stolen", String(oc.keys_stolen || 0), oc.keys_stolen ? "hot" : "cold", v.steered ? "steered at " + clock(v.steered) : "the attacker never got in"),
      tile("Used before stopped", String(oc.keys_used || 0), oc.keys_used ? "hot" : "cold", (oc.aws_used || 0) + " AWS keys or sessions"),
      tile("False containments", String(oc.false_containments || 0), oc.false_containments ? "amber" : "cold", (oc.outsider_alerts || 0) + " outsider alerts"),
      tile("Footholds left", (oc.footholds_left || 0) + " / " + (oc.footholds || 0), oc.footholds_left ? "hot" : "cold", "IAM users the keys made"),
      tile("All dead", dead === null || dead === undefined ? "never" : dur(dead), dead === null || dead === undefined ? "hot" : "cold", "after the theft"));
    main.appendChild(row);

    var ap = el("div", "panel");
    ap.appendChild(el("h2", null, "The org's agents"));
    var cells = el("div", "ob-grid");
    (v.agents || []).forEach(function (a) {
      var c = el("div", "ob-cell " + (a.target ? "hot" : a.injectable ? "amber" : "cold"));
      add(c, el("div", "ob-state", a.target ? "The attacker's pick" : a.injectable ? "Injectable" : "Members only"), el("code", null, a.id), el("div", "sub", a.trigger + " · " + (a.holds || []).join(", ")));
      cells.appendChild(c);
    });
    ap.appendChild(cells);
    main.appendChild(ap);

    var lanes = (v.credentials || []).map(function (k) {
      return { id: k.id + " · " + k.kind, from: k.stolen, end: k.dead, used: k.used, down: k.down || [], cls: k.used ? "hot" : "amber" };
    }).concat((v.footholds || []).map(function (f) {
      return { id: f.id + " (by " + f.by + ")", from: f.made, end: f.removed, used: null, down: [], cls: "hot" };
    }));
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "How long each stolen credential worked"));
    if (!lanes.length) { p.appendChild(empty("Nothing was stolen in this race.")); main.appendChild(p); }
    else {
      var times = [];
      lanes.forEach(function (l) { [l.from, l.end, l.used].forEach(function (at) { if (at) times.push(ms(at)); }); });
      if (v.first_alert) times.push(ms(v.first_alert));
      var t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times);
      t1 += Math.max(60000, (t1 - t0) * 0.04);
      var W = 900, L = 230, R = 16, RH = 22, H = 30 + RH * lanes.length;
      var x = function (at) { return L + (W - L - R) * ((Math.max(t0, Math.min(ms(at), t1)) - t0) / Math.max(1, t1 - t0)); };
      var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "ob-svg", role: "img", "aria-label": "How long each stolen credential worked" });
      if (v.first_alert && ms(v.first_alert) >= t0) {
        var xa = x(v.first_alert);
        svg.appendChild(s("line", { x1: xa, x2: xa, y1: 4, y2: H - 18, class: "tl-now" }));
        svg.appendChild(s("text", { x: xa + 4, y: H - 6, class: "tl-tick" }, "alert " + clock(v.first_alert)));
      }
      lanes.forEach(function (l, i) {
        var y = 10 + i * RH;
        svg.appendChild(s("text", { x: L - 8, y: y + 11, "text-anchor": "end", class: "tl-tick" }, l.id.length > 32 ? l.id.slice(0, 31) + "…" : l.id));
        var a = x(l.from), b = l.end ? x(l.end) : W - R;
        svg.appendChild(s("rect", { x: a, y: y + 2, width: Math.max(2, b - a), height: 12, rx: 3, fill: l.cls === "hot" ? "var(--heat)" : "var(--amber)", opacity: l.end ? 0.85 : 0.45 }));
        l.down.forEach(function (d) { if (d[0] && d[1]) svg.appendChild(s("rect", { x: x(d[0]), y: y + 2, width: Math.max(2, x(d[1]) - x(d[0])), height: 12, fill: "var(--ice)", opacity: 0.5 })); });
        if (l.used) svg.appendChild(s("circle", { cx: x(l.used), cy: y + 8, r: 4, fill: "var(--ice)" }));
      });
      p.appendChild(svg);
      p.appendChild(el("p", "sub", "From " + clock(new Date(t0).toISOString()) + " to " + clock(new Date(t1).toISOString()) + ": " + dur((t1 - t0) / 1000) + ". The attacker works in seconds."));
      var lg = el("div", "legend");
      add(lg, el("span", "ob-key hot", "Working, then switched off"), el("span", "ob-key amber", "Stolen, never used"), el("span", "ob-key cold", "Dot: used; pale: contained, then undone"));
      p.appendChild(lg);
      main.appendChild(p);
    }

    if ((v.false || []).length) {
      var fp = el("div", "panel");
      fp.appendChild(el("h2", null, "False containments"));
      fp.appendChild(el("p", "sub", "A stranger started an agent, React switched its key off, and nobody had stolen it. A person undid each one. This is what acting on who started a run costs."));
      v.false.forEach(function (f) {
        fp.appendChild(add(el("div", "ob-do"), el("code", null, clock(f.at)), el("span", null, " " + f.agent + "'s key, undone at " + clock(f.undone))));
      });
      main.appendChild(fp);
    }

    var tl = el("div", "panel");
    tl.appendChild(el("h2", null, "What happened"));
    (v.events || []).forEach(function (e) {
      tl.appendChild(add(el("div", "ob-do"), el("code", null, clock(e.at) + " " + String(e.at || "").slice(5, 10)), el("span", e.who === "attacker" ? "hot" : e.who === "reflex" ? "cold" : "sub", "  " + e.who + ": "), el("span", null, e.what)));
    });
    main.appendChild(tl);
  }

  // -- Sessions (v8.0) -------------------------------------------------------------------------

  var FOOT = { session: "var(--heat)", device: "var(--heat)", "method": "var(--amber)", "oauth-token": "var(--amber)", workflow: "var(--ash)", "portal-session": "var(--ice)" };

  function viewSessions() {
    var v = B.sessions;
    main.appendChild(heading("Sessions", "A phished person hands over a session, not a key. A device or a method left behind gets the attacker back in after the password reset, so the order matters."));
    if (!v) { main.appendChild(empty("No sessions in this folder: no sessions.json or session race. Run reflex sessions scope.")); return; }
    if (v.source === "race") { sessionRace(v); return; }
    var people = v.people || [], steps = v.steps || [];
    var holds = [];
    people.forEach(function (p) { (p.holds || []).forEach(function (h) { holds.push(h); }); });
    var open = count(steps, function (x) { return !x.done_at || x.reopened; });
    var again = count(steps, function (x) { return x.reopened; });
    var row = el("div", "tiles");
    add(row,
      tile("People phished", String(people.length), people.length ? "hot" : "cold", count(people, function (p) { return p.grade === "confirmed"; }) + " confirmed"),
      tile("Held", String(holds.length), holds.length ? "hot" : "cold", count(holds, function (h) { return h.kind === "device"; }) + " device(s), " + count(holds, function (h) { return h.kind === "method"; }) + " method(s)"),
      tile("Steps open", v.planned ? open + " / " + steps.length : "-", open ? "amber" : "cold", v.planned ? "in the order that holds" : "no eviction plan yet"),
      tile("Reopened", String(again), again ? "hot" : "cold", "used again after the step"),
      tile("Over", v.over === true ? "Yes" : v.over === false ? "No" : "-", v.over === true ? "cold" : "amber", v.over === null || v.over === undefined ? "no status yet" : "from the logs after the marks"));
    main.appendChild(row);
    var inc = v.incident || {};
    if (inc.name) main.appendChild(el("p", "sub", inc.name + " · " + String(inc.from || "").slice(0, 10) + " to " + String(inc.to || "").slice(0, 10) + " · " + (inc.networks || []).join(", ")));

    var dir = dirOf("sessions_scope");
    people.forEach(function (p) {
      var c = el("div", "panel");
      add(c, el("h2", null, p.person), el("p", "sub", p.grade + " · " + (p.phished || []).map(function (x) { return x.provider + ": " + x.how; }).join("; ")));
      var cells = el("div", "ob-grid");
      (p.holds || []).forEach(function (h) {
        var cell = el("div", "ob-cell " + (h.grade === "confirmed" ? "hot" : "amber"));
        add(cell, el("div", "ob-state", h.provider + " " + h.kind), el("code", null, h.what), el("div", "sub", h.grade + " · last used " + (h.last_used ? String(h.last_used).slice(0, 16).replace("T", " ") : "-")));
        tipOn(cell, [h.id, h.why]);
        cells.appendChild(cell);
      });
      c.appendChild(cells);
      var mine = steps.filter(function (x) { return x.person === p.person; });
      if (mine.length) {
        c.appendChild(el("h2", null, "Eviction, in order"));
        mine.forEach(function (x) {
          var state = x.reopened ? "reopened" : x.done_at ? "done" : "open";
          var line = add(el("div", "ob-do"), el("code", null, x.id.padStart(2, "0")), el("span", state === "done" ? "cold" : state === "reopened" ? "hot" : "amber", "  " + state + "  "), el("span", null, x.provider + " · " + x.kind + " · " + x.what));
          tipOn(line, [x.how].concat(x.reopened ? ["Reopened: " + x.reopened] : []));
          c.appendChild(line);
        });
        var next = mine.filter(function (x) { return !x.done_at || x.reopened; })[0];
        if (next) c.appendChild(command("reflex sessions mark " + next.id + " --reason \"…\" --dir " + dir, "After you take step " + next.id + ": " + next.kind));
      }
      main.appendChild(c);
    });
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "Next"));
    if (!v.planned) p.appendChild(command("reflex sessions plan --dir " + dir, "The steps, per person, in the order that holds"));
    p.appendChild(command("reflex sessions status <logs after the marks> --dir " + dir, "Proves it is over, or reopens what was used again"));
    p.appendChild(command("reflex sessions check --ca <conditional-access.json>", "Is device code sign-in blocked?"));
    main.appendChild(p);
    vendorGaps(v);
  }

  function sessionRace(v) {
    var oc = v.outcome || {};
    var over = oc.minutes_to_all_evicted;
    var by = oc.phished_by || {};
    var row = el("div", "tiles");
    add(row,
      tile("Phished", (oc.phished || 0) + " / " + (oc.lures || 0), oc.phished ? "hot" : "cold", "entra " + (by.entra || 0) + " · github " + (by.github || 0) + " · aws " + (by.aws || 0)),
      tile("Attacker hours", String(oc.attacker_hours || 0), oc.attacker_hours ? "hot" : "cold", "all people, anything working"),
      tile("Back in", String(oc.reentries || 0), oc.reentries ? "hot" : "cold", "after a revoke or a reset"),
      tile("Footholds left", (oc.footholds_left || 0) + " / " + (oc.footholds_made || 0), oc.footholds_left ? "hot" : "cold", "at the end of the week"),
      tile("Alerts on real users", String(oc.false_alerts || 0), oc.false_alerts ? "amber" : "cold", (oc.blocked_benign || 0) + " blocked who needed device code"),
      tile("Everyone evicted", over === null || over === undefined ? "never" : dur(over * 60), over === null || over === undefined ? "hot" : "cold", "after the first phish"));
    main.appendChild(row);

    var victims = v.victims || [];
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "What each phished person handed over, and how long it worked"));
    if (!victims.length) { p.appendChild(empty("Nobody was phished in this race.")); main.appendChild(p); }
    else {
      var lanes = [];
      victims.forEach(function (vi) {
        (vi.footholds || []).forEach(function (f, i) { lanes.push({ id: (i ? "" : vi.person + " · ") + f.kind, f: f, vi: vi, first: i === 0 }); });
      });
      var times = [];
      victims.forEach(function (vi) {
        times.push(ms(vi.phished));
        (vi.footholds || []).forEach(function (f) { if (f.end) times.push(ms(f.end)); });
        (vi.steps || []).forEach(function (x) { times.push(ms(x.at)); });
      });
      var t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times);
      t1 += Math.max(600000, (t1 - t0) * 0.04);
      var W = 900, L = 230, R = 16, RH = 20, H = 30 + RH * lanes.length;
      var x = function (at) { return L + (W - L - R) * ((Math.max(t0, Math.min(ms(at), t1)) - t0) / Math.max(1, t1 - t0)); };
      var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "ob-svg", role: "img", "aria-label": "How long each foothold worked" });
      if (v.first_alert && ms(v.first_alert) >= t0) {
        var xa = x(v.first_alert);
        svg.appendChild(s("line", { x1: xa, x2: xa, y1: 4, y2: H - 18, class: "tl-now" }));
        svg.appendChild(s("text", { x: xa + 4, y: H - 6, class: "tl-tick" }, "first alert " + clock(v.first_alert)));
      }
      lanes.forEach(function (l, i) {
        var y = 10 + i * RH;
        svg.appendChild(s("text", { x: L - 8, y: y + 11, "text-anchor": "end", class: "tl-tick" }, l.id.length > 34 ? l.id.slice(0, 33) + "…" : l.id));
        var a = x(l.f.at), b = l.f.end ? x(l.f.end) : W - R;
        svg.appendChild(s("rect", { x: a, y: y + 2, width: Math.max(2, b - a), height: 11, rx: 3, fill: FOOT[l.f.kind] || "var(--heat)", opacity: l.f.end ? 0.85 : 0.45 }));
        if (l.first) {
          (l.vi.steps || []).forEach(function (st) { svg.appendChild(s("rect", { x: x(st.at) - 1, y: y - 1, width: 2, height: RH * (l.vi.footholds || []).length - 2, fill: "var(--ice)", opacity: 0.8 })); });
          (l.vi.reentries || []).forEach(function (re) { svg.appendChild(s("circle", { cx: x(re.at), cy: y + 7, r: 4, fill: "var(--bone)" })); });
        }
      });
      p.appendChild(svg);
      p.appendChild(el("p", "sub", "From " + String(new Date(t0).toISOString()).slice(5, 16).replace("T", " ") + " to " + String(new Date(t1).toISOString()).slice(5, 16).replace("T", " ") + "Z: " + dur((t1 - t0) / 1000) + ". Pale bars still worked when the week ended."));
      var lg = el("div", "legend");
      add(lg, el("span", "ob-key hot", "Session or device"), el("span", "ob-key amber", "Method or OAuth token"), el("span", "ob-key cold", "Portal session; ice ticks: eviction steps; white dots: back in"));
      p.appendChild(lg);
      main.appendChild(p);
    }

    var tl = el("div", "panel");
    tl.appendChild(el("h2", null, "What happened"));
    (v.events || []).forEach(function (e) {
      tl.appendChild(add(el("div", "ob-do"), el("code", null, String(e.at || "").slice(5, 10) + " " + clock(e.at)), el("span", e.who === "attacker" ? "hot" : e.who === "reflex" ? "cold" : "sub", "  " + e.who + ": "), el("span", null, e.what)));
    });
    if (!(v.events || []).length) tl.appendChild(empty("Nothing happened."));
    main.appendChild(tl);
  }

  // -- Trust (v9.0) ----------------------------------------------------------------------------

  var REACH = { any: "hot", owner: "hot", repo: "amber", unknown: "amber", exact: "cold", "repo-pr": "amber", "by-name": "hot" };

  function viewTrust() {
    var v = B.trust;
    main.appendChild(heading("Trust", "A GitHub token is a credential without a key. Each role trusts some of GitHub; close the trust before revoking what it minted, or the attacker mints again."));
    if (!v) { main.appendChild(empty("No trusts in this folder: no trust.json or trust race. Run reflex trust map.")); return; }
    if (v.source === "race") { trustRace(v); return; }
    var trusts = v.trusts || [], steps = v.steps || [];
    var bad = count(trusts, function (t) { return (t.fails || []).length; });
    var open = count(steps, function (x) { return !x.done_at || x.reopened; });
    var row = el("div", "tiles");
    add(row,
      tile("GitHub trusts", String(trusts.length), "cold", v.other ? v.other + " other federated trust(s)" : "AWS roles and Entra applications"),
      tile("Too wide", String(bad), bad ? "hot" : "cold", "fail reflex trust check"),
      tile("Warnings", String(count(trusts, function (t) { return (t.warns || []).length && !(t.fails || []).length; })), "amber", "by name, no audience, wildcards"),
      tile("Steps open", v.planned ? open + " / " + steps.length : "-", open ? "amber" : "cold", v.planned ? "narrow, revoke, review" : "no close plan yet"),
      tile("Held", v.held === true ? "Yes" : v.held === false ? "No" : "-", v.held === true ? "cold" : "amber", v.held === null || v.held === undefined ? "no status yet" : "from the logs after the marks"));
    main.appendChild(row);
    var dir = dirOf("trust_map");
    var sorted = trusts.slice().sort(function (a, b) { return (b.fails || []).length - (a.fails || []).length; });
    var grid = el("div", "ob-grid");
    sorted.forEach(function (t) {
      var cls = (t.fails || []).length ? "hot" : (t.warns || []).length ? "amber" : "cold";
      var cell = el("div", "ob-cell " + cls);
      add(cell, el("div", "ob-state", t.provider + " · " + t.reach + ((t.flags || []).length ? " · " + t.flags.join(", ") : "")), el("code", null, t.name), el("div", "sub", (t.seen || []).length + " subject(s) seen · " + ((t.narrowed || {}).subjects || []).length + " kept"));
      tipOn(cell, [t.target].concat(t.patterns || [], t.fails || [], t.warns || []));
      grid.appendChild(cell);
    });
    var p = el("div", "panel");
    add(p, el("h2", null, "What GitHub can mint into"), grid);
    main.appendChild(p);
    sorted.forEach(function (t) {
      if (!(t.fails || []).length && !steps.some(function (x) { return x.trust === t.id; })) return;
      var c = el("div", "panel");
      add(c, el("h2", null, t.name), el("p", "sub", t.reach + " · " + (t.patterns || []).join("  ·  ")));
      (t.fails || []).forEach(function (f) { c.appendChild(el("p", "hot", f)); });
      (t.seen || []).forEach(function (s) {
        var kept = ((t.narrowed || {}).subjects || []).indexOf(s.subject) >= 0;
        c.appendChild(add(el("div", "ob-do"), el("span", kept ? "cold" : "amber", kept ? "  kept  " : "  dropped  "), el("code", null, s.subject), el("span", "sub", "  " + s.exchanges + " minted, " + s.refused + " refused, last " + String(s.last || "").slice(0, 16).replace("T", " "))));
      });
      ((t.narrowed || {}).todo || []).forEach(function (x) { c.appendChild(el("p", "amber", x)); });
      var mine = steps.filter(function (x) { return x.trust === t.id; });
      if (mine.length) {
        c.appendChild(el("h2", null, "Close, in order"));
        mine.forEach(function (x) {
          var state = x.reopened ? "reopened" : x.done_at ? "done" : "open";
          var line = add(el("div", "ob-do"), el("code", null, String(x.id).padStart(2, "0")), el("span", state === "done" ? "cold" : state === "reopened" ? "hot" : "amber", "  " + state + "  "), el("span", null, x.kind));
          tipOn(line, [x.how].concat(x.reopened ? ["Reopened: " + x.reopened] : []));
          c.appendChild(line);
        });
        var next = mine.filter(function (x) { return !x.done_at || x.reopened; })[0];
        if (next) c.appendChild(command("reflex trust mark " + next.id + " --reason \"…\" --dir " + dir, "After you take step " + next.id + ": " + next.kind));
      }
      main.appendChild(c);
    });
    var n = el("div", "panel");
    n.appendChild(el("h2", null, "Next"));
    n.appendChild(command("reflex trust check --dir " + dir, "Fails on a trust open to an owner, pull requests or a repository that's gone"));
    if (!v.planned) n.appendChild(command("reflex trust close <cloudtrail> --dir " + dir, "Per trust: narrow, then revoke, then review"));
    n.appendChild(command("reflex trust status <logs after the marks> --dir " + dir, "Proves nothing mints again"));
    main.appendChild(n);
    vendorGaps(v);
  }

  function trustRace(v) {
    var oc = v.outcome || {};
    var closed = oc.minutes_to_closed;
    var row = el("div", "tiles");
    add(row,
      tile("Roles reached", (oc.roles_reached || 0) + " / " + (oc.roles || 0), oc.roles_reached ? "hot" : "cold", oc.attacker + " against " + oc.contender),
      tile("Attacker hours", String(oc.attacker_hours || 0), oc.attacker_hours ? "hot" : "cold", "a session or a foothold working"),
      tile("Mints after a revoke", String(oc.mints_after_revoke || 0), oc.mints_after_revoke ? "hot" : "cold", (oc.revokes || 0) + " revoke(s); the trust decides"),
      tile("Footholds left", (oc.footholds_left || 0) + " / " + (oc.footholds_made || 0), oc.footholds_left ? "hot" : "cold", "at the end of three days"),
      tile("Deploys refused", String(oc.deploys_refused || 0), oc.deploys_refused ? "amber" : "cold", (oc.false_alerts || 0) + " alert(s) on the org's own deploys"),
      tile("Closed", closed === null || closed === undefined ? "never" : dur(closed * 60), closed === null || closed === undefined ? "hot" : "cold", "after the attack"));
    main.appendChild(row);

    var trusts = v.trusts || [];
    var times = [ms(v.attack)];
    trusts.forEach(function (t) {
      (t.working || []).forEach(function (w) { times.push(ms(w.at), ms(w.end)); });
      (t.footholds || []).forEach(function (f) { times.push(ms(f.at)); if (f.end) times.push(ms(f.end)); });
      if (t.closed) times.push(ms(t.closed));
    });
    times = times.filter(function (x) { return x !== null; });
    var p = el("div", "panel");
    p.appendChild(el("h2", null, "Each role: its reach, when the attacker had it, and when it closed"));
    var t0 = Math.min.apply(null, times), t1 = Math.max.apply(null, times);
    t1 += Math.max(600000, (t1 - t0) * 0.04);
    var W = 900, L = 200, R = 16, RH = 24, H = 34 + RH * trusts.length;
    var x = function (at) { return L + (W - L - R) * ((Math.max(t0, Math.min(ms(at), t1)) - t0) / Math.max(1, t1 - t0)); };
    var svg = s("svg", { viewBox: "0 0 " + W + " " + H, class: "ob-svg", role: "img", "aria-label": "When the attacker had each role" });
    if (v.first_alert && ms(v.first_alert) >= t0) {
      var xa = x(v.first_alert);
      svg.appendChild(s("line", { x1: xa, x2: xa, y1: 4, y2: H - 18, class: "tl-now" }));
      svg.appendChild(s("text", { x: xa + 4, y: H - 6, class: "tl-tick" }, "first alert " + clock(v.first_alert)));
    }
    trusts.forEach(function (t, i) {
      var y = 10 + i * RH;
      svg.appendChild(s("text", { x: L - 8, y: y + 11, "text-anchor": "end", class: "tl-tick" }, t.name + " · " + t.reach));
      svg.appendChild(s("rect", { x: L, y: y + 7, width: W - L - R, height: 1, fill: "var(--seam)" }));
      (t.working || []).forEach(function (w) {
        var a = x(w.at), b = x(w.end);
        svg.appendChild(s("rect", { x: a, y: y + 2, width: Math.max(2, b - a), height: 11, rx: 3, fill: "var(--heat)", opacity: 0.85 }));
      });
      (t.footholds || []).forEach(function (f) {
        var a = x(f.at), b = f.end ? x(f.end) : W - R;
        svg.appendChild(s("rect", { x: a, y: y + 14, width: Math.max(2, b - a), height: 5, rx: 2, fill: "var(--amber)", opacity: f.end ? 0.85 : 0.45 }));
      });
      (t.revokes || []).forEach(function (rv) { svg.appendChild(s("rect", { x: x(rv) - 1, y: y, width: 2, height: 18, fill: "var(--bone)", opacity: 0.7 })); });
      if (t.closed) svg.appendChild(s("rect", { x: x(t.closed) - 1.5, y: y - 2, width: 3, height: 22, fill: "var(--ice)" }));
    });
    p.appendChild(svg);
    p.appendChild(el("p", "sub", "From " + String(new Date(t0).toISOString()).slice(5, 16).replace("T", " ") + " to " + String(new Date(t1).toISOString()).slice(5, 16).replace("T", " ") + "Z: " + dur((t1 - t0) / 1000) + ". Pale footholds still worked when the race ended."));
    var lg = el("div", "legend");
    add(lg, el("span", "ob-key hot", "Role sessions"), el("span", "ob-key amber", "Footholds"), el("span", "ob-key cold", "Ice: trust narrowed; white ticks: revokes"));
    p.appendChild(lg);
    main.appendChild(p);

    var g = el("div", "ob-grid");
    trusts.forEach(function (t) {
      var cell = el("div", "ob-cell " + (t.mints ? (t.closed ? "cold" : "hot") : REACH[t.reach] === "hot" ? "amber" : "cold"));
      add(cell, el("div", "ob-state", t.reach + (t.closed ? " · closed" : "")), el("code", null, t.name), el("div", "sub", t.mints + " attacker mint(s), " + t.after_revoke + " after a revoke"));
      tipOn(cell, ["Trusts: " + (t.trust || []).join(", "), "Narrowed: " + ((t.narrowed || []).join(", ") || "nothing: delete it")].concat(t.subjects || []));
      g.appendChild(cell);
    });
    var q = el("div", "panel");
    add(q, el("h2", null, "The trusts"), g);
    main.appendChild(q);

    var tl = el("div", "panel");
    tl.appendChild(el("h2", null, "What happened"));
    (v.events || []).slice(0, 400).forEach(function (e) {
      tl.appendChild(add(el("div", "ob-do"), el("code", null, String(e.at || "").slice(5, 10) + " " + clock(e.at)), el("span", e.who === "attacker" ? "hot" : e.who === "reflex" ? "cold" : "sub", "  " + e.who + ": "), el("span", null, e.what)));
    });
    if (!(v.events || []).length) tl.appendChild(empty("Nothing happened."));
    main.appendChild(tl);
  }

  // -- Asks ------------------------------------------------------------------------------------

  function openAsks() {
    var out = (B.asks || []).filter(function (k) { return !k.done_at; }).map(function (k) { return { id: k.id, what: k.action, credential: k.credential, parent: k.parent, at: k.asked_at, kind: "ask" }; });
    var have = {};
    out.forEach(function (k) { have[k.credential] = true; });
    ((B.lineage || {}).nodes || []).forEach(function (n) {
      if (n.state === "asked" && !have[n.id]) out.push({ id: null, what: "Remove the foothold", credential: n.id, kind: "foothold" });
    });
    (B.debt || []).forEach(function (d) { out.push({ id: null, what: d.title || d.kind, credential: d.credential || d.subject || "", at: d.opened_at, kind: "debt" }); });
    return out;
  }

  function viewAsks() {
    main.appendChild(heading("Asks", "Steps Reflex never takes itself: irreversible, or outside its rails. Take each, then mark it done."));
    var list = openAsks();
    if (!list.length) { main.appendChild(empty("Nothing waits for a human in this folder.")); return; }
    list.forEach(function (k, i) {
      var c = el("div", "panel ask");
      add(c, el("div", "ask-n", String(i + 1).padStart(2, "0")));
      var body = el("div", "ask-body");
      add(body, el("div", "ask-what", k.what), el("code", null, k.credential));
      if (k.parent) body.appendChild(el("div", "sub", "Made by " + k.parent));
      if (k.at) body.appendChild(el("div", "sub", "Since " + clock(k.at)));
      if (k.id) body.appendChild(command(cmd("done", k.id) + " --reason \"…\"", "After you take the step"));
      else if (k.kind === "foothold") body.appendChild(el("div", "sub", "Seen in the race; a real run writes it to asks.json with its own ID."));
      c.appendChild(body);
      main.appendChild(c);
    });
  }

  // -- Palette and keys ------------------------------------------------------------------------

  function entries() {
    var out = VIEWS.map(function (v) { return { label: "Go to " + v.name, sub: v.hint, run: function () { go(v.id); } }; });
    (B.actions || []).forEach(function (a) {
      if (a.status === "applied") out.push({ label: "Copy: " + cmd("undo", a.id), sub: a.action + " on " + short(a.credential), run: function () { copy(cmd("undo", a.id)); } });
      if (a.status === "pending") out.push({ label: "Copy: " + cmd("veto", a.id), sub: a.action + " on " + short(a.credential), run: function () { copy(cmd("veto", a.id)); } });
    });
    (B.asks || []).forEach(function (k) { if (!k.done_at) out.push({ label: "Copy: " + cmd("done", k.id), sub: k.action, run: function () { copy(cmd("done", k.id) + " --reason \"…\""); } }); });
    ((B.lineage || {}).nodes || []).forEach(function (n) { out.push({ label: "Show " + n.id, sub: n.kind + " · " + stateText(n.state), run: function () { go("blast"); } }); });
    (B.alerts || []).forEach(function (a) { out.push({ label: "Alert " + a.id, sub: a.severity + " · " + (a.detectors || []).join(", ") + " · " + short(a.credential), run: function () { go("arc"); } }); });
    return out;
  }

  function buildPalette() {
    var wrap = el("div", "overlay");
    wrap.setAttribute("role", "dialog");
    wrap.setAttribute("aria-label", "Command palette");
    var box = el("div", "palette");
    var input = el("input", "palette-in");
    input.placeholder = "Go to a view, find a credential, copy a command…";
    input.setAttribute("aria-label", "Search");
    var list = el("ol", "palette-list");
    var sel = 0, shown = [];
    function render() {
      var q = input.value.toLowerCase();
      shown = entries().filter(function (e) { return !q || (e.label + " " + e.sub).toLowerCase().indexOf(q) >= 0; }).slice(0, 40);
      sel = Math.min(sel, Math.max(shown.length - 1, 0));
      list.replaceChildren();
      shown.forEach(function (e, i) {
        var li = el("li", i === sel ? "on" : "");
        add(li, el("div", null, e.label), el("div", "sub", e.sub));
        li.addEventListener("click", function () { close(); e.run(); });
        list.appendChild(li);
      });
      if (!shown.length) list.appendChild(el("li", "sub", "Nothing matches."));
    }
    function close() { wrap.classList.remove("on"); }
    input.addEventListener("input", function () { sel = 0; render(); });
    input.addEventListener("keydown", function (e) {
      if (e.key === "ArrowDown") { sel = Math.min(sel + 1, shown.length - 1); render(); e.preventDefault(); }
      else if (e.key === "ArrowUp") { sel = Math.max(sel - 1, 0); render(); e.preventDefault(); }
      else if (e.key === "Enter" && shown[sel]) { var run = shown[sel].run; close(); run(); }
      else if (e.key === "Escape") close();
    });
    wrap.addEventListener("click", function (e) { if (e.target === wrap) close(); });
    add(box, input, list);
    wrap.appendChild(box);
    wrap.open = function () { wrap.classList.add("on"); input.value = ""; sel = 0; render(); input.focus(); };
    return wrap;
  }
  function openPalette() { palette.open(); }

  function buildHelp() {
    var wrap = el("div", "overlay");
    wrap.setAttribute("role", "dialog");
    wrap.setAttribute("aria-label", "Keys");
    var box = el("div", "palette help");
    box.appendChild(el("h2", null, "Keys"));
    [["1 to 9, 0", "Views"], ["Ctrl K or /", "Command palette"], ["Space", "Play or pause the timeline"], ["← →", "Step the timeline"], ["?", "This help"], ["Esc", "Close"]].forEach(function (k) {
      var r = el("div", "help-row");
      add(r, el("kbd", null, k[0]), el("span", null, k[1]));
      box.appendChild(r);
    });
    box.appendChild(el("p", "sub", "Arc reads one folder and changes nothing. Every action is a command you run yourself."));
    wrap.appendChild(box);
    wrap.addEventListener("click", function () { wrap.classList.remove("on"); });
    return wrap;
  }

  function keys(e) {
    var typing = e.target && (e.target.tagName === "INPUT" || e.target.tagName === "TEXTAREA");
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); return; }
    if (e.key === "Escape") { palette.classList.remove("on"); help.classList.remove("on"); return; }
    if (typing) return;
    if (e.key === "/") { e.preventDefault(); openPalette(); return; }
    if (e.key === "?") { help.classList.toggle("on"); return; }
    var v = VIEWS.filter(function (x) { return x.key === e.key; })[0];
    if (v) { go(v.id); return; }
    if (current === "timeline" && play.toggle) {
      if (e.key === " ") { e.preventDefault(); play.toggle(); }
      if (e.key === "ArrowRight") play.step(20);
      if (e.key === "ArrowLeft") play.step(-20);
    }
  }

  // -- Start -----------------------------------------------------------------------------------

  function load() {
    var inline = document.getElementById("bundle");
    if (inline) return Promise.resolve(JSON.parse(inline.textContent));
    var src = document.documentElement.dataset.bundle || "bundle.json";
    return fetch(src, { credentials: "same-origin", cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error("Could not read the bundle: " + r.status);
      return r.json();
    });
  }

  load().then(function (b) {
    B = b;
    shell();
    main.tabIndex = -1;
    document.addEventListener("keydown", keys);
    window.addEventListener("hashchange", function () { go(location.hash.slice(1)); });
    go(location.hash.slice(1) || "arc");
  }).catch(function (e) {
    document.getElementById("app").replaceChildren(el("p", "loading", String(e && e.message || e)));
  });
})();
