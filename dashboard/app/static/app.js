/* Finonest Security Gate dashboard. Read-only.
   Every value from the server is put on the page with textContent / text nodes, never as HTML,
   because PR titles and finding titles come from outside. */
(function () {
  "use strict";

  const app = document.getElementById("app");
  const live = document.getElementById("live");
  const liveText = document.getElementById("live-text");
  let filter = "open";          // overview PR filter
  let sevFilter = "";           // findings tab filter
  let timer = null;

  // ---------------------------------------------------------------- helpers
  function safeUrl(u) { return /^https:\/\//.test(u || "") ? u : "#"; }

  function h(tag, attrs) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === "class") el.className = v;
      else if (k === "href") el.setAttribute("href", /^#/.test(v) ? v : safeUrl(v));
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v);
    }
    for (const kid of Array.prototype.slice.call(arguments, 2).flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }

  function ago(iso) {
    if (!iso) return "";
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return Math.floor(s / 60) + " min ago";
    if (s < 86400) return Math.floor(s / 3600) + " h ago";
    return Math.floor(s / 86400) + " d ago";
  }
  const hhmm = (iso) => (iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "");
  const short = (sha) => (sha || "").slice(0, 7);
  const fmtTokens = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? Math.round(n / 1e3) + "k" : String(n));

  async function api(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });
    if (r.status === 401) { location.href = "/auth/login"; throw new Error("login"); }
    if (!r.ok) throw new Error(path + " " + r.status);
    return r.json();
  }

  // ---------------------------------------------------------------- small widgets
  const GATE = {
    running: ["Running", "b-info", true],
    waiting: ["Waiting for report", "b-mute"],
    blocked: ["Blocked", "b-err"],
    "would-block": ["Would block", "b-warn"],
    findings: ["Advisory findings", "b-info"],
    passed: ["Passed", "b-ok"],
  };
  function gateBadge(status, mode) {
    const [label, cls, pulse] = GATE[status] || [status, "b-mute"];
    const title = status === "would-block" ? "Shadow mode: this would block the merge once enforce mode is on" : (mode ? "Mode: " + mode : "");
    return h("span", { class: "badge " + cls, title }, pulse ? h("span", { class: "dot-run" }) : null, label);
  }

  function sevChips(c) {
    const items = [["Critical", "C", "c"], ["High", "H", "h"], ["Medium", "M", "m"], ["Low", "L", "l"]];
    return h("span", { class: "sev", "aria-label": "Findings by severity" },
      items.map(([k, letter, cls]) =>
        h("span", { class: "chip " + cls + (c[k] > 0 ? " on" : ""), title: k }, letter + " " + c[k])));
  }

  function sevBadge(sev) {
    const cls = { Critical: "b-err", High: "b-err", Medium: "b-warn", Low: "b-info" }[sev] || "b-mute";
    return h("span", { class: "badge " + cls }, sev);
  }

  function stepIcon(s) {
    if (s.status === "completed") {
      if (s.conclusion === "success") return h("span", { class: "ic ok", "aria-label": "done" }, "✓");
      if (s.conclusion === "skipped") return h("span", { class: "ic", "aria-label": "skipped" }, "–");
      return h("span", { class: "ic bad", "aria-label": "failed" }, "✕");
    }
    if (s.status === "in_progress") return h("span", { class: "ic run", "aria-label": "running" }, "●");
    return h("span", { class: "ic", "aria-label": "waiting" }, "○");
  }

  function jobBlock(j, showSteps) {
    const steps = j.steps || [];
    const done = steps.filter((s) => s.status === "completed").length;
    const failed = j.conclusion && j.conclusion !== "success" && j.conclusion !== "skipped";
    const pct = j.status === "completed" ? 100 : steps.length ? Math.round((done / steps.length) * 100) : 5;
    const bar = h("div", { class: "bar" + (failed ? " fail" : j.status === "completed" ? " done" : ""), role: "progressbar",
      "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct), "aria-label": j.name });
    const fill = h("div"); fill.style.width = pct + "%"; bar.append(fill);
    const running = steps.find((s) => s.status === "in_progress");
    const note = j.status === "completed" ? (j.conclusion || "done") : j.status === "queued" ? "queued, waiting for a runner" : running ? running.name : "starting";
    return h("div", { class: "job" },
      h("div", { class: "job-head" }, h("strong", null, j.name), h("span", { class: "muted" }, note)),
      bar,
      showSteps ? h("ul", { class: "steps" }, steps.map((s) => h("li", null, stepIcon(s), s.name))) : null);
  }

  function timeline(items) {
    if (!items.length) return h("p", { class: "muted" }, "No reviewer activity reported yet.");
    return h("ul", { class: "timeline" }, items.map((p) =>
      h("li", null, h("time", null, hhmm(p.ts)), h("strong", null, p.stage), p.detail ? " " + p.detail : "")));
  }

  function prLabel(number, title) { return number < 0 ? (title || "Push") : "#" + number + " " + (title || "(no title)"); }

  function prLink(repo, number, title) {
    return h("a", { class: "t", href: "#/pr/" + encodeURIComponent(repo) + "/" + number }, prLabel(number, title));
  }

  // ---------------------------------------------------------------- AI team: four little characters
  // Every svg string below is a constant written here. Nothing from the server is ever parsed as HTML.
  const ROLE = {
    senior_reviewer: { cls: "r-senior", tag: "&lt;/&gt;", glasses: true },
    security_tester: { cls: "r-sec", tag: "SEC" },
    dpdp_privacy: { cls: "r-priv", tag: "DPDP" },
    fintech_domain: { cls: "r-fin", tag: "&#8377;" },
  };
  const DEFAULT_TEAM = [["senior_reviewer", "Senior Reviewer"], ["security_tester", "Security Tester"],
    ["dpdp_privacy", "Privacy Officer"], ["fintech_domain", "Fintech Expert"]];

  function avatarSvg(role) {
    const tpl = document.createElement("template");
    tpl.innerHTML = '<svg viewBox="0 0 120 124" aria-hidden="true" focusable="false">' +
      '<line class="ant" x1="60" y1="14" x2="60" y2="27"/><circle class="ant-dot" cx="60" cy="10" r="5"/>' +
      '<rect class="head" x="20" y="26" width="80" height="66" rx="20"/>' +
      '<rect class="face" x="30" y="37" width="60" height="42" rx="13"/>' +
      '<g class="eyes-open"><circle cx="48" cy="55" r="6"/><circle cx="72" cy="55" r="6"/></g>' +
      '<g class="eyes-shut"><path d="M41 56h14M65 56h14"/></g>' +
      (role.glasses ? '<g class="glasses"><circle cx="48" cy="55" r="10"/><circle cx="72" cy="55" r="10"/><path d="M58 55h4"/></g>' : "") +
      '<path class="mouth-ok" d="M50 67q10 9 20 0"/><path class="mouth-work" d="M52 69h16"/><path class="mouth-bad" d="M50 72q10-9 20 0"/>' +
      '<rect class="body" x="30" y="95" width="60" height="25" rx="9"/>' +
      '<text class="tag-t" x="60" y="112" text-anchor="middle">' + role.tag + '</text>' +
      '<g class="dots"><circle cx="88" cy="14" r="3"/><circle cx="98" cy="14" r="3"/><circle cx="108" cy="14" r="3"/></g>' +
      '<g class="tag-ok"><circle cx="102" cy="92" r="13"/><path d="M96 92l5 5 9-10"/></g>' +
      '<g class="tag-bad"><circle cx="102" cy="92" r="13"/><path d="M102 85v8M102 98v1"/></g>' +
      '<text class="zz" x="92" y="26">z</text>' +
      '</svg>';
    return tpl.content.firstChild;
  }

  function sayFor(a) {
    const n = (a.detail.match(/(\d+)/) || [])[1];
    return { working: "Reading the code…", done: n === undefined ? "Done" : n === "0" ? "Done, all clear" : "Done, " + n + " finding(s)",
      failed: "Got stuck, see the run", waiting: "Waiting for my turn", skipped: "Nothing to do this time",
      stale: "No news for a while", idle: "Resting until the next push" }[a.state] || "";
  }

  function character(a) {
    const role = ROLE[a.key] || { cls: "r-gen", tag: "AI" };
    const el = h("div", { class: "char " + role.cls + " s-" + a.state, role: "group", "aria-label": a.label + ": " + sayFor(a) },
      avatarSvg(role), h("div", { class: "name" }, a.label), h("div", { class: "say" }, sayFor(a)));
    return el;
  }

  function teamView(team) {
    const s = team[0];
    let agents, head;
    if (s) {
      const stale = !s.finished && Date.now() - new Date(s.updated_at).getTime() > 20 * 60 * 1000;
      agents = s.agents.filter((a) => a.state !== "skipped" || ROLE[a.key]).map((a) =>
        stale && (a.state === "working" || a.state === "waiting") ? { ...a, state: "stale" } : a);
      const status = s.finished ? h("span", { class: "badge b-ok" }, "Review finished")
        : stale ? h("span", { class: "badge b-mute" }, "No update for 20 min")
          : h("span", { class: "badge b-info" }, h("span", { class: "dot-run" }), "Working now");
      head = h("div", { class: "team-head" },
        h("div", null, h("div", { class: "muted" }, s.push ? "Reviewing a push" : "Reviewing a pull request"),
          h("div", null, prLink(s.repo, s.pr, s.title), " ", h("span", { class: "muted" }, s.repo + " · started " + ago(s.started_at)))),
        status);
    } else {
      agents = DEFAULT_TEAM.map(([key, label]) => ({ key, label, state: "idle", detail: "" }));
      head = h("div", { class: "team-head" }, h("div", null, h("strong", null, "The AI team is resting."),
        h("div", { class: "muted" }, "They wake up when someone pushes code or opens a pull request.")));
    }
    const earlier = team[1] ? h("p", { class: "muted team-prev" }, "Before that: ", prLink(team[1].repo, team[1].pr, team[1].title),
      " · " + (team[1].finished ? "finished " : "last seen ") + ago(team[1].updated_at)) : null;
    return h("section", { class: "team", "aria-label": "AI review team", "aria-live": "polite" },
      head, h("div", { class: "chars" }, agents.map(character)), earlier);
  }

  // ---------------------------------------------------------------- views
  function overviewView(d) {
    const s = d.stats, f = s.open_findings;
    const tiles = h("div", { class: "tiles" },
      tile(s.open_prs, "Open pull requests"),
      tile(s.running, "Running now"),
      tile(s.needs_attention, "Blocked or would block", s.needs_attention > 0),
      tile(f.Critical + f.High, "Open Critical + High findings", f.Critical + f.High > 0),
      tile(s.reviews_30d, "AI reviews, 30 days"),
      tile(fmtTokens(s.tokens_in_30d + s.tokens_out_30d), "AI tokens, 30 days"));

    const liveBox = h("div", { "aria-live": "polite" });
    if (!d.live.length) liveBox.append(h("div", { class: "empty" }, "Nothing is running right now."));
    d.live.forEach((r) => {
      liveBox.append(h("div", { class: "card" },
        h("h3", null, r.pr ? prLink(r.repo, r.pr, r.pr_title) : r.repo),
        h("div", { class: "muted" }, r.repo + " · " + r.name + " · started " + ago(r.started_at) + " · ",
          h("a", { href: r.url }, "open run in GitHub")),
        r.jobs.map((j) => jobBlock(j, true)),
        r.progress.length ? h("div", null, h("h3", { class: "muted", style: false }, "AI reviewers"), timeline(r.progress)) : null));
    });

    const rows = d.prs.filter((p) => filter === "all" ? true : filter === "push" ? p.state === "push" : filter === "attention"
      ? ["blocked", "would-block"].includes(p.gate.status) : p.state === "open");
    const table = rows.length ? h("div", { class: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["Change", "Author", "Gate", "Open findings", "Updated"].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", null, rows.map((p) => h("tr", null,
        h("td", null, prLink(p.repo, p.number, p.title), h("div", { class: "muted" }, p.repo + (p.draft ? " · draft" : "") + (p.state !== "open" ? " · " + p.state : ""))),
        h("td", null, p.author),
        h("td", null, gateBadge(p.gate.status, p.gate.mode)),
        h("td", null, sevChips(p.gate.counts)),
        h("td", { class: "muted" }, ago(p.updated_at)))))))
      : h("div", { class: "empty" }, "No pull requests match this filter.");

    const btn = (key, label) => h("button", { type: "button", "aria-pressed": String(filter === key),
      onclick: () => { filter = key; render(); } }, label);
    return h("div", null, h("h1", null, "Overview"), teamView(d.team || []), tiles,
      h("h2", null, "Live now"), liveBox,
      h("h2", null, "Pull requests and pushes"), h("div", { class: "filters" }, btn("open", "Open"), btn("push", "Pushes"), btn("attention", "Needs attention"), btn("all", "Last 7 days")),
      table);
  }

  function tile(n, label, attn) { return h("div", { class: "tile" + (attn ? " attn" : "") }, h("div", { class: "n" }, n), h("div", { class: "l" }, label)); }

  function findingsTable(list, withPr) {
    if (!list.length) return h("div", { class: "empty" }, "No open findings.");
    return h("div", { class: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["Severity", "Finding", "Where", withPr ? "Pull request" : "Found by"].map((x) => h("th", { scope: "col" }, x)))),
      h("tbody", null, list.map((f) => h("tr", null,
        h("td", null, sevBadge(f.severity), f.waived ? h("div", { class: "muted" }, "waived") : null),
        h("td", null, h("strong", null, f.title), h("div", { class: "muted" }, f.category)),
        h("td", { class: "mono" }, f.file + ":" + f.line),
        h("td", null, withPr ? prLink(f.repo, f.pr, f.pr_title) : (f.agents || []).join(", ")))))));
  }

  function findingsView(list) {
    const btn = (key, label) => h("button", { type: "button", "aria-pressed": String(sevFilter === key),
      onclick: () => { sevFilter = key; render(); } }, label);
    return h("div", null, h("h1", null, "Open findings"),
      h("p", { class: "muted" }, "From the latest review of each open pull request. Waived findings are hidden."),
      h("div", { class: "filters" }, btn("", "All"), btn("Critical", "Critical"), btn("High", "High"), btn("Medium", "Medium"), btn("Low", "Low")),
      findingsTable(list, true));
  }

  function prView(d) {
    const g = d.gate, rep = d.report;
    let banner = null;
    if (g.status === "blocked") banner = h("div", { class: "banner b-err" }, h("strong", null, "Blocked. "), (rep.reasons || []).join(" · "));
    else if (g.status === "would-block") banner = h("div", { class: "banner b-warn" }, h("strong", null, "Would block in enforce mode. "), "Shadow mode is on, so the merge is not stopped yet.");
    else if (g.status === "passed") banner = h("div", { class: "banner b-ok" }, h("strong", null, "Passed. "), "No open findings on the latest commit.");
    else if (g.status === "running") banner = h("div", { class: "banner" }, h("strong", null, "Review in progress."));
    else if (g.status === "waiting") banner = h("div", { class: "banner" }, h("strong", null, "Waiting for the review report "), "of commit " + short(d.pr.head_sha) + ".");

    return h("div", null,
      h("div", { class: "crumbs" }, h("a", { href: "#/" }, "← Overview")),
      h("h1", null, prLabel(d.pr.number, d.pr.title)),
      h("p", { class: "muted" }, d.pr.repo + (d.pr.author ? " · by " + d.pr.author : "") + " · " + d.pr.state + " · commit " + short(d.pr.head_sha) + " · ",
        h("a", { href: d.pr.url }, "open in GitHub")),
      banner,
      h("h2", null, "Findings"),
      rep ? [rep.current ? null : h("p", { class: "muted" }, "This report is for an older commit (" + short(rep.head_sha) + "). A new one is expected."),
        findingsTable(rep.findings, false),
        h("p", { class: "muted" }, "Mode " + rep.mode + " · " + rep.provider + " · tokens in " + fmtTokens(rep.tokens_in) + ", out " + fmtTokens(rep.tokens_out) +
          " · " + rep.dropped + " unsupported AI claim(s) dropped · " + ago(rep.created_at))]
        : h("div", { class: "empty" }, "No report from the review engine yet."),
      h("div", { class: "grid2" },
        h("div", null, h("h2", null, "AI reviewers"), timeline(d.progress)),
        h("div", null, h("h2", null, "Review history"),
          d.history.length ? h("ul", { class: "timeline" }, d.history.map((x) =>
            h("li", null, h("time", null, ago(x.created_at)), "commit " + short(x.head_sha) + " · " + x.findings + " finding(s) · " + (x.passed ? "passed" : "blocked") + " (" + x.mode + ")")))
            : h("p", { class: "muted" }, "Nothing yet."))),
      h("h2", null, "Workflow runs"),
      d.runs.length ? d.runs.map((r) => h("div", { class: "card" },
        h("h3", null, r.name + " ", h("span", { class: "badge " + (r.status === "completed" ? (r.conclusion === "success" ? "b-ok" : "b-err") : "b-info") },
          r.status === "completed" ? r.conclusion : r.status)),
        h("div", { class: "muted" }, "commit " + short(r.head_sha) + " · ", h("a", { href: r.url }, "open run in GitHub")),
        r.jobs.map((j) => jobBlock(j, r.status !== "completed"))))
        : h("div", { class: "empty" }, "No workflow runs seen for this pull request."));
  }

  // ---------------------------------------------------------------- routing and rendering
  function route() {
    const hash = location.hash.slice(1) || "/";
    if (hash.startsWith("/pr/")) {
      const parts = hash.split("/");  // #/pr/<org%2Frepo>/<n>  (a plain #/pr/<org>/<repo>/<n> works too)
      if (parts.length >= 5) return { name: "pr", repo: decodeURIComponent(parts[2]) + "/" + decodeURIComponent(parts[3]), number: parseInt(parts[4], 10) };
      return { name: "pr", repo: decodeURIComponent(parts[2] || ""), number: parseInt(parts[3], 10) };
    }
    return { name: hash === "/findings" ? "findings" : "overview" };
  }

  async function render() {
    const r = route();
    document.getElementById("nav-overview").setAttribute("aria-current", r.name === "findings" ? "false" : "page");
    document.getElementById("nav-findings").setAttribute("aria-current", r.name === "findings" ? "page" : "false");
    try {
      let view;
      if (r.name === "pr") view = prView(await api("/api/pr?repo=" + encodeURIComponent(r.repo) + "&number=" + r.number));
      else if (r.name === "findings") view = findingsView(await api("/api/findings" + (sevFilter ? "?severity=" + sevFilter : "")));
      else view = overviewView(await api("/api/overview"));
      app.replaceChildren(view);
    } catch (e) {
      if (e.message !== "login") app.replaceChildren(h("div", { class: "empty" }, "Could not load this page. It will retry."));
    }
  }

  function renderSoon() { clearTimeout(timer); timer = setTimeout(render, 400); }

  function connect() {
    const es = new EventSource("/api/stream");
    es.onopen = () => { live.classList.remove("off"); liveText.textContent = "Live"; };
    es.onmessage = () => renderSoon();
    es.onerror = () => { live.classList.add("off"); liveText.textContent = "Reconnecting"; };
  }

  async function start() {
    try {
      const me = await api("/api/me");
      document.getElementById("who").textContent = me.login;
      if (/^https:\/\/avatars\.githubusercontent\.com\//.test(me.avatar || "")) {
        const a = document.getElementById("avatar"); a.src = me.avatar; a.hidden = false;
      }
    } catch (e) { return; }
    document.getElementById("signout").addEventListener("click", async () => {
      await fetch("/auth/logout", { method: "POST", credentials: "same-origin" });
      document.body.replaceChildren(h("main", null, h("p", null, "Signed out. "), h("a", { href: "/auth/login" }, "Sign in again")));
    });
    window.addEventListener("hashchange", render);
    connect();
    render();
    setInterval(render, 60000); // safety net if a live event is ever missed
  }
  start();
})();
