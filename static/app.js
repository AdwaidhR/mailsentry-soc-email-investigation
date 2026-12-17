// MailSentry front-end: draws the severity chart, refreshes live stats, confirms destructive forms.
// No data is ever inserted with innerHTML (XSS-safe): only textContent / attributes.
(function () {
  "use strict";
  var COLORS = {Informational: "#5b6b7a", Low: "#2563a8", Medium: "#a96b00", High: "#c2410c", Critical: "#9b1c31"};
  var NS = "http://www.w3.org/2000/svg";

  function el(name, attrs, text) {
    var n = document.createElementNS(NS, name);
    Object.keys(attrs || {}).forEach(function (k) { n.setAttribute(k, attrs[k]); });
    if (text !== undefined) n.textContent = text;
    return n;
  }

  function drawChart(by) {
    var box = document.getElementById("sev-chart");
    if (!box) return;
    var keys = Object.keys(COLORS), max = Math.max.apply(null, keys.map(function (k) { return by[k] || 0; }).concat([1]));
    var svg = el("svg", {viewBox: "0 0 420 " + (keys.length * 34 + 6), role: "img"});
    keys.forEach(function (k, i) {
      var y = i * 34 + 4, w = Math.round(((by[k] || 0) / max) * 250);
      svg.appendChild(el("text", {x: 0, y: y + 17, "font-size": 13, fill: "#1c2a33"}, k));
      svg.appendChild(el("rect", {x: 100, y: y, width: 250, height: 22, rx: 3, fill: "#e6ebee"}));
      svg.appendChild(el("rect", {x: 100, y: y, width: Math.max(w, by[k] ? 3 : 0), height: 22, rx: 3, fill: COLORS[k]}));
      svg.appendChild(el("text", {x: 360, y: y + 17, "font-size": 13, "font-weight": 700, fill: "#1c2a33"}, String(by[k] || 0)));
    });
    box.replaceChildren(svg);
  }

  function refresh() {
    var s = document.getElementById("stats");
    if (!s) return;
    fetch(s.dataset.url, {headers: {Accept: "application/json"}, credentials: "same-origin"})
      .then(function (r) { return r.json(); })
      .then(function (d) {
        document.querySelectorAll("[data-stat]").forEach(function (n) { n.textContent = d.stats[n.dataset.stat]; });
        drawChart(d.stats.by_severity);
        var m = d.mailbox, set = function (id, t) { var n = document.getElementById(id); if (n) n.textContent = t; };
        set("mb-enabled", m.enabled ? "Enabled" : "Disabled");
        set("mb-last", m.last_success ? m.last_success.replace("T", " ").replace("Z", " UTC") : "never");
        if (m.last_result) set("mb-result", (m.last_result.ok ? "OK: " : "Error: ") + m.last_result.message);
      }).catch(function () { /* keep server-rendered values */ });
  }

  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
  });
  if (document.getElementById("stats")) { refresh(); setInterval(refresh, 15000); }
})();
