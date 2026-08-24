/* Sumud dashboard client.
 *
 * Connects to the WebSocket stream, animates the packet pulse, and keeps the
 * counters, totals, timeline, and alert feed in sync with live events.
 *
 * Two event kinds arrive:
 *   { type: "tick",  ts, protocol, packets }   one per inspected packet
 *   { type: "alert", alert: {...} }             one per raised alert
 */

(function () {
  "use strict";

  const wsPort = window.SUMUD_WS_PORT || (Number(location.port) + 1);
  const wsUrl = "ws://" + location.hostname + ":" + wsPort + "/";

  const el = {
    statusWrap: document.getElementById("status"),
    statusText: document.getElementById("status-text"),
    pps: document.getElementById("pps"),
    totalPackets: document.getElementById("total-packets"),
    totalAlerts: document.getElementById("total-alerts"),
    timeline: document.getElementById("timeline"),
    feed: document.getElementById("feed"),
    feedHint: document.getElementById("feed-hint"),
    canvas: document.getElementById("pulse"),
    soundToggle: document.getElementById("sound-toggle"),
    statsTotal: document.getElementById("stats-total"),
    chartRule: document.getElementById("chart-rule"),
    chartSeverity: document.getElementById("chart-severity"),
    chartSources: document.getElementById("chart-sources"),
    drawer: document.getElementById("drawer"),
    drawerOverlay: document.getElementById("drawer-overlay"),
    drawerClose: document.getElementById("drawer-close"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerSev: document.getElementById("drawer-sev"),
    drawerBody: document.getElementById("drawer-body"),
  };

  const apiBase = location.origin;

  const state = {
    totalAlerts: 0,
    byRule: {
      "port-scan": 0,
      "syn-flood": 0,
      "brute-force": 0,
      "icmp-flood": 0,
      "distributed-scan": 0,
    },
    ppsWindow: [],
    soundEnabled: true,
  };

  // ---- sound system ---------------------------------------------------
  // Web Audio API: no external dependencies, no file downloads needed.
  // Each severity has a distinct tonal character so an operator can
  // recognize the alert type by ear, the way medical monitors do.
  //
  // HIGH   : 880 Hz square wave, three sharp bursts (urgent alarm)
  // MEDIUM : 523 Hz (C5) triangle wave, two soft beeps (caution)
  // LOW    : 330 Hz (E4) sine wave, one gentle tone (notice)
  // INFO   : 220 Hz sine wave, one very soft tap (informational)

  const audio = (function () {
    let ctx = null;

    function getCtx() {
      if (!ctx) {
        ctx = new (window.AudioContext || window.webkitAudioContext)();
      }
      // Resume if suspended (browser autoplay policy requires a user gesture
      // first; the sound toggle button serves as that gesture).
      if (ctx.state === "suspended") {
        ctx.resume();
      }
      return ctx;
    }

    // Play one beep: a single oscillator burst with a volume envelope.
    function beep(frequency, type, duration, gain, startAt) {
      const c = getCtx();
      const osc = c.createOscillator();
      const vol = c.createGain();

      osc.type = type;
      osc.frequency.setValueAtTime(frequency, startAt);

      // Attack, sustain, decay envelope for a clean, non-clicky tone.
      vol.gain.setValueAtTime(0, startAt);
      vol.gain.linearRampToValueAtTime(gain, startAt + 0.01);
      vol.gain.setValueAtTime(gain, startAt + duration - 0.04);
      vol.gain.linearRampToValueAtTime(0, startAt + duration);

      osc.connect(vol);
      vol.connect(c.destination);
      osc.start(startAt);
      osc.stop(startAt + duration + 0.01);
    }

    // Play a sequence of beeps with a given gap between them.
    function sequence(count, freq, type, duration, gainLevel, gap) {
      const c = getCtx();
      const now = c.currentTime + 0.05; // tiny scheduling lead
      for (let i = 0; i < count; i++) {
        beep(freq, type, duration, gainLevel, now + i * (duration + gap));
      }
    }

    const profiles = {
      high:   function () { sequence(3, 880, "square",   0.09, 0.25, 0.06); },
      medium: function () { sequence(2, 523, "triangle", 0.12, 0.20, 0.08); },
      low:    function () { sequence(1, 330, "sine",     0.18, 0.18, 0);    },
      info:   function () { sequence(1, 220, "sine",     0.20, 0.10, 0);    },
    };

    return {
      play: function (severity) {
        if (!state.soundEnabled) { return; }
        try {
          const fn = profiles[severity] || profiles.info;
          fn();
        } catch (err) {
          // Fail silently; sound is an enhancement, not a requirement.
        }
      },
      // Call on the first user interaction to unlock the AudioContext.
      unlock: function () {
        try { getCtx(); } catch (_) { /* ignore */ }
      },
    };
  })();

  // ---- pulse: an oscilloscope-style ribbon ----------------------------
  // A scrolling waveform. Benign traffic keeps a low green baseline ripple;
  // each alert injects a colored spike sized by severity, so incidents read
  // as sharp peaks against a calm line.

  const pulse = (function () {
    const canvas = el.canvas;
    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    let dpr = window.devicePixelRatio || 1;

    const SAMPLES = 240;
    const heights = new Float32Array(SAMPLES);
    const colors = new Array(SAMPLES).fill("benign");
    let head = 0;
    let phase = 0;

    const COLOR = {
      benign: "#2bed33",
      medium: "#e8b24f",
      high:   "#ff4d4d",
    };

    function resize() {
      dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      width = rect.width;
      height = rect.height;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    function tick() {
      phase += 0.35;
      const base = 0.12 + Math.abs(Math.sin(phase)) * 0.06 + Math.random() * 0.03;
      heights[head] = base;
      colors[head] = "benign";
      head = (head + 1) % SAMPLES;
    }

    function spike(severity) {
      const peak = severity === "high" ? 0.92 : severity === "medium" ? 0.66 : 0.4;
      const kind = severity === "high" ? "high" : severity === "medium" ? "medium" : "benign";
      const span = 4;
      for (let i = 0; i < span; i++) {
        const idx = (head - 1 - i + SAMPLES) % SAMPLES;
        const falloff = 1 - i / span;
        heights[idx] = Math.max(heights[idx], peak * falloff);
        colors[idx] = kind;
      }
    }

    function draw() {
      ctx.clearRect(0, 0, width, height);
      ctx.strokeStyle = "rgba(28, 31, 36, 0.9)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, height / 2);
      ctx.lineTo(width, height / 2);
      ctx.stroke();

      const step = width / SAMPLES;
      for (let i = 0; i < SAMPLES; i++) {
        const idx = (head + i) % SAMPLES;
        const h = heights[idx] * (height / 2);
        const x = i * step;
        const c = COLOR[colors[idx]] || COLOR.benign;
        ctx.strokeStyle = c;
        ctx.globalAlpha = 0.35 + (i / SAMPLES) * 0.65;
        ctx.lineWidth = colors[idx] === "benign" ? 1.4 : 2.2;
        ctx.beginPath();
        ctx.moveTo(x, height / 2 - h);
        ctx.lineTo(x, height / 2 + h);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
      requestAnimationFrame(draw);
    }

    window.addEventListener("resize", resize);
    resize();
    requestAnimationFrame(draw);

    return { tick, spike };
  })();

  // ---- packets/sec ----------------------------------------------------

  function recordTick() {
    const now = performance.now();
    state.ppsWindow.push(now);
    const cutoff = now - 1000;
    while (state.ppsWindow.length && state.ppsWindow[0] < cutoff) {
      state.ppsWindow.shift();
    }
    el.pps.textContent = String(state.ppsWindow.length);
    pulse.tick();
  }

  // ---- alerts ---------------------------------------------------------

  function addAlert(alert) {
    state.totalAlerts += 1;
    el.totalAlerts.textContent = String(state.totalAlerts);

    // Update per-rule counter if we track it.
    if (alert.rule in state.byRule) {
      state.byRule[alert.rule] += 1;
      const valueEl = document.querySelector(
        '.counter-value[data-count="' + alert.rule + '"]'
      );
      if (valueEl) {
        valueEl.textContent = String(state.byRule[alert.rule]);
        const counter = valueEl.closest(".counter");
        counter.classList.add("flash");
        setTimeout(function () { counter.classList.remove("flash"); }, 400);
      }
    }

    // Play severity-appropriate sound before visual updates so the audio
    // context is unlocked and the beep fires immediately.
    audio.play(alert.severity);

    pulse.spike(alert.severity);
    addTimelineMark(alert.severity);
    addFeedItem(alert);
    refreshStats();
  }

  function addTimelineMark(severity) {
    const mark = document.createElement("div");
    mark.className = "tl-mark " + severity;
    mark.style.left = "100%";
    const h = severity === "high" ? 100 : severity === "medium" ? 66 : 42;
    mark.style.height = h + "%";
    el.timeline.appendChild(mark);

    const marks = el.timeline.querySelectorAll(".tl-mark");
    const shift = 3.2;
    marks.forEach(function (m) {
      const current = parseFloat(m.dataset.pos || "100");
      const next = current - shift;
      m.dataset.pos = String(next);
      m.style.left = next + "%";
      if (next < -2) { m.remove(); }
    });
  }

  function addFeedItem(alert) {
    el.feedHint.textContent = "";

    const li = document.createElement("li");
    li.className = "feed-item " + alert.severity;
    if (typeof alert.id === "number") {
      li.dataset.alertId = String(alert.id);
    }

    const sev = document.createElement("span");
    sev.className = "fi-sev";
    sev.textContent = alert.severity.toUpperCase();

    const rule = document.createElement("span");
    rule.className = "fi-rule";
    rule.textContent = alert.rule;

    const summary = document.createElement("span");
    summary.className = "fi-summary";
    summary.textContent = alert.summary;

    const inspect = document.createElement("span");
    inspect.className = "fi-inspect";
    inspect.textContent = "inspect →";

    li.append(sev, rule, summary, inspect);

    // Open the detail drawer when clicked, if we have an id to look up.
    if (typeof alert.id === "number") {
      li.addEventListener("click", function () {
        openDrawer(alert.id);
      });
    }

    el.feed.prepend(li);

    while (el.feed.children.length > 60) {
      el.feed.lastElementChild.remove();
    }
  }

  // ---- sound toggle ---------------------------------------------------

  if (el.soundToggle) {
    el.soundToggle.addEventListener("click", function () {
      audio.unlock(); // first click unlocks the AudioContext
      state.soundEnabled = !state.soundEnabled;
      el.soundToggle.textContent = state.soundEnabled ? "sound on" : "sound off";
      el.soundToggle.classList.toggle("muted", !state.soundEnabled);
    });
  }

  // ---- detail drawer --------------------------------------------------
  // Fetches the full alert record (evidence + knowledge) from the API and
  // renders it in a slide-in panel, so an analyst can understand and act on
  // a finding without leaving the dashboard.

  function esc(text) {
    const div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
  }

  function openDrawer(alertId) {
    fetch(apiBase + "/api/alerts/" + alertId)
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data && !data.error) { renderDrawer(data); }
      })
      .catch(function () { /* ignore fetch errors */ });
  }

  function renderDrawer(a) {
    const k = a.knowledge || {};
    el.drawerSev.className = "drawer-sev " + a.severity;
    el.drawerSev.textContent = a.severity.toUpperCase();
    el.drawerTitle.textContent = (k.title || a.rule);

    const detailRows = Object.keys(a.detail || {}).map(function (key) {
      return '<div class="kv-key">' + esc(key) + '</div>' +
             '<div class="kv-val">' + esc(a.detail[key]) + '</div>';
    }).join("");

    const facts =
      '<div class="kv-key">source</div><div class="kv-val">' + esc(a.src_ip) + '</div>' +
      (a.dst_ip ? '<div class="kv-key">target</div><div class="kv-val">' + esc(a.dst_ip) + '</div>' : '') +
      (a.protocol ? '<div class="kv-key">protocol</div><div class="kv-val">' + esc(a.protocol) + '</div>' : '') +
      '<div class="kv-key">time</div><div class="kv-val">' + esc(new Date(a.ts * 1000).toLocaleString()) + '</div>' +
      detailRows;

    const mitigations = (k.mitigations || []).map(function (m) {
      return "<li>" + esc(m) + "</li>";
    }).join("");

    const references = (k.references || []).map(function (r) {
      return "<li>" + esc(r) + "</li>";
    }).join("");

    const evidenceRows = (a.evidence || []).map(function (p) {
      const flags = (p.flags || []).map(function (f) {
        return '<span class="flag-chip">' + esc(f) + '</span>';
      }).join("");
      return "<tr>" +
        "<td>" + esc((p.ts % 1000).toFixed(3)) + "</td>" +
        "<td>" + esc(p.src_port || "—") + "</td>" +
        "<td>" + esc(p.dst_ip) + ":" + esc(p.dst_port || "—") + "</td>" +
        "<td>" + esc(p.protocol) + "</td>" +
        "<td>" + (flags || "—") + "</td>" +
        "<td>" + esc(p.length) + "</td>" +
        "</tr>";
    }).join("");

    let html = "";

    html += '<div class="drawer-section"><h3>summary</h3><p>' +
            esc(a.summary) + '</p></div>';

    html += '<div class="drawer-section"><h3>source and target</h3>' +
            '<div class="kv-grid">' + facts + '</div></div>';

    if (k.what) {
      html += '<div class="drawer-section"><h3>what this is</h3><p>' +
              esc(k.what) + '</p></div>';
    }
    if (k.how) {
      html += '<div class="drawer-section"><h3>how it works</h3><p>' +
              esc(k.how) + '</p></div>';
    }
    if (k.detection) {
      html += '<div class="drawer-section"><h3>how Sumud detected it</h3><p>' +
              esc(k.detection) + '</p></div>';
    }
    if (mitigations) {
      html += '<div class="drawer-section"><h3>recommended actions</h3>' +
              '<ol class="mitigations">' + mitigations + '</ol></div>';
    }
    if (evidenceRows) {
      html += '<div class="drawer-section"><h3>evidence packets</h3>' +
              '<table class="evidence-table"><thead><tr>' +
              '<th>t</th><th>sport</th><th>target</th><th>proto</th>' +
              '<th>flags</th><th>len</th></tr></thead><tbody>' +
              evidenceRows + '</tbody></table></div>';
    }
    if (references) {
      html += '<div class="drawer-section"><h3>references</h3>' +
              '<ul class="references">' + references + '</ul></div>';
    }

    el.drawerBody.innerHTML = html;
    el.drawer.hidden = false;
    el.drawerOverlay.hidden = false;
  }

  function closeDrawer() {
    el.drawer.hidden = true;
    el.drawerOverlay.hidden = true;
  }

  el.drawerClose.addEventListener("click", closeDrawer);
  el.drawerOverlay.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") { closeDrawer(); }
  });

  // ---- distribution charts --------------------------------------------
  // Polls the stats API periodically and renders three horizontal bar charts.

  function renderBarChart(container, entries, options) {
    options = options || {};
    const max = entries.reduce(function (m, e) {
      return Math.max(m, e.value);
    }, 1);
    container.innerHTML = entries.map(function (e) {
      const pct = Math.round((e.value / max) * 100);
      const sevClass = options.severityClass ? " sev-" + e.label : "";
      return '<div class="bar-row">' +
        '<span class="bar-label">' + esc(e.label) + '</span>' +
        '<span class="bar-track"><span class="bar-fill' + sevClass +
          '" style="width:' + pct + '%"></span></span>' +
        '<span class="bar-value">' + e.value + '</span>' +
        '</div>';
    }).join("");
  }

  function refreshStats() {
    fetch(apiBase + "/api/stats")
      .then(function (r) { return r.json(); })
      .then(function (s) {
        if (!s || s.error) { return; }
        el.statsTotal.textContent = s.total + " total";

        const ruleEntries = Object.keys(s.by_rule || {}).map(function (k) {
          return { label: k, value: s.by_rule[k] };
        }).sort(function (a, b) { return b.value - a.value; });
        renderBarChart(el.chartRule, ruleEntries, {});

        const sevOrder = ["high", "medium", "low", "info"];
        const sevEntries = sevOrder
          .filter(function (k) { return (s.by_severity || {})[k] !== undefined; })
          .map(function (k) { return { label: k, value: s.by_severity[k] }; });
        renderBarChart(el.chartSeverity, sevEntries, { severityClass: true });

        const srcEntries = (s.top_sources || []).map(function (e) {
          return { label: e.src_ip, value: e.count };
        });
        renderBarChart(el.chartSources, srcEntries, {});
      })
      .catch(function () { /* ignore */ });
  }

  // ---- websocket ------------------------------------------------------

  function setStatus(mode, text) {
    el.statusWrap.classList.remove("live", "down");
    if (mode) { el.statusWrap.classList.add(mode); }
    el.statusText.textContent = text;
  }

  // Track which alert ids we've already shown, so the API sync and the live
  // WebSocket feed don't double-count. The WebSocket gives the snappiest
  // updates, but a short poll of the API backstops it: any alert the socket
  // missed (for example one raised in the moment before the browser connected,
  // or dropped on a flaky connection) still appears. The backend is the source
  // of truth; this keeps the view consistent with it.
  const seenAlertIds = new Set();

  function ingestAlert(alert) {
    if (typeof alert.id === "number") {
      if (seenAlertIds.has(alert.id)) {
        return;
      }
      seenAlertIds.add(alert.id);
    }
    addAlert(alert);
  }

  function syncAlertsFromApi() {
    fetch(apiBase + "/api/alerts?limit=50")
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (!data || !data.alerts) { return; }
        // API returns newest first; replay oldest first so the feed order
        // matches live arrival.
        const fresh = data.alerts
          .filter(function (a) { return !seenAlertIds.has(a.id); })
          .reverse();
        fresh.forEach(ingestAlert);
      })
      .catch(function () { /* ignore */ });
  }

  function connect() {
    setStatus(null, "connecting");
    let socket;
    try {
      socket = new WebSocket(wsUrl);
    } catch (err) {
      setStatus("down", "unavailable");
      return;
    }

    socket.onopen = function () {
      setStatus("live", "live");
      // On (re)connect, backfill anything the socket wasn't around to hear.
      syncAlertsFromApi();
    };

    socket.onmessage = function (event) {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch (err) {
        return;
      }
      if (msg.type === "tick") {
        recordTick();
        if (typeof msg.packets === "number") {
          el.totalPackets.textContent = String(msg.packets);
        }
      } else if (msg.type === "alert") {
        ingestAlert(msg.alert);
      }
    };

    socket.onclose = function () {
      setStatus("down", "reconnecting");
      setTimeout(connect, 1500);
    };

    socket.onerror = function () {
      socket.close();
    };
  }

  refreshStats();
  setInterval(refreshStats, 5000);
  // Poll the API as a backstop so no detection is ever missed in the view.
  // Poll quickly at first (catches alerts raised right at startup), then ease off.
  syncAlertsFromApi();
  // Expose a manual sync so external drivers (e.g. a demo recorder) can force an
  // immediate refresh at a known moment. Harmless in normal use.
  window.sumudSync = syncAlertsFromApi;
  let fastPolls = 0;
  const fastPoll = setInterval(function () {
    syncAlertsFromApi();
    fastPolls += 1;
    if (fastPolls > 15) { clearInterval(fastPoll); }
  }, 800);
  setInterval(syncAlertsFromApi, 2500);
  connect();
})();
