/* LeAAD-TC live battle-map client.
 * Fully automatic: connects on load, renders and updates the map with zero
 * interaction from the user. */
(function () {
  "use strict";

  const THREAT_COLOR = {
    CRITICAL: "#ff5d5d",
    ALERT: "#ffc857",
    WATCH: "#b7ecff",
    NONE: "#7dfc9a",
  };
  const CLASS_COLOR = { UAS: "#ff6ec7", MILITARY: "#ffd75e", CIVIL: "#6aa9ff", UNKNOWN: "#9aa7bd" };

  const map = L.map("map", { zoomControl: true }).setView([33.9, 35.7], 8);
  L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
    attribution: "&copy; OSM",
    maxZoom: 16,
  }).addTo(map);

  // Baked defense zones so the durable (GH Pages) page always shows the Lebanon
  // airspace map even before a backend connects; live state replaces these.
  const DEFAULT_ZONES = [
    { name: "BEIRUT-OPS", lat: 33.8938, lon: 35.5018, radius_km: 25, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "TRIPOLI-OPS", lat: 34.4367, lon: 35.8497, radius_km: 18, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "BAALBEK-WATCH", lat: 34.0058, lon: 36.2181, radius_km: 22, ceiling_ft: 30000, floor_ft: 500, denied: true },
    { name: "TYRE-S", lat: 33.2700, lon: 35.2037, radius_km: 20, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "NABATIEH-S", lat: 33.3762, lon: 35.4839, radius_km: 18, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "SIDON-S", lat: 33.5608, lon: 35.3722, radius_km: 16, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "MARJEYOUN-S", lat: 33.3603, lon: 35.5901, radius_km: 15, ceiling_ft: 20000, floor_ft: 300, denied: true },
    { name: "BEKAA-VALLEY", lat: 33.8000, lon: 35.9500, radius_km: 30, ceiling_ft: 30000, floor_ft: 500, denied: true },
    { name: "QAA-BORDER", lat: 34.1900, lon: 36.3500, radius_km: 12, ceiling_ft: 30000, floor_ft: 500, denied: true },
    { name: "HERMEL-BORDER", lat: 34.4600, lon: 36.4000, radius_km: 12, ceiling_ft: 30000, floor_ft: 500, denied: true },
    { name: "LEBANON-NATIONAL", lat: 33.8500, lon: 35.8500, radius_km: 100, ceiling_ft: 30000, floor_ft: 200, denied: false },
  ];

  const zones = new Map();
  const tracks = new Map();
  const effMarkers = new Map();
  const bombLayers = new Map();

  let gotState = false;
  // Live engine fallback: this durable display is served by GitHub Pages (no
  // same-host engine), so after the local /ws probe fails it retries the
  // currently-running C2 engine. Override permanently with ?ws= or window.LEAAD_WS.
  const DEFAULT_ENGINE = "wss://work-1-acvcrycnlmesiqzc.prod-runtime.all-hands.dev/ws";
  let wsAttempt = 0;
  const dismissSplash = function () {
    const sp = document.getElementById("splash");
    if (sp && !sp.classList.contains("hidden")) {
      sp.classList.add("hidden");
      setTimeout(function () { if (sp.parentNode) sp.parentNode.removeChild(sp); }, 700);
    }
  };
  const fleshOffline = function () {
    const link = document.getElementById("stat-link");
    if (link) { link.textContent = "OFFLINE"; link.className = "dead"; }
    const na = document.getElementById("netatt");
    if (na && !na.querySelector(".offline")) {
      const li = document.createElement("li");
      li.className = "offline";
      li.innerHTML = "<b class=\"k\">ENGINE OFFLINE</b> <em>open with<br>?ws=wss://&lt;c2-host&gt;/ws to attach a running engine</em>";
      na.insertBefore(li, na.firstChild);
    }
  };

  const $ = (id) => document.getElementById(id);
  const fmtTime = (iso) => (iso || "").replace("T", " ").replace("Z", "");

  function renderZones(state) {
    (state.zones || []).forEach((z) => {
      if (zones.has(z.name)) return;
      const circle = L.circle([z.lat, z.lon], {
        radius: z.radius_km * 1000,
        className: z.denied ? "circle-zone" : "circle-viol",
      }).addTo(map);
      circle.bindTooltip(z.name + "  ceiling " + z.ceiling_ft + "ft", { sticky: true });
      zones.set(z.name, circle);
    });
  }

  function renderEffectors(state) {
    (state.effector_positions || []).forEach((e) => {
      if (effMarkers.has(e.id)) return;
      const m = L.circleMarker([e.lat, e.lon], {
        radius: 4, color: "#fff", fillColor: e.engaged_on ? "#ff5d5d" : "#4ea1ff",
        fillOpacity: 0.9, weight: 1,
      }).addTo(map);
      m.bindTooltip(e.id + " · " + e.kind + "\n" + e.endpoint);
      effMarkers.set(e.id, m);
    });
  }

  function updateTracks(state) {
    const seen = new Set();
    (state.tracks || []).forEach((t) => {
      seen.add(t.track_id);
      const color = THREAT_COLOR[t.threat] || "#7dfc9a";
      let mk = tracks.get(t.track_id);
      if (!mk) {
        mk = L.circleMarker([t.lat, t.lon], {
          radius: 6, color: color, fillColor: color, fillOpacity: 0.65, weight: 2,
        }).addTo(map);
        mk.bindPopup(
          '<div class="track-popup">' +
          row("ID", t.track_id) + row("CLASS", t.cls) + row("SRC", t.source) +
          row("ALT", Math.round(t.alt_ft) + " ft") + row("SPD", (t.speed_kt || 0) + " kt") +
          row("EMIT", (t.emitters || []).join(",")) + row("SQK", t.squawk || "-") +
          row("ZONE", t.in_zone || "-") + row("PEN", t.zone_depth_km + " km") +
          row("THREAT", t.threat) +
          "</div>"
        );
        tracks.set(t.track_id, mk);
        mk.getElement().classList.add("track-svg");
      }
      mk.setLatLng([t.lat, t.lon]);
      mk.setStyle({ color: color, fillColor: color });
      const age = t.age_s || 0;
      mk.setRadius(age > 20 ? 4 : 6 + (t.threat === "CRITICAL" ? 3 : 0));
      if (t.threat === "CRITICAL") mk.getElement().style.filter = "drop-shadow(0 0 6px " + color + ")";
      else mk.getElement().style.filter = "";
    });
    tracks.forEach((mk, id) => {
      if (!seen.has(id)) {
        map.removeLayer(mk);
        tracks.delete(id);
      }
    });
  }

  function row(lbl, val) {
    return '<div class="tp"><span class="lbl">' + lbl + '</span><span class="vl">' +
      (val === undefined || val === null || val === "" ? "-" : val) + "</span></div>";
  }

  function renderIncidents(state) {
    const ul = $("incidents");
    ul.innerHTML = "";
    (state.incidents || []).slice(0, 60).forEach((i) => {
      const li = document.createElement("li");
      li.className = (i.level || "").toLowerCase();
      li.innerHTML = "<time>" + fmtTime(i.iso) + "</time>" +
        "<b class=\"k\">[" + (i.level || "INFO") + "]</b> " + esc(i.title) +
        "<em> " + esc(i.detail) + "</em>";
      ul.appendChild(li);
    });
  }

  function renderOrders(state) {
    const ul = $("orders");
    ul.innerHTML = "";
    (state.orders || []).slice(0, 50).forEach((o) => {
      const li = document.createElement("li");
      const tgt = o.target ? o.target.map((v) => Number(v).toFixed(4)).join(",") : "-";
      li.innerHTML = "<time>" + new Date(o.issued_s * 1000).toISOString().replace("T", " ").slice(0, 19) + "</time>" +
        "<b class=\"k\">" + esc(o.kind) + "</b> → " + esc(o.effector) +
        " <em>trk=" + esc(o.track_id) + (tgt !== "-" ? " tgt=" + tgt : "") + " out=" + esc(o.outcome) + "</em>";
      ul.appendChild(li);
    });
  }

  function renderEffectorList(state) {
    const ul = $("effectors");
    ul.innerHTML = "";
    const list = Object.entries(state.effectors || {});
    $("stat-eff").textContent = list.length;
    list.forEach(([id, e]) => {
      const li = document.createElement("li");
      const engaged = e.engaged ? " ● ENGAGED" : "";
      li.innerHTML = "<b class=\"k\">" + esc(id) + "</b> " + esc(e.kind) + " " +
        Number(e.power_w || 0) + "W" + " <em>" + esc((e.endpoint || "").split("://")[1] || "") +
        " · " + (e.last_outcome || "AWAITING") + engaged + "</em>";
      ul.appendChild(li);
    });
  }

  function renderBombardments(state) {
    const seen = new Set();
    (state.bombardments || []).forEach((b) => {
      seen.add(b.event_id);
      let lg = bombLayers.get(b.event_id);
      if (!lg) {
        const layer = L.layerGroup().addTo(map);
        if (b.origin) {
          L.circleMarker([b.origin[0], b.origin[1]], {
            radius: 8, color: "#ff5d5d", weight: 2,
            fillColor: "#ff5d5d", fillOpacity: 0.35,
          }).bindTooltip("CBR ORIGIN " + (b.caliber || "") + "\nconf " + b.origin_confidence).addTo(layer);
        }
        if (b.impact) {
          L.circleMarker([b.impact[0], b.impact[1]], {
            radius: 5, color: "#ffc857", weight: 1,
            fillColor: "#ffc857", fillOpacity: 0.5,
          }).bindTooltip("IMPACT").addTo(layer);
        }
        if (b.origin && b.impact) {
          L.polyline([b.origin, b.impact], {
            color: "#ff9d4d",
            weight: 1.5, dashArray: "6 6",
            opacity: 0.6,
          }).addTo(layer);
        }
        bombLayers.set(b.event_id, layer);
        layer.bindPopup(
          '<div class="track-popup">' + row("EVENT", b.event_id) +
          row("ROUNDS", b.rounds) + row("CALIBER", b.caliber) +
          row("STATUS", b.status) + row("SOL", b.solution_age_s + " s") +
          row("CBR", b.cbr_order || "-") + "</div>"
        );
      }
      lg = bombLayers.get(b.event_id);
      if (b.origin) {
        lg.eachLayer((ly) => {
          if (ly instanceof L.CircleMarker && ly.getTooltip() && String(ly.getTooltip().getContent()).startsWith("CBR")) {
            ly.setLatLng([b.origin[0], b.origin[1]]);
          }
        });
      }
    });
    bombLayers.forEach((lg, id) => {
      if (!seen.has(id)) {
        map.removeLayer(lg);
        bombLayers.delete(id);
      }
    });

    const ul = $("bombs");
    ul.innerHTML = "";
    (state.bombardments || []).forEach((b) => {
      const li = document.createElement("li");
      li.innerHTML = "<time>" + (b.iso || "") + "</time>" +
        "<b class=\"k\">" + (b.status || "WATCH") + "</b> " +
        esc(b.caliber || "") + " · " + (b.rounds || 0) + " rds" +
        " <em>origin " + (b.origin ? b.origin.map((v) => v.toFixed(4)).join(",") : "solving…") +
        " conf " + (b.origin_confidence || 0) + (b.cbr_order ? " CBR:" + esc(b.cbr_order) : "") + "</em>";
      ul.appendChild(li);
    });
  }

  function renderRange(state) {
    const r = state.range || {};
    const targetHz = r.hz_target || 333;
    $("stat-hz").textContent = targetHz + "Hz";
    const ul = $("netatt");
    ul.innerHTML = "";
    const li = document.createElement("li");
    const cls = r.verdict === "EFFECT_VERIFIED" ? "crit" : (r.attack_active ? "alert" : "");
    li.className = cls;
    const verdict = r.verdict || "IDLE";
    const health = (r.link_health_pct === undefined ? 100 : r.link_health_pct);
    li.innerHTML =
      "<b class=\"k\">" + esc(verdict) + "</b>" +
      " <em>target " + esc(r.target || "-") + " · link " + Math.round(health) + "%</em>" +
      (health < 70 ? " <em class=\"red\">☠ HOSTILE LINK DOWN</em>" : "") +
      "<em>pkts " + (r.packets_sent || 0) + " · sessions " + (r.sessions || 0) +
      " · engaged " + (r.engaged_tracks || 0) + " trk · cycles " + (r.cycles || 0) +
      " @ " + (r.hz || 0) + " Hz · 24/7 auto · no clicks</em>";
    ul.appendChild(li);

    // combat-effects weapons status from the lab units
    const c = r.combat || {};
    if (c.drone && c.drone !== "N/A") {
      const d = document.createElement("li");
      if (c.drone === "FORCED_EXIT" || c.drone === "DESTROYED") d.className = "crit";
      d.innerHTML = "<b class=\"k\">AIRFRAME</b> " +
        "<em>" + esc(c.drone) +
        (c.drone === "FORCED_EXIT" ? " ☠ forced out of Lebanon" :
         c.drone === "DESTROYED" ? " ☠ destroyed / exploded in flight" : "") + "</em>";
      ul.appendChild(d);
    }
    const nav = c.nav || {};
    if (nav.spoof_active) {
      const d = document.createElement("li");
      d.className = "alert";
      d.innerHTML = "<b class=\"k\">GNSS SPOOF</b> <em>course dev " +
        (nav.course_deviation_km || 0) + " km · " + nav.course_deviation_deg + "°</em>";
      ul.appendChild(d);
    }
    if ((c.laser_engaged || 0) > 0) {
      const d = document.createElement("li");
      d.classList.add("alert");
      d.innerHTML = "<b class=\"k\">LASER DAZZLE</b> <em>" + esc(String(c.laser_engaged)) + " cued</em>";
      ul.appendChild(d);
    }
    if ((c.aa_fire_orders || 0) > 0) {
      const d = document.createElement("li");
      d.className = "crit";
      const aim = (c.last_aafire || {}).aim || [];
      d.innerHTML = "<b class=\"k\">AA FIRE MISSION</b> <em>" + esc(String(c.aa_fire_orders)) +
        " · tti " + (c.last_aafire || {}).tti_s + "s · aim " +
        (aim.length ? aim.map(function (v) { return v.toFixed(4); }).join(",") : "-") + "</em>";
      ul.appendChild(d);
    }
  }

  function renderAirspace(state) {
    const a = state.airspace || {};
    const ul = $("airspace");
    ul.innerHTML = "";
    const art = a.artillery || {};
    const drone = a.drones || {};
    const byRegion = drone.by_region || {};

    // artillery under fire
    const nArt = art.zones_under_fire || 0;
    if (nArt) {
      const li = document.createElement("li");
      li.className = "crit";
      li.innerHTML = "<b class=\"k\">ARTILLERY FIRE</b> " +
        esc(String(nArt)) + " zone(s) shelling" +
        " <em>shells " + (art.shells || 0) + " · ~" + (art.spm || 0) +
        "/min · CBR " + (art.cbr_orders || 0) + "</em>";
      ul.appendChild(li);
    }
    // airstrikes
    (a.airstrikes || []).slice(0, 8).forEach((p) => {
      const li = document.createElement("li");
      li.className = "crit";
      li.innerHTML = "<b class=\"k\">AIRSTRIKE</b> " + esc(p.track_id) +
        " → " + esc(p.zone || "approach") +
        " <em>" + Math.round(p.speed_kt || 0) + " kt " +
        (p.heading_deg || 0) + "° @ " + p.lat.toFixed(3) + "," + p.lon.toFixed(3) + "</em>";
      ul.appendChild(li);
    });
    // drones by region
    if (drone.total || nArt || (a.airstrikes || []).length) {
      const li = document.createElement("li");
      li.innerHTML = "<b class=\"k\">DRONES</b> " + (drone.total || 0) + " tracked" +
        " <em>SOUTH " + (byRegion.SOUTH_LB || 0) + " · BEQAA " + (byRegion.BEQAA || 0) +
        " · CENTRAL " + (byRegion.CENTRAL || 0) + "</em>";
      ul.appendChild(li);
    }
    (drone.swarms || []).forEach((s) => {
      const li = document.createElement("li");
      li.className = "alert";
      li.innerHTML = "<b class=\"k\">SWARM</b> " + esc(s.zone) + " · " + (s.uas || 0) + " UAS";
      ul.appendChild(li);
    });
    if (!nArt && !(a.airstrikes || []).length && !drone.total) {
      ul.innerHTML = "<li><em>all clear — no active artillery / airstrike / drone threat</em></li>";
    }
  }

  function renderStats(state) {
    $("theater-name").textContent = state.theater || "—";
    $("stat-tracks").textContent = (state.tracks || []).length;
    const threats = (state.tracks || []).filter((t) => t.threat === "CRITICAL" || t.threat === "ALERT").length;
    $("stat-threats").textContent = threats;
    $("stat-threats").classList.toggle("crit", threats > 0);
    $("stat-orders").textContent = (state.stats && state.stats.orders_issued) || 0;
    $("stat-auto").textContent = state.autonomous ? "ARMED" : "MANUAL";
    $("stat-auto").className = state.autonomous ? "armed" : "off";
    const mode = state.mode || "OPERATIONAL";
    $("stat-mode").textContent = mode === "TRAINING_BACKFEED" ? "TRAIN" : "OP";
    $("stat-mode").className = mode === "TRAINING_BACKFEED" ? "train" : "armed";
    $("stat-vault").textContent = state.vault && state.vault.loaded ? "SEATED" : (state.vault && state.vault.error ? "ERR" : "UNSEATED");
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function apply(state) {
    renderZones(state);
    renderEffectors(state);
    updateTracks(state);
    renderBombardments(state);
    renderAirspace(state);
    renderRange(state);
    renderIncidents(state);
    renderOrders(state);
    renderEffectorList(state);
    renderStats(state);
  }

  function connect() {
    // Configurable live backend for static/noc hosting:
    //   LEAAD_WS must be set before this script, or ?ws=wss://host/ws in the URL.
    const override = (typeof window.LEAAD_WS !== "undefined" && window.LEAAD_WS) ||
      (new URLSearchParams(location.search).get("ws")) || "";
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const url = override ||
      (wsAttempt === 0 ? (proto + "://" + location.host + "/ws") : DEFAULT_ENGINE);
    const ws = new WebSocket(url);
    const link = $("stat-link");
    ws.onopen = () => { link.textContent = "LIVE"; link.className = "live"; };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "state") {
          gotState = true;
          apply(msg.data);
          dismissSplash();
        }
      } catch (e) { /* ignore malformed frame */ }
    };
    ws.onclose = () => {
      if (!gotState) {
        if (wsAttempt === 0 && !override) { wsAttempt = 1; setTimeout(connect, 400); return; }
        dismissSplash();
        fleshOffline();
        return; // no engine reachable (static GH Pages)
      }
      link.textContent = "LOST"; link.className = "dead";
      setTimeout(connect, 1500);
    };
    ws.onerror = () => ws.close();
  }

  // Always render the airspace map (baked zones) immediately — no backend needed.
  renderZones({ zones: DEFAULT_ZONES });
  renderRange({ range: { target: "-", link_health_pct: 100, verdict: "STANDBY" } });
  renderAirspace({ airspace: {} });

  // If the engine never answers (e.g. static GH Pages), drop the splash to the
  // rendered map and show an explicit "attach an engine" hint.
  setTimeout(function () {
    if (!gotState) { dismissSplash(); fleshOffline(); }
  }, 8000);

  connect();
})();