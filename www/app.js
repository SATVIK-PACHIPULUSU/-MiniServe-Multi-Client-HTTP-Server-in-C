(function () {
  const badge = document.getElementById("liveBadge");
  const liveText = document.getElementById("liveText");
  const labHint = document.getElementById("labHint");
  const isGhPages = location.hostname.endsWith(".github.io");

  const setText = (id, txt) => {
    const el = document.getElementById(id);
    if (el) el.textContent = txt;
  };

  function markStaticLinks() {
    document.querySelectorAll("[data-live-link]").forEach((a) => {
      a.title = "Requires running ./bin/miniserve in Linux/WSL2 (static host serves HTML/CSS/JS only)";
    });
  }

  async function refreshStatus() {
    try {
      const res = await fetch("api/status", { cache: "no-store" });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const d = await res.json();

      badge.dataset.state = "live";
      liveText.textContent = "Live C11 Server";
      labHint.textContent = "Connected to /api/status (auto-refresh 2.5s)";

      setText("tActive", d.active_conns + " / " + (d.effective_ka_ms / 1000).toFixed(1) + "s");
      setText("tReqs", d.total_http_reqs + " (<=" + d.latency_percentiles_ms.p95_le + "ms)");
      setText("tCache", String(d.static_cache.hits));
      setText("tSec", d.security.cwe22_blocks + " / " + d.security.cwe444_smuggling_blocks + " / " + d.security.slowloris_408);
      setText("tDns", d.dns.hits + " / " + d.dns.stale_hits);
      setText("tRudp", d.rudp.fec_recoveries + " / " + d.rudp.recovery_rate_pct.toFixed(1) + "%");
      return d;
    } catch (_) {
      badge.dataset.state = "static";
      liveText.textContent = isGhPages ? "GitHub Pages (Static)" : "Static Preview";
      labHint.textContent = "Static frontend active — start ./bin/miniserve -p 8080 -u 8081 -r ./www in WSL2/Linux for live C11 endpoints";
      markStaticLinks();
      return null;
    }
  }

  document.getElementById("dnsBtn").addEventListener("click", async () => {
    const out = document.getElementById("dnsOut");
    const host = encodeURIComponent(document.getElementById("dnsHost").value.trim() || "localhost");
    const outage = document.getElementById("dnsOutage").checked ? "&simulate_outage=1" : "";
    out.textContent = "Resolving via 2-thread eventfd pool...";
    try {
      const r = await fetch("api/dns?host=" + host + outage);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const data = await r.json();
      out.textContent = JSON.stringify(data, null, 2);
      refreshStatus();
    } catch (_) {
      out.textContent =
        "Live C11 endpoint /api/dns is not active on static hosting.\n" +
        "Run in WSL2/Linux to query live eventfd() DNS + RFC 8767 Serve-Stale:\n" +
        "  cd MiniServe && make && ./bin/miniserve -p 8080 -u 8081 -r ./www";
    }
  });

  document.getElementById("rudpBtn").addEventListener("click", async () => {
    const out = document.getElementById("rudpOut");
    const mode = encodeURIComponent(document.getElementById("rudpMode").value);
    const cnt = encodeURIComponent(document.getElementById("rudpCount").value || "60");
    const loss = encodeURIComponent(document.getElementById("rudpLoss").value || "20");
    out.textContent = "Running RUDP burst (" + mode + ", count=" + cnt + ", loss=" + loss + "%)...";
    try {
      const r = await fetch("api/rudp/test?count=" + cnt + "&loss=" + loss + "&mode=" + mode);
      if (!r.ok) throw new Error("HTTP " + r.status);
      setTimeout(async () => {
        const d = await refreshStatus();
        if (d && d.rudp) out.textContent = JSON.stringify(d.rudp, null, 2);
      }, 250);
    } catch (_) {
      out.textContent =
        "Live UDP RUDP testbed (:8081) requires the compiled C11 binary.\n" +
        "Run locally in WSL2/Linux:\n" +
        "  ./bin/miniserve --rudp-client 127.0.0.1 8081 --count " + cnt + " --loss " + loss + " --rudp-mode " + mode;
    }
  });

  refreshStatus();
  setInterval(refreshStatus, 2500);
})();
