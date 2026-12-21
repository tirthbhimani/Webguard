/**
 * static/js/scan_poll.js
 * ======================
 * Polls the scan status API every 3 seconds and updates the UI safely.
 *
 * Security:
 *   Uses textContent and createElement() only — NEVER interpolates untrusted
 *   server/scanner strings into innerHTML (prevents DOM XSS).
 *
 * Developed by Bhimani Hub.
 */

(function () {
  "use strict";

  var POLL_INTERVAL_MS = 3000;
  var _timer = null;

  function startScanPolling(scanId, initialStatus) {
    if (_isTerminal(initialStatus)) {
      return;
    }
    _timer = setInterval(function () {
      _fetchStatus(scanId);
    }, POLL_INTERVAL_MS);
  }

  function _isTerminal(status) {
    return ["COMPLETE", "FAILED", "TIMEOUT", "CANCELLED"].indexOf(
      (status || "").toUpperCase()
    ) !== -1;
  }

  function _fetchStatus(scanId) {
    var url = "/scans/api/" + encodeURIComponent(scanId) + "/status";

    fetch(url, { credentials: "same-origin" })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (data) {
        _updateBadge(data.status);
        _updateVulnCount(data.vuln_count);
        _updateStage(data.stage);
        _updateProgress(data.progress);

        if (data.is_terminal || _isTerminal(data.status)) {
          clearInterval(_timer);
          _timer = null;

          if (data.status === "COMPLETE") {
            _showBanner("success", "Scan complete — ", String(data.vuln_count || 0) + " finding(s) recorded. ");
          } else if (data.status === "FAILED") {
            var errText = data.error ? String(data.error) : "Scanner did not complete.";
            _showBanner("danger", "Scan failed: ", errText + " ");
          } else if (data.status === "TIMEOUT") {
            _showBanner("warning", "Scan timed out. ", "The scanner exceeded the allowed time. ");
          } else if (data.status === "CANCELLED") {
            _showBanner("info", "Scan cancelled. ", "No further processing will occur. ");
          } else {
            _showBanner("warning", "Scan ended with status: ", String(data.status) + ". ");
          }
        }
      })
      .catch(function (err) {
        console.warn("[scan_poll] fetch error:", err);
      });
  }

  function _updateBadge(status) {
    var els = document.querySelectorAll("[data-scan-status]");
    els.forEach(function (el) {
      el.className = "status-text " + String(status || "").toLowerCase();
      el.textContent = String(status || "");
    });
    var legacy = document.getElementById("scan-status-badge");
    if (legacy) legacy.textContent = String(status || "");
    var legacyTbl = document.getElementById("scan-status-badge-table");
    if (legacyTbl) legacyTbl.textContent = String(status || "");
  }

  function _updateVulnCount(count) {
    var text = String(count || 0);
    document.querySelectorAll("[data-scan-vuln-count]").forEach(function (el) {
      el.textContent = text;
    });
    var legacy = document.getElementById("scan-vuln-count");
    if (legacy) legacy.textContent = text;
    var legacyTbl = document.getElementById("scan-vuln-count-table");
    if (legacyTbl) legacyTbl.textContent = text;
  }

  function _updateStage(stage) {
    var el = document.getElementById("scan-stage-label");
    if (!el || !stage) return;
    var labels = {
      nmap_check: "Checking Nmap installation...",
      nmap_scan: "Running Nmap port & service discovery...",
      nmap_importing: "Importing Nmap observations...",
      zap_check: "Connecting to local OWASP ZAP API...",
      spider: "Spidering authorized target...",
      passive_scan: "Running passive web scan...",
      importing: "Importing findings...",
      complete: "Complete",
      failed: "Failed",
      timeout: "Timed out",
      cancelled: "Cancelled",
    };
    el.textContent = labels[stage] || String(stage);
  }

  function _updateProgress(progress) {
    var bar = document.getElementById("scan-progress-bar");
    var pct = document.getElementById("scan-progress-pct");
    if (!bar) return;
    if (progress === null || progress === undefined) {
      bar.style.display = "none";
      return;
    }
    var val = Math.max(0, Math.min(100, Number(progress) || 0));
    bar.style.display = "";
    bar.style.width = val + "%";
    if (pct) pct.textContent = val + "%";
  }

  function _showBanner(category, prefix, detail) {
    var el = document.getElementById("scan-progress-banner");
    if (!el) return;
    el.className = "flash " + category;
    el.textContent = "";

    var strong = document.createElement("strong");
    strong.textContent = prefix;
    el.appendChild(strong);

    var span = document.createElement("span");
    span.textContent = detail;
    el.appendChild(span);

    var link = document.createElement("a");
    link.href = window.location.href;
    link.textContent = "Refresh page";
    link.style.fontWeight = "600";
    link.style.marginLeft = "6px";
    el.appendChild(link);

    el.style.display = "flex";
    el.style.alignItems = "center";
    el.style.flexWrap = "wrap";
    el.style.gap = "4px";
  }

  window.startScanPolling = startScanPolling;
})();
