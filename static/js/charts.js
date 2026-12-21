/**
 * static/js/charts.js
 * ====================
 * Dashboard & ML Insights charts using Chart.js (real DB data only).
 *
 * Developed by Bhimani Hub.
 */

(function () {
  "use strict";

  function initSeverityChart(counts, canvasId) {
    var ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === "undefined") return;

    var labels = ["Critical", "High", "Medium", "Low", "Informational"];
    var data = [
      counts["Critical"] || 0,
      counts["High"] || 0,
      counts["Medium"] || 0,
      counts["Low"] || 0,
      counts["Informational"] || 0,
    ];
    var colors = [
      "rgba(220, 38, 38, 0.88)",
      "rgba(255, 71, 87, 0.82)",
      "rgba(255, 179, 0, 0.85)",
      "rgba(41, 121, 255, 0.85)",
      "rgba(100, 116, 139, 0.78)",
    ];
    var borderColors = [
      "#dc2626",
      "#ff4757",
      "#ffb300",
      "#2979ff",
      "#64748b",
    ];

    new Chart(ctx, {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Findings",
            data: data,
            backgroundColor: colors,
            borderColor: borderColors,
            borderWidth: 1,
            borderRadius: 6,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: function (item) {
                var n = item.parsed.y;
                return " " + n + " finding" + (n === 1 ? "" : "s");
              },
            },
          },
        },
        scales: {
          x: {
            ticks: { color: "#9fb3cc" },
            grid: { color: "rgba(255,255,255,0.04)" },
          },
          y: {
            beginAtZero: true,
            ticks: { color: "#9fb3cc", stepSize: 1, precision: 0 },
            grid: { color: "rgba(255,255,255,0.06)" },
          },
        },
      },
    });
  }

  function initClusterChart(clusters, canvasId) {
    var ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === "undefined" || !clusters || !clusters.length) return;

    var labels = clusters.map(function (c) {
      return "C" + c.id + " (" + (c.top_terms || []).slice(0, 2).join(", ") + ")";
    });
    var sizes = clusters.map(function (c) {
      return c.size || 0;
    });
    var palette = [
      "rgba(0, 212, 255, 0.80)",
      "rgba(0, 230, 118, 0.78)",
      "rgba(41, 121, 255, 0.80)",
      "rgba(255, 179, 0, 0.80)",
      "rgba(156, 39, 176, 0.78)",
    ];

    new Chart(ctx, {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Findings in Cluster",
            data: sizes,
            backgroundColor: labels.map(function (_, i) {
              return palette[i % palette.length];
            }),
            borderRadius: 6,
            borderWidth: 0,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: function (item) {
                return " " + item.parsed.x + " item(s)";
              },
            },
          },
        },
        scales: {
          x: {
            beginAtZero: true,
            ticks: { color: "#9fb3cc", stepSize: 1, precision: 0 },
            grid: { color: "rgba(255,255,255,0.06)" },
          },
          y: {
            ticks: { color: "#e8edf5" },
            grid: { display: false },
          },
        },
      },
    });
  }

  window.initSeverityChart = initSeverityChart;
  window.initClusterChart = initClusterChart;
})();
