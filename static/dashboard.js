/**
 * Renders two Chart.js charts on the admin dashboard with a modern Cyber-Defense theme.
 * Called with the stats JSON object passed from the template.
 */
function initCharts(stats) {
  if (typeof Chart === "undefined") return;

  // Global Chart.js dark-theme styling
  Chart.defaults.color = "#94a3b8";
  Chart.defaults.font.family = "'Inter', system-ui, sans-serif";

  // Custom tooltips
  const customTooltip = {
    backgroundColor: "rgba(13, 19, 33, 0.95)",
    titleColor: "#ffffff",
    bodyColor: "#cbd5e1",
    borderColor: "rgba(56, 189, 248, 0.3)",
    borderWidth: 1,
    padding: 10,
    boxPadding: 4,
    usePointStyle: true,
  };

  // --- Bar chart: events per endpoint ---
  const epCanvas = document.getElementById("endpointChart");
  if (epCanvas) {
    const epLabels = stats.by_endpoint.map(function(x) { return x.endpoint || "(none)"; });
    const epCounts = stats.by_endpoint.map(function(x) { return x.cnt; });

    new Chart(epCanvas, {
      type: "bar",
      data: {
        labels: epLabels,
        datasets: [{
          label: "Events Logged",
          data: epCounts,
          backgroundColor: "rgba(56, 189, 248, 0.75)",
          hoverBackgroundColor: "rgba(56, 189, 248, 1)",
          borderColor: "#38bdf8",
          borderWidth: 1,
          borderRadius: 6,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        plugins: {
          legend: { display: false },
          tooltip: customTooltip
        },
        scales: {
          x: {
            grid: { display: false },
            ticks: { color: "#94a3b8" }
          },
          y: {
            beginAtZero: true,
            grid: { color: "rgba(255, 255, 255, 0.05)" },
            ticks: { stepSize: 1, color: "#94a3b8" }
          }
        }
      }
    });
  }

  // --- Doughnut chart: decision breakdown ---
  const decCanvas = document.getElementById("decisionChart");
  if (decCanvas) {
    var decisionColorMap = {
      "SAFE":            "#10b981",
      "SUSPICIOUS":      "#f59e0b",
      "LIKELY_ATTACK":   "#f43f5e",
      "DEFINITE_ATTACK": "#e11d48",
    };

    var decLabels = stats.by_decision.map(function(x) { return x.decision; });
    var decCounts = stats.by_decision.map(function(x) { return x.cnt; });
    var decColors = decLabels.map(function(l) { return decisionColorMap[l] || "#64748b"; });

    new Chart(decCanvas, {
      type: "doughnut",
      data: {
        labels: decLabels,
        datasets: [{
          data: decCounts,
          backgroundColor: decColors,
          borderColor: "rgba(13, 19, 33, 0.8)",
          borderWidth: 2,
          hoverOffset: 6
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: true,
        cutout: "68%",
        plugins: {
          legend: {
            position: "bottom",
            labels: {
              boxWidth: 12,
              padding: 16,
              color: "#cbd5e1",
              font: { size: 12, weight: 500 }
            }
          },
          tooltip: customTooltip
        }
      }
    });
  }
}
