let alertsRaw = [];
let charts = {};
let selectedHostIp = null;

// util

function parseMinuteBucket(ts) {
  if (!ts) return "unknown";
  // keep just minute resolution
  return ts.toString().slice(0, 16);
}

function riskBucket(score) {
  const s = Number(score);
  if (!isFinite(s)) return "unknown";
  if (s <= 20) return "low";
  if (s <= 50) return "medium";
  if (s <= 80) return "high";
  return "critical";
}

function isTiIp(alert) {
  return Boolean(alert.ti_ip || alert.ti_match);
}

function isTiJa3(alert) {
  return Boolean(alert.ti_ja3 || alert.ja3_malicious || alert.ja3_blacklist);
}

function isSuricata(alert) {
  return Boolean(alert.suricata || alert.sig_id || alert.sig || alert.signature);
}

function isMlAnomaly(alert) {
  return Boolean(alert.ml_anomaly || alert.anomaly || alert.iforest_flag);
}

function alertTags(alert) {
  const tags = [];
  const bucket = riskBucket(alert.score);
  if (bucket === "high" || bucket === "critical") tags.push("HighRisk");
  if (isTiIp(alert)) tags.push("TI_IP");
  if (isTiJa3(alert)) tags.push("TI_JA3");
  if (isSuricata(alert)) tags.push("Suricata");
  if (isMlAnomaly(alert)) tags.push("ML_Anomaly");
  if (alert.ja3_malicious) tags.push("Suspicious_JA3");
  return tags;
}

function sourcesLabel(alert) {
  const src = [];
  if (isTiIp(alert)) src.push("TI_IP");
  if (isTiJa3(alert)) src.push("TI_JA3");
  if (isSuricata(alert)) src.push("Suricata");
  if (isMlAnomaly(alert)) src.push("ML");
  if (!src.length) src.push("Metadata");
  return src.join(", ");
}

function riskBadgeHtml(score) {
  const bucket = riskBucket(score);
  const val = Number(score).toFixed(0);
  let cls = "badge-risk-low";
  if (bucket === "medium") cls = "badge-risk-medium";
  else if (bucket === "high") cls = "badge-risk-high";
  else if (bucket === "critical") cls = "badge-risk-critical";
  return `<span class="badge ${cls}">${val}</span>`;
}

// KPI section

function updateKpis() {
  const total = alertsRaw.length;
  document.getElementById("kpiTotalAlerts").textContent = total;

  // treat total alerts as connections for now
  document.getElementById("kpiConnections").textContent = total;
  document.getElementById("kpiConnectionsTrend").textContent = "demo value";

  let highRisk = 0;
  const suspiciousIps = new Set();
  const ja3Set = new Set();
  let anomalies = 0;

  alertsRaw.forEach(a => {
    const s = Number(a.score);
    const bucket = riskBucket(s);
    if (bucket === "high" || bucket === "critical") highRisk += 1;

    const ip = a.ip || a.src_ip;
    const suspicious =
      bucket === "high" ||
      bucket === "critical" ||
      isTiIp(a) ||
      isTiJa3(a) ||
      isSuricata(a);
    if (ip && suspicious) suspiciousIps.add(ip);

    if (a.ja3) ja3Set.add(a.ja3);
    if (isMlAnomaly(a)) anomalies += 1;
  });

  document.getElementById("kpiHighRisk").textContent = highRisk;
  document.getElementById("kpiSuspiciousIps").textContent = suspiciousIps.size;
  document.getElementById("kpiNewJa3").textContent = ja3Set.size;
  document.getElementById("kpiAnomalies").textContent = anomalies;
}

// charts

function buildAlertsOverTimeChart() {
  const buckets = {};

  alertsRaw.forEach(a => {
    const key = parseMinuteBucket(a.timestamp || a.time);
    if (!buckets[key]) {
      buckets[key] = { total: 0, ti: 0, ml: 0, suri: 0 };
    }
    buckets[key].total += 1;
    if (isTiIp(a) || isTiJa3(a)) buckets[key].ti += 1;
    if (isMlAnomaly(a)) buckets[key].ml += 1;
    if (isSuricata(a)) buckets[key].suri += 1;
  });

  const labels = Object.keys(buckets).sort();
  const total = labels.map(k => buckets[k].total);
  const ti = labels.map(k => buckets[k].ti);
  const ml = labels.map(k => buckets[k].ml);
  const suri = labels.map(k => buckets[k].suri);

  const ctx = document.getElementById("chartAlertsOverTime");

  if (charts.alertsOverTime) charts.alertsOverTime.destroy();

  charts.alertsOverTime = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [
        { label: "Total", data: total },
        { label: "Threat intel", data: ti },
        { label: "ML anomalies", data: ml },
        { label: "Suricata", data: suri }
      ]
    },
    options: {
      responsive: true,
      interaction: { mode: "index", intersect: false },
      stacked: false,
      scales: {
        y: { beginAtZero: true }
      }
    }
  });
}

function buildRiskDistributionChart() {
  const buckets = { low: 0, medium: 0, high: 0, critical: 0 };

  alertsRaw.forEach(a => {
    const b = riskBucket(a.score);
    if (b in buckets) buckets[b] += 1;
  });

  const labels = Object.keys(buckets);
  const values = labels.map(k => buckets[k]);
  const ctx = document.getElementById("chartRiskDistribution");

  if (charts.riskDist) charts.riskDist.destroy();

  charts.riskDist = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Alert count",
          data: values
        }
      ]
    },
    options: {
      responsive: true,
      scales: {
        y: { beginAtZero: true }
      }
    }
  });
}

function buildTopIpsChart() {
  const scores = {};

  alertsRaw.forEach(a => {
    const ip = a.ip || a.src_ip;
    if (!ip) return;
    const s = Number(a.score) || 0;
    scores[ip] = (scores[ip] || 0) + s;
  });

  const entries = Object.entries(scores)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10);

  const labels = entries.map(e => e[0]);
  const values = entries.map(e => e[1]);
  const ctx = document.getElementById("chartTopIps");

  if (charts.topIps) charts.topIps.destroy();

  charts.topIps = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Cumulative risk",
          data: values
        }
      ]
    },
    options: {
      responsive: true,
      onClick: (evt, elems) => {
        if (!elems.length) return;
        const idx = elems[0].index;
        const ip = labels[idx];
        if (ip) selectHost(ip);
      },
      scales: {
        y: { beginAtZero: true }
      }
    }
  });
}

function buildTopJa3Chart() {
  const counts = {};
  alertsRaw.forEach(a => {
    if (!a.ja3) return;
    const suspicious =
      riskBucket(a.score) === "high" ||
      riskBucket(a.score) === "critical" ||
      isTiJa3(a);
    if (!suspicious) return;
    counts[a.ja3] = (counts[a.ja3] || 0) + 1;
  });

  const entries = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10);

  const labels = entries.map(e => e[0]);
  const values = entries.map(e => e[1]);
  const ctx = document.getElementById("chartTopJa3");

  if (charts.topJa3) charts.topJa3.destroy();

  charts.topJa3 = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        { label: "Alerts", data: values }
      ]
    },
    options: {
      responsive: true,
      scales: {
        x: {
          ticks: { display: false }
        },
        y: { beginAtZero: true }
      }
    }
  });
}

function buildAlertTypeChart() {
  const counts = {
    ti_ip: 0,
    ti_ja3: 0,
    suricata: 0,
    ml_only: 0,
    combined: 0
  };

  alertsRaw.forEach(a => {
    const hasTiIp = isTiIp(a);
    const hasTiJa3 = isTiJa3(a);
    const hasSuri = isSuricata(a);
    const hasMl = isMlAnomaly(a);
    const sources = [hasTiIp, hasTiJa3, hasSuri, hasMl].filter(Boolean).length;

    if (sources > 1) {
      counts.combined += 1;
    } else if (hasMl) {
      counts.ml_only += 1;
    } else if (hasSuri) {
      counts.suricata += 1;
    } else if (hasTiJa3) {
      counts.ti_ja3 += 1;
    } else if (hasTiIp) {
      counts.ti_ip += 1;
    }
  });

  const labels = Object.keys(counts);
  const values = labels.map(k => counts[k]);
  const ctx = document.getElementById("chartAlertTypes");

  if (charts.alertTypes) charts.alertTypes.destroy();

  charts.alertTypes = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        { data: values }
      ]
    },
    options: {
      responsive: true
    }
  });
}

// alerts table

function passesFilters(alert) {
  const search = document.getElementById("searchInput").value.trim().toLowerCase();
  const risk = document.getElementById("riskFilter").value;
  const onlyAnomaly = document.getElementById("onlyAnomaly").checked;

  if (onlyAnomaly && !isMlAnomaly(alert)) return false;

  if (risk !== "all") {
    if (riskBucket(alert.score) !== risk) return false;
  }

  if (search) {
    const fields = [
      alert.ip,
      alert.src_ip,
      alert.dst_ip,
      alert.ja3,
      alert.sni,
      alert.server_name,
      sourcesLabel(alert)
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    if (!fields.includes(search)) {
      return false;
    }
  }

  return true;
}

function buildAlertsTable() {
  const body = document.getElementById("alertsBody");
  body.innerHTML = "";

  alertsRaw.forEach(alert => {
    if (!passesFilters(alert)) return;

    const tr = document.createElement("tr");

    const ts = alert.timestamp || alert.time || "";
    const srcIp = alert.ip || alert.src_ip || "";
    const dstIp = alert.dst_ip || "";
    const ja3 = alert.ja3 || "";
    const sni = alert.sni || alert.server_name || "";
    const tags = alertTags(alert);

    tr.innerHTML = `
      <td>${ts}</td>
      <td class="alert-ip">${srcIp}</td>
      <td>${dstIp}</td>
      <td class="small text-truncate" style="max-width: 220px;">${ja3}</td>
      <td class="small text-truncate" style="max-width: 180px;">${sni}</td>
      <td>${riskBadgeHtml(alert.score)}</td>
      <td>${sourcesLabel(alert)}</td>
      <td>
        ${tags.map(t => `<span class="tag-chip">#${t}</span>`).join(" ")}
      </td>
    `;

    tr.addEventListener("click", () => {
      if (srcIp) selectHost(srcIp);
    });

    body.appendChild(tr);
  });
}

// CSV export

function exportCsv() {
  const rows = [];
  const header = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "ja3",
    "sni",
    "score",
    "sources",
    "tags"
  ];
  rows.push(header.join(","));

  alertsRaw.forEach(a => {
    if (!passesFilters(a)) return;
    const ts = a.timestamp || a.time || "";
    const src = a.ip || a.src_ip || "";
    const dst = a.dst_ip || "";
    const ja3 = a.ja3 || "";
    const sni = a.sni || a.server_name || "";
    const score = a.score != null ? a.score : "";
    const srcs = sourcesLabel(a);
    const tags = alertTags(a).join("|");
    const row = [ts, src, dst, ja3, sni, score, srcs, tags]
      .map(v => `"${String(v).replace(/"/g, '""')}"`)
      .join(",");
    rows.push(row);
  });

  const blob = new Blob([rows.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "alerts_export.csv";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// host analytics

function selectHost(ip) {
  selectedHostIp = ip;
  const hostEmpty = document.getElementById("hostEmpty");
  const hostPanel = document.getElementById("hostPanel");
  hostEmpty.classList.add("d-none");
  hostPanel.classList.remove("d-none");

  document.getElementById("hostIp").textContent = ip;

  const subset = alertsRaw.filter(a => (a.ip || a.src_ip) === ip);
  document.getElementById("hostTotalAlerts").textContent = subset.length;

  if (!subset.length) return;

  const times = subset.map(a => a.timestamp || a.time).sort();
  document.getElementById("hostFirstSeen").textContent = times[0];
  document.getElementById("hostLastSeen").textContent = times[times.length - 1];

  const destSet = new Set();
  const ja3Set = new Set();
  subset.forEach(a => {
    if (a.dst_ip) destSet.add(a.dst_ip);
    if (a.ja3) ja3Set.add(a.ja3);
  });
  document.getElementById("hostDestCount").textContent = destSet.size;
  document.getElementById("hostJa3Count").textContent = ja3Set.size;

  // risk timeline
  const buckets = {};
  subset.forEach(a => {
    const k = parseMinuteBucket(a.timestamp || a.time);
    if (!buckets[k]) buckets[k] = [];
    buckets[k].push(Number(a.score) || 0);
  });
  const labels = Object.keys(buckets).sort();
  const avg = labels.map(k => {
    const arr = buckets[k];
    const s = arr.reduce((acc, v) => acc + v, 0);
    return arr.length ? s / arr.length : 0;
  });

  if (charts.hostTimeline) charts.hostTimeline.destroy();
  charts.hostTimeline = new Chart(
    document.getElementById("chartHostTimeline"),
    {
      type: "line",
      data: {
        labels,
        datasets: [{ label: "Average risk", data: avg }]
      },
      options: {
        responsive: true,
        scales: { y: { beginAtZero: true } }
      }
    }
  );

  // destinations for host
  const destScore = {};
  subset.forEach(a => {
    if (!a.dst_ip) return;
    const s = Number(a.score) || 0;
    destScore[a.dst_ip] = (destScore[a.dst_ip] || 0) + s;
  });
  const destEntries = Object.entries(destScore)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8);
  const destLabels = destEntries.map(e => e[0]);
  const destValues = destEntries.map(e => e[1]);

  if (charts.hostDestinations) charts.hostDestinations.destroy();
  charts.hostDestinations = new Chart(
    document.getElementById("chartHostDestinations"),
    {
      type: "bar",
      data: {
        labels: destLabels,
        datasets: [{ label: "Cumulative risk", data: destValues }]
      },
      options: {
        responsive: true,
        scales: { y: { beginAtZero: true } }
      }
    }
  );

  // JA3 for host
  const ja3Count = {};
  subset.forEach(a => {
    if (!a.ja3) return;
    ja3Count[a.ja3] = (ja3Count[a.ja3] || 0) + 1;
  });
  const ja3Entries = Object.entries(ja3Count)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8);
  const ja3Labels = ja3Entries.map(e => e[0]);
  const ja3Values = ja3Entries.map(e => e[1]);

  if (charts.hostJa3) charts.hostJa3.destroy();
  charts.hostJa3 = new Chart(
    document.getElementById("chartHostJa3"),
    {
      type: "bar",
      data: {
        labels: ja3Labels,
        datasets: [{ label: "Alerts", data: ja3Values }]
      },
      options: {
        responsive: true,
        scales: {
          x: { ticks: { display: false } },
          y: { beginAtZero: true }
        }
      }
    }
  );
}

// nav highlight on scroll

function setupSidebarHighlight() {
  const links = document.querySelectorAll(".sidebar-link");
  const sections = Array.from(document.querySelectorAll(".section"));

  function onScroll() {
    const pos = window.scrollY;
    let activeId = null;
    sections.forEach(sec => {
      const rect = sec.getBoundingClientRect();
      const top = rect.top + window.scrollY;
      if (pos >= top - 120) {
        activeId = sec.id;
      }
    });
    if (!activeId) return;
    links.forEach(link => {
      if (link.getAttribute("href") === "#" + activeId) {
        link.classList.add("active");
      } else {
        link.classList.remove("active");
      }
    });
  }

  window.addEventListener("scroll", onScroll);
  onScroll();
}

// load and init

function refreshData() {
  fetch("/api/alerts")
    .then(r => r.json())
    .then(data => {
      alertsRaw = Array.isArray(data) ? data : [];
      updateKpis();
      buildAlertsOverTimeChart();
      buildRiskDistributionChart();
      buildTopIpsChart();
      buildTopJa3Chart();
      buildAlertTypeChart();
      buildAlertsTable();
      if (selectedHostIp) {
        selectHost(selectedHostIp);
      }
    })
    .catch(err => {
      console.error("Failed to load alerts", err);
    });
}

document.addEventListener("DOMContentLoaded", () => {
  // initial load
  refreshData();
  // periodic refresh
  setInterval(refreshData, 10000);

  document
    .getElementById("searchInput")
    .addEventListener("input", buildAlertsTable);
  document
    .getElementById("riskFilter")
    .addEventListener("change", buildAlertsTable);
  document
    .getElementById("onlyAnomaly")
    .addEventListener("change", buildAlertsTable);
  document
    .getElementById("downloadCsv")
    .addEventListener("click", exportCsv);

  setupSidebarHighlight();
});
