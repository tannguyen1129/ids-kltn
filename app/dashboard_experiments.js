(() => {
  const API_BASE = window.API_BASE || "";

  const textOrDash = (value) => {
    if (value === null || value === undefined || value === "") return "-";
    return String(value);
  };

  const numOrDash = (value, digits = 3) => {
    if (value === null || value === undefined || value === "") return "-";
    const n = Number(value);
    return Number.isFinite(n) ? n.toFixed(digits) : String(value);
  };

  const escapeHtml = (value) => textOrDash(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

  function policyToken(reason, key) {
    const text = String(reason || "");
    const token = `${key}=`;
    const start = text.indexOf(token);
    if (start === -1) return "";
    const after = text.slice(start + token.length);
    const end = after.indexOf(";");
    return (end === -1 ? after : after.slice(0, end)).trim();
  }

  function explainPolicyReason(item) {
    const reason = String(item?.policy_reason || "");
    if (!reason) return "-";

    const top1 = policyToken(reason, "untrusted_top1");
    const filterMode = policyToken(reason, "endpoint_filter_mode");
    const details = [];

    if (reason.includes("whitelist_match")) {
      details.push("Khớp whitelist nên không chặn.");
    } else if (reason.includes("binary_benign")) {
      details.push("Model nhị phân đánh giá benign.");
    } else if (reason.includes("no_signal_") || String(item?.predicted_label || "").toLowerCase() === "no_signal") {
      details.push("Live capture thiếu tín hiệu tấn công sau bước lọc endpoint nên hệ thống giữ benign/T0 để tránh phản ứng nhầm.");
    } else if (reason.includes("attack_confidence_below_0.70")) {
      details.push("Confidence attack dưới 0.70 nên giữ mức cảnh báo.");
    } else if (reason.includes("fallback_alert_only")) {
      if (top1) {
        details.push(`Top1 là ${top1} nhưng chưa đủ tin cậy, nên fallback về alert_only.`);
      } else {
        details.push("Không đủ điều kiện vào nhánh T2/T3 nên fallback về alert_only.");
      }
    } else if (reason.includes("t2_block_ip_label_match")) {
      details.push("Nhãn thuộc nhóm T2 chặn IP có kiểm soát.");
    } else if (reason.includes("t2_web_contain_label_match")) {
      details.push("Nhãn thuộc nhóm T2 cô lập tấn công web.");
    } else if (reason.includes("t2_dns_label_match")) {
      details.push("Nhãn thuộc nhóm T2 giảm thiểu DNS.");
    } else if (reason.includes("t3_dos_label_and_confidence")) {
      details.push("Nhãn DoS/DDoS và confidence cao, kích hoạt auto response T3.");
    } else if (reason.includes("t3_malware_label_and_confidence")) {
      details.push("Nhãn malware/botnet và confidence cao, kích hoạt auto response T3.");
    } else if (reason.includes("t3_lateral_label_and_confidence")) {
      details.push("Nhãn lateral movement và confidence cao, kích hoạt auto response T3.");
    }

    if (filterMode === "endpoint_pair") {
      details.push("Dữ liệu đã lọc theo cặp endpoint.");
    } else if (filterMode === "endpoint_any") {
      details.push("Dữ liệu đã lọc theo 1 trong 2 endpoint.");
    }
    return details.join(" ");
  }

  async function getJson(path) {
    const res = await fetch(`${API_BASE}${path}`);
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${path}`);
    return res.json();
  }

  async function postForm(path, fields) {
    const body = new FormData();
    for (const [key, value] of Object.entries(fields)) body.append(key, value);
    const res = await fetch(`${API_BASE}${path}`, { method: "POST", body });
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${path}`);
    return res.json();
  }

  function setKpi(id, value) {
    document.getElementById(id).textContent = textOrDash(value);
  }

  function buildRunsTable(items) {
    const tbody = document.getElementById("runs-tbody");
    tbody.innerHTML = "";
    for (const item of items) {
      const policyRaw = textOrDash(item.policy_reason);
      const policyWhy = explainPolicyReason(item);
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(item.run_id)}</td>
        <td>${escapeHtml(item.pcap_file)}</td>
        <td>${escapeHtml(item.expected_label)}</td>
        <td>${escapeHtml(item.predicted_label)}</td>
        <td>${escapeHtml(numOrDash(item.binary_confidence, 4))}</td>
        <td>${escapeHtml(item.threshold_level)}</td>
        <td>${escapeHtml(item.decision)}</td>
        <td title="${escapeHtml(policyRaw)}"><div class="policy-code">${escapeHtml(policyRaw)}</div><div class="policy-note">${escapeHtml(policyWhy)}</div></td>
        <td>${escapeHtml(item.playbook_id)}</td>
        <td>${escapeHtml(item.action_result)}</td>
        <td>${escapeHtml(item.processing_stage)}</td>
        <td>${escapeHtml(item.run_status)}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  function buildWhitelistTable(items) {
    const tbody = document.getElementById("whitelist-tbody");
    tbody.innerHTML = "";
    for (const item of items) {
      const tr = document.createElement("tr");
      const enabled = Number(item.enabled) === 1;
      tr.innerHTML = `
        <td>${textOrDash(item.id)}</td>
        <td>${textOrDash(item.value)}</td>
        <td>${textOrDash(item.value_type)}</td>
        <td>${textOrDash(item.reason)}</td>
        <td>${enabled ? "yes" : "no"}</td>
        <td><button class="secondary" data-rule-id="${item.id}" data-rule-enabled="${enabled ? "1" : "0"}">${enabled ? "Disable" : "Enable"}</button></td>
      `;
      tbody.appendChild(tr);
    }
  }

  let charts = {};

  function destroyChart(name) {
    if (charts[name]) charts[name].destroy();
  }

  function buildCharts(chartsData) {
    destroyChart("runsByScenario");
    destroyChart("latencyByScenario");
    destroyChart("labelsDistribution");
    destroyChart("actionSuccess");

    charts.runsByScenario = new Chart(document.getElementById("chart-runs-by-scenario"), {
      type: "bar",
      data: {
        labels: chartsData.runs_by_scenario.map(x => x.scenario),
        datasets: [{ label: "Runs", data: chartsData.runs_by_scenario.map(x => x.total_runs) }]
      }
    });

    charts.latencyByScenario = new Chart(document.getElementById("chart-latency-by-scenario"), {
      type: "bar",
      data: {
        labels: chartsData.latency_by_scenario.map(x => x.scenario),
        datasets: [
          { label: "Avg Detect", data: chartsData.latency_by_scenario.map(x => x.avg_detection_latency_sec) },
          { label: "Avg E2E", data: chartsData.latency_by_scenario.map(x => x.avg_end_to_end_latency_sec) }
        ]
      }
    });

    charts.labelsDistribution = new Chart(document.getElementById("chart-labels-distribution"), {
      type: "pie",
      data: {
        labels: chartsData.labels_distribution.map(x => x.predicted_label),
        datasets: [{ data: chartsData.labels_distribution.map(x => x.total) }]
      }
    });

    charts.actionSuccess = new Chart(document.getElementById("chart-action-success"), {
      type: "bar",
      data: {
        labels: chartsData.action_success.map(x => x.action),
        datasets: [
          { label: "Total", data: chartsData.action_success.map(x => x.total) },
          { label: "Success", data: chartsData.action_success.map(x => x.success) }
        ]
      }
    });
  }

  async function refresh() {
    const [summary, runs, chartsData, whitelist] = await Promise.all([
      getJson("/api/experiments/summary"),
      getJson("/api/experiments/runs?limit=100"),
      getJson("/api/experiments/charts"),
      getJson("/api/whitelist?include_disabled=true"),
    ]);

    const items = runs.items || [];
    const attackRuns = items.filter(x => (x.predicted_binary || "").toLowerCase() === "attack").length;
    const benignRuns = items.filter(x => (x.predicted_binary || "").toLowerCase() === "benign").length;
    const autoResp = items.filter(x => (x.threshold_level || "") === "T3").length;
    const actionSuccess = items.filter(x => (x.action_result || "").toLowerCase() === "success").length;
    const actionFailed = items.filter(x => (x.action_result || "").toLowerCase() === "failed").length;

    setKpi("kpi-total-runs", summary.total_runs ?? items.length);
    setKpi("kpi-benign-runs", benignRuns);
    setKpi("kpi-attack-runs", attackRuns);
    setKpi("kpi-auto-response", autoResp);
    setKpi("kpi-action-success", actionSuccess);
    setKpi("kpi-action-failed", actionFailed);

    buildRunsTable(items);
    buildWhitelistTable(whitelist.items || []);
    buildCharts(chartsData);
  }

  document.getElementById("whitelist-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    await postForm("/api/whitelist", {
      value: data.get("value"),
      reason: data.get("reason") || "trusted lab source",
      owner: "dashboard",
      enabled: "true",
    });
    form.reset();
    await refresh();
  });

  document.getElementById("whitelist-tbody").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-rule-id]");
    if (!button) return;
    const id = button.dataset.ruleId;
    const enabled = button.dataset.ruleEnabled === "1";
    await fetch(`${API_BASE}/api/whitelist/${id}/${enabled ? "disable" : "enable"}`, { method: "POST" });
    await refresh();
  });

  refresh();
  setInterval(refresh, 10000);
})();
