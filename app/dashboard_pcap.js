(() => {
  const API_BASE = window.API_BASE || "";

  const $ = (id) => document.getElementById(id);

  const textOrDash = (value) => {
    if (value === null || value === undefined || value === "") return "-";
    return String(value);
  };

  const numOrDash = (value, digits = 3, suffix = "") => {
    if (value === null || value === undefined || value === "") return "-";
    const n = Number(value);
    return Number.isFinite(n) ? `${n.toFixed(digits)}${suffix}` : String(value);
  };

  const escapeHtml = (value) => textOrDash(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

  async function getJson(path) {
    const res = await fetch(`${API_BASE}${path}`);
    if (!res.ok) throw new Error(`HTTP ${res.status} for ${path}`);
    return res.json();
  }

  async function uploadAndRun(form) {
    const body = new FormData(form);
    const executeAction = form.querySelector('[name="execute_action"]');
    body.set("execute_action", executeAction && executeAction.checked ? "true" : "false");

    const res = await fetch(`${API_BASE}/api/experiments/upload-and-run`, {
      method: "POST",
      body,
    });

    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = payload.detail || payload;
      throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail, null, 2));
    }
    return payload;
  }

  function badge(value) {
    const text = textOrDash(value);
    const lower = text.toLowerCase();
    let klass = "badge-ok";
    if (lower.includes("attack") || lower.includes("failed") || lower === "t3") klass = "badge-bad";
    if (lower.includes("review") || lower.includes("alert") || lower === "t1" || lower === "t2") klass = "badge-warn";
    return `<span class="badge ${klass}">${escapeHtml(text)}</span>`;
  }

  function setText(id, value) {
    $(id).textContent = textOrDash(value);
  }

  function policyToken(reason, key) {
    const text = String(reason || "");
    const token = `${key}=`;
    const start = text.indexOf(token);
    if (start === -1) return "";
    const after = text.slice(start + token.length);
    const end = after.indexOf(";");
    return (end === -1 ? after : after.slice(0, end)).trim();
  }

  function explainPolicyReason(run) {
    const reason = String(run?.policy_reason || "");
    if (!reason) return "-";

    const decision = String(run?.decision || "").toLowerCase();
    const threshold = String(run?.threshold_level || "").toUpperCase();
    const top1 = policyToken(reason, "untrusted_top1");
    const filterMode = policyToken(reason, "endpoint_filter_mode");

    const details = [];
    if (reason.includes("whitelist_match")) {
      details.push("Matched whitelist, so no blocking action was applied.");
    } else if (reason.includes("binary_benign")) {
      details.push("Binary model classified this run as benign.");
    } else if (reason.includes("no_signal_") || String(run?.predicted_label || "").toLowerCase() === "no_signal") {
      details.push("Live capture had insufficient attacker signal after endpoint filtering, so policy kept this run at benign/T0 to avoid false auto-response.");
    } else if (reason.includes("attack_confidence_below_0.70")) {
      details.push("Attack confidence is below 0.70, so policy stays at alert-only.");
    } else if (reason.includes("fallback_alert_only")) {
      if (top1) {
        details.push(`Top-1 multiclass label is ${top1}, but it is not trusted; policy falls back to alert-only.`);
      } else {
        details.push("Case does not meet T2/T3 policy rules, so fallback is alert-only.");
      }
    } else if (reason.includes("t2_block_ip_label_match")) {
      details.push("Label group maps to T2 block-ip controlled response.");
    } else if (reason.includes("t2_web_contain_label_match")) {
      details.push("Label group maps to T2 web containment response.");
    } else if (reason.includes("t2_dns_label_match")) {
      details.push("Label group maps to T2 DNS mitigation response.");
    } else if (reason.includes("t3_dos_label_and_confidence")) {
      details.push("DoS/DDoS label with high confidence triggers T3 auto response.");
    } else if (reason.includes("t3_malware_label_and_confidence")) {
      details.push("Malware/Botnet label with high confidence triggers T3 auto response.");
    } else if (reason.includes("t3_lateral_label_and_confidence")) {
      details.push("Lateral-movement label with high confidence triggers T3 auto response.");
    } else if (decision && threshold) {
      details.push(`Policy selected ${threshold} / ${decision}.`);
    }

    if (filterMode === "endpoint_pair") {
      details.push("Inference rows were filtered by endpoint pair before scoring.");
    } else if (filterMode === "endpoint_any") {
      details.push("Inference rows were filtered by either source or destination endpoint.");
    } else if (filterMode === "full_csv_fallback_zero_rows") {
      details.push("Endpoint filtering found zero rows, so policy used full CSV fallback.");
    }

    return details.join(" ");
  }

  function setLatest(run) {
    if (!run) {
      ["res-run-id", "res-status", "res-binary", "res-label", "res-confidence", "res-threshold", "res-decision", "res-policy-explain", "res-feature-latency", "res-inference-latency", "res-latency"].forEach((id) => setText(id, "-"));
      return;
    }
    setText("res-run-id", run.run_id);
    $("res-status").innerHTML = badge(run.run_status);
    $("res-binary").innerHTML = badge(run.predicted_binary);
    setText("res-label", run.predicted_label);
    setText("res-confidence", numOrDash(run.binary_confidence, 4));
    $("res-threshold").innerHTML = badge(run.threshold_level);
    setText("res-decision", run.decision);
    setText("res-policy-explain", explainPolicyReason(run));
    setText("res-feature-latency", numOrDash(run.feature_latency_sec, 3, "s"));
    setText("res-inference-latency", numOrDash(run.inference_latency_sec, 3, "s"));
    setText("res-latency", numOrDash(run.detection_latency_sec, 3, "s"));
  }

  function buildTable(items) {
    const tbody = $("runs-tbody");
    tbody.innerHTML = "";
    for (const item of items) {
      const policyRaw = textOrDash(item.policy_reason);
      const policyWhy = explainPolicyReason(item);
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td>${escapeHtml(item.run_id)}</td>
        <td>${escapeHtml(item.pcap_file)}</td>
        <td>${escapeHtml(item.scenario)}</td>
        <td>${escapeHtml(item.predicted_label)}</td>
        <td>${escapeHtml(numOrDash(item.binary_confidence, 4))}</td>
        <td>${badge(item.threshold_level)}</td>
        <td>${escapeHtml(item.decision)}</td>
        <td><div class="policy-main">${escapeHtml(policyRaw)}</div><div class="policy-note">${escapeHtml(policyWhy)}</div></td>
        <td>${escapeHtml(item.playbook_id)}</td>
        <td>${escapeHtml(item.action_result)}</td>
        <td>${escapeHtml(numOrDash(item.feature_latency_sec, 3, "s"))}</td>
        <td>${escapeHtml(numOrDash(item.inference_latency_sec, 3, "s"))}</td>
        <td>${escapeHtml(numOrDash(item.detection_latency_sec, 3, "s"))}</td>
        <td>${escapeHtml(item.processing_stage)}</td>
        <td>${badge(item.run_status)}</td>
      `;
      tbody.appendChild(tr);
    }
  }

  let charts = {};

  function destroyChart(name) {
    if (charts[name]) charts[name].destroy();
  }

  function buildCharts(chartsData) {
    destroyChart("labels");
    destroyChart("latency");

    charts.labels = new Chart($("chart-labels"), {
      type: "bar",
      data: {
        labels: chartsData.labels_distribution.map((x) => x.predicted_label),
        datasets: [{
          label: "Runs",
          data: chartsData.labels_distribution.map((x) => x.total),
          backgroundColor: "#2f7db6",
        }],
      },
      options: {
        plugins: { legend: { labels: { color: "#9ba8bd" } } },
        scales: {
          x: { ticks: { color: "#9ba8bd" }, grid: { color: "#172236" } },
          y: { ticks: { color: "#9ba8bd" }, grid: { color: "#172236" } },
        },
      },
    });

    charts.latency = new Chart($("chart-latency"), {
      type: "bar",
      data: {
        labels: chartsData.latency_by_scenario.map((x) => x.scenario),
        datasets: [
          {
            label: "Avg Feature",
            data: chartsData.latency_by_scenario.map((x) => x.avg_feature_latency_sec),
            backgroundColor: "#23a0d8",
          },
          {
            label: "Avg Inference",
            data: chartsData.latency_by_scenario.map((x) => x.avg_inference_latency_sec),
            backgroundColor: "#f2a900",
          },
          {
            label: "Avg Total",
            data: chartsData.latency_by_scenario.map((x) => x.avg_detection_latency_sec),
            backgroundColor: "#9b4268",
          },
        ],
      },
      options: {
        plugins: { legend: { labels: { color: "#9ba8bd" } } },
        scales: {
          x: { ticks: { color: "#9ba8bd" }, grid: { color: "#172236" } },
          y: { ticks: { color: "#9ba8bd" }, grid: { color: "#172236" } },
        },
      },
    });
  }

  async function refresh(preferredRunId = "") {
    const [summary, runs, chartsData] = await Promise.all([
      getJson("/api/experiments/summary"),
      getJson("/api/experiments/runs?limit=100"),
      getJson("/api/experiments/charts"),
    ]);

    const items = runs.items || [];
    const latest = preferredRunId ? items.find((x) => x.run_id === preferredRunId) || items[0] : items[0];

    setText("kpi-total-runs", summary.total_runs);
    setText("kpi-completed-runs", summary.completed_runs);
    setText("kpi-attack-runs", summary.attack_runs);
    setText("kpi-avg-feature", numOrDash(summary.avg_feature_latency_sec, 2, "s"));
    setText("kpi-avg-inference", numOrDash(summary.avg_inference_latency_sec, 2, "s"));
    setText("kpi-avg-detect", numOrDash(summary.avg_detection_latency_sec, 2, "s"));
    setText("kpi-latest-decision", latest?.decision);
    setText("kpi-latest-label", latest?.predicted_label);

    setLatest(latest);
    buildTable(items);
    buildCharts(chartsData);
  }

  $("pcap-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const button = $("run-button");
    const message = $("upload-message");
    const executeAction = form.querySelector('[name="execute_action"]');
    button.disabled = true;
    button.textContent = "Processing PCAP...";
    message.textContent = "Uploading file and running feature extraction / inference.";

    try {
      const payload = await uploadAndRun(form);
      const runId = payload.run_result?.run_id || "";
      message.textContent = runId
        ? `Completed run ${runId}. Result is shown on the right and in the recent runs table.`
        : "Completed. Refreshing recent runs.";
      form.reset();
      $("target-host").value = "target-01";
      if (executeAction) executeAction.checked = false;
      await refresh(runId);
    } catch (err) {
      message.textContent = `Failed: ${err.message}`;
    } finally {
      button.disabled = false;
      button.textContent = "Upload And Predict";
    }
  });

  $("refresh-button").addEventListener("click", () => refresh());

  refresh();
  setInterval(refresh, 15000);
})();
