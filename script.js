const API = "";

const $ = (sel) => document.querySelector(sel);

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function timeAgo(ts) {
  const diff = Math.max(0, Date.now() / 1000 - ts);
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function charDiff(domain, brand) {
  const len = Math.max(domain.length, brand.length);
  let out = "";
  for (let i = 0; i < domain.length; i++) {
    const c = domain[i];
    const same = i < brand.length && brand[i] === c;
    out += `<span class="${same ? 'diff-char-ok' : 'diff-char-bad'}">${escapeHtml(c)}</span>`;
  }
  return out;
}

async function scanUrl(url) {
  const res = await fetch(`${API}/api/check`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  if (!res.ok) throw new Error("scan failed");
  return res.json();
}

function renderResult(data) {
  const panel = $("#resultPanel");
  panel.classList.remove("hidden");

  const verdictLabel = { phishing: "⚠ Phishing", suspicious: "⚑ Suspicious", legitimate: "✓ Legitimate" }[data.verdict];
  const brand = data.closest_legit_brand || "";
  const brandCore = brand.split(".")[0] || "";
  const domainCore = data.domain.split(".")[0] || "";

  let diffHtml = "";
  if (data.verdict !== "legitimate" && brand && data.brand_edit_distance > 0 && data.brand_edit_distance < 8) {
    diffHtml = `
      <div class="diff-block">
        <span class="diff-label">CHARACTER-LEVEL COMPARISON — flagged domain vs. closest known brand</span>
        ${charDiff(domainCore, brandCore)}<span class="diff-vs">vs.</span><span class="diff-brand">${escapeHtml(brandCore)}</span>
        <span style="color:var(--muted); margin-left:14px; font-size:0.75rem;">edit distance: ${data.brand_edit_distance}</span>
      </div>`;
  }

  panel.innerHTML = `
    <div class="result-card">
      <div class="result-top">
        <span class="verdict-badge verdict-${data.verdict}">${verdictLabel}</span>
        <span class="risk-score">Risk score <b>${data.risk_score}%</b></span>
      </div>
      <div style="font-family:var(--font-mono); font-size:0.85rem; color:var(--muted); word-break:break-all;">${escapeHtml(data.url)}</div>
      ${diffHtml}
      <div class="signal-grid">
        <div class="signal-chip"><span class="k">HTTPS</span><span class="v">${data.signals.https ? "yes" : "no"}</span></div>
        <div class="signal-chip"><span class="k">Suspicious keywords</span><span class="v">${data.signals.suspicious_keywords}</span></div>
        <div class="signal-chip"><span class="k">Hyphens in domain</span><span class="v">${data.signals.hyphens_in_domain}</span></div>
        <div class="signal-chip"><span class="k">Subdomain depth</span><span class="v">${data.signals.subdomain_count}</span></div>
        <div class="signal-chip"><span class="k">URL shortener</span><span class="v">${data.signals.uses_shortener ? "yes" : "no"}</span></div>
        <div class="signal-chip"><span class="k">Domain entropy</span><span class="v">${data.signals.domain_entropy}</span></div>
      </div>
      ${data.added_to_blockchain_registry ? `<div class="registry-note">→ High-confidence phishing: this domain was auto-written into the blockchain registry as a new block.</div>` : ""}
    </div>
  `;
}

$("#scanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("#urlInput").value.trim();
  if (!url) return;
  const btn = $("#scanBtn");
  btn.disabled = true; btn.textContent = "Scanning…";
  try {
    const data = await scanUrl(url);
    renderResult(data);
    await Promise.all([loadStats(), loadRegistry()]);
  } catch (err) {
    $("#resultPanel").classList.remove("hidden");
    $("#resultPanel").innerHTML = `<div class="result-card"><span class="verdict-badge verdict-phishing">Error</span> Could not reach the scanning API.</div>`;
  } finally {
    btn.disabled = false; btn.textContent = "Scan URL";
  }
});

document.querySelectorAll(".chip-btn").forEach((b) => {
  b.addEventListener("click", () => {
    $("#urlInput").value = b.dataset.fill;
    $("#scanForm").dispatchEvent(new Event("submit"));
  });
});

async function loadStats() {
  const res = await fetch(`${API}/api/stats`);
  const s = await res.json();
  $("#statTotal").textContent = s.total_checked;
  $("#statPhish").textContent = s.phishing_count;
  $("#statSuspicious").textContent = s.suspicious_count;
  $("#statRegistry").textContent = s.registry_size;

  const feed = $("#activityFeed");
  if (!s.recent_checks.length) {
    feed.innerHTML = `<div class="empty-state">No scans yet — try one above.</div>`;
  } else {
    feed.innerHTML = s.recent_checks.map((c) => `
      <div class="activity-row">
        <div class="activity-url">${escapeHtml(c.url)}</div>
        <div class="activity-meta">
          <span class="badge ${c.verdict}">${c.verdict}</span>
          <span class="activity-score">${c.risk_score}% · ${timeAgo(c.timestamp)}</span>
        </div>
      </div>
    `).join("");
  }
  updateChainStatus(s.integrity);
}

function updateChainStatus(integrity) {
  const dot = $("#chainStatus .dot");
  const text = $("#chainStatusText");
  if (!integrity || integrity.total_blocks === 0) {
    dot.className = "dot dot-pending";
    text.textContent = "registry empty — no blocks yet";
  } else if (integrity.valid) {
    dot.className = "dot dot-valid";
    text.textContent = `chain verified · ${integrity.total_blocks} blocks`;
  } else {
    dot.className = "dot dot-invalid";
    text.textContent = `⚠ chain broken at block #${integrity.broken_at_block}`;
  }
}

async function loadRegistry() {
  const res = await fetch(`${API}/api/registry`);
  const data = await res.json();
  const viz = $("#chainViz");
  if (!data.chain.length) {
    viz.innerHTML = `<div class="empty-state">No domains registered yet. High-confidence phishing scans are added automatically, or report one below.</div>`;
    return;
  }
  viz.innerHTML = data.chain.map((b) => `
    <div class="block-row">
      <div class="block-idx">#${b.idx}</div>
      <div class="block-body">
        <div class="block-domain">${escapeHtml(b.domain)}</div>
        <div class="block-meta">
          <span class="block-verdict ${b.verdict}">${b.verdict}</span>
          <span class="block-hash">hash ${b.block_hash.slice(0, 12)}…</span>
          <span class="block-time">${timeAgo(b.timestamp)}</span>
        </div>
      </div>
    </div>
  `).join("");
  updateChainStatus(data.integrity);
}

$("#verifyBtn").addEventListener("click", async () => {
  const res = await fetch(`${API}/api/registry`);
  const data = await res.json();
  updateChainStatus(data.integrity);
  const btn = $("#verifyBtn");
  const original = btn.textContent;
  btn.textContent = data.integrity.valid ? "✓ Chain valid" : "✗ Chain broken!";
  setTimeout(() => (btn.textContent = original), 2000);
});

$("#tamperBtn").addEventListener("click", async () => {
  const btn = $("#tamperBtn");
  btn.disabled = true; btn.textContent = "Simulating…";
  try {
    const res = await fetch(`${API}/api/registry/tamper-test`, { method: "POST" });
    const data = await res.json();
    if (data.error) {
      alert(data.error);
    } else {
      alert(
        `Tamper simulation on block #1:\n\n` +
        `While corrupted: valid=${data.while_tampered.valid} (broken at block ${data.while_tampered.broken_at_block})\n` +
        `After restore: valid=${data.after_restore.valid}\n\n` +
        `This is why a single quietly-edited row can't slip past the chain — every hash downstream depends on it.`
      );
    }
    await loadRegistry();
  } finally {
    btn.disabled = false; btn.textContent = "Simulate tamper attack";
  }
});

$("#reportForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const domain = $("#reportDomain").value.trim();
  const verdict = $("#reportVerdict").value;
  if (!domain) return;
  await fetch(`${API}/api/report`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain, verdict, reporter: "manual-analyst" }),
  });
  $("#reportDomain").value = "";
  await Promise.all([loadStats(), loadRegistry()]);
});

// Initial load
loadStats();
loadRegistry();
setInterval(() => { loadStats(); loadRegistry(); }, 15000);
