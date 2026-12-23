
    // عناصر اصلی صفحه
    const messageBox = document.getElementById("message");
    const sendButton = document.getElementById("send");
    const sendLabel = document.getElementById("send-label");
    const chatBox = document.getElementById("chat-box");
    const chatEmpty = document.getElementById("chat-empty");
    const cveList = document.getElementById("cve-list");
    const cveCount = document.getElementById("cve-count");
    const cveSummary = document.getElementById("cve-summary");
    const appStatus = document.getElementById("app-status");
    const appStatusText = document.getElementById("app-status-text");
    const reportButton = document.getElementById("report-btn");
    const baselineButton = document.getElementById("baseline-btn");
    const newChatButton = document.getElementById("new-chat-btn");
    const reportModal = document.getElementById("report-modal");
    const reportModalTitle = document.getElementById("report-modal-title");
    const reportJson = document.getElementById("report-json");
    const reportDownload = document.getElementById("report-download");
    const reportClose = document.getElementById("report-close");
    const agentChainText = document.getElementById("agent-chain-text");

    // برچسب‌ها و رنگ گروه‌ها
    const DECISION_LABELS = {
      confirmed: "تأیید شده",
      ruled_out: "رد شده",
      not_related: "نامرتبط",
      unknown: "نامشخص",
      pending: "در حال بررسی",
    };
    const GROUP_ORDER = ["confirmed", "unknown", "ruled_out", "not_related", "pending"];
    const GROUP_COLORS = {
      confirmed: "#34d399",
      unknown: "#94a3b8",
      ruled_out: "#fb7185",
      not_related: "#a78bfa",
      pending: "#60a5fa",
    };
    const PRECONDITION_LABELS = {
      satisfied: "تأییدشده",
      refuted: "ردشده",
      unknown: "نامشخص",
      not_applicable: "نامرتبط",
    };
    const PRECONDITION_CATEGORY_LABELS = {
      version: "نسخه",
      module: "ماژول فعال",
      config: "پیکربندی",
      endpoint: "Endpoint",
      access: "سطح دسترسی",
      other: "سایر",
    };
    const APPLICABILITY_LABELS = {
      high: "زیاد",
      medium: "متوسط",
      low: "کم",
      unknown: "نامشخص",
    };

    // وضعیت آخرین تحلیل: رکوردهای پیدا شده و تصمیم هر CVE
    let foundHits = [];
    let decisionByCve = {};
    let isBusy = false;
    let lastReport = null;
    let lastBaseline = null;
    let modalFileName = "report.json";
    let sessionId = null;   // شناسه نشست برای دورهای بعدی (پیام دوم به بعد)

    // دنباله ثابت فراخوانی ابزارها در پایین پنل چت (زیر دکمه تحلیل)
    function renderAgentChain(entries) {
      if (!agentChainText) return;
      const rows = (entries || []).slice()
        .sort((a, b) => (Number(a.seq) || 0) - (Number(b.seq) || 0));
      const steps = [];
      rows.forEach((entry) => {
        const name = entry.tool || entry.kind || "";
        if (!name) return;
        const last = steps[steps.length - 1];
        if (last && last.name === name) {
          last.count += 1;
          return;
        }
        steps.push({ name, count: 1 });
      });
      if (!steps.length) {
        agentChainText.textContent = "هنوز فراخوانی‌ای انجام نشده است";
        agentChainText.classList.add("empty");
        return;
      }
      const parts = steps.map((step) => (step.count > 1
        ? `${step.name} ×${step.count}` : step.name));
      agentChainText.textContent = parts.join(" → ");
      agentChainText.classList.remove("empty");
    }

    // شروع گفتگوی جدید: پاک کردن نشست، گفتگو و فهرست CVEها
    function startNewConversation() {
      sessionId = null;
      renderAgentChain([]);
      foundHits = [];
      decisionByCve = {};
      lastReport = null;
      lastBaseline = null;
      reportButton.disabled = true;
      baselineButton.disabled = true;
      cveCount.textContent = "0";
      cveSummary.innerHTML = "";
      cveList.innerHTML = `
        <div class="empty-state">
          <div class="icon">📚</div>
          <div>هنوز CVEای پیدا نشده است. یک پیام در بخش چت بفرستید.</div>
        </div>`;
      chatBox.innerHTML = `
        <div class="empty-state" id="chat-empty">
          <div class="icon">🛡️</div>
          <div>مثلاً بنویسید: «روی سرور من Apache HTTP Server 2.4.49 نصب است»</div>
        </div>`;
      closeReportModal();
      messageBox.focus();
    }
    newChatButton.addEventListener("click", startNewConversation);

    // نمایش مودال JSON (مشترک برای گزارش و بیس‌لاین)
    function openJsonModal(title, data, fileName) {
      if (!data) return;
      reportModalTitle.textContent = title;
      reportJson.textContent = JSON.stringify(data, null, 2);
      modalFileName = fileName;
      reportModal.classList.add("open");
    }

    // بستن مودال JSON
    function closeReportModal() {
      reportModal.classList.remove("open");
    }

    // دانلود محتوای JSON نمایش‌داده‌شده
    function downloadReport() {
      const text = reportJson.textContent;
      if (!text) return;
      const blob = new Blob([text], { type: "application/json" });
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = modalFileName;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(link.href);
    }

    reportButton.addEventListener("click", () => {
      if (!lastReport) return;
      const roundNo = lastReport.round || 1;
      const scenario = lastReport.scenario || "chat";
      openJsonModal("گزارش JSON (مطابق report.schema.json)", lastReport,
        `${scenario}_round_${roundNo}.json`);
    });
    baselineButton.addEventListener("click", () => {
      if (!lastBaseline) return;
      openJsonModal("خروجی بیس‌لاین قطعی (بدون LLM)", lastBaseline, "baseline.json");
    });
    reportClose.addEventListener("click", closeReportModal);
    reportDownload.addEventListener("click", downloadReport);
    reportModal.addEventListener("click", (event) => {
      if (event.target === reportModal) closeReportModal();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeReportModal();
    });

    // جلوگیری از تزریق HTML در متن‌های مدل
    function escapeHtml(text) {
      return String(text || "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;");
    }

    // ساخت HTML پیش‌نیازها (دسته + وضعیت + شاهد)
    function renderPreconditions(preconditions) {
      if (!preconditions || !preconditions.length) return "";
      const rows = preconditions.map((item) => {
        const status = item.status || "unknown";
        const statusLabel = PRECONDITION_LABELS[status] || status;
        const category = item.category || "other";
        const categoryLabel = PRECONDITION_CATEGORY_LABELS[category] || category;
        const evidence = (item.evidence || []).length
          ? `<span>— شاهد: ${escapeHtml(item.evidence.join("، "))}</span>` : "";
        return `
          <div class="precond">
            <span class="precond-cat">${escapeHtml(categoryLabel)}</span>
            <span class="precond-tag ${escapeHtml(status)}">${statusLabel}</span>
            <span>${escapeHtml(item.text)}</span>
            ${evidence}
          </div>`;
      }).join("");
      return `<div class="preconditions">${rows}</div>`;
    }

    // ساخت HTML بررسی‌های غیرمخرب (چه چیزی، کجا، معنای هر نتیجه)
    function renderChecks(checks) {
      if (!checks || !checks.length) return "";
      const rows = checks.map((item) => {
        const where = item.where ? ` <span class="check-where">کجا: ${escapeHtml(item.where)}</span>` : "";
        const ifTrue = item.expect_if_true ? ` | اگر درست: ${escapeHtml(item.expect_if_true)}` : "";
        const ifFalse = item.expect_if_false ? ` | اگر غلط: ${escapeHtml(item.expect_if_false)}` : "";
        const also = (item.also_resolves || []).length
          ? ` <span class="check-shared">— هم‌زمان روشن می‌کند: ${escapeHtml(item.also_resolves.join("، "))}</span>` : "";
        return `<div class="check-row"><span class="check-label">بررسی:</span> ${escapeHtml(item.action)}${where}${ifTrue}${ifFalse}${also}</div>`;
      }).join("");
      return `<div class="checks">${rows}</div>`;
    }

    // فهرست منابع ادغام‌شده یک CVE با لینک و توضیح سهم هر منبع + منبع مبنا
    function renderSources(hit, info) {
      const sources = Array.isArray(hit.sources) && hit.sources.length
        ? hit.sources
        : (hit.source_name || hit.source_url
          ? [{ source: hit.source_name, url: hit.source_url, basis: true }] : []);
      if (!sources.length) return `<span>${escapeHtml(hit.source_name) || "منبع نامشخص"}</span>`;
      const basisName = (info && info.basis_source) || hit.basis_source
        || ((sources.find((s) => s.basis) || {}).source) || "";
      const items = sources.map((src) => {
        const name = src.source || "منبع";
        const isBasis = Boolean(src.basis) || (basisName && name === basisName);
        const label = escapeHtml(name);
        const tips = [];
        if (isBasis) tips.push("منبع مبنا (معتبرترین منبع و مبنای تحلیل)");
        if (src.type) tips.push(`نوع: ${src.type}`);
        if (src.cvss_score != null) tips.push(`CVSS ${src.cvss_score}`);
        if (src.severity) tips.push(`شدت ${src.severity}`);
        if (src.kev) tips.push("KEV");
        if (src.supports) tips.push(src.supports);
        const titleAttr = tips.length ? ` title="${escapeHtml(tips.join(" · "))}"` : "";
        const basisTag = isBasis ? `<span class="source-basis">(مبنا)</span>` : "";
        return src.url
          ? `<a href="${escapeHtml(src.url)}" target="_blank" rel="noopener"${titleAttr}>${label} ↗</a>${basisTag}`
          : `<span${titleAttr}>${label}</span>${basisTag}`;
      }).join(" · ");
      const basisText = basisName
        ? ` <span class="basis-mark">— منبع مبنا: ${escapeHtml(basisName)}</span>` : "";
      return `<div class="source-list"><b>منابع (${sources.length}):</b> ${items}${basisText}</div>`;
    }

    // نمایش تناقض‌های منابع (قطعی + گزارش مدل) در کارت CVE
    function renderSourceConflicts(hit, info) {
      const infoConflicts = Array.isArray(info && info.conflicts) ? info.conflicts : [];
      const hitConflicts = Array.isArray(hit.source_conflicts) ? hit.source_conflicts : [];
      const conflicts = infoConflicts.length ? infoConflicts : hitConflicts;
      if (!conflicts.length) return "";
      const rows = conflicts.map((conflict) => {
        const between = (conflict.between || []).map(escapeHtml).join("، ");
        return `<div class="conflict-row"><b>${escapeHtml(conflict.about || "تناقض منابع")}</b>`
          + `${between ? ` — بین ${between}` : ""}: ${escapeHtml(conflict.explanation || "")}</div>`;
      }).join("");
      return `<div class="source-conflicts">`
        + `<div class="source-conflicts-head">⚠ تناقض منابع</div>${rows}</div>`;
    }

    // ساخت HTML یک رکورد CVE (احتمال صدق، اثر، چرا، رتبه، امتیاز)
    function renderCveItem(hit) {
      const info = decisionByCve[hit.cve_id] || {};
      const decision = info.decision || "pending";
      const label = DECISION_LABELS[decision] || decision;
      const score = hit.cvss_score != null ? `CVSS ${hit.cvss_score}` : "";
      const kevChip = hit.kev ? `<span class="kev-chip" title="در فهرست KEV سی‌آی‌اس‌ای (استفاده فعال در دنیای واقعی)">KEV ⚑</span>` : "";
      const reason = info.reason || "";
      const decided = Boolean(info.decision);
      const rank = Number.isInteger(info.rank) ? `<span class="rank-chip">رتبه #${info.rank}</span>` : "";
      const probLabel = APPLICABILITY_LABELS[info.applicability] || "نامشخص";
      const probValue = typeof info.applicability_score === "number"
        ? `${Math.round(info.applicability_score * 100)}٪` : "—";
      const impact = info.impact ? escapeHtml(info.impact) : "—";
      const scoreValue = typeof info.score === "number" ? info.score.toFixed(2) : "—";
      const riskValue = typeof info.risk_score === "number" ? `${info.risk_score}/10` : "—";
      const metrics = decided ? `
          <div class="cve-metrics">
            <span class="metric-chip"><b>احتمال صدق</b> ${escapeHtml(probLabel)} (${probValue})</span>
            <span class="metric-chip"><b>امتیاز</b> ${scoreValue}</span>
            <span class="metric-chip"><b>ریسک</b> ${riskValue}</span>
            <span class="metric-chip metric-impact"><b>اثر</b> ${impact}</span>
          </div>` : "";
      return `
        <article class="cve-card">
          <div class="cve-top">
            <div>
              <div class="cve-id">${escapeHtml(hit.cve_id)}</div>
              <div class="cve-title">${escapeHtml(hit.title)}</div>
            </div>
            <div class="cve-badges">
              ${rank}
              <span class="badge ${escapeHtml(decision)}">${label}</span>
            </div>
          </div>
          ${metrics}
          ${reason ? `<div class="cve-reason">چرا: ${escapeHtml(reason)}</div>` : ""}
          ${renderSourceConflicts(hit, info)}
          ${renderPreconditions(info.preconditions)}
          ${renderChecks(info.checks)}
          <details class="cve-details">
            <summary>توضیحات</summary>
            <p>${escapeHtml(hit.description)}</p>
          </details>
          <div class="cve-foot">
            ${score ? `<span class="cvss-chip">${escapeHtml(score)}</span>` : ""}
            ${kevChip}
            ${renderSources(hit, info)}
          </div>
        </article>`;
    }

    // نمایش CVEها (گروه‌بندی‌شده) — بلافاصله بعد از جستجو
    function renderCveList() {
      cveCount.textContent = foundHits.length;
      if (!foundHits.length) {
        cveSummary.innerHTML = "";
        cveList.innerHTML = `
          <div class="empty-state">
            <div class="icon">📚</div>
            <div>هنوز CVEای پیدا نشده است. یک پیام در بخش چت بفرستید.</div>
          </div>`;
        return;
      }

      const groups = {};
      GROUP_ORDER.forEach((key) => { groups[key] = []; });
      foundHits.forEach((hit) => {
        const decision = (decisionByCve[hit.cve_id] || {}).decision || "pending";
        (groups[decision] || groups.pending).push(hit);
      });
      // مرتب‌سازی داخل هر گروه بر اساس رتبه (سپس شناسه CVE)
      Object.values(groups).forEach((items) => {
        items.sort((a, b) => {
          const ia = decisionByCve[a.cve_id] || {};
          const ib = decisionByCve[b.cve_id] || {};
          const ra = Number.isInteger(ia.rank) ? ia.rank : 9999;
          const rb = Number.isInteger(ib.rank) ? ib.rank : 9999;
          return ra - rb || String(a.cve_id).localeCompare(String(b.cve_id));
        });
      });

      // نوار خلاصه شمارش وضعیت‌ها
      cveSummary.innerHTML = GROUP_ORDER
        .filter((key) => groups[key].length)
        .map((key) => `<span class="summary-chip ${key}">${DECISION_LABELS[key]}: ${groups[key].length}</span>`)
        .join("");

      cveList.innerHTML = GROUP_ORDER
        .filter((key) => groups[key].length)
        .map((key) => `
          <section class="cve-group">
            <div class="cve-group-head">
              <span class="dot" style="background:${GROUP_COLORS[key]}"></span>
              <span>${DECISION_LABELS[key]}</span>
              <span class="count">(${groups[key].length})</span>
            </div>
            ${groups[key].map(renderCveItem).join("")}
          </section>`)
        .join("");
    }

    // تغییر وضعیت هدر (آماده / در حال تحلیل)
    function setBusy(busy) {
      isBusy = busy;
      sendButton.disabled = busy;
      sendButton.classList.toggle("busy", busy);
      sendLabel.textContent = busy ? "در حال تحلیل..." : "تحلیل";
      appStatus.classList.toggle("busy", busy);
      appStatusText.textContent = busy ? "در حال تحلیل..." : "آماده";
    }

    // پردازش رویدادهای استریم و نمایش زنده آن‌ها
    async function runAnalysis(userMessage) {
      const emptyState = chatBox.querySelector("#chat-empty");
      if (emptyState) emptyState.remove();

      // ساخت بلوک‌های این پرسش
      const turn = document.createElement("div");
      turn.className = "turn";
      turn.innerHTML = `
        <div class="msg user-msg">
          <div class="msg-label">شما</div>
          <div>${escapeHtml(userMessage)}</div>
        </div>
        <div class="msg asset-card" style="display:none"></div>
        <div class="trace-card running">
          <div class="trace-head">
            <span class="trace-dot"></span>
            <span class="msg-label">توالی کار ایجنت — ابزارها و تصمیم‌ها</span>
            <span class="trace-current">در حال شروع…</span>
            <span class="trace-count"></span>
          </div>
          <div class="trace-list"></div>
        </div>
        <div class="stream-card">
          <div class="stream-head">
            <span class="stream-dot"></span>
            <span class="stream-label"></span>
          </div>
          <div class="stream-body"><div class="stream-view"></div></div>
        </div>
        <div class="final-card">
          <div class="msg-label">پاسخ نهایی</div>
          <div class="final-answer"></div>
          <div class="final-meta"></div>
        </div>
        <div class="checks-card">
          <div class="msg-label">بررسی‌های پیشنهادی برای مشخص شدن وضعیت</div>
          <div class="checks-intro">برای موارد نامشخص، این بررسی‌های غیرمخرب را انجام دهید و نتیجه را همین‌جا بنویسید:</div>
          <div class="checks-list"></div>
        </div>`;
      chatBox.appendChild(turn);
      chatBox.scrollTop = chatBox.scrollHeight;

      const assetCard = turn.querySelector(".asset-card");
      const traceCard = turn.querySelector(".trace-card");
      const traceList = turn.querySelector(".trace-list");
      const traceCurrent = turn.querySelector(".trace-current");
      const traceCount = turn.querySelector(".trace-count");
      const streamCard = turn.querySelector(".stream-card");
      const streamLabel = turn.querySelector(".stream-label");
      const streamBody = turn.querySelector(".stream-body");
      const streamView = turn.querySelector(".stream-view");
      const finalCard = turn.querySelector(".final-card");
      const finalAnswer = turn.querySelector(".final-answer");
      const finalMeta = turn.querySelector(".final-meta");
      const checksCard = turn.querySelector(".checks-card");
      const checksList = turn.querySelector(".checks-list");

      let currentStep = "";
      let phase = "";
      let hitsNoticeShown = false;

      // بافر کردن متن استریم و نوشتن در DOM حداکثر یک‌بار در هر فریم
      let pendingText = "";
      let flushScheduled = false;
      function flushLive() {
        flushScheduled = false;
        if (!pendingText) return;
        streamView.textContent += pendingText;
        pendingText = "";
        streamBody.scrollTop = streamBody.scrollHeight;
      }
      function appendLive(text) {
        streamCard.style.display = "block";
        pendingText += text;
        if (!flushScheduled) {
          flushScheduled = true;
          requestAnimationFrame(flushLive);
        }
      }

      // ---- بخش زرد: توالی کار ایجنت (ابزارها، تصمیم‌ها و کار جاری) ----
      const traceEntries = new Map();
      renderAgentChain([]);
      const TRACE_STATUS_LABELS = {
        running: "در حال اجرا",
        done: "انجام شد",
        error: "خطا",
      };

      function renderTraceEntry(entry) {
        if (!entry || !entry.id) return;
        traceEntries.set(entry.id, entry);
        const kind = entry.kind || "tool";
        const status = entry.status || "running";
        let statusLabel = TRACE_STATUS_LABELS[status] || status;
        if (status === "done" && kind === "think") statusLabel = "تصمیم";
        if (status === "done" && kind === "done") statusLabel = "پایان";
        const detailHtml = entry.detail
          ? `<div class="trace-detail">${escapeHtml(entry.detail)}</div>` : "";
        const callHtml = entry.call
          ? `<div class="trace-call">↳ ${escapeHtml(entry.call)}</div>` : "";
        const resultHtml = entry.result
          ? `<div class="trace-result"><b>نتیجه:</b> ${escapeHtml(entry.result)}</div>` : "";
        const html = `
          <span class="trace-seq">${entry.seq ?? ""}</span>
          <div class="trace-main">
            <div class="trace-row">
              ${kind === "tool" && entry.tool
                ? `<span class="trace-tool">${escapeHtml(entry.tool)}</span>` : ""}
              <span class="trace-tool-label">${escapeHtml(entry.tool_label || "")}</span>
              <span class="trace-status ${escapeHtml(status)}">${statusLabel}</span>
            </div>
            <div class="trace-title">${escapeHtml(entry.title || "")}</div>
            ${callHtml}${detailHtml}${resultHtml}
          </div>`;
        let row = traceList.querySelector(`[data-trace-id="${entry.id}"]`);
        if (!row) {
          row = document.createElement("div");
          row.dataset.traceId = entry.id;
          traceList.appendChild(row);
        }
        row.className = `trace-item ${escapeHtml(kind)} ${escapeHtml(status)}`;
        row.innerHTML = html;
        traceCount.textContent = `${traceEntries.size} کار ثبت‌شده`;
        renderTraceChain();
        traceList.scrollTop = traceList.scrollHeight;
        chatBox.scrollTop = chatBox.scrollHeight;
      }

      // دنباله فشرده فراخوانی ابزارها در نوار ثابت زیر دکمه تحلیل
      function renderTraceChain() {
        renderAgentChain(Array.from(traceEntries.values()));
      }

      // نمایش «الان دارد چه‌کاری می‌کند» (کار جاری ایجنت)
      function setAgentState(state) {
        if (!state) return;
        const text = state.text || "";
        const kind = state.kind || "info";
        traceCard.classList.toggle("done", kind === "done");
        traceCard.classList.toggle("error", kind === "error");
        traceCard.classList.toggle("running", kind !== "done" && kind !== "error");
        traceCurrent.textContent = kind === "done" ? `✅ ${text}` : text;
        if (Array.isArray(state.tools) && state.tools.length) {
          traceCount.textContent = `ابزارهای استفاده‌شده: ${state.tools.join("، ")}`;
        }
        appStatusText.textContent = kind === "done" ? "تمام شد" : text;
        streamCard.style.display = "block";
        if (kind !== "done") streamLabel.textContent = text;
      }

      // نمایش عنوان مرحله در بلوک استریم
      function startStep(title) {
        currentStep = title;
        phase = "";
        flushLive();
        streamCard.style.display = "block";
        streamLabel.textContent = title;
        streamView.textContent += `\n\n── ${title} ──\n`;
        streamBody.scrollTop = streamBody.scrollHeight;
      }

      // نمایش کارت تحلیل اولیه
      function renderAsset(asset) {
        assetCard.style.display = "block";
        assetCard.innerHTML = `
          <div class="msg-label">تحلیل اولیه</div>
          <div class="asset-grid">
            <span class="fact-chip"><b>محصول</b> ${escapeHtml(asset.product || "نامشخص")}</span>
            <span class="fact-chip"><b>نسخه</b> ${escapeHtml(asset.version || "نامشخص")}</span>
            <span class="fact-chip"><b>توزیع</b> ${escapeHtml(asset.distro || "نامشخص")}</span>
            <span class="fact-chip"><b>اطمینان</b> ${escapeHtml(asset.confidence)}</span>
          </div>
          <div class="query-line">کوئری گسترش‌یافته جستجو: <code>${escapeHtml(asset.search_query)}</code></div>`;
      }

      // افزودن اعلان کوتاه
      function addNotice(text) {
        const notice = document.createElement("div");
        notice.className = "notice";
        notice.textContent = text;
        turn.insertBefore(notice, finalCard);
      }

      // اعلان پیدا شدن CVEها با لینک پیمایش
      function addHitsNotice(count) {
        if (hitsNoticeShown) return;
        hitsNoticeShown = true;
        const notice = document.createElement("div");
        notice.className = "notice";
        notice.innerHTML = `${count} CVE پیدا شد — <a href="#">مشاهده در بخش CVEها</a>`;
        notice.querySelector("a").addEventListener("click", (event) => {
          event.preventDefault();
          document.getElementById("panel-cves").scrollIntoView({ behavior: "smooth" });
        });
        turn.insertBefore(notice, finalCard);
      }

      // پردازش هر رویداد SSE
      function handleEvent(event) {
        if (event.type === "session") {
          sessionId = event.value || null;
        } else if (event.type === "resume") {
          const info = event.value || {};
          addNotice(`دور ${info.round || 2}: فهرست CVEها ثابت ماند؛ فقط ${info.unknown || 0} مورد نامشخص بازبینی می‌شود (${info.unchanged || 0} مورد بدون تغییر).`);
        } else if (event.type === "status") {
          streamCard.style.display = "block";
          streamLabel.textContent = event.value;
        } else if (event.type === "state") {
          setAgentState(event.value);
        } else if (event.type === "trace") {
          renderTraceEntry(event.value);
        } else if (event.type === "step") {
          startStep(event.value);
        } else if (event.type === "reasoning") {
          if (phase !== "reasoning") {
            phase = "reasoning";
            streamLabel.textContent = `${currentStep} — فکر مدل`;
            appendLive("\n");
          }
          appendLive(event.value);
        } else if (event.type === "content") {
          if (phase !== "content") {
            phase = "content";
            streamLabel.textContent = `${currentStep} — خروجی خام مدل`;
            appendLive("\n\n");
          }
          appendLive(event.value);
        } else if (event.type === "retry") {
          phase = "content";
          streamLabel.textContent = `${currentStep} — تلاش مجدد (JSON نامعتبر بود)`;
          appendLive("\n\n");
        } else if (event.type === "baseline") {
          lastBaseline = event.value;
          baselineButton.disabled = false;
        } else if (event.type === "asset") {
          renderAsset(event.value);
        } else if (event.type === "hits") {
          foundHits = event.value || [];
          decisionByCve = {};
          renderCveList();
          addHitsNotice(foundHits.length);
        } else if (event.type === "hits_added") {
          const added = event.value || [];
          if (added.length) {
            const known = new Set(foundHits.map((hit) => hit.cve_id));
            added.forEach((hit) => {
              if (!known.has(hit.cve_id)) {
                foundHits.push(hit);
                known.add(hit.cve_id);
              }
            });
            renderCveList();
            addNotice(`کوئری تکمیلی: ${added.length} CVE جدید به فهرست اضافه شد.`);
          }
        } else if (event.type === "decisions") {
          (event.value || []).forEach((item) => {
            decisionByCve[item.cve_id] = item;
          });
          renderCveList();
        } else if (event.type === "notice") {
          addNotice(event.value);
        } else if (event.type === "final") {
          const value = event.value || {};
          finalCard.style.display = "block";
          finalAnswer.textContent = value.answer || "";
          const metaParts = [];
          if (value.stop_reason) metaParts.push(`دلیل توقف: ${value.stop_reason}`);
          (value.contradictions || []).forEach((item) => {
            metaParts.push(`تناقض (${item.about}): ${item.explanation}`);
          });
          (value.notes || []).forEach((note) => metaParts.push(`یادداشت: ${note}`));
          finalMeta.textContent = metaParts.join("\n");

          // کارت آبی بررسی‌های پیشنهادی
          const nextChecks = value.next_checks || [];
          if (nextChecks.length) {
            checksCard.style.display = "block";
            checksList.innerHTML = nextChecks.map((check) => `
              <div class="check-card-item">
                <div class="check-card-head">
                  ${check.cve ? `<span class="check-card-cve">${escapeHtml(check.cve)}</span>` : ""}
                  ${(check.also_resolves || []).length
                    ? `<span class="badge shared">مشترک: ${escapeHtml(check.also_resolves.join("، "))}</span>`
                    : `<span class="badge pending">بررسی خواندنی</span>`}
                </div>
                <div class="check-card-action">${escapeHtml(check.action)}</div>
                ${check.where ? `<div class="check-card-where">کجا: ${escapeHtml(check.where)}</div>` : ""}
                <div class="check-card-outcomes">
                  ${check.expect_if_true ? `<span>اگر درست بود: ${escapeHtml(check.expect_if_true)}</span>` : ""}
                  ${check.expect_if_false ? `<span>اگر غلط بود: ${escapeHtml(check.expect_if_false)}</span>` : ""}
                </div>
              </div>`).join("");
          }

          (value.results || []).forEach((item) => {
            decisionByCve[item.cve_id] = item;
          });
          renderCveList();

          // گزارش JSON مطابق قالب: فعال کردن دکمه و ذخیره برای نمایش/دانلود
          if (value.report) {
            lastReport = value.report;
            reportButton.disabled = false;
          }
          if ((value.report_errors || []).length) {
            console.warn("report schema errors:", value.report_errors);
          }

          chatBox.scrollTop = chatBox.scrollHeight;
        } else if (event.type === "error") {
          const errorCard = document.createElement("div");
          errorCard.className = "error-card";
          errorCard.textContent = `خطا: ${event.value}`;
          turn.appendChild(errorCard);
          chatBox.scrollTop = chatBox.scrollHeight;
        }
      }

      // خواندن جریان SSE از پاسخ fetch
      const response = await fetch("/api/analyze/stream", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: userMessage, session_id: sessionId }),
      });
      if (!response.ok || !response.body) throw new Error(`HTTP ${response.status}`);

      const reader = response.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let boundary;
        while ((boundary = buffer.indexOf("\n\n")) !== -1) {
          const rawEvent = buffer.slice(0, boundary).trim();
          buffer = buffer.slice(boundary + 2);
          if (!rawEvent.startsWith("data:")) continue;
          handleEvent(JSON.parse(rawEvent.slice(5).trim()));
        }
      }
      traceCard.classList.remove("running");
    }

    // ارسال پیام
    async function submitMessage() {
      if (isBusy) return;
      const userMessage = messageBox.value.trim();
      if (!userMessage) return;
      messageBox.value = "";
      setBusy(true);
      try {
        await runAnalysis(userMessage);
      } catch (error) {
        const errorCard = document.createElement("div");
        errorCard.className = "error-card";
        errorCard.textContent = `خطا: ${error.message}`;
        chatBox.appendChild(errorCard);
        chatBox.scrollTop = chatBox.scrollHeight;
      } finally {
        setBusy(false);
        messageBox.focus();
      }
    }

    // ارسال با دکمه یا Enter (و Shift+Enter برای خط جدید)
    sendButton.addEventListener("click", submitMessage);
    messageBox.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.isComposing) return;
      if (event.shiftKey) return;   // Shift+Enter = خط جدید
      event.preventDefault();
      submitMessage();
    });
  