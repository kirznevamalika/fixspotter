const REPORT_PATH = "./report.enc.json";
const AAD = new TextEncoder().encode("fixspotter/kredio:v1");
const ITERATIONS = 600000;
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value, limit = 4000) => typeof value === "string" ? value.slice(0, limit) : "";
const list = (value) => Array.isArray(value) ? value : [];
const finite = (value) => (typeof value === "number" || typeof value === "string") && value !== "" && Number.isFinite(Number(value)) && Number(value) >= 0 ? Number(value) : null;
const count = (value) => finite(value) === null ? "N/A" : new Intl.NumberFormat("ru-RU").format(Number(value));
const money = (value) => finite(value) === null ? "N/A" : new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(Number(value));

class ReportAccessError extends Error {}

function fromBase64(value, expectedLength = null) {
  if (typeof value !== "string" || !value || value.length > MAX_FILE_BYTES * 1.4 || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new ReportAccessError("Файл отчёта повреждён. Попробуйте обновить страницу позже.");
  }
  let bytes;
  try {
    bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  } catch {
    throw new ReportAccessError("Файл отчёта повреждён. Попробуйте обновить страницу позже.");
  }
  if ((expectedLength !== null && bytes.length !== expectedLength) || bytes.length > MAX_FILE_BYTES) {
    throw new ReportAccessError("Файл отчёта имеет неподдерживаемый формат.");
  }
  return bytes;
}

export async function decryptEnvelope(envelope, password, cryptoProvider = globalThis.crypto) {
  if (!cryptoProvider?.subtle) throw new ReportAccessError("Для открытия отчёта нужен современный браузер и защищённое HTTPS-соединение.");
  if (!isObject(envelope) || envelope.version !== 1 || envelope.algorithm !== "AES-GCM" || envelope.kdf !== "PBKDF2-SHA256" || envelope.iterations !== ITERATIONS) {
    throw new ReportAccessError("Версия файла отчёта не поддерживается. Обратитесь в FixSpotter.");
  }
  if (typeof password !== "string" || !password || password.length > 1024) throw new ReportAccessError("Введите пароль отчёта.");
  const salt = fromBase64(envelope.salt, 16);
  const iv = fromBase64(envelope.iv, 12);
  const ciphertext = fromBase64(envelope.ciphertext);
  if (ciphertext.length < 16) throw new ReportAccessError("Файл отчёта повреждён.");
  const passwordBytes = new TextEncoder().encode(password);
  let plaintext;
  try {
    const material = await cryptoProvider.subtle.importKey("raw", passwordBytes, "PBKDF2", false, ["deriveKey"]);
    const key = await cryptoProvider.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
      material, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
    );
    try {
      plaintext = await cryptoProvider.subtle.decrypt({ name: "AES-GCM", iv, additionalData: AAD, tagLength: 128 }, key, ciphertext);
    } catch {
      throw new ReportAccessError("Не удалось открыть отчёт. Проверьте пароль и попробуйте ещё раз. Если пароль верный, обновите страницу или обратитесь в FixSpotter.");
    }
    let payload;
    try {
      payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
    } catch {
      throw new ReportAccessError("Содержимое отчёта повреждено. Обратитесь в FixSpotter.");
    }
    if (!isObject(payload) || !isObject(payload.dashboard) || !isObject(payload.project)) throw new ReportAccessError("Содержимое отчёта имеет неподдерживаемый формат.");
    return payload;
  } finally {
    passwordBytes.fill(0);
    if (plaintext) new Uint8Array(plaintext).fill(0);
  }
}

function projectMetric(project, id) {
  return list(project.metrics).find((metric) => metric?.id === id) || {};
}

function operaScope(dashboard, snapshot = dashboard?.opera) {
  const campaignId = text(snapshot?.campaignId, 50);
  const coverage = dashboard?.coverage?.sources?.operaSpend;
  const missingIds = list(coverage?.missingCampaignIds).map((id) => text(id, 50)).filter(Boolean);
  const staleIds = list(coverage?.staleCampaignIds).map((id) => text(id, 50)).filter(Boolean);
  const notes = [];
  if (missingIds.length) notes.push("Нет снимка расхода кампаний " + missingIds.map((id) => "№" + id).join(", ") + ".");
  if (staleIds.length) notes.push("Снимки кампаний " + staleIds.map((id) => "№" + id).join(", ") + " старше 26 часов.");
  if (notes.length) notes.push("Общий расход Opera неизвестен.");
  return {
    campaignId,
    label: campaignId ? "Opera · №" + campaignId : "Opera",
    stale: staleIds.includes(campaignId),
    missingNote: notes.join(" "),
  };
}

function normalizeOpera(dashboard, snapshot, projectChannel, spend = snapshot.spend) {
  return {
    ...projectChannel,
    ...operaScope(dashboard, snapshot),
    collectedAt: snapshot.collectedAt || projectChannel.collectedAt || null,
    spend: finite(spend ?? projectChannel.spend_usd),
    clicks: finite(snapshot.clicks ?? projectChannel.network_clicks),
    impressions: finite(snapshot.impressions ?? projectChannel.network_impressions),
    impressionsDisplay: text(snapshot.impressionsDisplay, 40),
    payment: finite(projectChannel.payment_usd),
    budget: finite(snapshot.budget ?? projectChannel.total_budget_usd),
    statusLabel: text(snapshot.status || projectChannel.status_label) || "Состояние требует проверки",
    status: text(snapshot.status || projectChannel.observed_platform_status),
    warning: text(snapshot.warning || projectChannel.observed_platform_warning),
    periodBasis: text(snapshot.periodBasis || projectChannel.period?.basis),
    timezone: text(snapshot.timezone || projectChannel.period?.timezone),
    creatives: list(snapshot.creatives).length ? snapshot.creatives : list(projectChannel.creatives),
  };
}

export function normalizeModel(payload) {
  if (!isObject(payload?.dashboard) || !isObject(payload?.project)) throw new ReportAccessError("В отчёте отсутствуют данные проекта.");
  const dashboard = payload.dashboard;
  const project = payload.project;
  const kpis = isObject(dashboard.kpis) ? dashboard.kpis : {};
  const projectOpera = list(project.channels).find((channel) => channel?.id === "opera") || {};
  const projectOperaSecondary = list(project.channels).find((channel) => channel?.id === "opera_3186") || {};
  const projectMintegral = list(project.channels).find((channel) => channel?.id === "mintegral") || {};
  const opera = isObject(dashboard.opera) ? dashboard.opera : {};
  const operaSecondary = isObject(dashboard.operaSecondary) ? dashboard.operaSecondary : null;
  const appsFlyerAggregate = isObject(dashboard.appsflyerBrowserAggregate) ? dashboard.appsflyerBrowserAggregate : null;
  const mintegralCampaign = list(dashboard.campaigns).find((campaign) => campaign?.platform === "mintegral");
  const firstLoansVerified = kpis.firstLoans?.eventRegistrationVerified === true;
  const installAvailable = ["available", "verified", "complete"].includes(kpis.installs?.status);
  return {
    dashboard, project,
    opera: normalizeOpera(dashboard, opera, projectOpera, kpis.operaSpend?.value ?? opera.spend),
    operaSecondary: operaSecondary ? normalizeOpera(dashboard, operaSecondary, projectOperaSecondary) : null,
    operaAdditional: list(dashboard.operaAdditional).filter(isObject).map((snapshot) => normalizeOpera(dashboard, snapshot, {})),
    operaTotalSpend: kpis.operaSpend?.totalOperaSpendKnown ? finite(kpis.operaSpend.totalValue) : null,
    appsFlyerAggregate,
    mintegral: projectMintegral,
    mintegralCampaign,
    mintegralSpend: finite(kpis.networkSpend?.value),
    mintegralImpressions: finite(kpis.networkImpressions?.value),
    mintegralReport: dashboard.coverage?.sources?.mintegral,
    clicks: finite(appsFlyerAggregate?.traffic_total?.clicks ?? kpis.clicks?.value ?? projectMetric(project, "opera_appsflyer_clicks").value),
    installs: appsFlyerAggregate ? finite(appsFlyerAggregate.traffic_total?.installs) : installAvailable ? finite(kpis.installs?.value) : null,
    firstLoans: firstLoansVerified ? finite(kpis.firstLoans?.value) : null,
    firstLoansVerified,
    rows: list(dashboard.rows).filter(isObject),
  };
}

function csvCell(value) {
  let result = value === null || value === undefined || value === "" ? "N/A" : String(value);
  // Spreadsheet cells must not interpret campaign/creative text as a formula.
  if (/^[\s\u0000-\u001f]*[=+\-@]/.test(result)) result = "'" + result;
  return '"' + result.replaceAll('"', '""') + '"';
}

export function csvForDashboard(dashboard) {
  const verified = dashboard?.kpis?.firstLoans?.eventRegistrationVerified === true;
  const headers = ["Период / дата", "Дата проверки источника", "Часовой пояс", "Канал", "Кампания", "Креатив", "Клики AppsFlyer", "Установки AppsFlyer", "Подтверждённые первые займы", "Показы сети", "Клики сети", "Конверсии сети (не займы)", "Расход сети, USD", "Примечание"];
  const lines = [headers];
  for (const row of list(dashboard?.rows).filter(isObject)) {
    const afPresent = [row.afClicks, row.afInstalls, row.approvedLoanFirstQueryCount].some((value) => finite(value) !== null);
    const networkPresent = [row.networkImpressions, row.networkClicks, row.networkConversions, row.networkSpendUsd].some((value) => finite(value) !== null);
    const timestamps = [];
    if (afPresent) timestamps.push("AppsFlyer: " + (text(dashboard?.sourceUpdatedAt?.appsflyer) || "время не передано"));
    if (networkPresent) timestamps.push(text(row.platform) + ": " + (text(dashboard?.sourceUpdatedAt?.[row.platform]) || "время не передано"));
    lines.push([text(row.date), timestamps.join("; "), "UTC", text(row.platform), text(row.campaign), text(row.ad), finite(row.afClicks), finite(row.afInstalls), verified ? finite(row.approvedLoanFirstQueryCount) : null, finite(row.networkImpressions), finite(row.networkClicks), finite(row.networkConversions), finite(row.networkSpendUsd), verified ? "Дневные данные; события — по когорте установок" : "Учёт первого займа не подтверждён; дневные данные и события по когорте не объединяются в конверсию"]);
  }
  for (const opera of [dashboard?.opera, dashboard?.operaSecondary, ...list(dashboard?.operaAdditional)].filter(isObject)) {
    const scope = operaScope(dashboard, opera);
    const campaign = [scope.campaignId ? "№" + scope.campaignId : "", text(opera.campaign) || text(opera.campaignKey)].filter(Boolean).join(" · ");
    lines.push(["Кампания на момент проверки", text(opera.collectedAt), text(opera.timezone), "Opera", campaign || "Кампания не указана", "Все креативы кампании", null, null, null, finite(opera.impressions), finite(opera.clicks), null, finite(opera.spend), ["Накопительный срез указанной кампании", scope.missingNote].filter(Boolean).join(". ")]);
  }
  return "\ufeff" + lines.map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

function instant(value) {
  if (!value) return null;
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return null;
  return new Intl.DateTimeFormat("ru-RU", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" }).format(date) + " UTC";
}

function day(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return text(value, 40) || "N/A";
  const date = new Date(value + "T00:00:00Z");
  return Number.isFinite(date.getTime()) ? new Intl.DateTimeFormat("ru-RU", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }).format(date) : "N/A";
}

function element(tag, className = "", value = null) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== null) node.textContent = String(value);
  return node;
}

function miniMetric(label, value) {
  const node = element("div");
  node.append(element("span", "mini-label", label), element("span", "mini-value", value));
  return node;
}

function renderKpis(model, target) {
  target.replaceChildren();
  const aggregate = model.appsFlyerAggregate;
  const appsFlyerNote = aggregate ? `Кабинет AppsFlyer · ${day(aggregate.start_date)} – ${day(aggregate.end_date)} UTC` : "Агентский срез AppsFlyer";
  const operaSpend = model.operaTotalSpend ?? model.opera.spend;
  const spendLabel = model.operaTotalSpend === null ? "Расход " + model.opera.label : "Общий расход Opera";
  const metrics = [
    [spendLabel, money(operaSpend), ["По кабинету Opera · на момент проверки", model.opera.missingNote].filter(Boolean).join(". "), true],
    ["Клики AppsFlyer", count(model.clicks), appsFlyerNote, false],
    ["Установки AppsFlyer", count(model.installs), model.installs === null ? "Числовые данные пока недоступны" : appsFlyerNote, false],
    ["Первые займы", model.firstLoansVerified ? count(model.firstLoans) : "Не подтверждены", model.firstLoansVerified ? "Событие первого выданного займа" : "N/A · учёт события ещё нужно подтвердить", false],
  ];
  for (const [label, value, note, featured] of metrics) {
    const card = element("article", "kpi-card" + (featured ? " featured" : ""));
    card.append(element("h2", "kpi-label", label), element("p", "kpi-value" + (value.length > 12 ? " text-value" : ""), value), element("p", "kpi-note", note));
    target.append(card);
  }
}

function channelHead(name, subtitle, status, type, className) {
  const head = element("div", "channel-head");
  const title = element("div", "channel-title");
  title.append(element("h3", "", name), element("p", "channel-subtitle", subtitle));
  head.append(element("div", "channel-logo " + className, className === "opera" ? "O" : "M"), title, element("span", "pill " + type, status));
  return head;
}

function renderOperaCard(snapshot, detail) {
  const card = element("article", "channel-card");
  const active = snapshot.status.toLowerCase() === "delivering";
  const underDelivery = snapshot.warning.toLowerCase() === "under-delivery";
  const knownStatus = active ? (underDelivery ? "Реклама идёт, темп ниже планового" : "Реклама идёт") : snapshot.statusLabel;
  const status = snapshot.stale ? "Последний статус: " + knownStatus : knownStatus;
  card.append(channelHead(snapshot.label, "Нативная реклама · ЮАР · срез кампании", status, active && !underDelivery && !snapshot.stale ? "positive" : "caution", "opera"));
  const stats = element("div", "channel-metrics");
  const impressions = snapshot.impressions === null && snapshot.impressionsDisplay ? snapshot.impressionsDisplay : count(snapshot.impressions);
  stats.append(miniMetric("Расход площадки", money(snapshot.spend)), miniMetric("Клики площадки", count(snapshot.clicks)), miniMetric("Показы", impressions));
  card.append(stats);
  if (detail) card.append(element("p", "channel-detail", detail));
  if (snapshot.payment !== null || snapshot.budget !== null) {
    const amounts = [];
    if (snapshot.payment !== null) amounts.push("Оплачено по кампании " + money(snapshot.payment));
    if (snapshot.budget !== null) amounts.push("Бюджет " + money(snapshot.budget));
    card.append(element("p", "channel-detail", amounts.join(" · ")));
  }
  if (snapshot.creatives.length) {
    const creativeParts = snapshot.creatives.slice(0, 6).map((creative) => {
      const name = text(creative.name, 150);
      const namedNumber = name.match(/(?:^|_)N(\d+)(?:_|$)/i);
      const label = text(creative.label, 150) || (namedNumber ? "N" + namedNumber[1] : name) || "Креатив";
      const state = text(creative.status, 100);
      return label + ": " + count(creative.clicks ?? creative.network_clicks) + " кликов площадки" + (state ? " (" + state + ")" : "");
    });
    card.append(element("p", "channel-detail", creativeParts.join(" · ")));
  }
  card.append(element("p", "channel-time", "Проверено " + (instant(snapshot.collectedAt) || "время проверки не передано") + (snapshot.timezone ? " · период площадки " + snapshot.timezone : "")));
  return card;
}

function renderChannels(model, target) {
  target.replaceChildren();
  const operaDetail = model.operaTotalSpend === null ? model.opera.missingNote : "Общий расход Opera " + money(model.operaTotalSpend) + ".";
  target.append(renderOperaCard(model.opera, operaDetail));
  if (model.operaSecondary) target.append(renderOperaCard(model.operaSecondary));
  for (const snapshot of model.operaAdditional) target.append(renderOperaCard(snapshot));

  const mt = model.mintegral;
  const mtStatus = text(model.mintegralCampaign?.status);
  const running = mtStatus.toLowerCase() === "running";
  const statusText = running ? "Кампания работает" : text(model.mintegralCampaign?.statusLabel || mt.status_label) || "Состояние требует проверки";
  const mintegral = element("article", "channel-card");
  mintegral.append(channelHead("Mintegral", "Android · ЮАР", statusText, running ? "positive" : "caution", "mintegral"));
  const mtReport = model.mintegralReport;
  const deliveryStats = element("div", "channel-metrics");
  deliveryStats.append(miniMetric("Расход по отчёту", money(model.mintegralSpend)), miniMetric("Показы по отчёту", count(model.mintegralImpressions)));
  mintegral.append(deliveryStats);
  if (mtReport?.period) {
    const period = day(mtReport.period.from) + " — " + day(mtReport.period.to) + " UTC";
    mintegral.append(element("p", "channel-detail", period + (mtReport.complete === false ? " · данные неполные" : "")));
  }
  const mtStatusTime = instant(model.mintegralCampaign?.statusUpdatedAt);
  if (mtStatusTime) mintegral.append(element("p", "channel-time", "Статус проверен " + mtStatusTime));
  const settings = isObject(mt.settings) ? mt.settings : {};
  const mtStats = element("div", "channel-metrics");
  mtStats.append(miniMetric("Ставка за 1000 показов", money(settings.bid_usd)), miniMetric("Дневной лимит", money(settings.daily_limit_usd)), miniMetric("Общий лимит", money(settings.total_limit_usd)));
  mintegral.append(mtStats);
  const checks = element("div", "check-list");
  for (const check of list(mt.readiness_checks).slice(0, 8)) {
    const passed = check.status === "passed";
    const chip = element("span", "check " + (passed ? "passed" : "pending"), (passed ? "✓ " : "• ") + text(check.label, 150));
    chip.title = text(check.text);
    checks.append(chip);
  }
  mintegral.append(checks);
  const dates = mt.scheduled_dates;
  if (isObject(dates)) mintegral.append(element("p", "channel-time", text(dates.label) || "Сроки запуска требуют подтверждения"));
  target.append(mintegral);
}

function renderSections(model, target) {
  target.replaceChildren();
  const titles = { done: "Сделано", ready: "Подготовлено к запуску", waiting_kredio: "Ждём от Кредио", next_actions: "Следующий шаг" };
  for (const [index, section] of list(model.project.sections).filter((value) => Object.hasOwn(titles, value?.id)).entries()) {
    const card = element("article", "project-card" + (section.id === "waiting_kredio" ? " waiting" : section.id === "next_actions" ? " next" : ""));
    const head = element("div", "project-card-head");
    head.append(element("span", "section-number", String(index + 1).padStart(2, "0")), element("h3", "", titles[section.id]));
    card.append(head);
    const items = element("ul", "item-list");
    for (const item of list(section.items).slice(0, 20)) {
      const li = element("li", "project-item");
      const title = element("p", "item-title");
      title.append(element("span", "item-dot"), element("span", "", text(item.title, 300)));
      li.append(title, element("p", "item-text", text(item.text)), element("p", "item-meta", [text(item.owner, 100), day(item.date)].filter(Boolean).join(" · ")));
      items.append(li);
    }
    card.append(items);
    target.append(card);
  }
}

function renderRows(model, target, empty) {
  target.replaceChildren();
  const rows = model.rows.slice(0, 2000);
  for (const row of rows) {
    const tr = element("tr");
    const ad = element("td");
    const campaign = list(model.dashboard.campaigns).find((item) => item?.key === row.campaignKey);
    const platform = row.platform === "opera" ? "Opera" : row.platform === "mintegral" ? "Mintegral" : text(row.platform, 80);
    const campaignLabel = text(campaign?.networkCampaignId, 50) ? "№" + text(campaign.networkCampaignId, 50) : text(row.campaign, 150) || text(row.campaignKey, 150);
    ad.append(element("span", "table-platform", [platform, campaignLabel].filter(Boolean).join(" · ")), element("span", "table-creative", text(row.ad, 500)));
    tr.append(element("td", "", day(row.date)), ad);
    for (const value of [count(row.afClicks), count(row.networkClicks), count(row.afInstalls), model.firstLoansVerified ? count(row.approvedLoanFirstQueryCount) : "N/A", money(row.networkSpendUsd)]) {
      tr.append(element("td", "numeric" + (value === "N/A" ? " na" : ""), value));
    }
    target.append(tr);
  }
  empty.hidden = rows.length > 0;
}

function renderNotes(model, target, sourceTime) {
  target.replaceChildren();
  const messages = new Set(list(model.project.data_notes).map((note) => text(note)).filter(Boolean));
  for (const warning of list(model.dashboard.warnings)) if (text(warning.message)) messages.add(text(warning.message));
  for (const note of [...messages].slice(0, 18)) target.append(element("li", "", note));
  const stamps = isObject(model.dashboard.sourceUpdatedAt) ? model.dashboard.sourceUpdatedAt : {};
  const operaTimes = [["Opera №3182", stamps.opera || model.opera.collectedAt]];
  if (model.operaSecondary) operaTimes.push(["Opera №3186", stamps.operaSecondary || model.operaSecondary.collectedAt]);
  const parts = [...operaTimes, ["AppsFlyer MCP", stamps.appsflyer], ["Mintegral", stamps.mintegral]];
  if (model.appsFlyerAggregate) parts.push(["Кабинет AppsFlyer", model.appsFlyerAggregate.collectedAt]);
  const timestamps = parts
    .map(([name, value]) => name + ": " + (instant(value) || "время получения не передано"));
  sourceTime.textContent = "Проверка источников — " + timestamps.join(" · ") + ". Время сборки отчёта не означает повторное получение данных.";
}

export function initializePortal() {
  const ids = ["access-panel", "dashboard-panel", "access-form", "report-password", "unlock-button", "access-error", "access-progress", "refresh-button", "csv-button", "logout-button", "report-title", "report-summary", "snapshot-time", "coverage-label", "report-message", "kpi-grid", "channel-grid", "project-sections", "details-body", "empty-table", "data-notes", "source-time"];
  const dom = Object.fromEntries(ids.map((id) => [id, document.getElementById(id)]));
  if (Object.values(dom).some((node) => !node)) return;
  let passwordInMemory = null;
  let decryptedPayload = null;
  let activeRequest = null;
  let generation = 0;
  let downloadUrl = null;

  const setBusy = (busy) => {
    dom["unlock-button"].disabled = busy;
    dom["refresh-button"].disabled = busy;
    dom["csv-button"].disabled = busy || !decryptedPayload;
    dom["access-form"].setAttribute("aria-busy", String(busy));
  };

  async function fetchPayload(password, signal) {
    let response;
    try {
      response = await fetch(new URL(REPORT_PATH, document.baseURI), { cache: "no-store", credentials: "omit", redirect: "error", signal });
    } catch (error) {
      if (error.name === "AbortError") throw error;
      throw new ReportAccessError("Не удалось загрузить отчёт. Проверьте соединение и попробуйте ещё раз.");
    }
    if (!response.ok) throw new ReportAccessError("Отчёт временно недоступен. Попробуйте позже или обратитесь в FixSpotter.");
    const content = await response.text();
    if (content.length > MAX_FILE_BYTES * 1.5) throw new ReportAccessError("Файл отчёта слишком большой для открытия.");
    let envelope;
    try { envelope = JSON.parse(content); } catch { throw new ReportAccessError("Файл отчёта повреждён. Попробуйте обновить страницу позже."); }
    return decryptEnvelope(envelope, password);
  }

  function render(payload) {
    const model = normalizeModel(payload);
    dom["report-title"].textContent = text(model.project.project, 200) || "Kredio · ЮАР";
    dom["report-summary"].textContent = text(model.project.summary?.text);
    dom["snapshot-time"].textContent = "Сборка отчёта: " + (instant(model.dashboard.updatedAt) || "время не передано");
    const coverage = model.dashboard.coverage?.requested;
    dom["coverage-label"].textContent = isObject(coverage) ? "Запрошенный период: " + day(coverage.from) + " — " + day(coverage.to) + " · UTC" : "Периоды источников указаны отдельно";
    renderKpis(model, dom["kpi-grid"]);
    renderChannels(model, dom["channel-grid"]);
    renderSections(model, dom["project-sections"]);
    renderRows(model, dom["details-body"], dom["empty-table"]);
    renderNotes(model, dom["data-notes"], dom["source-time"]);
  }

  function clearReport() {
    passwordInMemory = null;
    decryptedPayload = null;
    generation += 1;
    activeRequest?.abort();
    activeRequest = null;
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = null;
    dom["report-password"].value = "";
    dom["report-password"].removeAttribute("aria-invalid");
    for (const id of ["kpi-grid", "channel-grid", "project-sections", "details-body", "data-notes"]) dom[id].replaceChildren();
    for (const id of ["report-summary", "snapshot-time", "coverage-label", "report-message", "source-time", "access-progress", "access-error"]) dom[id].textContent = "";
    dom["report-title"].textContent = "Kredio · ЮАР";
    dom["access-error"].hidden = true;
    dom["dashboard-panel"].hidden = true;
    dom["access-panel"].hidden = false;
    setBusy(false);
  }

  dom["access-form"].addEventListener("submit", async (event) => {
    event.preventDefault();
    if (dom["unlock-button"].disabled) return;
    const candidate = dom["report-password"].value;
    if (!candidate) { dom["report-password"].focus(); return; }
    const attempt = ++generation;
    activeRequest?.abort();
    activeRequest = new AbortController();
    dom["access-error"].hidden = true;
    dom["report-password"].removeAttribute("aria-invalid");
    dom["access-progress"].textContent = "Открываем отчёт…";
    setBusy(true);
    try {
      const payload = await fetchPayload(candidate, activeRequest.signal);
      if (attempt !== generation) return;
      render(payload);
      decryptedPayload = payload;
      passwordInMemory = candidate;
      dom["report-password"].value = "";
      dom["access-progress"].textContent = "";
      dom["access-panel"].hidden = true;
      dom["dashboard-panel"].hidden = false;
      dom["report-title"].focus();
    } catch (error) {
      if (attempt !== generation || error.name === "AbortError") return;
      dom["access-error"].textContent = error instanceof ReportAccessError ? error.message : "Не удалось открыть отчёт. Попробуйте ещё раз или обратитесь в FixSpotter.";
      dom["access-error"].hidden = false;
      dom["access-progress"].textContent = "";
      dom["report-password"].setAttribute("aria-invalid", "true");
      dom["report-password"].focus();
    } finally { if (attempt === generation) setBusy(false); }
  });

  dom["refresh-button"].addEventListener("click", async () => {
    if (!passwordInMemory || dom["refresh-button"].disabled) return;
    const attempt = ++generation;
    activeRequest?.abort();
    activeRequest = new AbortController();
    setBusy(true);
    dom["report-message"].className = "report-message";
    dom["report-message"].textContent = "Проверяем обновления…";
    try {
      const payload = await fetchPayload(passwordInMemory, activeRequest.signal);
      if (attempt !== generation) return;
      render(payload);
      decryptedPayload = payload;
      dom["report-message"].textContent = "Показана последняя опубликованная версия. Даты проверки источников указаны в отчёте.";
    } catch (error) {
      if (attempt !== generation || error.name === "AbortError") return;
      dom["report-message"].className = "report-message error";
      dom["report-message"].textContent = "Обновление не удалось. На экране сохранён предыдущий отчёт. " + (error instanceof ReportAccessError ? error.message : "Попробуйте ещё раз позже.");
    } finally { if (attempt === generation) setBusy(false); }
  });

  dom["csv-button"].addEventListener("click", () => {
    if (!decryptedPayload) return;
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    const blob = new Blob([csvForDashboard(decryptedPayload.dashboard)], { type: "text/csv;charset=utf-8" });
    downloadUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = downloadUrl;
    const datePart = text(decryptedPayload.dashboard.updatedAt, 10).replace(/[^0-9-]/g, "") || "report";
    link.download = "kredio-" + datePart + ".csv";
    document.body.append(link);
    link.click();
    link.remove();
    const createdUrl = downloadUrl;
    setTimeout(() => { URL.revokeObjectURL(createdUrl); if (downloadUrl === createdUrl) downloadUrl = null; }, 1000);
  });
  dom["logout-button"].addEventListener("click", () => { clearReport(); dom["report-password"].focus(); });
  window.addEventListener("pagehide", clearReport);
  setBusy(false);
}

if (typeof document !== "undefined") initializePortal();
