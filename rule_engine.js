/* =========================================================================
 * Looco's Campaign Studio — Rule Engine Frontend (rule_engine.js)
 * Zero external deps • Strictly XSS-safe DOM builders • Read-only SQL relay
 * ========================================================================= */
(function () {
  "use strict";

  const BACKEND_URL = "https://loocos-webhook.loocos-pizza.workers.dev/";
  const SESSION_KEY = "wacs_pages_session_token";
  const IMPORT_KEY = "wacs_re_import_phones";

  const $ = (id) => document.getElementById(id);
  const inr = (v) =>
    new Intl.NumberFormat("en-IN", { style: "currency", currency: "INR", maximumFractionDigits: 0 }).format(Number(v || 0));

  const BUILTIN_TEMPLATES = [
    { id: "win_back_30", name: "Win-Back (30+ Days)", category: "Retention", description: "Valuable customers who haven't ordered in over 30 days.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "recency_days", operator: ">", value: 30 }, { field: "total_spend", operator: ">=", value: 1000 }] },
    { id: "high_value_vips", name: "High-Value VIPs", category: "Loyalty", description: "Top spenders with lifetime spend of ₹3,000+ and 4+ orders.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "total_spend", operator: ">=", value: 3000 }, { field: "order_count", operator: ">=", value: 4, period: "all_time" }] },
    { id: "slipping_regulars", name: "Slipping Regulars", category: "Retention", description: "Repeat buyers whose recent 3-month orders dropped by 50%+.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "order_drop_ratio", operator: ">=", value: 0.5 }] },
    { id: "one_time_buyers", name: "One-Time Buyers", category: "Conversion", description: "Customers with exactly one order placed 14+ days ago.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "one_time_flag", operator: "==", value: 1 }, { field: "recency_days", operator: ">=", value: 14 }] },
    { id: "pizza_only_upsell", name: "Pizza-Only Upsell", category: "Upsell", description: "Customers who buy pizza without sides or drinks — great for combos.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "pizza_only_flag", operator: "==", value: 1 }] },
    { id: "weekend_fans", name: "Weekend Fans", category: "Behavior", description: "70%+ of their orders happen on Saturday or Sunday.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "weekend_ratio", operator: ">=", value: 0.7 }, { field: "order_count", operator: ">=", value: 2, period: "all_time" }] },
    { id: "late_night_fans", name: "Late-Night Cravers", category: "Behavior", description: "50%+ of their orders are placed at or after 9 PM.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "late_night_ratio", operator: ">=", value: 0.5 }] },
    { id: "delivery_only", name: "Delivery-Only", category: "Channel", description: "Customers who exclusively use delivery.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "delivery_only_flag", operator: "==", value: 1 }] },
    { id: "cash_to_upi", name: "Cash-Only → UPI", category: "Channel", description: "Customers who only pay cash — ideal for digital payment offers.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "cash_only_flag", operator: "==", value: 1 }] },
    { id: "payday_shoppers", name: "Payday Shoppers", category: "Timing", description: "50%+ of orders placed between the 1st and 5th of the month.", match_mode: "all", exclude_dnd: true, conditions: [{ field: "payday_order_ratio", operator: ">=", value: 0.5 }] },
  ];

  const FIELD_DEFS = [
    { key: "total_spend", label: "Total Spend (₹)", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">=", defaultVal: 1000 },
    { key: "avg_order_value", label: "Avg Order Value (₹)", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">=", defaultVal: 400 },
    { key: "order_count", label: "Order Count", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">=", defaultVal: 2, periods: ["all_time", "last_30_days", "last_60_days", "last_90_days", "current_month", "last_month"] },
    { key: "revenue", label: "Revenue in Period (₹)", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">=", defaultVal: 1000, periods: ["last_30_days", "last_60_days", "last_90_days", "current_month", "last_month", "all_time"] },
    { key: "frequency_per_month", label: "Orders / Month", kind: "number", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 2 },
    { key: "recency_days", label: "Days Since Last Order", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">", defaultVal: 30 },
    { key: "days_between_orders", label: "Avg Days Between Orders", kind: "number", ops: [">=", ">", "<=", "<"], defaultOp: "<=", defaultVal: 30 },
    { key: "weekend_ratio", label: "Weekend Order Share", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.7 },
    { key: "late_night_ratio", label: "Late-Night Share (9 PM+)", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.5 },
    { key: "payday_order_ratio", label: "Payday Share (1st–5th)", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.5 },
    { key: "order_drop_ratio", label: "Order Drop vs Prev 3M", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.5 },
    { key: "delivery_ratio", label: "Delivery Share", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.7 },
    { key: "cash_ratio", label: "Cash Payment Share", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.7 },
    { key: "digital_payment_ratio", label: "Digital Payment Share", kind: "percent", ops: [">=", ">", "<=", "<"], defaultOp: ">=", defaultVal: 0.5 },
    { key: "premium_pizza_orders", label: "Premium Pizza Orders", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: ">=", defaultVal: 1 },
    { key: "unique_category_count", label: "Unique Categories Bought", kind: "number", ops: [">=", ">", "<=", "<", "=="], defaultOp: "<=", defaultVal: 2 },
    { key: "one_time_flag", label: "One-Time Buyer", kind: "flag", ops: ["=="], defaultOp: "==", defaultVal: 1 },
    { key: "pizza_only_flag", label: "Pizza-Only Buyer", kind: "flag", ops: ["=="], defaultOp: "==", defaultVal: 1 },
    { key: "delivery_only_flag", label: "Delivery-Only Customer", kind: "flag", ops: ["=="], defaultOp: "==", defaultVal: 1 },
    { key: "cash_only_flag", label: "Cash-Only Customer", kind: "flag", ops: ["=="], defaultOp: "==", defaultVal: 1 },
    { key: "dnd_flag", label: "On DND List", kind: "flag", ops: ["=="], defaultOp: "==", defaultVal: 0 },
    { key: "category_name", label: "Purchased Category", kind: "category", ops: ["contains", "not_contains", "=="], defaultOp: "contains", defaultVal: "" },
    { key: "customer_locality", label: "Locality", kind: "locality", ops: ["contains", "not_contains", "=="], defaultOp: "contains", defaultVal: "" },
    { key: "customer_name", label: "Customer Name", kind: "text", ops: ["contains", "not_contains", "=="], defaultOp: "contains", defaultVal: "" },
    { key: "customer_phone", label: "Phone Number", kind: "text", ops: ["contains", "=="], defaultOp: "contains", defaultVal: "" },
  ];
  const FIELD_MAP = Object.fromEntries(FIELD_DEFS.map((f) => [f.key, f]));

  const ORDER_COL_MAP = {
    all_time: "order_count",
    last_30_days: "oc_30",
    last_60_days: "oc_60",
    last_90_days: "oc_90",
    current_month: "oc_cur",
    last_month: "oc_last",
  };
  const REV_COL_MAP = {
    all_time: "total_spend",
    last_30_days: "rev_30",
    last_60_days: "rev_60",
    last_90_days: "rev_90",
    current_month: "rev_cur",
    last_month: "rev_last",
  };
  const ALLOWED_COLS = new Set([
    "total_spend", "avg_order_value", "order_count", "frequency_per_month", "recency_days",
    "days_between_orders", "weekend_ratio", "late_night_ratio", "payday_order_ratio",
    "order_drop_ratio", "delivery_ratio", "cash_ratio", "digital_payment_ratio",
    "delivery_only_flag", "cash_only_flag", "one_time_flag", "pizza_only_flag",
    "premium_pizza_orders", "dnd_flag", "category_name", "unique_category_count",
    "customer_locality", "customer_name", "customer_phone", "last_order_date",
  ]);
  const ALLOWED_OPS = new Set([">=", ">", "<=", "<", "==", "=", "!=", "<>"]);

  const state = {
    token: "",
    username: "",
    isAdmin: false,
    ruleEngineEnabled: false,
    helperStatus: null,
    meta: null,
    schema: null,
    customDnt: [],
    savedRules: [],
    explore: { preset: "all", search: "", sortBy: "total_spend", sortDir: "desc", page: 1, perPage: 50, rows: [], total: 0, totalPages: 1 },
    drawer: { excludeDnd: true, minSpend: "", minRecency: "", orderMode: "", localities: [], categories: [] },
    rule: { rule_id: null, name: "", description: "", match_mode: "all", exclude_dnd: true, source_method: "templates", conditions: [] },
    preview: { page: 1, perPage: 25, total: 0, totalPages: 1, rows: [], totalValue: 0, avgAov: 0 },
    selectedOrderPhone: "",
    pairPollTimer: null,
    activeView: "explore",
    queryBusy: false,
  };

  /* ---------------- UI Helpers ---------------- */
  function toast(msg, type = "info") {
    const el = document.createElement("div");
    el.className = `toast ${type === "error" ? "toast-err" : type === "ok" ? "toast-ok" : ""}`;
    el.textContent = String(msg || "");
    $("reToastWrap").appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  function showErr(msg) {
    const box = $("reGlobalError");
    if (!msg) { box.classList.add("hidden"); box.textContent = ""; return; }
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(props).forEach(([k, v]) => {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "style") node.style.cssText = v;
      else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
      else if (v !== undefined && v !== null) node.setAttribute(k, String(v));
    });
    (Array.isArray(children) ? children : [children]).forEach((c) => {
      if (c !== null && c !== undefined) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    });
    return node;
  }

  function td(text, cls = "") {
    return el("td", cls ? { class: cls, text: String(text ?? "") } : { text: String(text ?? "") });
  }

  function badge(text, cls = "") {
    return el("span", { class: `badge ${cls}`, text: String(text) });
  }

  function sanitizeCsvCell(v) {
    const s = v === null || v === undefined ? "" : String(v);
    return s && "=+-@\t\r".includes(s[0]) ? `'${s}` : s;
  }

  function downloadCsv(filename, columns, rows) {
    const lines = [columns.map((c) => `"${sanitizeCsvCell(c).replace(/"/g, '""')}"`).join(",")];
    rows.forEach((r) => {
      const vals = Array.isArray(r) ? r : columns.map((c) => r[c]);
      lines.push(vals.map((v) => `"${sanitizeCsvCell(v).replace(/"/g, '""')}"`).join(","));
    });
    const blob = new Blob(["\uFEFF" + lines.join("\r\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function sendPhonesToCampaign(ruleName, phones, opts = {}) {
    const clean = Array.from(new Set(phones.map((p) => String(p || "").replace(/\D+/g, "")).filter((d) => d.length >= 7)));
    if (!clean.length) { toast("No matching phone numbers to send.", "error"); return; }
    try {
      localStorage.setItem(IMPORT_KEY, JSON.stringify({
        rule_name: ruleName || "Rule Engine Segment",
        phones: clean,
        mode: opts.mode === "new" ? "new" : "existing",
        when: opts.when === "later" ? "later" : "now",
        created_at: new Date().toISOString(),
      }));
    } catch (err) {
      toast("Could not pass list to Campaign Studio (browser storage full).", "error");
      return;
    }
    apiCall("re_log_execution", {
      rule_id: state.rule.rule_id || "explore",
      rule_name: ruleName || "Rule Engine Segment",
      records_count: clean.length,
      total_value: state.preview.totalValue || 0,
      phones: clean.slice(0, 5000),
      message: opts.when === "later" ? `Queued to schedule (${opts.mode} template)` : `Sent to Campaign Studio (${opts.mode} template)`,
    }).catch(() => {});
    const qs = new URLSearchParams({ re_import: "1", mode: opts.mode === "new" ? "new" : "existing", when: opts.when === "later" ? "later" : "now" });
    window.location.href = `index.html?${qs.toString()}`;
  }

  /* ---------------- Backend API + Local Helper SQL Relay ---------------- */
  async function apiCall(action, payload = {}, useAuth = true, timeoutMs = 15000) {
    const body = { action, ...payload };
    if (useAuth && state.token) body.session_token = state.token;
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const tmr = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    let res;
    try {
      res = await fetch(BACKEND_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        ...(ctrl ? { signal: ctrl.signal } : {}),
      });
    } catch (err) {
      if (err && err.name === "AbortError") throw new Error(`Server timed out (${action}). Please retry.`);
      throw err;
    } finally {
      if (tmr) clearTimeout(tmr);
    }
    const data = await res.json().catch(() => ({ success: false, message: `HTTP ${res.status}` }));
    if (!data.success && data.data && data.data.unauthorized) {
      clearAuthAndShowLogin(data.message || "Session expired. Please sign in again.");
      throw new Error(data.message || "Unauthorized");
    }
    if (!data.success) throw new Error(data.message || "Request failed");
    return data;
  }

  /* ---------------- Live Data Loading Notification ---------------- */
  let _activeLoads = 0;
  let _loadStartedMs = 0;
  let _loadTimerId = null;

  function beginLoading(label) {
    _activeLoads++;
    const banner = $("reDataLoadingBanner");
    const txt = $("reDataLoadingText");
    const tmr = $("reDataLoadingTimer");
    if (txt) txt.textContent = label || "Fetching data from your local database…";
    if (_activeLoads === 1) {
      _loadStartedMs = Date.now();
      if (tmr) tmr.textContent = "0.0s";
      if (banner) banner.classList.remove("hidden");
      if (_loadTimerId) clearInterval(_loadTimerId);
      _loadTimerId = setInterval(() => {
        if (tmr) tmr.textContent = `${((Date.now() - _loadStartedMs) / 1000).toFixed(1)}s`;
      }, 150);
    }
  }

  function endLoading() {
    _activeLoads = Math.max(0, _activeLoads - 1);
    if (_activeLoads === 0) {
      if (_loadTimerId) { clearInterval(_loadTimerId); _loadTimerId = null; }
      const banner = $("reDataLoadingBanner");
      if (banner) banner.classList.add("hidden");
    }
  }

  async function runHelperRequest(queryKind, sql, params = [], maxRows = 500, timeoutMs = 25000) {
    const labelMap = {
      meta: "Loading summary & filters from your local database…",
      schema: "Inspecting local database schema…",
      sql: "Fetching matching records from your local database…",
    };
    beginLoading(labelMap[queryKind] || "Fetching data from your local database…");
    try {
      const sub = await apiCall("re_submit_query", {
        query_kind: queryKind,
        sql: sql || "",
        params,
        max_rows: maxRows,
      });
      const qid = sub.data.query_id;
      const deadline = Date.now() + timeoutMs;
      let firstPoll = true;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, firstPoll ? 300 : 400));
        firstPoll = false;
        const poll = await apiCall("re_poll_query", { query_id: qid });
        const d = poll.data || {};
        if (d.status === "done") return d;
      }
      throw new Error("Timed out waiting for local Rule Engine helper. Verify rule_engine_helper.py is running.");
    } finally {
      endLoading();
    }
  }

  function rowsToObjects(columns, rows) {
    return (rows || []).map((r) => {
      const obj = {};
      (columns || []).forEach((c, i) => { obj[c] = r[i]; });
      return obj;
    });
  }

  /* ---------------- SQLite CTE Compiler (mirrors Rule_engine v2/engine.py) ---------------- */
  function buildCustomerCteSql(paramsOut) {
    const refDate = (state.meta && state.meta.ref_date && /^\d{4}-\d{2}-\d{2}$/.test(state.meta.ref_date))
      ? state.meta.ref_date
      : new Date().toISOString().slice(0, 10);
    paramsOut.push(refDate, refDate, refDate, refDate, refDate, refDate, refDate, refDate, refDate, refDate, refDate, refDate);
    // Custom DNT exclusion list via JSON / inline placeholders
    const dntList = (state.customDnt || []).map((d) => String(d.phone_number || "").replace(/\D+/g, "")).filter(Boolean);
    let customDntSql = "0";
    if (dntList.length > 0) {
      const ph = dntList.map(() => "?").join(",");
      dntList.forEach((p) => paramsOut.push(p));
      customDntSql = `p.phone IN (${ph})`;
    }
    const phoneNormExpr = (col) =>
      `CASE WHEN length(REPLACE(REPLACE(TRIM(COALESCE(CAST(${col} AS TEXT),'')), '+',''), ' ','')) > 10 ` +
      `THEN substr(REPLACE(REPLACE(TRIM(COALESCE(CAST(${col} AS TEXT),'')), '+',''), ' ',''), -10) ` +
      `ELSE REPLACE(REPLACE(TRIM(COALESCE(CAST(${col} AS TEXT),'')), '+',''), ' ','') END`;

    return `WITH dnd_phones AS (
  SELECT DISTINCT ${phoneNormExpr("Phone")} AS phone FROM DND_VW WHERE Phone IS NOT NULL
),
raw_lines AS (
  SELECT
    COALESCE(restaurant_name, '') AS rest,
    COALESCE(CAST(invoice_no AS TEXT), '') AS inv,
    COALESCE(date, '') AS dt_raw,
    ${phoneNormExpr("customer_phone")} AS phone,
    COALESCE(customer_name, '') AS cname,
    COALESCE(customer_address, '') AS caddr,
    COALESCE(order_type, '') AS otype,
    COALESCE(payment_type, '') AS ptype,
    COALESCE(total, 0) AS ord_total,
    TRIM(COALESCE(category_name, '')) AS cat,
    COALESCE(item_price, 0) AS item_price
  FROM Order_Summary_vw
  WHERE length(${phoneNormExpr("customer_phone")}) >= 7
),
orders AS (
  SELECT
    phone, rest, inv, dt_raw,
    substr(dt_raw, 1, 10) AS dt_day,
    MAX(cname) AS cname,
    MAX(caddr) AS caddr,
    MAX(CASE WHEN instr(caddr, ',') > 0 THEN TRIM(substr(caddr, 1, instr(caddr, ',') - 1)) ELSE TRIM(caddr) END) AS locality,
    MAX(CAST(ord_total AS REAL)) AS total,
    MAX(CASE WHEN lower(otype) LIKE '%delivery%' THEN 1 ELSE 0 END) AS is_delivery,
    MAX(CASE WHEN lower(ptype) LIKE '%cash%' THEN 1 ELSE 0 END) AS is_cash,
    MAX(CASE WHEN lower(ptype) LIKE '%upi%' OR lower(ptype) LIKE '%card%' OR lower(ptype) LIKE '%wallet%' OR lower(ptype) LIKE '%online%' THEN 1 ELSE 0 END) AS is_digital,
    MAX(CASE WHEN strftime('%w', dt_raw) IN ('0','6') THEN 1 ELSE 0 END) AS is_weekend,
    MAX(CASE WHEN CAST(substr(dt_raw, 12, 2) AS INTEGER) >= 21 THEN 1 ELSE 0 END) AS is_late_night,
    MAX(CASE WHEN CAST(substr(dt_raw, 9, 2) AS INTEGER) BETWEEN 1 AND 5 THEN 1 ELSE 0 END) AS is_payday,
    SUM(CASE WHEN lower(cat) LIKE '%pizza%' THEN 1 ELSE 0 END) AS pizza_lines,
    SUM(CASE WHEN lower(cat) LIKE '%beverage%' OR lower(cat) LIKE '%drink%' OR lower(cat) LIKE '%side%' OR lower(cat) LIKE '%starter%' OR lower(cat) LIKE '%dessert%' OR lower(cat) LIKE '%dip%' OR lower(cat) LIKE '%salad%' OR lower(cat) LIKE '%bread%' OR lower(cat) LIKE '%fries%' OR lower(cat) LIKE '%pasta%' THEN 1 ELSE 0 END) AS side_lines,
    SUM(CASE WHEN lower(cat) LIKE '%pizza%' AND CAST(item_price AS REAL) >= 400 THEN 1 ELSE 0 END) AS prem_lines
  FROM raw_lines
  WHERE dt_raw != ''
  GROUP BY rest, inv, dt_raw, phone
),
cust_cats AS (
  SELECT phone, GROUP_CONCAT(DISTINCT cat) AS category_name, COUNT(DISTINCT cat) AS unique_category_count
  FROM raw_lines
  WHERE cat != '' AND lower(cat) NOT IN ('nan','none','null')
  GROUP BY phone
),
agg AS (
  SELECT
    o.phone AS customer_phone,
    COALESCE(NULLIF(MAX(CASE WHEN o.cname != '' THEN o.dt_raw || '|' || o.cname ELSE '' END), ''), '') AS _name_pack,
    COALESCE(NULLIF(MAX(CASE WHEN o.locality != '' THEN o.dt_raw || '|' || o.locality ELSE '' END), ''), '') AS _loc_pack,
    COALESCE(NULLIF(MAX(CASE WHEN o.caddr != '' THEN o.dt_raw || '|' || o.caddr ELSE '' END), ''), '') AS _addr_pack,
    ROUND(SUM(o.total), 2) AS total_spend,
    COUNT(*) AS order_count,
    ROUND(AVG(o.total), 2) AS avg_order_value,
    MIN(o.dt_day) AS first_order_date,
    MAX(o.dt_day) AS last_order_date,
    CAST(MAX(0, ROUND(julianday(?) - julianday(MAX(o.dt_day)))) AS INTEGER) AS recency_days,
    CASE WHEN COUNT(*) > 1 THEN ROUND(MAX(0, julianday(MAX(o.dt_day)) - julianday(MIN(o.dt_day))) / (COUNT(*) - 1.0), 1) ELSE 0.0 END AS days_between_orders,
    ROUND(CAST(COUNT(*) AS REAL) / MAX(1, ((CAST(strftime('%Y', ?) AS INTEGER) - CAST(strftime('%Y', MIN(o.dt_day)) AS INTEGER)) * 12 + (CAST(strftime('%m', ?) AS INTEGER) - CAST(strftime('%m', MIN(o.dt_day)) AS INTEGER)) + 1)), 2) AS frequency_per_month,
    ROUND(AVG(o.is_weekend), 3) AS weekend_ratio,
    ROUND(AVG(o.is_late_night), 3) AS late_night_ratio,
    ROUND(AVG(o.is_payday), 3) AS payday_order_ratio,
    ROUND(AVG(o.is_delivery), 3) AS delivery_ratio,
    ROUND(AVG(o.is_cash), 3) AS cash_ratio,
    ROUND(AVG(o.is_digital), 3) AS digital_payment_ratio,
    CASE WHEN SUM(o.is_delivery) = COUNT(*) THEN 1 ELSE 0 END AS delivery_only_flag,
    CASE WHEN SUM(o.is_cash) = COUNT(*) THEN 1 ELSE 0 END AS cash_only_flag,
    CASE WHEN COUNT(*) = 1 THEN 1 ELSE 0 END AS one_time_flag,
    CASE WHEN SUM(o.pizza_lines) > 0 AND SUM(o.side_lines) = 0 THEN 1 ELSE 0 END AS pizza_only_flag,
    SUM(CASE WHEN o.prem_lines > 0 THEN 1 ELSE 0 END) AS premium_pizza_orders,
    SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-30 days') THEN 1 ELSE 0 END) AS oc_30,
    SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-60 days') THEN 1 ELSE 0 END) AS oc_60,
    SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-90 days') THEN 1 ELSE 0 END) AS oc_90,
    SUM(CASE WHEN strftime('%Y-%m', o.dt_day) = strftime('%Y-%m', ?) THEN 1 ELSE 0 END) AS oc_cur,
    SUM(CASE WHEN strftime('%Y-%m', o.dt_day) = strftime('%Y-%m', ?, 'start of month', '-1 month') THEN 1 ELSE 0 END) AS oc_last,
    ROUND(SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-30 days') THEN o.total ELSE 0 END), 2) AS rev_30,
    ROUND(SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-60 days') THEN o.total ELSE 0 END), 2) AS rev_60,
    ROUND(SUM(CASE WHEN julianday(o.dt_day) >= julianday(?, '-90 days') THEN o.total ELSE 0 END), 2) AS rev_90,
    ROUND(SUM(CASE WHEN strftime('%Y-%m', o.dt_day) = strftime('%Y-%m', ?) THEN o.total ELSE 0 END), 2) AS rev_cur,
    ROUND(SUM(CASE WHEN strftime('%Y-%m', o.dt_day) = strftime('%Y-%m', '${refDate}', 'start of month', '-1 month') THEN o.total ELSE 0 END), 2) AS rev_last,
    SUM(CASE WHEN ((CAST(strftime('%Y', '${refDate}') AS INTEGER)*12 + CAST(strftime('%m', '${refDate}') AS INTEGER)) - (CAST(strftime('%Y', o.dt_day) AS INTEGER)*12 + CAST(strftime('%m', o.dt_day) AS INTEGER))) BETWEEN 0 AND 2 THEN 1 ELSE 0 END) AS rec_3m,
    SUM(CASE WHEN ((CAST(strftime('%Y', '${refDate}') AS INTEGER)*12 + CAST(strftime('%m', '${refDate}') AS INTEGER)) - (CAST(strftime('%Y', o.dt_day) AS INTEGER)*12 + CAST(strftime('%m', o.dt_day) AS INTEGER))) BETWEEN 3 AND 5 THEN 1 ELSE 0 END) AS prev_3m
  FROM orders o
  GROUP BY o.phone
),
cust AS (
  SELECT
    p.customer_phone,
    CASE WHEN instr(p._name_pack, '|') > 0 THEN substr(p._name_pack, instr(p._name_pack, '|') + 1) ELSE '' END AS customer_name,
    CASE WHEN instr(p._loc_pack, '|') > 0 THEN substr(p._loc_pack, instr(p._loc_pack, '|') + 1) ELSE '' END AS customer_locality,
    CASE WHEN instr(p._addr_pack, '|') > 0 THEN substr(p._addr_pack, instr(p._addr_pack, '|') + 1) ELSE '' END AS customer_address,
    p.total_spend, p.order_count, p.avg_order_value, p.first_order_date, p.last_order_date,
    p.recency_days, p.days_between_orders, p.frequency_per_month,
    p.weekend_ratio, p.late_night_ratio, p.payday_order_ratio,
    CASE WHEN p.prev_3m > 0 THEN ROUND(MAX(0.0, ((p.prev_3m / 3.0) - (p.rec_3m / 3.0)) / (p.prev_3m / 3.0)), 3) ELSE 0.0 END AS order_drop_ratio,
    p.delivery_ratio, p.cash_ratio, p.digital_payment_ratio,
    p.delivery_only_flag, p.cash_only_flag, p.one_time_flag, p.pizza_only_flag, p.premium_pizza_orders,
    p.oc_30, p.oc_60, p.oc_90, p.oc_cur, p.oc_last, p.rev_30, p.rev_60, p.rev_90, p.rev_cur, p.rev_last,
    COALESCE(cc.category_name, '') AS category_name,
    COALESCE(cc.unique_category_count, 0) AS unique_category_count,
    CASE WHEN d.phone IS NOT NULL OR (${customDntSql.replace(/p\.phone/g, "p.customer_phone")}) THEN 1 ELSE 0 END AS dnd_flag
  FROM agg p
  LEFT JOIN cust_cats cc ON cc.phone = p.customer_phone
  LEFT JOIN dnd_phones d ON d.phone = p.customer_phone
)`;
  }

  function buildConditionClause(cond, paramsOut) {
    if (!cond || !cond.field) return null;
    const f = String(cond.field).trim();
    let op = String(cond.operator || "==").trim().toLowerCase();
    const val = cond.value;
    if (val === undefined || val === null || (typeof val === "string" && val.trim() === "")) return null;
    if (Array.isArray(val) && !val.filter((x) => String(x).trim() !== "").length) return null;

    let col = "";
    if (f === "order_count") col = ORDER_COL_MAP[String(cond.period || "all_time")] || "order_count";
    else if (f === "revenue") col = REV_COL_MAP[String(cond.period || "all_time")] || "total_spend";
    else if (ALLOWED_COLS.has(f)) col = f;
    else return null;

    const isText = ["category_name", "customer_locality", "customer_name", "customer_phone"].includes(f);
    const values = Array.isArray(val) ? val.map((x) => String(x).trim()).filter(Boolean) : [val];

    if (op === "contains" || op === "in") {
      const parts = values.map((v) => { paramsOut.push(`%${String(v).toLowerCase()}%`); return `lower(COALESCE(${col},'')) LIKE ?`; });
      return parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`;
    }
    if (op === "not_contains" || op === "not_in") {
      const parts = values.map((v) => { paramsOut.push(`%${String(v).toLowerCase()}%`); return `lower(COALESCE(${col},'')) NOT LIKE ?`; });
      return `(${parts.join(" AND ")})`;
    }
    if (!ALLOWED_OPS.has(op)) op = "==";
    const sqlOp = op === "==" ? "=" : (op === "<>" ? "!=" : op);

    if (isText) {
      const parts = values.map((v) => { paramsOut.push(String(v).toLowerCase()); return `lower(COALESCE(${col},'')) ${sqlOp} ?`; });
      return op === "!=" || op === "<>" ? `(${parts.join(" AND ")})` : (parts.length === 1 ? parts[0] : `(${parts.join(" OR ")})`);
    }
    const num = Number(values[0]);
    if (!Number.isFinite(num)) return null;
    paramsOut.push(num);
    return `${col} ${sqlOp} ?`;
  }

  function buildRuleQuery({ conditions = [], matchMode = "all", excludeDnd = true, preset = "all", search = "", sortBy = "total_spend", sortDir = "desc", page = 1, perPage = 25, phonesOnly = false, exportAll = false }) {
    const params = [];
    const cte = buildCustomerCteSql(params);
    const wheres = [];

    if (excludeDnd && preset !== "dnd") wheres.push("dnd_flag = 0");

    if (preset === "contactable") wheres.push("dnd_flag = 0");
    else if (preset === "vips") wheres.push("dnd_flag = 0 AND total_spend >= 3000 AND order_count >= 4");
    else if (preset === "frequent") wheres.push("dnd_flag = 0 AND frequency_per_month >= 2 AND order_count >= 2");
    else if (preset === "at_risk") wheres.push("dnd_flag = 0 AND order_drop_ratio >= 0.5");
    else if (preset === "inactive_30") wheres.push("dnd_flag = 0 AND recency_days > 30");
    else if (preset === "one_time") wheres.push("dnd_flag = 0 AND one_time_flag = 1");
    else if (preset === "pizza_only") wheres.push("dnd_flag = 0 AND pizza_only_flag = 1");
    else if (preset === "dnd") wheres.push("dnd_flag = 1");

    if (search && search.trim()) {
      const q = `%${search.trim().toLowerCase()}%`;
      params.push(q, q, q, q, q);
      wheres.push("(lower(customer_phone) LIKE ? OR lower(customer_name) LIKE ? OR lower(customer_locality) LIKE ? OR lower(customer_address) LIKE ? OR lower(category_name) LIKE ?)");
    }

    const condSqls = [];
    conditions.forEach((c) => {
      const clause = buildConditionClause(c, params);
      if (clause) condSqls.push(clause);
    });
    if (condSqls.length) {
      wheres.push(`(${condSqls.join(matchMode === "any" ? " OR " : " AND ")})`);
    }

    const whereSql = wheres.length ? `WHERE ${wheres.join(" AND ")}` : "";
    const safeSort = ALLOWED_COLS.has(sortBy) ? sortBy : "total_spend";
    const safeDir = String(sortDir).toLowerCase() === "asc" ? "ASC" : "DESC";

    if (phonesOnly) {
      const lim = exportAll ? 2000 : Math.min(2000, perPage);
      params.push(lim);
      return {
        sql: `${cte}\nSELECT customer_phone\nFROM cust\n${whereSql}\nORDER BY ${safeSort} ${safeDir}\nLIMIT ?`,
        params,
        maxRows: lim,
      };
    }

    const safePer = exportAll ? 2000 : Math.max(1, Math.min(200, Number(perPage) || 25));
    const offset = exportAll ? 0 : (Math.max(1, Number(page) || 1) - 1) * safePer;
    params.push(safePer, offset);

    const sql = `${cte}
SELECT
  customer_phone, customer_name, customer_locality, customer_address,
  total_spend, order_count, avg_order_value, recency_days, first_order_date, last_order_date,
  frequency_per_month, days_between_orders, weekend_ratio, late_night_ratio, payday_order_ratio,
  order_drop_ratio, delivery_ratio, cash_ratio, digital_payment_ratio,
  delivery_only_flag, cash_only_flag, one_time_flag, pizza_only_flag, premium_pizza_orders,
  dnd_flag, category_name, unique_category_count,
  COUNT(*) OVER() AS _total_count,
  ROUND(SUM(total_spend) OVER(), 2) AS _total_value,
  ROUND(AVG(avg_order_value) OVER(), 2) AS _avg_aov
FROM cust
${whereSql}
ORDER BY ${safeSort} ${safeDir}
LIMIT ? OFFSET ?`;

    return { sql, params, maxRows: safePer };
  }

  function formatDisplaySql(sql, params) {
    let idx = 0;
    return sql.replace(/\?/g, () => {
      if (idx >= params.length) return "?";
      const v = params[idx++];
      if (typeof v === "number") return String(v);
      return `'${String(v).replace(/'/g, "''")}'`;
    });
  }

  /* ---------------- Offline NLP Parser (mirrors nlp_parser.py) ---------------- */
  function parseNaturalLanguage(text) {
    const raw = String(text || "").trim();
    const low = raw.toLowerCase();
    const conditions = [];
    const explanations = [];
    let excludeDnd = true;
    const matchMode = low.includes(" or ") && !low.includes(" and ") ? "any" : "all";
    if (!raw) return { match_mode: "all", exclude_dnd: true, conditions, explanations };

    if (/include dnd|including dnd|with dnd/.test(low)) {
      excludeDnd = false; explanations.push("Including DND contacts");
    } else if (/only dnd|dnd only/.test(low)) {
      excludeDnd = false; conditions.push({ field: "dnd_flag", operator: "==", value: 1 }); explanations.push("Only DND contacts");
    } else {
      explanations.push("Excluding DND (default)");
    }

    const mSpend = low.match(/(?:spent|spend|revenue|lifetime)\s*(?:of\s*)?(over|above|more than|at least|>=|>|under|below|less than|<=|<)?\s*(?:₹|rs\.?|inr)?\s*([\d,]+(?:\.\d+)?)/);
    if (mSpend) {
      const w = (mSpend[1] || "over").trim();
      const val = parseFloat(mSpend[2].replace(/,/g, ""));
      const op = /under|below|less than|^<$/.test(w) ? "<" : w === "<=" ? "<=" : /over|above|more than|^>$/.test(w) ? ">" : ">=";
      conditions.push({ field: "total_spend", operator: op, value: val });
      explanations.push(`Total spend ${op} ₹${Math.round(val).toLocaleString("en-IN")}`);
    }

    const mAov = low.match(/(?:aov|avg order|average order(?:\s+value)?)\s*(over|above|more than|at least|>=|>|under|below|less than|<=|<)?\s*(?:₹|rs\.?|inr)?\s*([\d,]+(?:\.\d+)?)/);
    if (mAov) {
      const w = (mAov[1] || "at least").trim();
      const val = parseFloat(mAov[2].replace(/,/g, ""));
      const op = /under|below|less than|^<$/.test(w) ? "<" : w === "<=" ? "<=" : /over|above|more than|^>$/.test(w) ? ">" : ">=";
      conditions.push({ field: "avg_order_value", operator: op, value: val });
      explanations.push(`Avg order value ${op} ₹${Math.round(val).toLocaleString("en-IN")}`);
    }

    const mInact = low.match(/(?:inactive|not ordered|haven'?t ordered|no order|dormant|last ordered(?:\s+more than|\s+over)?)\s*(?:for|in|over|more than|at least|>=|>)?\s*(\d+)\s*(day|days|week|weeks|month|months)/);
    if (mInact) {
      const n = parseInt(mInact[1], 10);
      const days = mInact[2].includes("week") ? n * 7 : mInact[2].includes("month") ? n * 30 : n;
      conditions.push({ field: "recency_days", operator: ">=", value: days });
      explanations.push(`Inactive ≥ ${days} days`);
    } else {
      const mRec = low.match(/ordered\s+(?:in|within)\s+(?:the\s+)?(?:last|past)\s+(\d+)\s*(day|days|week|weeks|month|months)/);
      if (mRec) {
        const n = parseInt(mRec[1], 10);
        const days = mRec[2].includes("week") ? n * 7 : mRec[2].includes("month") ? n * 30 : n;
        conditions.push({ field: "recency_days", operator: "<=", value: days });
        explanations.push(`Active within ${days} days`);
      }
    }

    const mOrd = low.match(/(?:at least|more than|over|>=|>|under|less than|<=|<)?\s*(\d+)\s*(?:\+\s*)?(?:orders|times)/);
    if (mOrd) {
      const num = parseInt(mOrd[1], 10);
      const full = mOrd[0];
      const op = /under|less than|</.test(full) ? "<" : (/more than|over|>/.test(full) && !full.includes(">=")) ? ">" : ">=";
      let period = "all_time";
      if (low.includes("30 day") || low.includes("last month")) period = "last_30_days";
      else if (low.includes("60 day")) period = "last_60_days";
      else if (low.includes("90 day")) period = "last_90_days";
      else if (low.includes("this month") || low.includes("current month")) period = "current_month";
      conditions.push({ field: "order_count", operator: op, value: num, period });
      explanations.push(`Orders ${op} ${num} (${period.replace(/_/g, " ")})`);
    }

    if (/one time|one-time|first time|single order/.test(low)) { conditions.push({ field: "one_time_flag", operator: "==", value: 1 }); explanations.push("One-time buyer"); }
    if (/only pizza|pizza only|pizza-only|no sides/.test(low)) { conditions.push({ field: "pizza_only_flag", operator: "==", value: 1 }); explanations.push("Pizza-only buyer"); }
    if (/delivery only|delivery-only|only delivery/.test(low)) { conditions.push({ field: "delivery_only_flag", operator: "==", value: 1 }); explanations.push("Delivery-only"); }
    else if (low.includes("delivery")) { conditions.push({ field: "delivery_ratio", operator: ">=", value: 0.6 }); explanations.push("Mostly delivery (≥60%)"); }
    if (/cash only|cash-only|only cash/.test(low)) { conditions.push({ field: "cash_only_flag", operator: "==", value: 1 }); explanations.push("Cash-only"); }
    else if (/upi|digital|online pay/.test(low)) { conditions.push({ field: "digital_payment_ratio", operator: ">=", value: 0.5 }); explanations.push("Digital payment (≥50%)"); }
    if (low.includes("weekend")) { conditions.push({ field: "weekend_ratio", operator: ">=", value: 0.6 }); explanations.push("Weekend orders (≥60%)"); }
    if (/late night|late-night|after 9/.test(low)) { conditions.push({ field: "late_night_ratio", operator: ">=", value: 0.5 }); explanations.push("Late-night (≥50%)"); }
    if (low.includes("payday")) { conditions.push({ field: "payday_order_ratio", operator: ">=", value: 0.5 }); explanations.push("Payday orders (≥50%)"); }
    if (low.includes("premium")) { conditions.push({ field: "premium_pizza_orders", operator: ">=", value: 1 }); explanations.push("Bought premium pizza"); }
    if (/vip|high value|high-value/.test(low) && !conditions.some((c) => c.field === "total_spend")) {
      conditions.push({ field: "total_spend", operator: ">=", value: 3000 }); explanations.push("VIP spend ≥ ₹3,000");
    }
    if (/slipping|at risk|at-risk|dropping|drop/.test(low)) {
      const mp = low.match(/(\d+)\s*%/);
      const ratio = mp ? Math.round(parseInt(mp[1], 10)) / 100 : 0.5;
      conditions.push({ field: "order_drop_ratio", operator: ">=", value: ratio });
      explanations.push(`Order drop ≥ ${Math.round(ratio * 100)}%`);
    }

    const locs = (state.meta && state.meta.distinct_localities) || [];
    const matchedLocs = locs.filter((l) => l.length >= 3 && low.includes(l.toLowerCase())).slice(0, 5);
    if (matchedLocs.length) {
      conditions.push({ field: "customer_locality", operator: "contains", value: matchedLocs });
      explanations.push(`Locality: ${matchedLocs.join(", ")}`);
    }
    const cats = (state.meta && state.meta.distinct_categories) || [];
    const matchedCats = cats.filter((c) => c.length >= 3 && low.includes(c.toLowerCase()) && !(c.toLowerCase() === "pizza" && conditions.some((x) => x.field === "pizza_only_flag"))).slice(0, 5);
    if (matchedCats.length) {
      conditions.push({ field: "category_name", operator: "contains", value: matchedCats });
      explanations.push(`Category: ${matchedCats.join(", ")}`);
    }
    return { match_mode: matchMode, exclude_dnd: excludeDnd, conditions, explanations };
  }

  /* ---------------- Auth & Pairing Lifecycle ---------------- */
  function clearAuthAndShowLogin(errMsg = "") {
    stopPairPolling();
    state.token = "";
    try { localStorage.removeItem(SESSION_KEY); } catch {}
    $("reSplash").classList.add("hidden");
    $("reAppShell").classList.add("hidden");
    $("reDisabledView").classList.add("hidden");
    $("reLoginView").classList.remove("hidden");
    const eb = $("reLoginError");
    if (errMsg) { eb.textContent = errMsg; eb.classList.remove("hidden"); }
    else eb.classList.add("hidden");
  }

  function stopPairPolling() {
    if (state.pairPollTimer) { clearInterval(state.pairPollTimer); state.pairPollTimer = null; }
  }

  function startPairPolling() {
    stopPairPolling();
    state.pairPollTimer = setInterval(() => {
      if (document.hidden) return;
      refreshHelperStatus(true).catch(() => {});
    }, 4500);
  }

  async function initSession() {
    try { state.token = localStorage.getItem(SESSION_KEY) || ""; } catch { state.token = ""; }
    if (!state.token) { clearAuthAndShowLogin(); return; }
    try {
      const res = await apiCall("re_get_status", {});
      if (!res || !res.data) throw new Error("Empty response from server.");
      applyStatusAndBoot(res.data);
    } catch (err) {
      clearAuthAndShowLogin((err && err.message) || "Unable to verify session. Please sign in again.");
    }
  }

  function applyStatusAndBoot(d) {
    state.username = d.username;
    state.isAdmin = Boolean(d.is_admin);
    state.ruleEngineEnabled = Boolean(d.rule_engine_enabled);
    state.helperStatus = d.helper_status || { online: false, pending_helpers: [], helpers: [] };
    $("reSplash").classList.add("hidden");
    $("reLoginView").classList.add("hidden");

    if (!state.ruleEngineEnabled) {
      $("reAppShell").classList.add("hidden");
      $("reDisabledUser").textContent = state.username || "your account";
      $("reDisabledView").classList.remove("hidden");
      return;
    }

    $("reDisabledView").classList.add("hidden");
    $("reAppShell").classList.remove("hidden");
    $("reCurrentUser").textContent = state.username;
    $("reSetupCmdBox").textContent = `python rule_engine_helper.py --db "C:\\path\\to\\customer.db" --username ${state.username}`;

    renderHelperUi();
    loadUserMetadataAndBootstrap();
  }

  function renderPendingCard(p, onDone) {
    return el("div", { class: "re-pair-card" }, [
      el("div", { class: "re-flex", style: "gap:14px;" }, [
        el("span", { class: "re-pair-code", text: p.pairing_code || "----" }),
        el("div", {}, [
          el("div", { style: "font-weight:700;font-size:13.5px;", text: `Pairing request from ${p.hostname || p.device_id}` }),
          el("div", { class: "muted small", text: `DB: ${p.db_name || "customer.db"} • OS: ${p.os_info || "—"} • Requested: ${p.requested_at || "—"}` }),
        ]),
      ]),
      el("div", { class: "re-flex" }, [
        el("button", {
          type: "button", class: "btn btn-primary btn-sm", text: "Accept & Connect",
          onClick: async () => {
            try {
              const r = await apiCall("re_approve_helper", { device_id: p.device_id, label: p.label || p.hostname || p.device_id });
              toast("Helper connected! Waiting for it to come online…", "ok");
              state.helperStatus = r.data.helper_status;
              renderHelperUi();
              if (onDone) onDone();
            } catch (err) { toast(err.message, "error"); }
          },
        }),
        el("button", {
          type: "button", class: "btn btn-danger btn-sm", text: "Reject",
          onClick: async () => {
            if (!confirm(`Reject pairing request from ${p.hostname || p.device_id}?`)) return;
            try {
              const r = await apiCall("re_reject_helper", { device_id: p.device_id });
              toast("Pairing request rejected.");
              state.helperStatus = r.data.helper_status;
              renderHelperUi();
            } catch (err) { toast(err.message, "error"); }
          },
        }),
      ]),
    ]);
  }

  function renderHelperUi() {
    const hs = state.helperStatus || { online: false, pending_helpers: [], helpers: [] };
    const pending = hs.pending_helpers || [];
    const approved = (hs.helpers || []).filter((h) => h.status === "approved");
    const onlineHelper = approved.find((h) => h.online) || null;

    // Header badge
    const hBadge = $("reHelperBadge");
    hBadge.className = `status-pill ${onlineHelper ? "status-ok" : (approved.length ? "status-idle" : "status-err")}`;
    $("reHelperBadgeText").textContent = onlineHelper
      ? `Helper Online`
      : approved.length ? "Helper Offline" : "Not Connected";
    $("reDbStatusSub").textContent = onlineHelper
      ? `${onlineHelper.db_name || "customer.db"} • ${onlineHelper.label}`
      : approved.length ? `${approved[0].db_name || "customer.db"} (Offline)` : "No local helper connected";

    // Gate vs Main App
    if (!approved.length) {
      $("reSetupGate").classList.remove("hidden");
      $("reMainViews").classList.add("hidden");
      $("rePendingBanner").classList.add("hidden");
      const area = $("reSetupPendingArea");
      area.textContent = "";
      if (pending.length) {
        area.appendChild(el("div", { style: "font-weight:700;font-size:13.5px;color:#92400e;margin-bottom:4px;", text: `${pending.length} pending helper request(s) ready to accept:` }));
        pending.forEach((p) => area.appendChild(renderPendingCard(p, () => setTimeout(() => refreshHelperStatus(false), 3000))));
      } else {
        area.appendChild(el("div", { class: "banner", style: "background:var(--surface-alt);border:1px solid var(--border);color:var(--text-muted);", text: "No pending helper requests yet. Start rule_engine_helper.py on your local PC to send a pairing request." }));
      }
      startPairPolling();
      return;
    }

    stopPairPolling();
    $("reSetupGate").classList.add("hidden");
    $("reMainViews").classList.remove("hidden");
    $("reOfflineBanner").classList.toggle("hidden", Boolean(onlineHelper));

    // Pending banner when already connected (additional PCs)
    const pb = $("rePendingBanner");
    pb.textContent = "";
    if (pending.length) {
      pb.classList.remove("hidden");
      pending.forEach((p) => pb.appendChild(renderPendingCard(p)));
    } else {
      pb.classList.add("hidden");
    }

    // Schema Explorer removed for simplicity

    renderHelpersTable();
  }

  async function refreshHelperStatus(silent = false) {
    try {
      const prevApproved = ((state.helperStatus && state.helperStatus.helpers) || []).filter((h) => h.status === "approved").length;
      const prevOnline = Boolean(state.helperStatus && state.helperStatus.online);
      const res = await apiCall("re_get_status", {});
      state.helperStatus = res.data.helper_status;
      renderHelperUi();
      const nowApproved = ((state.helperStatus && state.helperStatus.helpers) || []).filter((h) => h.status === "approved").length;
      const nowOnline = Boolean(state.helperStatus && state.helperStatus.online);
      if ((!prevApproved && nowApproved) || (!prevOnline && nowOnline)) {
        loadDbMetaAndExplore();
      }
      if (!silent) toast("Helper status refreshed.", "ok");
    } catch (err) {
      if (!silent) toast(err.message, "error");
    }
  }

  function renderHelpersTable() {
    const hs = state.helperStatus || { helpers: [], pending_helpers: [] };
    const pWrap = $("reSettingsPendingWrap");
    pWrap.textContent = "";
    (hs.pending_helpers || []).forEach((p) => pWrap.appendChild(renderPendingCard(p)));

    const tbody = $("reHelpersTbody");
    tbody.textContent = "";
    const list = hs.helpers || [];
    if (!list.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "7", class: "empty-cell", text: "No local helpers registered." })));
      return;
    }
    list.forEach((h) => {
      const stCls = h.status === "approved" ? (h.online ? "badge-green" : "badge-amber") : "badge-red";
      const stTxt = h.status === "approved" ? (h.online ? "Online" : "Offline") : h.status;
      const acts = el("div", { class: "re-flex", style: "justify-content:flex-end;" });
      if (h.status === "approved") {
        acts.appendChild(el("button", {
          type: "button", class: "btn btn-danger btn-sm", text: "Revoke",
          onClick: async () => {
            if (!confirm(`Revoke "${h.label}"? That PC will immediately lose access.`)) return;
            const r = await apiCall("re_revoke_helper", { device_id: h.device_id });
            state.helperStatus = r.data.helper_status;
            renderHelperUi();
            toast("Helper revoked.");
          },
        }));
      }
      acts.appendChild(el("button", {
        type: "button", class: "btn btn-ghost btn-sm", text: "Remove",
        onClick: async () => {
          if (!confirm(`Remove "${h.label}" from your device list?`)) return;
          const r = await apiCall("re_remove_helper", { device_id: h.device_id });
          state.helperStatus = r.data.helper_status;
          renderHelperUi();
          toast("Helper removed.");
        },
      }));
      tbody.appendChild(el("tr", {}, [
        td(h.label || h.device_id),
        el("td", {}, el("code", { text: h.device_id })),
        td(`${h.hostname || "—"} / ${h.os_info || "—"}`, "muted"),
        td(h.db_name || "customer.db"),
        el("td", {}, badge(stTxt, stCls)),
        td(h.last_heartbeat_at || "—", "muted"),
        el("td", { class: "text-right" }, acts),
      ]));
    });
  }

  /* ---------------- Bootstrap Metadata & Explore ---------------- */
  const COMPACT_TABLE_FIELDS = [
    "customer_phone", "customer_name", "customer_locality", "total_spend",
    "order_count", "avg_order_value", "recency_days", "last_order_date",
    "weekend_ratio", "late_night_ratio", "delivery_ratio", "order_drop_ratio",
    "one_time_flag", "pizza_only_flag", "dnd_flag", "category_name",
  ];

  function metaCacheKey() {
    return `wacs_re_meta_cache_${state.username || "default"}`;
  }

  function hydrateCachedMeta() {
    try {
      const raw = localStorage.getItem(metaCacheKey());
      if (!raw) return false;
      const cached = JSON.parse(raw);
      if (cached && cached.quick_counts) {
        state.meta = cached;
        populateLiveDropdowns();
        renderSummaryPills();
        return true;
      }
    } catch {}
    return false;
  }

  function saveCachedMeta(meta) {
    try {
      if (meta && meta.quick_counts) localStorage.setItem(metaCacheKey(), JSON.stringify(meta));
    } catch {}
  }

  async function loadUserMetadataAndBootstrap() {
    // Instant UI from local browser cache (#5) before live refresh completes!
    hydrateCachedMeta();
    try {
      const [rulesRes, dntRes] = await Promise.all([
        apiCall("re_get_rules", {}),
        apiCall("re_get_dnt", {}),
      ]);
      state.savedRules = rulesRes.data.rules || [];
      state.customDnt = dntRes.data.rows || [];
      $("reSavedCount").textContent = String(state.savedRules.length);
      renderTemplatesGrid();
      renderSavedRules();
      renderDntTable();
    } catch (err) {
      toast(err.message, "error");
    }

    if (state.helperStatus && state.helperStatus.online) {
      await loadDbMetaAndExplore();
    }
    renderSummaryPills();
    renderSmartControls();
    renderActiveChips();
  }

  async function loadDbMetaAndExplore() {
    if (!state.helperStatus || !state.helperStatus.online) return;
    showErr("");
    try {
      $("reExploreStatus").className = "re-loading-pill";
      $("reExploreStatus").textContent = "Loading summary from local DB…";
      const dntPhones = (state.customDnt || []).map((r) => r.phone_number);
      const data = await runHelperRequest("meta", "", dntPhones, 1, 30000);
      if (data.meta) {
        state.meta = data.meta;
        saveCachedMeta(data.meta);
        if (data.meta.error) showErr(data.meta.error);
        populateLiveDropdowns();
        renderSummaryPills();
        if (data.meta.has_order_summary_vw !== false) {
          await loadExplorePage(1);
        } else {
          $("reExploreStatus").classList.add("hidden");
        }
      }
    } catch (err) {
      $("reExploreStatus").classList.add("hidden");
      showErr(err.message);
    }
  }

  function populateLiveDropdowns() {
    const locs = (state.meta && state.meta.distinct_localities) || [];
    const cats = (state.meta && state.meta.distinct_categories) || [];
    const fillMulti = (id, items) => {
      const sel = $(id);
      const prev = new Set(Array.from(sel.selectedOptions).map((o) => o.value));
      sel.textContent = "";
      items.forEach((v) => {
        const opt = el("option", { value: v, text: v });
        if (prev.has(v)) opt.selected = true;
        sel.appendChild(opt);
      });
    };
    const fillSingle = (id, items, placeholder) => {
      const sel = $(id);
      const prev = sel.value;
      sel.textContent = "";
      sel.appendChild(el("option", { value: "", text: placeholder }));
      items.forEach((v) => {
        const opt = el("option", { value: v, text: v });
        if (v === prev) opt.selected = true;
        sel.appendChild(opt);
      });
    };
    fillMulti("reFltLocality", locs);
    fillMulti("reFltCategory", cats);
    fillSingle("reSLocVal", locs, "— Select locality —");
    fillSingle("reSCatVal", cats, "— Select category —");
  }

  function renderSummaryPills() {
    const qc = (state.meta && state.meta.quick_counts) || {};
    const defs = [
      ["all", "All", qc.all],
      ["contactable", "Contactable", qc.contactable],
      ["vips", "VIPs", qc.vips],
      ["frequent", "Frequent", qc.frequent],
      ["at_risk", "At Risk", qc.at_risk],
      ["inactive_30", "Inactive 30d+", qc.inactive_30],
      ["one_time", "One-Time", qc.one_time],
      ["pizza_only", "Pizza-Only", qc.pizza_only],
      ["dnd", "DND", qc.dnd],
    ];
    const bar = $("reSummaryPills");
    bar.textContent = "";
    defs.forEach(([key, label, cnt]) => {
      const btn = el("button", {
        type: "button",
        class: `re-pill ${state.explore.preset === key ? "active" : ""}`,
        onClick: () => {
          state.explore.preset = key;
          $("reExploreTitle").textContent = label === "All" ? "All Customers" : `${label} Customers`;
          renderSummaryPills();
          loadExplorePage(1);
        },
      }, [
        label,
        el("span", { class: "re-pill-cnt", text: cnt === undefined ? "—" : Number(cnt).toLocaleString("en-IN") }),
      ]);
      bar.appendChild(btn);
    });
  }

  function getDrawerConditions() {
    const conds = [];
    if (state.drawer.minSpend !== "" && Number(state.drawer.minSpend) >= 0) {
      conds.push({ field: "total_spend", operator: ">=", value: Number(state.drawer.minSpend) });
    }
    if (state.drawer.minRecency !== "" && Number(state.drawer.minRecency) >= 0) {
      conds.push({ field: "recency_days", operator: ">=", value: Number(state.drawer.minRecency) });
    }
    if (state.drawer.orderMode === "delivery") conds.push({ field: "delivery_only_flag", operator: "==", value: 1 });
    if (state.drawer.orderMode === "pizza") conds.push({ field: "pizza_only_flag", operator: "==", value: 1 });
    if (state.drawer.localities.length) conds.push({ field: "customer_locality", operator: "contains", value: state.drawer.localities });
    if (state.drawer.categories.length) conds.push({ field: "category_name", operator: "contains", value: state.drawer.categories });
    return conds;
  }

  function renderCustomerRows(tbody, rows) {
    tbody.textContent = "";
    if (!rows || !rows.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "8", class: "empty-cell", text: "No matching customers found." })));
      return;
    }
    rows.forEach((c) => {
      const tags = el("div", { class: "re-flex", style: "gap:4px;" });
      if (Number(c.dnd_flag)) tags.appendChild(badge("DND", "badge-red"));
      if (Number(c.order_drop_ratio) >= 0.5) tags.appendChild(badge("At Risk", "badge-amber"));
      if (Number(c.one_time_flag)) tags.appendChild(badge("One-Time", "badge-blue"));
      if (Number(c.pizza_only_flag)) tags.appendChild(badge("Pizza-Only", ""));
      if (Number(c.total_spend) >= 3000 && Number(c.order_count) >= 4) tags.appendChild(badge("VIP", "badge-green"));
      const tr = el("tr", { class: "clickable", onClick: () => openCustomerDetail(c) }, [
        td(c.customer_phone),
        td(c.customer_name || "—"),
        td(c.customer_locality || "—", "muted"),
        td(inr(c.total_spend), "text-right num"),
        td(String(c.order_count || 0), "text-right num"),
        td(inr(c.avg_order_value), "text-right num"),
        td(`${c.recency_days ?? 0}d`, "text-right num"),
        el("td", {}, tags),
      ]);
      tbody.appendChild(tr);
    });
  }

  async function loadExplorePage(page = 1) {
    if (!state.helperStatus || !state.helperStatus.online) return;
    if (state.meta && state.meta.has_order_summary_vw === false) return;
    state.explore.page = page;
    const status = $("reExploreStatus");
    status.className = "re-loading-pill";
    status.textContent = "Querying local database…";
    try {
      const spec = {
        preset: state.explore.preset,
        conditions: getDrawerConditions(),
        match_mode: "all",
        exclude_dnd: state.drawer.excludeDnd,
        search: state.explore.search,
        sort_by: state.explore.sortBy,
        sort_dir: state.explore.sortDir,
        page,
        per_page: state.explore.perPage,
        custom_dnt: (state.customDnt || []).map((r) => r.phone_number),
        fields: COMPACT_TABLE_FIELDS,
      };
      const res = await runHelperRequest("customers", "", [spec], state.explore.perPage);
      const objs = rowsToObjects(res.columns, res.rows);
      state.explore.rows = objs;
      const total = Number((res.meta && res.meta.total) ?? res.row_count ?? objs.length) || 0;
      const totalVal = Number((res.meta && res.meta.total_value) ?? 0) || 0;
      state.explore.total = total;
      state.explore.totalPages = Math.max(1, Math.ceil(total / state.explore.perPage));
      renderCustomerRows($("reExploreBody"), objs);
      $("reExploreSub").textContent = `${total.toLocaleString("en-IN")} customers • Total Value ${inr(totalVal)}`;
      $("reExplorePageInfo").textContent = `Page ${state.explore.page} of ${state.explore.totalPages} (${total.toLocaleString("en-IN")} total)`;
      $("reExplorePrev").disabled = state.explore.page <= 1;
      $("reExploreNext").disabled = state.explore.page >= state.explore.totalPages;
    } catch (err) {
      toast(err.message, "error");
    } finally {
      status.classList.add("hidden");
    }
  }

  /* ---------------- Customer Orders Lookup ---------------- */
  async function lookupCustomersForOrders() {
    const q = $("reCustSearch").value.trim();
    const list = $("reCustMatchList");
    list.textContent = "";
    list.appendChild(el("div", { class: "muted small", text: "Searching local database…" }));
    try {
      const spec = {
        preset: "all",
        conditions: [],
        exclude_dnd: false,
        search: q,
        sort_by: "total_spend",
        sort_dir: "desc",
        page: 1,
        per_page: 40,
        custom_dnt: (state.customDnt || []).map((r) => r.phone_number),
        fields: ["customer_phone", "customer_name", "customer_locality", "customer_address", "total_spend", "order_count", "avg_order_value", "recency_days", "last_order_date", "weekend_ratio", "late_night_ratio", "order_drop_ratio", "one_time_flag", "dnd_flag"],
      };
      const res = await runHelperRequest("customers", "", [spec], 40);
      const objs = rowsToObjects(res.columns, res.rows);
      $("reCustMatchCount").textContent = String(objs.length);
      list.textContent = "";
      if (!objs.length) {
        list.appendChild(el("div", { class: "muted small", text: "No matching customers found." }));
        return;
      }
      objs.forEach((c) => {
        const item = el("button", {
          type: "button",
          class: `re-cust-item ${c.customer_phone === state.selectedOrderPhone ? "active" : ""}`,
          onClick: () => loadOrdersForCustomer(c),
        }, [
          el("div", { class: "re-cust-top" }, [
            el("strong", { text: c.customer_name || c.customer_phone }),
            el("strong", { text: inr(c.total_spend) }),
          ]),
          el("div", { class: "re-cust-sub" }, [
            el("span", { text: c.customer_phone }),
            el("span", { text: `${c.order_count} orders • ${c.recency_days}d ago` }),
          ]),
        ]);
        list.appendChild(item);
      });
    } catch (err) {
      list.textContent = "";
      toast(err.message, "error");
    }
  }

  async function loadOrdersForCustomer(c) {
    state.selectedOrderPhone = c.customer_phone;
    document.querySelectorAll(".re-cust-item").forEach((n) => n.classList.toggle("active", n.textContent.includes(c.customer_phone)));
    $("reCustOrderEmpty").classList.add("hidden");
    $("reCustOrderContent").classList.remove("hidden");

    const pc = $("reCustProfileCard");
    pc.textContent = "";
    pc.appendChild(el("div", { class: "card-head" }, [
      el("div", {}, [
        el("h2", { style: "margin:0;", text: c.customer_name || c.customer_phone }),
        el("p", { class: "muted small", style: "margin:2px 0 0;", text: `${c.customer_phone}${c.customer_address ? " • " + c.customer_address : ""}` }),
      ]),
      el("div", { class: "re-flex" }, [
        Number(c.dnd_flag) ? badge("DND", "badge-red") : null,
        Number(c.total_spend) >= 3000 && Number(c.order_count) >= 4 ? badge("VIP", "badge-green") : null,
        Number(c.order_drop_ratio) >= 0.5 ? badge("At Risk", "badge-amber") : null,
        Number(c.one_time_flag) ? badge("One-Time", "badge-blue") : null,
      ]),
    ]));
    const stats = el("div", { class: "re-profile-stats" });
    [
      ["Lifetime Spend", inr(c.total_spend)],
      ["Total Orders", String(c.order_count || 0)],
      ["Avg Order Value", inr(c.avg_order_value)],
      ["Last Order", `${c.last_order_date || "—"} (${c.recency_days ?? 0}d)`],
      ["Weekend Share", `${Math.round((Number(c.weekend_ratio) || 0) * 100)}%`],
      ["Late-Night", `${Math.round((Number(c.late_night_ratio) || 0) * 100)}%`],
    ].forEach(([l, v]) => {
      stats.appendChild(el("div", { class: "re-profile-stat" }, [
        el("div", { class: "lbl", text: l }),
        el("div", { class: "val", text: v }),
      ]));
    });
    pc.appendChild(stats);

    const ol = $("reCustOrdersList");
    ol.textContent = "";
    ol.appendChild(el("div", { class: "muted small", text: "Loading itemized orders from local DB…" }));

    try {
      const sql = `SELECT restaurant_name, invoice_no, date, payment_type, order_type, area, customer_address,
  my_amount, total_tax, discount, delivery_charge, container_charge, total,
  item_name, category_name, item_price, item_quantity, item_total
FROM Order_Summary_vw
WHERE CAST(customer_phone AS TEXT) LIKE ?
ORDER BY date DESC, invoice_no DESC
LIMIT 500`;
      const res = await runHelperRequest("sql", sql, [`%${c.customer_phone}%`], 500);
      const rows = rowsToObjects(res.columns, res.rows);
      const grouped = new Map();
      rows.forEach((r) => {
        const key = `${r.restaurant_name || ""}|${r.invoice_no || ""}|${r.date || ""}`;
        if (!grouped.has(key)) grouped.set(key, { ...r, items: [] });
        if (r.item_name) grouped.get(key).items.push(r);
      });
      const orders = Array.from(grouped.values());
      $("reCustOrdersHeading").textContent = `All Orders (${orders.length})`;
      ol.textContent = "";
      if (!orders.length) {
        ol.appendChild(el("div", { class: "muted small", text: "No itemized order lines found." }));
        return;
      }
      orders.forEach((o, idx) => {
        const det = el("details", { class: "re-order-card" });
        if (idx < 3) det.open = true;
        det.appendChild(el("summary", {}, [
          el("div", { class: "re-flex" }, [
            el("strong", { text: `Invoice #${o.invoice_no || "—"}` }),
            el("span", { class: "muted small", text: o.date || "" }),
            o.order_type ? badge(o.order_type, "badge-blue") : null,
            o.payment_type ? badge(o.payment_type, "") : null,
          ]),
          el("div", { class: "re-flex" }, [
            el("span", { class: "muted small", text: `${o.items.length} item(s)` }),
            el("strong", { text: inr(o.total) }),
          ]),
        ]));
        const tbody = el("tbody");
        o.items.forEach((it) => {
          tbody.appendChild(el("tr", {}, [
            td(it.item_name),
            td(it.category_name || "—", "muted"),
            td(String(it.item_quantity ?? 1), "text-right num"),
            td(inr(it.item_price), "text-right num"),
            td(inr(it.item_total), "text-right num"),
          ]));
        });
        const tbl = el("table", {}, [
          el("thead", {}, el("tr", {}, [
            el("th", { text: "Item" }), el("th", { text: "Category" }),
            el("th", { class: "text-right", text: "Qty" }), el("th", { class: "text-right", text: "Price" }),
            el("th", { class: "text-right", text: "Total" }),
          ])),
          tbody,
        ]);
        const totals = el("div", { class: "re-order-totals" });
        if (Number(o.my_amount)) totals.appendChild(el("span", { class: "muted", text: `Subtotal: ${inr(o.my_amount)}` }));
        if (Number(o.total_tax)) totals.appendChild(el("span", { class: "muted", text: `Tax: ${inr(o.total_tax)}` }));
        if (Number(o.discount)) totals.appendChild(el("span", { class: "muted", text: `Discount: -${inr(o.discount)}` }));
        if (Number(o.delivery_charge)) totals.appendChild(el("span", { class: "muted", text: `Delivery: ${inr(o.delivery_charge)}` }));
        totals.appendChild(el("strong", { text: `Total: ${inr(o.total)}` }));
        det.appendChild(el("div", { class: "re-order-body" }, [
          el("div", { class: "re-table-wrap" }, tbl),
          totals,
        ]));
        ol.appendChild(det);
      });
    } catch (err) {
      ol.textContent = "";
      toast(err.message, "error");
    }
  }

  /* ---------------- Customer Detail Drawer ---------------- */
  function openCustomerDetail(c) {
    $("reDetailName").textContent = c.customer_name || c.customer_phone;
    const body = $("reDetailContent");
    body.textContent = "";
    const grid = el("div", { class: "re-profile-stats" });
    [
      ["Phone", c.customer_phone],
      ["Locality", c.customer_locality || "—"],
      ["Total Spend", inr(c.total_spend)],
      ["Orders", String(c.order_count || 0)],
      ["Avg Order", inr(c.avg_order_value)],
      ["Inactive", `${c.recency_days ?? 0} days`],
      ["Last Order", c.last_order_date || "—"],
      ["Weekend %", `${Math.round((Number(c.weekend_ratio) || 0) * 100)}%`],
      ["Late-Night %", `${Math.round((Number(c.late_night_ratio) || 0) * 100)}%`],
      ["Delivery %", `${Math.round((Number(c.delivery_ratio) || 0) * 100)}%`],
    ].forEach(([l, v]) => {
      grid.appendChild(el("div", { class: "re-profile-stat" }, [
        el("div", { class: "lbl", text: l }),
        el("div", { class: "val", style: "font-size:13.5px;", text: v }),
      ]));
    });
    body.appendChild(grid);
    if (c.customer_address) body.appendChild(el("div", { class: "muted small", text: `Address: ${c.customer_address}` }));
    if (c.category_name) body.appendChild(el("div", { class: "muted small", text: `Categories: ${c.category_name}` }));
    body.appendChild(el("div", { class: "re-flex" }, [
      el("button", {
        type: "button", class: "btn btn-primary btn-sm", text: "View All Orders",
        onClick: () => { closeDetailDrawer(); switchView("orders"); $("reCustSearch").value = c.customer_phone; loadOrdersForCustomer(c); },
      }),
      el("button", {
        type: "button", class: "btn btn-secondary btn-sm", text: "Add to Custom DNT",
        onClick: async () => {
          try {
            await apiCall("re_add_dnt", { phone_number: c.customer_phone, reason: "Added from customer drawer" });
            toast(`${c.customer_phone} added to DNT.`, "ok");
            const dr = await apiCall("re_get_dnt", {});
            state.customDnt = dr.data.rows || [];
            renderDntTable();
          } catch (err) { toast(err.message, "error"); }
        },
      }),
    ]));
    $("reDetailBackdrop").classList.remove("hidden");
    $("reDetailDrawer").classList.remove("hidden");
  }
  function closeDetailDrawer() {
    $("reDetailBackdrop").classList.add("hidden");
    $("reDetailDrawer").classList.add("hidden");
  }

  /* ---------------- Rule Builder (Methods 1–5 + SQL Preview) ---------------- */
  function renderTemplatesGrid() {
    const grid = $("reTemplateGrid");
    grid.textContent = "";
    const all = [
      ...BUILTIN_TEMPLATES,
      ...state.savedRules.filter((r) => r.is_template).map((r) => ({
        id: r.rule_id, name: r.name, category: "Custom", description: r.description || "Saved custom template",
        match_mode: r.match_mode, exclude_dnd: r.exclude_dnd, conditions: r.conditions || [],
      })),
    ];
    all.forEach((t) => {
      grid.appendChild(el("button", {
        type: "button", class: "re-tpl-card",
        onClick: () => {
          state.rule = {
            rule_id: null, name: t.name, description: t.description || "",
            match_mode: t.match_mode || "all", exclude_dnd: t.exclude_dnd !== false,
            source_method: "templates", conditions: JSON.parse(JSON.stringify(t.conditions || [])),
          };
          syncBuilderControls();
          runRulePreview(1);
        },
      }, [
        el("span", { class: "re-tpl-cat", text: t.category || "Preset" }),
        el("span", { class: "re-tpl-name", text: t.name }),
        el("span", { class: "re-tpl-desc", text: t.description || "" }),
      ]));
    });
  }

  function renderSmartControls() {
    const flagWrap = $("reFlagToggles");
    flagWrap.textContent = "";
    const flags = [
      ["one_time_flag", "One-Time Buyer"],
      ["pizza_only_flag", "Pizza-Only Buyer"],
      ["delivery_only_flag", "Delivery-Only"],
      ["cash_only_flag", "Cash-Only"],
    ];
    flags.forEach(([key, label]) => {
      const existing = state.rule.conditions.find((c) => c.field === key);
      const cur = existing ? String(existing.value) : "";
      const row = el("div", { class: "re-flag-row" }, [
        el("span", { style: "font-size:13px;font-weight:600;", text: label }),
        el("div", { class: "re-flex", style: "gap:4px;" }, [
          ["", "Ignore"], ["1", "Yes"], ["0", "No"],
        ].map(([val, lbl]) => el("button", {
          type: "button",
          class: `btn btn-sm ${cur === val ? "btn-primary" : "btn-secondary"}`,
          text: lbl,
          onClick: () => {
            state.rule.conditions = state.rule.conditions.filter((c) => c.field !== key);
            if (val !== "") state.rule.conditions.push({ field: key, operator: "==", value: Number(val) });
            state.rule.source_method = "smart";
            syncBuilderControls();
          },
        }))),
      ]);
      flagWrap.appendChild(row);
    });

    const slWrap = $("reRatioSliders");
    slWrap.textContent = "";
    const sliders = [
      ["weekend_ratio", "Weekend Orders Share"],
      ["late_night_ratio", "Late-Night Share (9 PM+)"],
      ["payday_order_ratio", "Payday Share (1st–5th)"],
      ["delivery_ratio", "Delivery Share"],
      ["order_drop_ratio", "Order Drop vs Prev 3M"],
    ];
    sliders.forEach(([key, label]) => {
      const existing = state.rule.conditions.find((c) => c.field === key);
      const pct = existing ? Math.round((Number(existing.value) || 0) * 100) : 0;
      const valSpan = el("span", { class: "muted", text: pct > 0 ? `≥ ${pct}%` : "Off" });
      const rng = el("input", { type: "range", min: "0", max: "100", step: "5", value: String(pct) });
      rng.addEventListener("input", () => {
        const p = Number(rng.value);
        valSpan.textContent = p > 0 ? `≥ ${p}%` : "Off";
      });
      rng.addEventListener("change", () => {
        const p = Number(rng.value);
        state.rule.conditions = state.rule.conditions.filter((c) => c.field !== key);
        if (p > 0) state.rule.conditions.push({ field: key, operator: ">=", value: Math.round(p) / 100 });
        state.rule.source_method = "smart";
        syncBuilderControls();
      });
      slWrap.appendChild(el("div", { class: "re-slider-row" }, [
        el("div", { class: "re-slider-head" }, [el("span", { text: label }), valSpan]),
        rng,
      ]));
    });
  }

  function renderAdvancedConditions() {
    $("reMatchMode").value = state.rule.match_mode || "all";
    $("reExcludeDnd").checked = state.rule.exclude_dnd !== false;
    const wrap = $("reAdvConditions");
    wrap.textContent = "";
    if (!state.rule.conditions.length) {
      wrap.appendChild(el("div", { class: "muted small", text: "No conditions added yet — click '+ Add Condition' to start." }));
      return;
    }
    state.rule.conditions.forEach((c, idx) => {
      const fSel = el("select", { style: "font-size:12.5px;padding:6px 8px;" });
      FIELD_DEFS.forEach((f) => {
        const o = el("option", { value: f.key, text: f.label });
        if (f.key === c.field) o.selected = true;
        fSel.appendChild(o);
      });
      const def = FIELD_MAP[c.field] || FIELD_DEFS[0];
      const opSel = el("select", { style: "font-size:12.5px;padding:6px 8px;" });
      def.ops.forEach((op) => {
        const o = el("option", { value: op, text: op });
        if (op === c.operator) o.selected = true;
        opSel.appendChild(o);
      });
      const vInp = el("input", {
        type: def.kind === "number" || def.kind === "percent" ? "number" : "text",
        value: Array.isArray(c.value) ? c.value.join(", ") : String(c.value ?? ""),
        placeholder: def.kind === "percent" ? "0 to 1 (e.g. 0.7)" : "Value",
        step: def.kind === "percent" ? "0.05" : "any",
        style: "font-size:12.5px;padding:6px 8px;",
      });
      const pSel = el("select", { style: "font-size:12.5px;padding:6px 8px;" });
      if (def.periods) {
        def.periods.forEach((p) => {
          const o = el("option", { value: p, text: p.replace(/_/g, " ") });
          if (p === (c.period || "all_time")) o.selected = true;
          pSel.appendChild(o);
        });
      } else {
        pSel.appendChild(el("option", { value: "", text: "—" }));
        pSel.disabled = true;
      }
      fSel.addEventListener("change", () => {
        const nd = FIELD_MAP[fSel.value];
        state.rule.conditions[idx] = { field: nd.key, operator: nd.defaultOp, value: nd.defaultVal, ...(nd.periods ? { period: nd.periods[0] } : {}) };
        syncBuilderControls();
      });
      opSel.addEventListener("change", () => { state.rule.conditions[idx].operator = opSel.value; renderActiveChips(); updateSqlPreview(); });
      vInp.addEventListener("change", () => {
        const raw = vInp.value.trim();
        state.rule.conditions[idx].value = def.kind === "number" || def.kind === "percent" ? Number(raw) : (raw.includes(",") ? raw.split(",").map((s) => s.trim()).filter(Boolean) : raw);
        renderActiveChips(); updateSqlPreview();
      });
      pSel.addEventListener("change", () => { state.rule.conditions[idx].period = pSel.value; renderActiveChips(); updateSqlPreview(); });

      wrap.appendChild(el("div", { class: "re-cond-row" }, [
        fSel, opSel, vInp, pSel,
        el("button", {
          type: "button", class: "btn btn-ghost btn-sm", text: "✕",
          onClick: () => { state.rule.conditions.splice(idx, 1); syncBuilderControls(); },
        }),
      ]));
    });
  }

  function renderActiveChips() {
    const wrap = $("reActiveRuleChips");
    wrap.textContent = "";
    if (!state.rule.conditions.length) {
      wrap.appendChild(el("span", { class: "muted small", text: "All contactable customers" }));
      return;
    }
    state.rule.conditions.forEach((c, idx) => {
      const def = FIELD_MAP[c.field] || { label: c.field };
      const valStr = Array.isArray(c.value) ? c.value.join(", ") : String(c.value);
      wrap.appendChild(el("span", { class: "re-chip" }, [
        `${def.label} ${c.operator} ${valStr}${c.period && c.period !== "all_time" ? ` (${c.period.replace(/_/g, " ")})` : ""}`,
        el("button", {
          type: "button", class: "re-chip-x", text: "×",
          onClick: () => { state.rule.conditions.splice(idx, 1); syncBuilderControls(); },
        }),
      ]));
    });
  }

  function updateSqlPreview() {
    // SQL viewer removed for non-technical simplicity
  }

  function syncBuilderControls() {
    $("reExcludeDnd").checked = state.rule.exclude_dnd !== false;
    renderActiveChips();
    renderSmartControls();
    renderAdvancedConditions();
  }

  async function runRulePreview(page = 1) {
    if (!state.helperStatus || !state.helperStatus.online) {
      toast("Local helper is offline.", "error");
      return;
    }
    state.preview.page = page;
    const st = $("reLiveStatus");
    st.classList.remove("hidden");
    st.textContent = "Loading…";
    try {
      const spec = {
        preset: "all",
        conditions: state.rule.conditions,
        match_mode: state.rule.match_mode,
        exclude_dnd: state.rule.exclude_dnd,
        sort_by: "total_spend",
        sort_dir: "desc",
        page,
        per_page: state.preview.perPage,
        custom_dnt: (state.customDnt || []).map((r) => r.phone_number),
        fields: COMPACT_TABLE_FIELDS,
      };
      const res = await runHelperRequest("customers", "", [spec], state.preview.perPage);
      const objs = rowsToObjects(res.columns, res.rows);
      const total = Number((res.meta && res.meta.total) ?? res.row_count ?? objs.length) || 0;
      const totalVal = Number((res.meta && res.meta.total_value) ?? 0) || 0;
      const avgAov = Number((res.meta && res.meta.avg_aov) ?? 0) || 0;
      const base = Math.max(1, (state.meta && state.meta.total_customers) || total || 1);

      state.preview.rows = objs;
      state.preview.total = total;
      state.preview.totalValue = totalVal;
      state.preview.avgAov = avgAov;
      state.preview.totalPages = Math.max(1, Math.ceil(total / state.preview.perPage));

      $("reLiveCount").textContent = total.toLocaleString("en-IN");
      $("reLiveShare").textContent = `(${((total / base) * 100).toFixed(1)}%)`;
      $("reLiveValue").textContent = inr(totalVal);
      $("reLiveAov").textContent = inr(avgAov);

      const tbody = $("rePreviewBody");
      tbody.textContent = "";
      if (!objs.length) {
        tbody.appendChild(el("tr", {}, el("td", { colspan: "8", class: "empty-cell", text: "No customers match this rule." })));
      } else {
        objs.forEach((c) => {
          tbody.appendChild(el("tr", { class: "clickable", onClick: () => openCustomerDetail(c) }, [
            td(c.customer_phone),
            td(c.customer_name || "—"),
            td(c.customer_locality || "—", "muted"),
            td(inr(c.total_spend), "text-right num"),
            td(String(c.order_count || 0), "text-right num"),
            td(inr(c.avg_order_value), "text-right num"),
            td(`${c.recency_days ?? 0}d`, "text-right num"),
            td(c.category_name || "—", "muted"),
          ]));
        });
      }
      $("rePreviewPageInfo").textContent = `Page ${state.preview.page} of ${state.preview.totalPages} (${total.toLocaleString("en-IN")} matched)`;
      $("rePreviewPrev").disabled = state.preview.page <= 1;
      $("rePreviewNext").disabled = state.preview.page >= state.preview.totalPages;
    } catch (err) {
      toast(err.message, "error");
    } finally {
      st.classList.add("hidden");
    }
  }

  /* ---------------- Export Helpers ---------------- */
  async function exportCurrentSegment(source, phonesOnly = false) {
    try {
      toast("Fetching full segment from local DB…");
      const spec = source === "explore"
        ? { preset: state.explore.preset, conditions: getDrawerConditions(), match_mode: "all", exclude_dnd: state.drawer.excludeDnd, search: state.explore.search, sort_by: state.explore.sortBy, sort_dir: state.explore.sortDir, phones_only: phonesOnly, export_all: true, custom_dnt: (state.customDnt || []).map((r) => r.phone_number) }
        : { preset: "all", conditions: state.rule.conditions, match_mode: state.rule.match_mode, exclude_dnd: state.rule.exclude_dnd, phones_only: phonesOnly, export_all: true, custom_dnt: (state.customDnt || []).map((r) => r.phone_number) };
      const res = await runHelperRequest("customers", "", [spec], 2000, 30000);
      const cols = phonesOnly ? ["customer_phone"] : res.columns.filter((c) => !c.startsWith("_"));
      const objs = rowsToObjects(res.columns, res.rows);
      downloadCsv(phonesOnly ? "segment_phones.csv" : "segment_export.csv", cols, objs);
      toast(`Exported ${objs.length} row(s)${res.truncated ? " (capped at 2,000 rows)" : ""}.`, "ok");
      const phones = objs.map((o) => o.customer_phone).filter(Boolean);
      apiCall("re_log_execution", {
        rule_id: state.rule.rule_id || source,
        rule_name: source === "explore" ? `Explore (${state.explore.preset})` : (state.rule.name || "Rule Preview Export"),
        records_count: objs.length,
        total_value: state.preview.totalValue || 0,
        phones: phones.slice(0, 2000),
        message: phonesOnly ? "Exported phone list CSV" : "Exported segment CSV",
      }).catch(() => {});
    } catch (err) { toast(err.message, "error"); }
  }

  /* ---------------- Saved Rules / Logs / DNT / Schema ---------------- */
  function renderSavedRules() {
    const tbody = $("reSavedRulesBody");
    tbody.textContent = "";
    if (!state.savedRules.length) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty-cell", text: "No saved rules yet. Build one in Rule Builder and click Save Rule." })));
      return;
    }
    state.savedRules.forEach((r) => {
      const acts = el("div", { class: "re-flex", style: "justify-content:flex-end;" }, [
        el("button", {
          type: "button", class: "btn btn-secondary btn-sm", text: "Schedule",
          onClick: () => {
            state.rule = { rule_id: r.rule_id, name: r.name, description: r.description || "", match_mode: r.match_mode || "all", exclude_dnd: r.exclude_dnd !== false, source_method: r.source_method || "builder", conditions: JSON.parse(JSON.stringify(r.conditions || [])) };
            openScheduleModal();
          },
        }),
        el("button", {
          type: "button", class: "btn btn-secondary btn-sm", text: "Send Campaign",
          onClick: () => {
            state.rule = { rule_id: r.rule_id, name: r.name, description: r.description || "", match_mode: r.match_mode || "all", exclude_dnd: r.exclude_dnd !== false, source_method: r.source_method || "builder", conditions: JSON.parse(JSON.stringify(r.conditions || [])) };
            openCampaignLaunchModal("builder", r.name);
          },
        }),
        el("button", {
          type: "button", class: "btn btn-primary btn-sm", text: "Open & Run",
          onClick: () => {
            state.rule = { rule_id: r.rule_id, name: r.name, description: r.description || "", match_mode: r.match_mode || "all", exclude_dnd: r.exclude_dnd !== false, source_method: r.source_method || "builder", conditions: JSON.parse(JSON.stringify(r.conditions || [])) };
            switchView("builder");
            syncBuilderControls();
            runRulePreview(1);
          },
        }),
        el("button", {
          type: "button", class: "btn btn-secondary btn-sm", text: "Duplicate",
          onClick: async () => {
            try {
              await apiCall("re_duplicate_rule", { rule_id: r.rule_id });
              const res = await apiCall("re_get_rules", {});
              state.savedRules = res.data.rules || [];
              $("reSavedCount").textContent = String(state.savedRules.length);
              renderTemplatesGrid(); renderSavedRules();
              toast("Rule duplicated.", "ok");
            } catch (err) { toast(err.message, "error"); }
          },
        }),
        el("button", {
          type: "button", class: "btn btn-danger btn-sm", text: "Delete",
          onClick: async () => {
            if (!confirm(`Delete rule "${r.name}"?`)) return;
            try {
              await apiCall("re_delete_rule", { rule_id: r.rule_id });
              state.savedRules = state.savedRules.filter((x) => x.rule_id !== r.rule_id);
              $("reSavedCount").textContent = String(state.savedRules.length);
              renderTemplatesGrid(); renderSavedRules();
              toast("Rule deleted.");
            } catch (err) { toast(err.message, "error"); }
          },
        }),
      ]);
      tbody.appendChild(el("tr", {}, [
        el("td", {}, [el("strong", { text: r.name }), r.is_template ? el("span", { style: "margin-left:6px;" }, badge("Template", "badge-blue")) : null]),
        td(r.source_method || "builder", "muted"),
        td(`${(r.conditions || []).length} condition(s)`),
        td(r.updated_at || "—", "muted"),
        el("td", { class: "text-right" }, acts),
      ]));
    });
  }

  async function loadLogs() {
    try {
      const res = await apiCall("re_get_logs", {});
      const tbody = $("reLogsBody");
      tbody.textContent = "";
      const logs = res.data.logs || [];
      if (!logs.length) {
        tbody.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty-cell", text: "No export or send logs yet." })));
        return;
      }
      logs.forEach((l) => {
        tbody.appendChild(el("tr", {}, [
          td(l.execution_time || "—", "muted"),
          td(l.rule_name || l.rule_id),
          td(Number(l.records_count || 0).toLocaleString("en-IN"), "text-right num"),
          td(inr(l.total_value || 0), "text-right num"),
          td(l.message || "—", "muted"),
        ]));
      });
    } catch (err) { toast(err.message, "error"); }
  }

  let _dbDntCustomers = [];
  let _dbDntLoaded = false;

  async function loadDbDntCustomers(force = false) {
    if (!state.helperStatus || !state.helperStatus.online) return;
    if (_dbDntLoaded && !force) return;
    try {
      const res = await runHelperRequest("customers", "", [{
        preset: "dnd",
        exclude_dnd: false,
        per_page: 200,
        page: 1,
        custom_dnt: [],
        fields: ["customer_phone", "customer_name", "customer_locality", "last_order_date", "order_count"],
      }], 200);
      _dbDntCustomers = rowsToObjects(res.columns, res.rows);
      _dbDntLoaded = true;
      renderDntTable();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderDntTable() {
    const tbody = $("reDntBody");
    tbody.textContent = "";
    const customPhones = new Set(state.customDnt.map((d) => String(d.phone_number || "")));
    const hasAny = state.customDnt.length > 0 || _dbDntCustomers.length > 0;
    if (!hasAny) {
      tbody.appendChild(el("tr", {}, el("td", { colspan: "5", class: "empty-cell", text: "No DNT customers found." })));
      return;
    }
    state.customDnt.forEach((d) => {
      tbody.appendChild(el("tr", {}, [
        td(d.phone_number),
        td(d.reason || "Custom DNT entry", "muted"),
        el("td", {}, badge("Custom", "badge-blue")),
        td(d.added_on || "—", "muted"),
        el("td", { class: "text-right" }, el("button", {
          type: "button", class: "btn btn-ghost btn-sm", text: "Remove",
          onClick: async () => {
            try {
              await apiCall("re_remove_dnt", { phone_number: d.phone_number });
              state.customDnt = state.customDnt.filter((x) => x.phone_number !== d.phone_number);
              renderDntTable();
              toast("Removed from DNT.");
            } catch (err) { toast(err.message, "error"); }
          },
        })),
      ]));
    });
    _dbDntCustomers.forEach((c) => {
      if (customPhones.has(String(c.customer_phone || ""))) return;
      const desc = [c.customer_name, c.customer_locality, c.order_count ? `${c.order_count} order(s)` : ""].filter(Boolean).join(" • ") || "Database DNT customer";
      tbody.appendChild(el("tr", {}, [
        td(c.customer_phone),
        td(desc, "muted"),
        el("td", {}, badge("Database DNT", "badge-amber")),
        td(c.last_order_date || "—", "muted"),
        el("td", { class: "text-right muted small", text: "Read-only" }),
      ]));
    });
  }

  /* ---------------- Recurring Rule Schedules ---------------- */
  let _schedTplMode = "existing";
  let _schedFile = { base64: "", filename: "", type: "" };
  let _schedTemplates = [];

  function formatFreqLabel(s) {
    const t = s.run_time_ist || "18:00";
    if (s.frequency === "weekly") {
      const days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
      return `Weekly (${days[Number(s.day_of_week) % 7] || "Mon"}) at ${t} IST`;
    }
    if (s.frequency === "monthly") return `Monthly (Day ${s.day_of_month || 1}) at ${t} IST`;
    if (s.frequency === "every_n_days") return `Every ${s.interval_days || 1} day(s) at ${t} IST`;
    return `Daily at ${t} IST`;
  }

  function updateSchedFreqFields() {
    const f = $("reSchedFreq").value;
    $("reSchedDowWrap").classList.toggle("hidden", f !== "weekly");
    $("reSchedDomWrap").classList.toggle("hidden", f !== "monthly");
    $("reSchedIntWrap").classList.toggle("hidden", f !== "every_n_days");
  }

  function clearSchedFile() {
    _schedFile = { base64: "", filename: "", type: "" };
    $("reSchedFile").value = "";
    $("reSchedFilePreview").classList.add("hidden");
    $("reSchedFileThumb").classList.add("hidden");
    $("reSchedFileThumb").src = "";
    $("reSchedFileName").textContent = "";
  }

  async function loadSchedTemplates() {
    const sel = $("reSchedTplSelect");
    sel.textContent = "";
    sel.appendChild(el("option", { value: "", text: "Loading approved templates…" }));
    try {
      const res = await apiCall("list_templates", {});
      const list = (res.data && res.data.templates) || [];
      _schedTemplates = list.filter((t) => String(t.status || "").toUpperCase() === "APPROVED");
      sel.textContent = "";
      if (!_schedTemplates.length) {
        sel.appendChild(el("option", { value: "", text: "No approved templates found — use Create New Template" }));
        return;
      }
      _schedTemplates.forEach((t) => {
        const lbl = `${t.name} (${t.language || "en_US"})${t.header_format && t.header_format !== "NONE" && t.header_format !== "TEXT" ? " [" + t.header_format + "]" : ""}`;
        sel.appendChild(el("option", { value: t.name, text: lbl }));
      });
      if (_schedTemplates[0] && _schedTemplates[0].language) $("reSchedTplLang").value = _schedTemplates[0].language;
    } catch (err) {
      sel.textContent = "";
      sel.appendChild(el("option", { value: "", text: "Could not load templates" }));
      toast(err.message, "error");
    }
  }

  function openScheduleModal() {
    $("reSchedName").value = state.rule.name || "";
    $("reSchedFreq").value = "daily";
    $("reSchedTime").value = "18:00";
    $("reSchedMaxRecip").value = "2000";
    $("reSchedExcludeDnd").checked = Boolean(state.rule.exclude_dnd);
    $("reSchedSkipSuppressed").checked = false;
    updateSchedFreqFields();
    clearSchedFile();
    $("reScheduleModal").classList.remove("hidden");
    if (!_schedTemplates.length) loadSchedTemplates();
  }

  function closeScheduleModal() {
    $("reScheduleModal").classList.add("hidden");
  }

  async function loadSchedules() {
    try {
      const res = await apiCall("re_get_schedules", {});
      const list = (res.data && res.data.schedules) || [];
      const cntEl = $("reSchedCount");
      if (cntEl) cntEl.textContent = String(list.length);
      const tbody = $("reSchedulesBody");
      tbody.textContent = "";
      if (!list.length) {
        tbody.appendChild(el("tr", {}, el("td", { colspan: "6", class: "empty-cell", text: "No scheduled rules yet. Build a rule and click 'Schedule Rule' to automate daily, weekly, or monthly sends." })));
        return;
      }
      list.forEach((s) => {
        const stCls = s.enabled ? (s.last_status === "triggered" ? "badge-green" : s.last_status === "error" ? "badge-red" : "badge-blue") : "badge-amber";
        const stLbl = s.enabled ? (s.last_status || "scheduled") : "paused";
        const lastInfo = el("div", {}, [
          badge(stLbl, stCls),
          s.last_run_at ? el("div", { class: "muted small", text: `${s.last_run_at} • ${s.last_run_count || 0} sent` }) : null,
          s.last_campaign_id ? el("div", { class: "muted small", text: `Campaign #${s.last_campaign_id}` }) : null,
          s.last_error ? el("div", { class: "small", style: "color:#b91c1c;", text: s.last_error }) : null,
        ]);
        const acts = el("div", { class: "re-flex", style: "justify-content:flex-end;" }, [
          el("button", {
            type: "button", class: "btn btn-secondary btn-sm", text: "Run Now",
            onClick: async () => {
              try {
                const r = await apiCall("re_run_schedule_now", { schedule_id: s.schedule_id });
                toast(r.message, "ok");
                loadSchedules();
              } catch (err) { toast(err.message, "error"); }
            },
          }),
          el("button", {
            type: "button", class: "btn btn-secondary btn-sm", text: s.enabled ? "Pause" : "Resume",
            onClick: async () => {
              try {
                const r = await apiCall("re_toggle_schedule", { schedule_id: s.schedule_id, enabled: !s.enabled });
                toast(r.message, "ok");
                loadSchedules();
              } catch (err) { toast(err.message, "error"); }
            },
          }),
          el("button", {
            type: "button", class: "btn btn-danger btn-sm", text: "Delete",
            onClick: async () => {
              if (!confirm(`Delete schedule "${s.name}"?`)) return;
              try {
                await apiCall("re_delete_schedule", { schedule_id: s.schedule_id });
                toast("Schedule deleted.");
                loadSchedules();
              } catch (err) { toast(err.message, "error"); }
            },
          }),
        ]);
        tbody.appendChild(el("tr", {}, [
          el("td", {}, [
            el("strong", { text: s.name }),
            el("div", { class: "muted small", text: `${(s.conditions || []).length} condition(s) • ${s.exclude_dnd ? "Skip DND" : "Include DND"} • ${s.skip_suppressed ? "Skip Opt-Out" : "Include Opt-Out"}` }),
          ]),
          td(formatFreqLabel(s)),
          el("td", {}, [el("div", { text: s.template_name }), s.has_image ? badge(s.image_filename || s.header_type || "Media", "badge-blue") : el("span", { class: "muted small", text: "Text only" })]),
          td(s.enabled ? (s.next_run_at || "—") : "Paused", "muted"),
          el("td", {}, lastInfo),
          el("td", { class: "text-right" }, acts),
        ]));
      });
    } catch (err) { toast(err.message, "error"); }
  }

  let _campLaunchSource = "builder";
  let _campLaunchName = "";
  let _campLaunchMode = "existing";
  let _campLaunchWhen = "now";

  function openCampaignLaunchModal(source, name) {
    _campLaunchSource = source;
    _campLaunchName = name || state.rule.name || "Rule Engine Segment";
    $("reCampaignModalSub").textContent = `Segment: ${_campLaunchName} — choose template & send time.`;
    $("reCampaignModal").classList.remove("hidden");
  }

  function closeCampaignLaunchModal() {
    $("reCampaignModal").classList.add("hidden");
  }

  /* ---------------- Navigation & Events ---------------- */
  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll("#reNavTabs .nav-tab, #reMobileBottomNav .mbn-btn").forEach((b) => {
      const on = b.dataset.view === view;
      b.classList.toggle("active", on);
      if (b.classList.contains("nav-tab")) b.setAttribute("aria-selected", on ? "true" : "false");
    });
    document.querySelectorAll(".re-view").forEach((v) => v.classList.toggle("active", v.id === `re-view-${view}`));
    if (view === "logs") loadLogs();
    if (view === "schedules") loadSchedules();
    if (view === "settings") { renderHelpersTable(); renderDntTable(); loadDbDntCustomers(false); }
    if (view === "rules") renderSavedRules();
    if (window.innerWidth <= 768) window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function wireEvents() {
    $("reLoginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = $("reLoginBtn");
      btn.disabled = true; btn.textContent = "Signing in…";
      $("reLoginError").classList.add("hidden");
      try {
        const res = await apiCall("login", { username: $("reUser").value.trim(), password: $("rePass").value }, false);
        state.token = res.data.session_token;
        try { localStorage.setItem(SESSION_KEY, state.token); } catch {}
        const st = await apiCall("re_get_status", {});
        applyStatusAndBoot(st.data);
      } catch (err) {
        $("reLoginError").textContent = err.message;
        $("reLoginError").classList.remove("hidden");
      } finally {
        btn.disabled = false; btn.textContent = "Sign In to Rule Engine";
      }
    });

    const doLogout = async () => {
      try { await apiCall("logout", {}); } catch {}
      clearAuthAndShowLogin();
    };
    $("reLogoutBtn").addEventListener("click", doLogout);
    $("reDisabledLogoutBtn").addEventListener("click", doLogout);

    $("reCopyCmdBtn").addEventListener("click", () => {
      navigator.clipboard.writeText($("reSetupCmdBox").textContent).then(() => toast("Command copied!", "ok")).catch(() => toast("Select and copy the command manually."));
    });
    $("reCheckPairingBtn").addEventListener("click", () => refreshHelperStatus(false));
    $("reRefreshHelpersBtn").addEventListener("click", () => refreshHelperStatus(false));
    $("reRefreshBtn").addEventListener("click", async () => {
      await refreshHelperStatus(true);
      await loadDbMetaAndExplore();
    });

    document.querySelectorAll("#reNavTabs .nav-tab, #reMobileBottomNav .mbn-btn").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));
    const mobileFltBtn = $("reMobileFilterToggleBtn");
    if (mobileFltBtn) {
      mobileFltBtn.addEventListener("click", () => {
        const drawer = $("reFilterDrawer");
        const collapsed = drawer.classList.toggle("re-mobile-collapsed");
        mobileFltBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
        mobileFltBtn.textContent = collapsed ? "Show Filters" : "Hide Filters";
      });
    }
    document.querySelectorAll(".re-sub-tab").forEach((b) => {
      b.addEventListener("click", () => {
        const m = b.dataset.bmode;
        document.querySelectorAll(".re-sub-tab").forEach((x) => x.classList.toggle("active", x.dataset.bmode === m));
        document.querySelectorAll(".re-bmode").forEach((x) => x.classList.toggle("active", x.id === `re-bmode-${m}`));
        if (m === "smart") renderSmartControls();
        if (m === "advanced") renderAdvancedConditions();
      });
    });

    // Explore drawer
    document.querySelectorAll("#reFltOrderMode .re-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#reFltOrderMode .re-seg").forEach((b) => b.classList.toggle("active", b === btn));
        state.drawer.orderMode = btn.dataset.val;
      });
    });
    $("reApplyQuickFilterBtn").addEventListener("click", () => {
      state.drawer.excludeDnd = $("reFltExcludeDnd").checked;
      state.drawer.minSpend = $("reFltMinSpend").value.trim();
      state.drawer.minRecency = $("reFltMinRecency").value.trim();
      state.drawer.localities = Array.from($("reFltLocality").selectedOptions).map((o) => o.value);
      state.drawer.categories = Array.from($("reFltCategory").selectedOptions).map((o) => o.value);
      loadExplorePage(1);
      if (window.innerWidth <= 960) {
        const drawer = $("reFilterDrawer");
        const mfBtn = $("reMobileFilterToggleBtn");
        if (drawer && mfBtn) {
          drawer.classList.add("re-mobile-collapsed");
          mfBtn.setAttribute("aria-expanded", "false");
          mfBtn.textContent = "Show Filters";
        }
      }
    });
    $("reResetFiltersBtn").addEventListener("click", () => {
      $("reFltExcludeDnd").checked = true;
      $("reFltMinSpend").value = "";
      $("reFltMinRecency").value = "";
      Array.from($("reFltLocality").options).forEach((o) => { o.selected = false; });
      Array.from($("reFltCategory").options).forEach((o) => { o.selected = false; });
      document.querySelectorAll("#reFltOrderMode .re-seg").forEach((b) => b.classList.toggle("active", b.dataset.val === ""));
      state.drawer = { excludeDnd: true, minSpend: "", minRecency: "", orderMode: "", localities: [], categories: [] };
      state.explore.search = ""; $("reExploreSearch").value = "";
      loadExplorePage(1);
    });
    $("reSaveDrawerRuleBtn").addEventListener("click", () => {
      state.rule = { rule_id: null, name: "Quick Filter Rule", description: "", match_mode: "all", exclude_dnd: state.drawer.excludeDnd, source_method: "filters", conditions: getDrawerConditions() };
      switchView("builder"); syncBuilderControls(); openSaveModal();
    });
    let searchTimer = null;
    $("reExploreSearch").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { state.explore.search = $("reExploreSearch").value.trim(); loadExplorePage(1); }, 450);
    });
    $("reExploreSort").addEventListener("change", () => {
      const [col, dir] = $("reExploreSort").value.split(":");
      state.explore.sortBy = col; state.explore.sortDir = dir; loadExplorePage(1);
    });
    $("reExplorePrev").addEventListener("click", () => loadExplorePage(Math.max(1, state.explore.page - 1)));
    $("reExploreNext").addEventListener("click", () => loadExplorePage(Math.min(state.explore.totalPages, state.explore.page + 1)));
    $("reExportExploreBtn").addEventListener("click", () => exportCurrentSegment("explore", false));
    $("reSendExploreCampaignBtn").addEventListener("click", () => {
      openCampaignLaunchModal("explore", `Explore (${state.explore.preset})`);
    });

    // Orders
    $("reCustSearchBtn").addEventListener("click", lookupCustomersForOrders);
    $("reCustSearch").addEventListener("keydown", (e) => { if (e.key === "Enter") lookupCustomersForOrders(); });
    $("reExpandAllOrdersBtn").addEventListener("click", () => document.querySelectorAll("#reCustOrdersList details").forEach((d) => { d.open = true; }));
    $("reCollapseAllOrdersBtn").addEventListener("click", () => document.querySelectorAll("#reCustOrdersList details").forEach((d) => { d.open = false; }));

    // Builder
    $("reRunPreviewBtn").addEventListener("click", () => runRulePreview(1));
    $("rePreviewPrev").addEventListener("click", () => runRulePreview(Math.max(1, state.preview.page - 1)));
    $("rePreviewNext").addEventListener("click", () => runRulePreview(Math.min(state.preview.totalPages, state.preview.page + 1)));
    $("reExportPreviewBtn").addEventListener("click", () => exportCurrentSegment("builder", false));
    $("reUseInCampaignBtn").addEventListener("click", () => {
      openCampaignLaunchModal("builder", state.rule.name || "Rule Engine Segment");
    });
    $("reClearRuleBtn").addEventListener("click", () => { state.rule.conditions = []; syncBuilderControls(); });
    $("reAddCondBtn").addEventListener("click", () => {
      state.rule.conditions.push({ field: "total_spend", operator: ">=", value: 1000 });
      state.rule.source_method = "advanced";
      syncBuilderControls();
    });
    $("reMatchMode").addEventListener("change", () => { state.rule.match_mode = $("reMatchMode").value; });
    $("reExcludeDnd").addEventListener("change", () => {
      state.rule.exclude_dnd = $("reExcludeDnd").checked;
      if (state.helperStatus && state.helperStatus.online && state.activeView === "builder" && state.rule.conditions.length) {
        runRulePreview(1);
      }
    });

    $("reApplySentenceBtn").addEventListener("click", () => {
      const conds = [];
      if ($("reSSpendOn").checked) conds.push({ field: "total_spend", operator: $("reSSpendOp").value, value: Number($("reSSpendVal").value) || 0 });
      if ($("reSOrdersOn").checked) conds.push({ field: "order_count", operator: $("reSOrdersOp").value, value: Number($("reSOrdersVal").value) || 0, period: $("reSOrdersPeriod").value });
      if ($("reSRecencyOn").checked) conds.push({ field: "recency_days", operator: $("reSRecencyOp").value, value: Number($("reSRecencyVal").value) || 0 });
      if ($("reSStyleOn").checked) {
        const [f, v] = $("reSStyleVal").value.split(":");
        conds.push({ field: f, operator: f.endsWith("_flag") ? "==" : ">=", value: Number(v) });
      }
      if ($("reSLocOn").checked && $("reSLocVal").value) conds.push({ field: "customer_locality", operator: "contains", value: $("reSLocVal").value });
      if ($("reSCatOn").checked && $("reSCatVal").value) conds.push({ field: "category_name", operator: "contains", value: $("reSCatVal").value });
      state.rule.conditions = conds;
      state.rule.source_method = "sentence";
      syncBuilderControls();
      runRulePreview(1);
    });

    $("reNlpParseBtn").addEventListener("click", () => {
      const parsed = parseNaturalLanguage($("reNlpInput").value);
      state.rule.match_mode = parsed.match_mode;
      state.rule.exclude_dnd = parsed.exclude_dnd;
      state.rule.conditions = parsed.conditions;
      state.rule.source_method = "nlp";
      const ex = $("reNlpExplain");
      ex.textContent = "";
      parsed.explanations.forEach((t) => ex.appendChild(el("span", { class: "re-chip", text: t })));
      syncBuilderControls();
      runRulePreview(1);
    });
    document.querySelectorAll("#re-bmode-nlp button.re-chip[data-ex]").forEach((btn) => {
      btn.addEventListener("click", () => { $("reNlpInput").value = btn.dataset.ex; $("reNlpParseBtn").click(); });
    });

    $("reRefreshDntBtn").addEventListener("click", () => loadDbDntCustomers(true));

    // Recurring Schedule wiring
    $("reScheduleRuleBtn").addEventListener("click", openScheduleModal);
    $("reNewSchedBtn").addEventListener("click", openScheduleModal);
    $("reRefreshSchedsBtn").addEventListener("click", loadSchedules);
    $("reSchedModalClose").addEventListener("click", closeScheduleModal);
    $("reSchedModalCancel").addEventListener("click", closeScheduleModal);
    $("reSchedFreq").addEventListener("change", updateSchedFreqFields);
    $("reSchedRefreshTplsBtn").addEventListener("click", loadSchedTemplates);
    $("reSchedTplSelect").addEventListener("change", () => {
      const found = _schedTemplates.find((t) => t.name === $("reSchedTplSelect").value);
      if (found && found.language) $("reSchedTplLang").value = found.language;
    });
    document.querySelectorAll("#reSchedTplModeGroup .re-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        _schedTplMode = btn.dataset.stplmode;
        document.querySelectorAll("#reSchedTplModeGroup .re-seg").forEach((b) => b.classList.toggle("active", b === btn));
        $("reSchedExistingBox").classList.toggle("hidden", _schedTplMode !== "existing");
        $("reSchedNewBox").classList.toggle("hidden", _schedTplMode !== "new");
      });
    });
    $("reSchedFile").addEventListener("change", () => {
      const f = $("reSchedFile").files && $("reSchedFile").files[0];
      if (!f) { clearSchedFile(); return; }
      if (f.size > 1200 * 1024) {
        toast("Header file must be 1.2 MB or smaller.", "error");
        clearSchedFile();
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        _schedFile = { base64: String(reader.result || ""), filename: f.name, type: f.type || "" };
        $("reSchedFileName").textContent = f.name;
        $("reSchedFilePreview").classList.remove("hidden");
        if (String(f.type || "").startsWith("image/")) {
          $("reSchedFileThumb").src = String(reader.result || "");
          $("reSchedFileThumb").classList.remove("hidden");
        } else {
          $("reSchedFileThumb").classList.add("hidden");
        }
      };
      reader.readAsDataURL(f);
    });
    $("reSchedClearFileBtn").addEventListener("click", clearSchedFile);
    $("reSchedModalSave").addEventListener("click", async () => {
      const btn = $("reSchedModalSave");
      btn.disabled = true; btn.textContent = "Saving…";
      try {
        const payload = {
          name: $("reSchedName").value.trim(),
          rule_id: state.rule.rule_id || "",
          conditions: state.rule.conditions || [],
          match_mode: state.rule.match_mode || "all",
          exclude_dnd: $("reSchedExcludeDnd").checked,
          skip_suppressed: $("reSchedSkipSuppressed").checked,
          frequency: $("reSchedFreq").value,
          day_of_week: Number($("reSchedDow").value) || 0,
          day_of_month: Number($("reSchedDom").value) || 1,
          interval_days: Number($("reSchedIntDays").value) || 1,
          run_time_ist: $("reSchedTime").value || "18:00",
          max_recipients: Number($("reSchedMaxRecip").value) || 2000,
          template_mode: _schedTplMode,
          image_base64: _schedFile.base64,
          image_filename: _schedFile.filename,
        };
        if (_schedTplMode === "existing") {
          payload.template_name = $("reSchedTplSelect").value;
          payload.language = $("reSchedTplLang").value.trim() || "en_US";
        } else {
          payload.template_prefix = $("reSchedNewTplName").value.trim();
          payload.category = $("reSchedNewCategory").value;
          payload.language = $("reSchedTplLang").value.trim() || "en_US";
          payload.header_text = $("reSchedNewHeaderText").value.trim();
          payload.message_text = $("reSchedNewBody").value.trim();
          payload.footer_text = $("reSchedNewFooter").value.trim();
          payload.call_button_text = $("reSchedNewCallText").value.trim();
          payload.call_phone = $("reSchedNewCallPhone").value.trim();
          payload.website_button_text = $("reSchedNewWebText").value.trim();
          payload.website_url = $("reSchedNewWebUrl").value.trim();
        }
        const res = await apiCall("re_save_schedule", payload);
        toast(res.message, "ok");
        closeScheduleModal();
        switchView("schedules");
        loadSchedules();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false; btn.textContent = "Save Schedule";
      }
    });

    // Send / Schedule Campaign modal
    document.querySelectorAll("#reCampModeGroup .re-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#reCampModeGroup .re-seg").forEach((b) => b.classList.toggle("active", b === btn));
        _campLaunchMode = btn.dataset.campmode;
      });
    });
    document.querySelectorAll("#reCampWhenGroup .re-seg").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#reCampWhenGroup .re-seg").forEach((b) => b.classList.toggle("active", b === btn));
        _campLaunchWhen = btn.dataset.campwhen;
      });
    });
    $("reCampaignModalClose").addEventListener("click", closeCampaignLaunchModal);
    $("reCampaignModalCancel").addEventListener("click", closeCampaignLaunchModal);
    $("reCampaignModalGo").addEventListener("click", async () => {
      const goBtn = $("reCampaignModalGo");
      goBtn.disabled = true; goBtn.textContent = "Preparing recipients…";
      try {
        const spec = _campLaunchSource === "explore"
          ? { preset: state.explore.preset, conditions: getDrawerConditions(), match_mode: "all", exclude_dnd: state.drawer.excludeDnd, search: state.explore.search, phones_only: true, export_all: true, custom_dnt: (state.customDnt || []).map((r) => r.phone_number) }
          : { preset: "all", conditions: state.rule.conditions, match_mode: state.rule.match_mode, exclude_dnd: state.rule.exclude_dnd, phones_only: true, export_all: true, custom_dnt: (state.customDnt || []).map((r) => r.phone_number) };
        const res = await runHelperRequest("customers", "", [spec], 2000, 30000);
        closeCampaignLaunchModal();
        sendPhonesToCampaign(_campLaunchName, (res.rows || []).map((r) => r[0]), { mode: _campLaunchMode, when: _campLaunchWhen });
      } catch (err) {
        toast(err.message, "error");
      } finally {
        goBtn.disabled = false; goBtn.textContent = "Continue to Campaign Studio →";
      }
    });

    // Save modal
    const closeSaveModal = () => $("reSaveModal").classList.add("hidden");
    const openSaveModal = () => {
      $("reSaveRuleName").value = state.rule.name || "";
      $("reSaveRuleDesc").value = state.rule.description || "";
      $("reSaveAsTemplate").checked = false;
      $("reSaveModal").classList.remove("hidden");
    };
    $("reSaveRuleBtn").addEventListener("click", openSaveModal);
    $("reNewRuleBtn").addEventListener("click", () => { state.rule = { rule_id: null, name: "", description: "", match_mode: "all", exclude_dnd: true, source_method: "builder", conditions: [] }; switchView("builder"); syncBuilderControls(); });
    $("reSaveModalClose").addEventListener("click", closeSaveModal);
    $("reSaveModalCancel").addEventListener("click", closeSaveModal);
    $("reSaveModalConfirm").addEventListener("click", async () => {
      const name = $("reSaveRuleName").value.trim();
      if (!name) { toast("Rule name is required.", "error"); return; }
      try {
        const res = await apiCall("re_save_rule", {
          rule_id: state.rule.rule_id,
          name,
          description: $("reSaveRuleDesc").value.trim(),
          match_mode: state.rule.match_mode,
          exclude_dnd: state.rule.exclude_dnd,
          conditions: state.rule.conditions,
          source_method: state.rule.source_method || "builder",
          is_template: $("reSaveAsTemplate").checked,
        });
        state.rule.rule_id = res.data.rule_id;
        state.rule.name = name;
        state.savedRules = res.data.rules || [];
        $("reSavedCount").textContent = String(state.savedRules.length);
        renderTemplatesGrid(); renderSavedRules();
        closeSaveModal();
        toast("Rule saved!", "ok");
      } catch (err) { toast(err.message, "error"); }
    });

    // DNT
    $("reAddDntBtn").addEventListener("click", async () => {
      const ph = $("reDntPhone").value.trim();
      if (!ph) { toast("Enter a phone number.", "error"); return; }
      try {
        await apiCall("re_add_dnt", { phone_number: ph, reason: $("reDntReason").value.trim() });
        $("reDntPhone").value = ""; $("reDntReason").value = "";
        const res = await apiCall("re_get_dnt", {});
        state.customDnt = res.data.rows || [];
        renderDntTable();
        toast("Added to DNT list.", "ok");
      } catch (err) { toast(err.message, "error"); }
    });

    // Detail drawer
    $("reDetailCloseBtn").addEventListener("click", closeDetailDrawer);
    $("reDetailBackdrop").addEventListener("click", closeDetailDrawer);
  }

  wireEvents();
  initSession();
})();
