(() => {
    "use strict";

    const SESSION_KEY = "hookshot_api_key";
    const PAGE_SIZE = 15;

    const state = {
        apiKey: "",
        tenant: null,
        endpoints: [],
        circuits: new Map(),
        secretCache: new Map(),
        events: [],
        totalEvents: 0,
        offset: 0,
        statusFilter: "",
        endpointFilter: "",
        simMode: "native",
        selectedEventId: null,
        rotateEndpointId: null,
        refreshMs: 3000,
        timerId: null,
        isRefreshing: false,
    };

    const $ = (id) => document.getElementById(id);

    function escapeHtml(raw) {
        if (raw === null || raw === undefined) return "";
        return String(raw)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function showToast(message, tone = "info") {
        const container = $("toast-container");
        const toast = document.createElement("div");
        toast.className = `toast toast-${tone}`;
        toast.textContent = message;
        container.appendChild(toast);
        setTimeout(() => {
            toast.remove();
        }, 3600);
    }

    function formatRelativeTime(isoString) {
        if (!isoString) return "-";
        const ts = Date.parse(isoString);
        if (Number.isNaN(ts)) return isoString;
        const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
        if (diffSec < 60) return `${diffSec}s ago`;
        if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
        if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
        return new Date(ts).toLocaleDateString();
    }

    function badgeClass(value) {
        return `badge badge-${String(value || "").toLowerCase()}`;
    }

    async function apiRequest(path, options = {}) {
        const {
            method = "GET",
            body = null,
            headers = {},
            useAuth = true,
            rawBody = false,
        } = options;

        const reqHeaders = { ...headers };
        if (useAuth && state.apiKey) {
            reqHeaders.Authorization = `Bearer ${state.apiKey}`;
        }
        let payload = body;
        if (body !== null && !rawBody) {
            reqHeaders["Content-Type"] = "application/json";
            payload = JSON.stringify(body);
        }

        const resp = await fetch(path, { method, headers: reqHeaders, body: payload });
        const text = await resp.text();
        let data = null;
        if (text) {
            try {
                data = JSON.parse(text);
            } catch {
                data = { detail: text };
            }
        }

        if (!resp.ok) {
            const detail =
                (data && typeof data.detail === "string" && data.detail) ||
                (data && Array.isArray(data.detail) && data.detail.map((e) => e.msg).join("; ")) ||
                `HTTP ${resp.status}`;
            const err = new Error(detail);
            err.status = resp.status;
            err.data = data;
            throw err;
        }

        return {
            status: resp.status,
            data,
            correlationId: resp.headers.get("X-Correlation-ID"),
        };
    }

    async function signHmacSha256Hex(secret, rawText) {
        const enc = new TextEncoder();
        const key = await window.crypto.subtle.importKey(
            "raw",
            enc.encode(secret),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["sign"]
        );
        const sigBuffer = await window.crypto.subtle.sign("HMAC", key, enc.encode(rawText));
        return Array.from(new Uint8Array(sigBuffer))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
    }

    function showSecretBanner(title, secretValue) {
        $("secret-banner-title").textContent = title;
        $("secret-banner-value").textContent = secretValue;
        $("secret-banner").classList.remove("hidden");
    }

    function renderAuthState() {
        const connected = Boolean(state.apiKey && state.tenant);
        $("auth-disconnected").classList.toggle("hidden", connected);
        $("auth-connected").classList.toggle("hidden", !connected);
        $("onboarding-card").classList.toggle("hidden", connected);
        $("workspace").classList.toggle("hidden", !connected);

        if (connected) {
            $("tenant-badge-name").textContent = state.tenant.name;
            $("tenant-badge-prefix").textContent = `${state.tenant.api_key_prefix}...`;
        }
    }

    async function checkHealth() {
        const dot = $("health-dot");
        const label = $("health-label");
        try {
            const { data } = await apiRequest("/health/ready", { useAuth: false });
            dot.className = "dot dot-ok";
            label.textContent = data?.status === "ready" ? "System Ready" : "Healthy";
        } catch {
            dot.className = "dot dot-err";
            label.textContent = "Degraded";
        }
    }

    async function createTenantWorkspace(name) {
        const clean = name.trim();
        if (!clean) return;
        try {
            const { data } = await apiRequest("/api/v1/tenants", {
                method: "POST",
                body: { name: clean },
                useAuth: false,
            });
            await connectWithKey(data.api_key);
            showSecretBanner(
                `Tenant "${data.name}" created — copy your API key now`,
                data.api_key
            );
            showToast(`Connected to ${data.name}`, "ok");
        } catch (err) {
            showToast(`Failed to create tenant: ${err.message}`, "err");
        }
    }

    async function connectWithKey(rawKey) {
        const key = rawKey.trim();
        if (!key) {
            showToast("Paste a valid hk_live_... API key", "err");
            return;
        }
        state.apiKey = key;
        try {
            const { data } = await apiRequest("/api/v1/tenants/me");
            state.tenant = data;
            sessionStorage.setItem(SESSION_KEY, key);
            $("api-key-input").value = "";
            renderAuthState();
            await refreshAllData();
            resetRefreshTimer();
        } catch (err) {
            state.apiKey = "";
            state.tenant = null;
            sessionStorage.removeItem(SESSION_KEY);
            renderAuthState();
            showToast(`Authentication failed: ${err.message}`, "err");
        }
    }

    function disconnect() {
        state.apiKey = "";
        state.tenant = null;
        state.endpoints = [];
        state.circuits.clear();
        state.secretCache.clear();
        state.events = [];
        state.offset = 0;
        sessionStorage.removeItem(SESSION_KEY);
        closeDrawer();
        $("secret-banner").classList.add("hidden");
        renderAuthState();
        resetRefreshTimer();
        showToast("Signed out of tenant session", "info");
    }

    function renderMetrics(m) {
        if (!m) return;
        $("kpi-total").textContent = String(m.total_events);
        const inflight = m.pending_events + m.processing_events + m.retrying_events;
        $("kpi-inflight").textContent = String(inflight);
        $("kpi-delivered").textContent = String(m.delivered_events);
        $("kpi-failed").textContent = String(m.failed_events);
        $("kpi-endpoints").textContent = `${m.active_endpoints} / ${m.total_endpoints}`;
        $("bulk-replay-btn").classList.toggle("hidden", m.failed_events === 0);
    }

    function syncEndpointSelects() {
        const simSelect = $("sim-endpoint-select");
        const filterSelect = $("events-endpoint-filter");
        const prevSim = simSelect.value;
        const prevFilter = filterSelect.value;

        simSelect.replaceChildren();
        if (state.endpoints.length === 0) {
            const opt = document.createElement("option");
            opt.value = "";
            opt.textContent = "Register an endpoint first";
            simSelect.appendChild(opt);
        } else {
            for (const ep of state.endpoints) {
                const opt = document.createElement("option");
                opt.value = ep.id;
                opt.textContent = `${ep.url}${ep.is_active ? "" : " (paused)"}`;
                simSelect.appendChild(opt);
            }
            if (state.endpoints.some((e) => e.id === prevSim)) {
                simSelect.value = prevSim;
            }
        }

        filterSelect.replaceChildren();
        const allOpt = document.createElement("option");
        allOpt.value = "";
        allOpt.textContent = "All Endpoints";
        filterSelect.appendChild(allOpt);
        for (const ep of state.endpoints) {
            const opt = document.createElement("option");
            opt.value = ep.id;
            opt.textContent = ep.url;
            filterSelect.appendChild(opt);
        }
        if (state.endpoints.some((e) => e.id === prevFilter)) {
            filterSelect.value = prevFilter;
        }

        syncCachedSigningSecret();
    }

    function syncCachedSigningSecret() {
        const epId = $("sim-endpoint-select").value;
        const cached = state.secretCache.get(epId);
        if (cached && !$("sim-signing-secret").value) {
            $("sim-signing-secret").value = cached;
        }
    }

    function renderEndpoints() {
        const list = $("endpoints-list");
        if (state.endpoints.length === 0) {
            list.innerHTML = '<p class="empty-state">No endpoints registered yet.</p>';
            return;
        }

        list.innerHTML = state.endpoints
            .map((ep) => {
                const circuit = state.circuits.get(ep.id);
                const cState = circuit ? circuit.state : "CLOSED";
                const cFailures = circuit ? circuit.failures : 0;
                const redisDown = circuit && circuit.redis_available === false;
                const statusLabel = ep.is_active ? "ACTIVE" : "PAUSED";
                const toggleLabel = ep.is_active ? "Pause" : "Resume";
                const hasGrace =
                    ep.secret_grace_until && Date.parse(ep.secret_grace_until) > Date.now();
                const tagsHtml = (ep.subscribed_events || [])
                    .map((pat) => `<span class="tag">${escapeHtml(pat)}</span>`)
                    .join("");

                return `
          <div class="endpoint-card" data-ep-id="${escapeHtml(ep.id)}">
            <div class="endpoint-top">
              <span class="endpoint-url" title="${escapeHtml(ep.url)}">${escapeHtml(ep.url)}</span>
              <span class="${badgeClass(statusLabel)}">${statusLabel}</span>
            </div>
            <div class="endpoint-meta">
              <span>${ep.rate_limit_per_sec} req/s</span>
              <span>${ep.timeout_ms}ms timeout</span>
              <span class="${badgeClass(cState)}">
                Circuit: ${escapeHtml(cState)}${cFailures > 0 ? ` (${cFailures} fails)` : ""}${redisDown ? " [Redis down]" : ""}
              </span>
              ${hasGrace ? '<span class="badge badge-indigo">Dual-Sig Grace Active</span>' : ""}
            </div>
            ${tagsHtml ? `<div class="tag-row">${tagsHtml}</div>` : '<div class="tag-row"><span class="muted small">Subscribed: All events (*)</span></div>'}
            <div class="endpoint-actions">
              <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-ep" data-id="${escapeHtml(ep.id)}">
                ${toggleLabel}
              </button>
              <button type="button" class="btn btn-ghost btn-sm" data-action="rotate-secret" data-id="${escapeHtml(ep.id)}">
                Rotate Secret
              </button>
              ${cState !== "CLOSED" || cFailures > 0
                        ? `<button type="button" class="btn btn-danger btn-sm" data-action="reset-circuit" data-id="${escapeHtml(ep.id)}">Reset Circuit</button>`
                        : ""
                    }
            </div>
          </div>
        `;
            })
            .join("");
    }

    function renderEventsTable() {
        const tbody = $("events-tbody");
        if (state.events.length === 0) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No matching events found.</td></tr>';
        } else {
            tbody.innerHTML = state.events
                .map((ev) => {
                    const selectedCls = ev.id === state.selectedEventId ? "selected" : "";
                    const shortCorr = ev.correlation_id.slice(0, 12);
                    return `
            <tr class="event-row ${selectedCls}" data-event-id="${escapeHtml(ev.id)}">
              <td class="mono">${escapeHtml(ev.event_type)}</td>
              <td><span class="${badgeClass(ev.status)}">${escapeHtml(ev.status)}</span></td>
              <td>${ev.attempt_count} / ${ev.max_attempts}</td>
              <td class="mono small muted" title="${escapeHtml(ev.correlation_id)}">${escapeHtml(shortCorr)}</td>
              <td class="small muted">${escapeHtml(formatRelativeTime(ev.created_at))}</td>
            </tr>
          `;
                })
                .join("");
        }

        const start = state.totalEvents === 0 ? 0 : state.offset + 1;
        const end = Math.min(state.offset + PAGE_SIZE, state.totalEvents);
        $("page-info").textContent = `${start}-${end} of ${state.totalEvents} events`;
        $("prev-page-btn").disabled = state.offset === 0;
        $("next-page-btn").disabled = state.offset + PAGE_SIZE >= state.totalEvents;
    }

    function renderDiagnosisBox(diag, eventStatus) {
        const box = $("ai-triage-box");
        const isFailed = eventStatus === "FAILED";
        box.classList.toggle("hidden", !isFailed && !diag);
        if (!isFailed && !diag) return;

        $("ai-diagnose-btn").classList.toggle("hidden", Boolean(diag));
        $("ai-refresh-btn").classList.toggle("hidden", !diag);

        const area = $("ai-result-area");
        if (!diag) {
            area.innerHTML =
                '<p class="muted small">Click "Diagnose with Gemini" to classify why this event entered the DLQ.</p>';
            return;
        }

        const modeBadge = diag.degraded
            ? '<span class="badge badge-retrying">Fallback Classifier</span>'
            : `<span class="badge badge-indigo">${escapeHtml(diag.model_name)}${diag.cached ? " (cached)" : ""}</span>`;

        area.innerHTML = `
      <div class="ai-grid">
        <div class="endpoint-actions">
          <span class="badge badge-failed">${escapeHtml(diag.failure_category)}</span>
          <span class="badge badge-pending">${escapeHtml(diag.replay_safety)}</span>
          ${modeBadge}
        </div>
        <div class="ai-field">
          <strong>Root Cause</strong>
          <p>${escapeHtml(diag.root_cause)}</p>
        </div>
        <div class="ai-field">
          <strong>Suggested Fix</strong>
          <p>${escapeHtml(diag.suggested_fix)}</p>
        </div>
      </div>
    `;
    }

    function renderAttemptsWaterfall(attempts) {
        const wrap = $("drawer-attempts-list");
        if (!attempts || attempts.length === 0) {
            wrap.innerHTML = '<p class="muted small">No delivery attempts recorded yet.</p>';
            return;
        }

        const maxLatency = Math.max(100, ...attempts.map((a) => a.latency_ms || 0));
        wrap.innerHTML = attempts
            .map((a) => {
                const isOk = a.http_status_code >= 200 && a.http_status_code < 300;
                const codeLabel = a.http_status_code ? `HTTP ${a.http_status_code}` : "Network / Timeout";
                const codeCls = isOk ? "badge-delivered" : "badge-failed";
                const widthPct = Math.max(4, Math.round(((a.latency_ms || 0) / maxLatency) * 100));
                return `
          <div class="attempt-card">
            <div class="attempt-head">
              <strong>Attempt #${a.attempt_number}</strong>
              <span class="badge ${codeCls}">${escapeHtml(codeLabel)}</span>
              <span class="mono small">${a.latency_ms} ms</span>
            </div>
            <div class="latency-bar-wrap">
              <div class="latency-bar" style="width:${widthPct}%"></div>
            </div>
            <div class="attempt-meta">
              Worker: <span class="mono">${escapeHtml(a.worker_id)}</span> | ${escapeHtml(formatRelativeTime(a.attempted_at))}
            </div>
            ${a.error_message ? `<div class="attempt-meta text-rose">${escapeHtml(a.error_message)}</div>` : ""}
            ${a.response_body ? `<pre class="code-block" style="margin-top:6px;">${escapeHtml(a.response_body)}</pre>` : ""}
          </div>
        `;
            })
            .join("");
    }

    async function openEventDrawer(eventId) {
        state.selectedEventId = eventId;
        renderEventsTable();
        try {
            const { data } = await apiRequest(`/api/v1/events/${eventId}`);
            $("drawer-event-type").textContent = data.event_type;
            const statusPill = $("drawer-status-pill");
            statusPill.textContent = data.status;
            statusPill.className = badgeClass(data.status);
            $("drawer-event-id").textContent = data.id;
            $("drawer-correlation-id").textContent = data.correlation_id;
            $("drawer-replay-btn").classList.toggle("hidden", data.status !== "FAILED");
            $("drawer-headers-pre").textContent = JSON.stringify(data.headers || {}, null, 2);
            $("drawer-payload-pre").textContent = JSON.stringify(data.payload || {}, null, 2);

            renderDiagnosisBox(data.ai_diagnosis, data.status);
            renderAttemptsWaterfall(data.attempts);

            $("drawer-backdrop").classList.remove("hidden");
            $("event-drawer").classList.add("open");
            $("event-drawer").setAttribute("aria-hidden", "false");
        } catch (err) {
            showToast(`Could not load event: ${err.message}`, "err");
        }
    }

    function closeDrawer() {
        state.selectedEventId = null;
        $("drawer-backdrop").classList.add("hidden");
        $("event-drawer").classList.remove("open");
        $("event-drawer").setAttribute("aria-hidden", "true");
        renderEventsTable();
    }

    async function refreshAllData() {
        if (!state.apiKey || state.isRefreshing) return;
        state.isRefreshing = true;
        try {
            const params = new URLSearchParams({
                limit: String(PAGE_SIZE),
                offset: String(state.offset),
            });
            if (state.statusFilter) params.set("status", state.statusFilter);
            if (state.endpointFilter) params.set("endpoint_id", state.endpointFilter);

            const [metricsRes, endpointsRes, eventsRes] = await Promise.all([
                apiRequest("/api/v1/metrics"),
                apiRequest("/api/v1/endpoints"),
                apiRequest(`/api/v1/events?${params.toString()}`),
            ]);

            state.endpoints = endpointsRes.data || [];
            const circuitResults = await Promise.all(
                state.endpoints.map((ep) =>
                    apiRequest(`/api/v1/endpoints/${ep.id}/circuit`)
                        .then((r) => [ep.id, r.data])
                        .catch(() => [ep.id, null])
                )
            );
            state.circuits = new Map(circuitResults);

            state.events = eventsRes.data?.items || [];
            state.totalEvents = eventsRes.data?.total || 0;

            renderMetrics(metricsRes.data);
            syncEndpointSelects();
            renderEndpoints();
            renderEventsTable();

            if (state.selectedEventId) {
                await openEventDrawer(state.selectedEventId);
            }
        } catch (err) {
            if (err.status === 401) {
                disconnect();
                showToast("API key rejected or expired", "err");
            } else {
                showToast(`Refresh failed: ${err.message}`, "err");
            }
        } finally {
            state.isRefreshing = false;
        }
    }

    function resetRefreshTimer() {
        if (state.timerId !== null) {
            clearInterval(state.timerId);
            state.timerId = null;
        }
        if (state.apiKey && state.refreshMs > 0) {
            state.timerId = setInterval(() => {
                if (!document.hidden) refreshAllData();
            }, state.refreshMs);
        }
    }

    function setSimMode(mode) {
        state.simMode = mode;
        document.querySelectorAll("#sim-tabs .seg-btn").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.simMode === mode);
        });
        const isNative = mode === "native";
        $("sim-native-fields").classList.toggle("hidden", !isNative);
        $("sim-provider-fields").classList.toggle("hidden", isNative);
        $("sim-github-event-wrap").classList.toggle("hidden", mode !== "github");

        if (mode === "razorpay") {
            try {
                const current = JSON.parse($("sim-payload").value);
                if (!current.event) {
                    $("sim-payload").value = JSON.stringify(
                        { event: "payment.captured", payload: current },
                        null,
                        2
                    );
                }
            } catch {
                // Leave user edits untouched if JSON is currently mid-edit
            }
        }
        syncCachedSigningSecret();
    }

    async function handleSimulateSubmit(e) {
        e.preventDefault();
        const epId = $("sim-endpoint-select").value;
        if (!epId) {
            showToast("Register an endpoint first", "err");
            return;
        }

        const rawText = $("sim-payload").value;
        let parsedJson;
        try {
            parsedJson = JSON.parse(rawText);
            if (!parsedJson || Array.isArray(parsedJson) || typeof parsedJson !== "object") {
                throw new Error("Payload must be a JSON object");
            }
        } catch (err) {
            showToast(`Invalid JSON payload: ${err.message}`, "err");
            return;
        }

        const resultEl = $("sim-result");
        try {
            let res;
            if (state.simMode === "native") {
                const eventType = $("sim-event-type").value.trim();
                if (!eventType) {
                    showToast("Event type is required", "err");
                    return;
                }
                const headers = {};
                const idemKey = $("sim-idempotency-key").value.trim();
                if (idemKey) headers["Idempotency-Key"] = idemKey;
                const body = { event_type: eventType, payload: parsedJson };
                const ordKey = $("sim-ordering-key").value.trim();
                if (ordKey) body.ordering_key = ordKey;

                res = await apiRequest(`/api/v1/ingest/${epId}`, {
                    method: "POST",
                    headers,
                    body,
                });
            } else {
                const secret = $("sim-signing-secret").value.trim();
                if (!secret) {
                    showToast("Enter the endpoint signing secret for HMAC verification", "err");
                    return;
                }
                state.secretCache.set(epId, secret);
                const hexSig = await signHmacSha256Hex(secret, rawText);
                const delivId = $("sim-delivery-id").value.trim();
                const headers = { "Content-Type": "application/json" };

                if (state.simMode === "github") {
                    const ghEvent = $("sim-github-event").value.trim();
                    if (!ghEvent) {
                        showToast("X-GitHub-Event is required", "err");
                        return;
                    }
                    headers["X-Hub-Signature-256"] = `sha256=${hexSig}`;
                    headers["X-GitHub-Event"] = ghEvent;
                    if (delivId) headers["X-GitHub-Delivery"] = delivId;
                } else {
                    headers["X-Razorpay-Signature"] = hexSig;
                    if (delivId) headers["X-Razorpay-Event-Id"] = delivId;
                }

                res = await apiRequest(`/api/v1/ingest/${state.simMode}/${epId}`, {
                    method: "POST",
                    headers,
                    body: rawText,
                    rawBody: true,
                    useAuth: false,
                });
            }

            const d = res.data;
            resultEl.classList.remove("hidden", "ok", "warn", "err");
            if (d.filtered) {
                resultEl.classList.add("warn");
                resultEl.textContent = `202 Filtered — ignored by endpoint subscribed_events (corr=${d.correlation_id})`;
            } else if (d.deduplicated) {
                resultEl.classList.add("warn");
                resultEl.textContent = `202 Deduplicated — reused event_id=${d.event_id}`;
            } else {
                resultEl.classList.add("ok");
                resultEl.textContent = `202 Queued — event_id=${d.event_id} (corr=${d.correlation_id})`;
            }
            await refreshAllData();
        } catch (err) {
            resultEl.classList.remove("hidden", "ok", "warn");
            resultEl.classList.add("err");
            resultEl.textContent = `Error: ${err.message}`;
        }
    }

    async function runAiDiagnosis(refreshFlag) {
        if (!state.selectedEventId) return;
        const btn = refreshFlag ? $("ai-refresh-btn") : $("ai-diagnose-btn");
        btn.disabled = true;
        try {
            const qs = refreshFlag ? "?refresh=true" : "";
            const { data } = await apiRequest(
                `/api/v1/dlq/${state.selectedEventId}/diagnose${qs}`,
                { method: "POST" }
            );
            renderDiagnosisBox(data, "FAILED");
            showToast(
                data.degraded ? "Returned fallback diagnosis" : `Diagnosed via ${data.model_name}`,
                "ok"
            );
        } catch (err) {
            showToast(`AI Diagnosis failed: ${err.message}`, "err");
        } finally {
            btn.disabled = false;
        }
    }

    async function handleBulkReplay() {
        const btn = $("bulk-replay-btn");
        btn.disabled = true;
        try {
            const params = new URLSearchParams({ limit: "100" });
            if (state.endpointFilter) params.set("endpoint_id", state.endpointFilter);
            const { data } = await apiRequest(`/api/v1/dlq?${params.toString()}`);
            const items = data?.items || [];
            if (items.length === 0) {
                showToast("No FAILED DLQ events to replay", "info");
                return;
            }
            const results = await Promise.allSettled(
                items.map((ev) => apiRequest(`/api/v1/dlq/${ev.id}/replay`, { method: "POST" }))
            );
            const okCount = results.filter((r) => r.status === "fulfilled").length;
            const failCount = results.length - okCount;
            showToast(
                failCount > 0
                    ? `Replayed ${okCount} events (${failCount} skipped, e.g. paused endpoints)`
                    : `Replayed ${okCount} DLQ events`,
                okCount > 0 ? "ok" : "err"
            );
            await refreshAllData();
        } catch (err) {
            showToast(`Bulk replay failed: ${err.message}`, "err");
        } finally {
            btn.disabled = false;
        }
    }

    function bindEvents() {
        $("connect-key-btn").addEventListener("click", () => {
            connectWithKey($("api-key-input").value);
        });
        $("api-key-input").addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                connectWithKey($("api-key-input").value);
            }
        });
        $("disconnect-btn").addEventListener("click", disconnect);

        $("quick-tenant-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            await createTenantWorkspace($("quick-tenant-name").value);
            $("quick-tenant-name").value = "";
        });

        $("open-tenant-modal-btn").addEventListener("click", () => {
            $("tenant-modal").classList.remove("hidden");
            $("modal-tenant-name").focus();
        });
        $("modal-tenant-cancel").addEventListener("click", () => {
            $("tenant-modal").classList.add("hidden");
        });
        $("modal-tenant-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            $("tenant-modal").classList.add("hidden");
            await createTenantWorkspace($("modal-tenant-name").value);
            $("modal-tenant-name").value = "";
        });

        $("copy-secret-btn").addEventListener("click", async () => {
            const val = $("secret-banner-value").textContent;
            try {
                await navigator.clipboard.writeText(val);
                showToast("Copied to clipboard", "ok");
            } catch {
                showToast("Select and copy the secret manually", "info");
            }
        });
        $("dismiss-secret-btn").addEventListener("click", () => {
            $("secret-banner").classList.add("hidden");
        });

        $("refresh-now-btn").addEventListener("click", () => {
            checkHealth();
            refreshAllData();
        });
        $("refresh-interval").addEventListener("change", (e) => {
            state.refreshMs = Number(e.target.value);
            resetRefreshTimer();
        });

        $("toggle-endpoint-form-btn").addEventListener("click", () => {
            $("endpoint-form").classList.toggle("hidden");
        });
        $("cancel-ep-form-btn").addEventListener("click", () => {
            $("endpoint-form").classList.add("hidden");
        });
        $("endpoint-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            const rawPatterns = $("ep-events-input").value
                .split(",")
                .map((s) => s.trim())
                .filter(Boolean);
            try {
                const { data } = await apiRequest("/api/v1/endpoints", {
                    method: "POST",
                    body: {
                        url: $("ep-url-input").value.trim(),
                        rate_limit_per_sec: Number($("ep-rate-input").value),
                        timeout_ms: Number($("ep-timeout-input").value),
                        subscribed_events: rawPatterns,
                    },
                });
                state.secretCache.set(data.id, data.signing_secret);
                $("endpoint-form").reset();
                $("ep-rate-input").value = "50";
                $("ep-timeout-input").value = "5000";
                $("endpoint-form").classList.add("hidden");
                showSecretBanner(`Signing secret for ${data.url}`, data.signing_secret);
                showToast("Endpoint registered", "ok");
                await refreshAllData();
            } catch (err) {
                showToast(`Could not register endpoint: ${err.message}`, "err");
            }
        });

        $("endpoints-list").addEventListener("click", async (e) => {
            const btn = e.target.closest("button[data-action]");
            if (!btn) return;
            const action = btn.dataset.action;
            const epId = btn.dataset.id;
            const ep = state.endpoints.find((item) => item.id === epId);
            if (!ep) return;

            if (action === "toggle-ep") {
                try {
                    await apiRequest(`/api/v1/endpoints/${epId}`, {
                        method: "PATCH",
                        body: { is_active: !ep.is_active },
                    });
                    showToast(ep.is_active ? "Endpoint paused" : "Endpoint resumed", "ok");
                    await refreshAllData();
                } catch (err) {
                    showToast(`Update failed: ${err.message}`, "err");
                }
            } else if (action === "reset-circuit") {
                try {
                    await apiRequest(`/api/v1/endpoints/${epId}/circuit/reset`, { method: "POST" });
                    showToast("Circuit breaker reset to CLOSED", "ok");
                    await refreshAllData();
                } catch (err) {
                    showToast(`Circuit reset failed: ${err.message}`, "err");
                }
            } else if (action === "rotate-secret") {
                state.rotateEndpointId = epId;
                $("rotate-ep-url").textContent = ep.url;
                $("rotate-modal").classList.remove("hidden");
            }
        });

        $("rotate-cancel").addEventListener("click", () => {
            $("rotate-modal").classList.add("hidden");
        });
        $("rotate-secret-form").addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!state.rotateEndpointId) return;
            const graceSeconds = Number($("rotate-grace-select").value);
            try {
                const { data } = await apiRequest(
                    `/api/v1/endpoints/${state.rotateEndpointId}/rotate-secret`,
                    { method: "POST", body: { grace_period_seconds: graceSeconds } }
                );
                state.secretCache.set(state.rotateEndpointId, data.signing_secret);
                $("sim-signing-secret").value = data.signing_secret;
                $("rotate-modal").classList.add("hidden");
                showSecretBanner("New rotated signing secret", data.signing_secret);
                showToast("Signing secret rotated", "ok");
                await refreshAllData();
            } catch (err) {
                showToast(`Rotation failed: ${err.message}`, "err");
            }
        });

        $("sim-tabs").addEventListener("click", (e) => {
            const btn = e.target.closest("button[data-sim-mode]");
            if (btn) setSimMode(btn.dataset.simMode);
        });
        $("sim-endpoint-select").addEventListener("change", () => {
            $("sim-signing-secret").value = "";
            syncCachedSigningSecret();
        });
        $("simulator-form").addEventListener("submit", handleSimulateSubmit);

        document.querySelectorAll(".kpi-card[data-status-filter]").forEach((card) => {
            card.addEventListener("click", () => {
                const st = card.dataset.statusFilter || "";
                state.statusFilter = st;
                state.offset = 0;
                document.querySelectorAll("#status-filter-tabs .pill").forEach((p) => {
                    p.classList.toggle("active", (p.dataset.status || "") === st);
                });
                refreshAllData();
            });
        });

        $("status-filter-tabs").addEventListener("click", (e) => {
            const pill = e.target.closest("button[data-status]");
            if (!pill) return;
            state.statusFilter = pill.dataset.status || "";
            state.offset = 0;
            document.querySelectorAll("#status-filter-tabs .pill").forEach((p) => {
                p.classList.toggle("active", p === pill);
            });
            refreshAllData();
        });

        $("events-endpoint-filter").addEventListener("change", (e) => {
            state.endpointFilter = e.target.value;
            state.offset = 0;
            refreshAllData();
        });

        $("prev-page-btn").addEventListener("click", () => {
            state.offset = Math.max(0, state.offset - PAGE_SIZE);
            refreshAllData();
        });
        $("next-page-btn").addEventListener("click", () => {
            if (state.offset + PAGE_SIZE < state.totalEvents) {
                state.offset += PAGE_SIZE;
                refreshAllData();
            }
        });

        $("events-tbody").addEventListener("click", (e) => {
            const row = e.target.closest("tr[data-event-id]");
            if (row) openEventDrawer(row.dataset.eventId);
        });

        $("drawer-close-btn").addEventListener("click", closeDrawer);
        $("drawer-backdrop").addEventListener("click", closeDrawer);
        $("drawer-replay-btn").addEventListener("click", async () => {
            if (!state.selectedEventId) return;
            try {
                await apiRequest(`/api/v1/dlq/${state.selectedEventId}/replay`, { method: "POST" });
                showToast("Event requeued as PENDING", "ok");
                await refreshAllData();
            } catch (err) {
                showToast(`Replay failed: ${err.message}`, "err");
            }
        });

        $("ai-diagnose-btn").addEventListener("click", () => runAiDiagnosis(false));
        $("ai-refresh-btn").addEventListener("click", () => runAiDiagnosis(true));
        $("bulk-replay-btn").addEventListener("click", handleBulkReplay);

        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                closeDrawer();
                $("tenant-modal").classList.add("hidden");
                $("rotate-modal").classList.add("hidden");
            }
        });

        document.addEventListener("visibilitychange", () => {
            if (!document.hidden && state.apiKey) refreshAllData();
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        bindEvents();
        checkHealth();
        const savedKey = sessionStorage.getItem(SESSION_KEY);
        if (savedKey) {
            connectWithKey(savedKey);
        } else {
            renderAuthState();
        }
    });
})();