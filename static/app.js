// FILE IN ONE LINE: the code that runs in the browser. It reads the forms, sends
// requests to the server (app.py) and shows the results. It makes no security
// decisions; the server makes all of them.
// ============================================================
// BlockMedChain -- Frontend Logic
// ============================================================

// Relative, deliberately. The session cookie is what authorises every call,
// and an absolute "http://127.0.0.1:5555" makes the request cross-origin
// whenever the page is opened as localhost:5555, which drops the cookie and
// turns every action into a 401.
// Requests go to the same website the page came from.
const API = "";

// Values remembered while the page is open.
// ---- State ----
let walletAddress = null;
let identity = null;

// ---- Init ----
// When a page loads: check who is signed in, check the server, and fill in
// whatever this page needs.
document.addEventListener("DOMContentLoaded", async () => {
    await refreshSession();
    await checkConnection();

    // page_login_required redirects a signed-out visitor here with ?signin=1
    // rather than showing them a dashboard they cannot use.
    if (!identity && new URLSearchParams(window.location.search).has("signin")) {
        openSignIn();
    }
    if (document.getElementById("databaseTable")) {
        loadDatabase();
    }
    prefillRetrieveFromQuery();
    loadProviders();
    loadMyProfile();
});

/**
 * The show-password control in the sign-in dialog.
 *
 * A generated patient password is twelve random characters, and a mobile
 * number is a second identifier rather than an easier secret, so the password
 * is still the hard part to type. Being able to see it is what stops a
 * mistyped character reading as a rejected account.
 *
 * Delegated from the document, and registered as the file runs rather than on
 * DOMContentLoaded. A listener bound to the element itself only works if the
 * element exists at the moment the wiring runs and the wiring runs at all:
 * behind the page's startup awaits it did not, and if this file is ever loaded
 * async, after DOMContentLoaded has already fired, it would not either. Both
 * failures look identical from the outside, a button that renders and does
 * nothing, so the timing is designed out rather than ordered around.
 *
 * Delegated rather than inline, so it does not add to the onclick handlers
 * that currently force 'unsafe-inline' in the CSP.
 */
// Show or hide button for the password box.
document.addEventListener("click", (event) => {
    const toggle = event.target.closest
        ? event.target.closest("#signInPassToggle")
        : null;
    if (!toggle) return;

    const field = document.getElementById("signInPass");
    if (!field) return;

    const shown = field.type === "text";
    field.type = shown ? "password" : "text";
    toggle.textContent = shown ? "Show" : "Hide";
    toggle.setAttribute("aria-pressed", String(!shown));
    toggle.setAttribute("aria-label", shown ? "Show password" : "Hide password");

    // Typing should continue where it left off, not at the start.
    field.focus();
    const end = field.value.length;
    field.setSelectionRange(end, end);
});

// ============================================================
// Session
// ============================================================
// The backend derives role and record ownership from this session, never
// from the request body, so signing in is not decoration: it is the input
// to every access decision. See auth.py.

// Asks the server who is signed in.
async function refreshSession() {
    try {
        const res = await fetch(`${API}/whoami`);
        const data = await res.json();
        identity = data.authenticated ? data.identity : null;
        renderSession(data.accounts || []);
    } catch {
        identity = null;
        renderSession([]);
    }
}

// Updates the buttons and labels to match.
function renderSession(accountNames) {
    // Each block guards its own elements. A single early return here meant
    // the landing page, which has no topbar, also lost its call to action and
    // its account list, leaving a sign-in dialog with an empty dropdown.
    const chip = document.getElementById("sessionChip");
    const btn = document.getElementById("sessionBtn");
    if (chip && btn) {
        if (identity) {
            chip.hidden = false;
            chip.textContent = `${identity.username} · ${identity.role}`;
            btn.textContent = "Sign out";
            btn.onclick = signOut;
        } else {
            chip.hidden = true;
            btn.textContent = "Sign in";
            btn.onclick = openSignIn;
        }
    }

    // Landing page. It has no topbar, so its nav button carries the state:
    // a way in when signed out, a way through when signed in.
    const landingCta = document.getElementById("landingCta");
    if (landingCta) {
        if (identity) {
            landingCta.textContent = "Open dashboard";
            landingCta.onclick = () => {
                window.location.href =
                    identity.role === "patient" ? "/patient" : "/provider";
            };
        } else {
            landingCta.textContent = "Sign in";
            landingCta.onclick = openSignIn;
        }
    }

    const list = document.getElementById("signInAccounts");
    if (list && accountNames.length && !list.options.length) {
        accountNames.forEach((name) => {
            const opt = document.createElement("option");
            opt.value = name;
            list.appendChild(opt);
        });
    }
}

// Enter in either sign-in box signs in. The form's own submit is switched off.
document.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || event.isComposing) return;
    if (!["signInUser", "signInPass"].includes(event.target.id)) return;
    event.preventDefault();
    submitSignIn();
});

// Open and close the sign-in box.
function openSignIn() {
    const dialog = document.getElementById("signInDialog");
    if (dialog) dialog.showModal();
}

function closeSignIn() {
    const dialog = document.getElementById("signInDialog");
    if (dialog) dialog.close();
}

// Sends username and password, then goes to the right portal.
async function submitSignIn() {
    const username = document.getElementById("signInUser").value.trim();
    const password = document.getElementById("signInPass").value;

    if (!username || !password) {
        toast("error", "Sign-in failed", "Enter a username and password.");
        return;
    }

    try {
        const res = await fetch(`${API}/login`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password }),
        });
        const data = await res.json();

        if (!res.ok) {
            toast("error", "Sign-in failed", data.error || "Invalid credentials.");
            return;
        }

        identity = data.identity;
        closeSignIn();

        // Land on the dashboard this role can actually use. A patient has no
        // business on the provider page and vice versa, and the nav for the
        // other side is not rendered for them anyway.
        if (data.home && window.location.pathname !== data.home) {
            window.location.href = data.home;
            return;
        }

        await refreshSession();
        await checkConnection();
        toast("success", "Signed in", `${identity.username} as ${identity.role}`);
    } catch {
        toast("error", "Sign-in failed", "The API is not reachable.");
    }
}

// Signs out and returns to the front page.
async function signOut() {
    try {
        await fetch(`${API}/logout`, { method: "POST" });
    } catch {
        // Clearing local state matters more than the round trip succeeding.
    }
    identity = null;

    // Leave for the landing page rather than staying put. Signing out on a
    // dashboard left the previous user's details on screen, on a page the
    // session no longer has access to, until the next background call came
    // back 401 and popped the sign-in dialog over it. Navigating away also
    // discards that rendered data instead of leaving it for whoever is at
    // the machine next.
    window.location.href = "/";
}

/**
 * Turn an auth failure into a prompt rather than a silent dead end.
 * Returns true when the caller should stop.
 */
// If the server says "sign in" or "not allowed for your role", show a clear
// message.
function handledAuthFailure(res, data) {
    if (res.status === 401) {
        toast("error", "Sign in required", "Choose a sandbox account to continue.");
        openSignIn();
        return true;
    }
    if (res.status === 403 && data && data.error === "role not permitted") {
        toast(
            "error",
            "Role not permitted",
            `${identity ? identity.role : "this role"} cannot perform that action. Permitted: ${(data.permitted || []).join(", ")}.`
        );
        return true;
    }
    return false;
}

// Pre-fill the Provider retrieve form when arriving via a
// "View" link from the Database page (?patient_id=...&record_id=...)
// Fills the retrieve form when you click "View" on the database page.
function prefillRetrieveFromQuery() {
    const patientInput = document.getElementById("retrievePatientId");
    const recordInput = document.getElementById("retrieveRecordId");
    if (!patientInput || !recordInput) return;

    const params = new URLSearchParams(window.location.search);
    if (!params.has("record_id")) return;

    patientInput.value = params.get("patient_id") || "";
    recordInput.value = params.get("record_id") || "";
    toast("info", "Record Selected", "Fields pre-filled — click Retrieve & Decrypt to view.");
}

// ============================================================
// Connection & Accounts
// ============================================================

// Shows the green or red status dot: is the blockchain connected?
async function checkConnection() {
    try {
        const res = await fetch(`${API}/api/status`);
        const data = await res.json();

        const dot = document.querySelector(".status-dot");
        const text = document.querySelector(".status-text");

        // The landing page has no sidebar, so there is nothing to update.
        // Without this the function threw and took the rest of init with it.
        if (!dot || !text) return;

        // chain_connected, not ganache_connected. The project moved to Anvil
        // and the old field name silently reported "offline" against a
        // perfectly healthy chain.
        if (data.chain_connected && data.contracts_deployed) {
            dot.className = "status-dot connected";
            text.textContent = "Anvil Connected";
        } else if (data.chain_connected) {
            dot.className = "status-dot disconnected";
            text.textContent = "Contracts not deployed";
        } else {
            dot.className = "status-dot disconnected";
            text.textContent = "Anvil Offline";
        }
    } catch {
        const dot = document.querySelector(".status-dot");
        const text = document.querySelector(".status-text");
        if (!dot || !text) return;
        dot.className = "status-dot disconnected";
        text.textContent = "API Offline";
    }
}

// ============================================================
// MetaMask Wallet
// ============================================================

// Optional: connect a MetaMask wallet. The demo does not depend on it.
async function connectWallet() {
    const btn = document.getElementById("walletBtn");
    if (typeof window.ethereum === "undefined") {
        toast("error", "MetaMask Not Found", "Install MetaMask to connect your wallet.");
        return;
    }
    try {
        const accs = await window.ethereum.request({ method: "eth_requestAccounts" });
        walletAddress = accs[0];
        btn.innerHTML = `
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="var(--sage)" stroke-width="2">
                <path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>
            </svg>
            ${walletAddress.slice(0, 6)}...${walletAddress.slice(-4)}
        `;
        btn.classList.add("btn-connected");
        toast("success", "Wallet Connected", walletAddress);
    } catch {
        toast("error", "Connection Denied", "User rejected the wallet connection.");
    }
}

// View switching is now handled by page navigation (separate URLs)

// ============================================================
// API Calls
// ============================================================

// REGISTER button: send the new patient's details and show their login.
async function registerPatient() {
    const patientId = document.getElementById("regPatientId").value.trim();
    const name = document.getElementById("regName").value.trim();
    const age = document.getElementById("regAge").value;
    const gender = document.getElementById("regGender").value;
    // Optional. The server normalises and validates it, and refuses a number
    // that already belongs to another patient, so nothing is checked here.
    const mobile = document.getElementById("regMobile").value.trim();

    if (!patientId) {
        toast("error", "Validation Error", "Patient ID is required.");
        return;
    }

    const btn = event.target;
    setLoading(btn, true);

    try {
        const res = await fetch(`${API}/register`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                patient_id: patientId,
                metadata: { name, age: parseInt(age) || 0, gender },
                mobile,
            }),
        });
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        toast(
            "success",
            "Patient Registered",
            `Wallet: ${data.wallet.slice(0, 10)}... | Gas: ${data.gas_used.toLocaleString()}`
        );

        // The generated password is returned exactly once and is not
        // recoverable afterwards, so it gets a persistent panel rather than a
        // toast that disappears after four seconds.
        showPatientCredentials(data.login);
    } catch (err) {
        toast("error", "Registration Failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// UPLOAD button: collect the medical form and send it. The server does the
// scoring and encryption.
async function uploadRecord() {
    const patientId = document.getElementById("uploadPatientId").value.trim();
    const name = document.getElementById("uploadName").value.trim();

    if (!patientId || !name) {
        toast("error", "Validation Error", "Patient ID and name are required.");
        return;
    }

    const record = {
        Name: name,
        Age: parseInt(document.getElementById("uploadAge").value) || 0,
        Gender: document.getElementById("uploadGender").value,
        "Blood Type": document.getElementById("uploadBloodType").value,
        "Medical Condition": document.getElementById("uploadCondition").value || "General Checkup",
        "Date of Admission": document.getElementById("uploadAdmission").value || new Date().toISOString().split("T")[0],
        Doctor: document.getElementById("uploadDoctor").value || "Unknown",
        Hospital: document.getElementById("uploadHospital").value || "Unknown",
        "Insurance Provider": "N/A",
        "Billing Amount": parseFloat(document.getElementById("uploadBilling").value) || 0,
        "Room Number": Math.floor(Math.random() * 500) + 100,
        "Admission Type": document.getElementById("uploadAdmissionType").value,
        "Discharge Date": document.getElementById("uploadDischarge").value || "",
        Medication: document.getElementById("uploadMedication").value || "None",
        "Test Results": document.getElementById("uploadTestResults").value,
    };

    const btn = event.target;
    setLoading(btn, true);

    try {
        const res = await fetch(`${API}/upload`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                patient_id: patientId,
                record,
            }),
        });
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        toast(
            "success",
            "Record Uploaded",
            `ID: ${data.record_id.slice(0, 12)}... | SS: ${data.sensitivity_score} | Gas: ${data.gas_used.toLocaleString()}`
        );

        // Copy the new record id into the retrieve box.
        // Auto-fill the retrieve fields
        document.getElementById("retrievePatientId").value = patientId;
        document.getElementById("retrieveRecordId").value = data.record_id;
    } catch (err) {
        toast("error", "Upload Failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// RETRIEVE button: ask for a record and show it, or show why it was refused.
async function retrieveRecord() {
    const patientId = document.getElementById("retrievePatientId").value.trim();
    const recordId = document.getElementById("retrieveRecordId").value.trim();

    if (!patientId || !recordId) {
        toast("error", "Validation Error", "Patient ID and Record ID are required.");
        return;
    }

    const btn = event.target;
    setLoading(btn, true);

    // Clear the last result first, so a failed read never leaves another
    // record on screen under a "verified" badge.
    const badgeEl = document.getElementById("integrityBadge");
    const display = document.getElementById("recordDisplay");
    badgeEl.innerHTML = "";
    display.innerHTML = '<div class="empty-state"><p>Retrieve a record to view it here</p></div>';

    try {
        const res = await fetch(`${API}/retrieve/${patientId}/${recordId}`);
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) {
            if (data.integrity_verified === false) {
                badgeEl.innerHTML = '<span class="badge badge-red">Integrity Failed</span>';
            }
            throw new Error(refusalReason(data));
        }

        // Green or red integrity badge.
        // Show integrity badge
        badgeEl.innerHTML = data.integrity_verified
            ? '<span class="badge badge-green">Integrity Verified</span>'
            : '<span class="badge badge-red">Integrity Failed</span>';

        // Show the record as a table. escapeHtml stops a record from running
        // code in the page.
        // Render record.
        //
        // Both the key and the value are attacker controlled: a record is
        // whatever JSON was posted to /upload. Interpolating them raw into
        // innerHTML was stored XSS. A record carrying
        //     "Medication": "<img src=x onerror=...>"
        // executed in the session of every clinician who later opened it,
        // which meant it could read and exfiltrate anything that clinician
        // was allowed to read. HttpOnly on the session cookie does not help,
        // because the script runs as the victim and can just call the API.
        let html = '<table class="record-table">';
        for (const [key, value] of Object.entries(data.record)) {
            html += `<tr><td>${escapeHtml(key)}</td><td>${escapeHtml(value)}</td></tr>`;
        }
        html += "</table>";
        display.innerHTML = html;

        toast("success", "Record Retrieved", `Hash verified: ${data.integrity_verified}`);
    } catch (err) {
        toast("error", "Retrieval Failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// Says which of the two gates refused a read: consent or the access score.
function refusalReason(data) {
    if (data.consent && !data.consent.granted) {
        return "The patient has not granted you access.";
    }
    const d = data.decision;
    if (data.error === "access denied" && d) {
        return `Your access score ${d.weight} is below the ${d.threshold} ` +
            `needed for a ${d.tier_name} sensitivity record.`;
    }
    return data.error;
}

// GRANT button (patient page).
async function grantAccess() {
    const patientId = document.getElementById("accessPatientId").value.trim();
    const providerUser = document.getElementById("accessProviderAddr").value.trim();

    if (!patientId || !providerUser) {
        toast("error", "Validation Error", "Choose a patient ID and a provider.");
        return;
    }

    const btn = event.target;
    setLoading(btn, true);

    try {
        const res = await fetch(`${API}/grant-access`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                patient_id: patientId,
                provider_username: providerUser,
            }),
        });
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        toast("success", "Access Granted", `Provider: ${providerUser} | Gas: ${data.gas_used.toLocaleString()}`);
    } catch (err) {
        toast("error", "Grant Failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// REVOKE button (patient page).
async function revokeAccess() {
    const patientId = document.getElementById("accessPatientId").value.trim();
    const providerUser = document.getElementById("accessProviderAddr").value.trim();

    if (!patientId || !providerUser) {
        toast("error", "Validation Error", "Choose a patient ID and a provider.");
        return;
    }

    const btn = event.target;
    setLoading(btn, true);

    try {
        const res = await fetch(`${API}/revoke-access`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                patient_id: patientId,
                provider_username: providerUser,
            }),
        });
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        toast("success", "Access Revoked", `Provider: ${providerUser} | Gas: ${data.gas_used.toLocaleString()}`);
    } catch (err) {
        toast("error", "Revoke Failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// Load the audit trail for a patient.
async function loadAudit() {
    const patientId = document.getElementById("auditPatientId").value.trim();
    if (!patientId) {
        toast("error", "Validation Error", "Patient ID is required.");
        return;
    }

    try {
        const res = await fetch(`${API}/audit/${patientId}`);
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        renderTimeline(data.audit_trail);
        toast("info", "Audit Loaded", `${data.total_events} events found`);
    } catch (err) {
        toast("error", "Audit Failed", err.message);
    }
}

// ============================================================
// Database (off-chain data store)
// ============================================================

// Database page: list stored encrypted files and totals.
async function loadDatabase() {
    const container = document.getElementById("databaseTable");
    if (!container) return;

    try {
        const res = await fetch(`${API}/api/database`);
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        document.getElementById("statPatients").textContent = data.total_patients;
        document.getElementById("statRecords").textContent = data.total_records;
        document.getElementById("statStorage").textContent = formatBytes(data.total_bytes);
        document.getElementById("statChain").textContent = data.anchor_chain_length;

        if (!data.patients.length) {
            container.innerHTML = `
                <div class="empty-state">
                    <svg width="44" height="44" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
                        <ellipse cx="12" cy="5" rx="9" ry="3"/>
                        <path d="M3 5v14a9 3 0 0018 0V5"/>
                        <path d="M3 12a9 3 0 0018 0"/>
                    </svg>
                    <p>No records stored yet.</p>
                </div>
            `;
            return;
        }

        let html = `
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Record ID</th>
                        <th>Size</th>
                        <th>Modified</th>
                        <th>SHA-256 Hash</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
        `;

        data.patients.forEach((patient) => {
            const count = patient.record_count;
            html += `
                <tr class="patient-group-row">
                    <td colspan="5">${escapeHtml(patient.patient_id)} &middot; ${count} record${count === 1 ? "" : "s"}</td>
                </tr>
            `;
            if (!patient.records.length) {
                html += `<tr><td colspan="5" style="color:var(--text-4)">No records</td></tr>`;
            }
            patient.records.forEach((r) => {
                const viewUrl = `/provider?patient_id=${encodeURIComponent(patient.patient_id)}&record_id=${encodeURIComponent(r.record_id)}`;
                html += `
                    <tr>
                        <td class="mono" title="${escapeHtml(r.record_id)}"><strong>${escapeHtml(r.record_id).slice(0, 16)}&hellip;</strong></td>
                        <td>${formatBytes(r.size_bytes)}</td>
                        <td>${new Date(r.modified * 1000).toLocaleString()}</td>
                        <td class="mono">${r.data_hash.slice(0, 20)}&hellip;</td>
                        <td style="text-align:right"><a class="btn btn-outline btn-sm" href="${viewUrl}">View</a></td>
                    </tr>
                `;
            });
        });

        html += "</tbody></table>";
        container.innerHTML = html;
    } catch (err) {
        container.innerHTML = `
            <div class="empty-state">
                <p>Failed to load database: ${escapeHtml(err.message)}</p>
            </div>
        `;
    }
}

// Turns a byte count into KB or MB.
function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let val = bytes;
    let i = 0;
    while (val >= 1024 && i < units.length - 1) {
        val /= 1024;
        i++;
    }
    return `${val.toFixed(val < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

// Makes text safe to insert into the page.
function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str ?? "";
    return div.innerHTML;
}

// ============================================================
// Timeline Rendering
// ============================================================

// Draws the audit events as a timeline.
function renderTimeline(events) {
    const container = document.getElementById("auditTimeline");

    if (!events.length) {
        container.innerHTML = `
            <div class="empty-state">
                <p>No audit events found for this patient.</p>
            </div>
        `;
        return;
    }

    const eventConfig = {
        PatientRegistered: { icon: "&#x1F4CB;", dot: "dot-register", label: "Patient Registered" },
        PatientUpdated:    { icon: "&#x270F;",  dot: "dot-register", label: "Patient Updated" },
        RecordUploaded:    { icon: "&#x1F512;", dot: "dot-upload",   label: "Record Uploaded" },
        AccessGranted:     { icon: "&#x2705;",  dot: "dot-grant",    label: "Access Granted" },
        AccessRevoked:     { icon: "&#x1F6AB;", dot: "dot-revoke",   label: "Access Revoked" },
    };

    let html = "";
    events.forEach((evt) => {
        const cfg = eventConfig[evt.event] || { icon: "&#x26A0;", dot: "dot-register", label: evt.event };
        const time = evt.timestamp ? new Date(evt.timestamp * 1000).toLocaleString() : "N/A";
        const txShort = evt.tx_hash ? `${evt.tx_hash.slice(0, 14)}...` : "";

        let details = "";
        if (evt.wallet) details += `<div class="timeline-meta-item">Wallet: <span>${evt.wallet.slice(0, 10)}...</span></div>`;
        if (evt.provider) details += `<div class="timeline-meta-item">Provider: <span>${evt.provider.slice(0, 10)}...</span></div>`;
        if (evt.dataHash) details += `<div class="timeline-meta-item">Hash: <span>${evt.dataHash.slice(0, 14)}...</span></div>`;
        if (evt.storageRef) details += `<div class="timeline-meta-item">File: <span>${evt.storageRef.split("\\").pop()}</span></div>`;

        html += `
            <div class="timeline-item">
                <div class="timeline-marker">
                    <div class="timeline-dot ${cfg.dot}">${cfg.icon}</div>
                    <div class="timeline-line"></div>
                </div>
                <div class="timeline-content">
                    <div class="timeline-title">${cfg.label}</div>
                    <div style="font-size:12px; color:var(--text-muted)">
                        Block #${evt.block} &middot; ${time}
                    </div>
                    <div class="timeline-meta">
                        ${details}
                        <div class="timeline-meta-item">Tx: <span>${txShort}</span></div>
                    </div>
                </div>
            </div>
        `;
    });

    container.innerHTML = html;
}

/**
 * Render the login a patient was just given. The password is shown once and
 * cannot be retrieved later, so this stays on screen until dismissed.
 */
// Shows a new patient's username and password, once.
function showPatientCredentials(login) {
    const panel = document.getElementById("patientCredentials");
    if (!panel || !login) return;

    if (!login.created) {
        panel.innerHTML = `
            <div class="cred-title">Login already existed</div>
            <div class="cred-note">This patient signs in as
              <span class="mono-inline">${escapeHtml(login.username)}</span>.
              Their password cannot be shown again.</div>`;
        panel.hidden = false;
        return;
    }

    panel.innerHTML = `
        <div class="cred-title">Give these to the patient</div>
        <div class="cred-row"><span>Username</span>
          <span class="mono-inline">${escapeHtml(login.username)}</span></div>
        <div class="cred-row"><span>Password</span>
          <span class="mono-inline">${escapeHtml(login.password)}</span></div>
        ${login.mobile ? `
        <div class="cred-row"><span>Mobile</span>
          <span class="mono-inline">${escapeHtml(login.mobile)}</span></div>` : ""}
        <div class="cred-note">Shown once. It is stored hashed and cannot be
          recovered. The patient needs it to grant or revoke access.${
            login.mobile
              ? " They can sign in with the mobile number instead of the username."
              : ""}</div>
        <button class="btn btn-outline btn-sm" onclick="this.parentElement.hidden = true">Dismiss</button>`;
    panel.hidden = false;
}

/**
 * Fill the consent provider picker. Consent is stored against an address, but
 * a patient knows their doctor by name, so the form shows names and sends a
 * username the server resolves through the same mapping the read path checks.
 */
// Fills the "choose a doctor" list.
async function loadProviders() {
    const select = document.getElementById("accessProviderAddr");
    if (!select) return;
    try {
        const res = await fetch(`${API}/api/providers`);
        if (!res.ok) return;
        const data = await res.json();
        select.innerHTML = '<option value="">Select a provider</option>';
        (data.providers || []).forEach((p) => {
            const opt = document.createElement("option");
            opt.value = p.username;
            opt.textContent = `${p.username} (${p.role.replace(/_/g, " ")})`;
            select.appendChild(opt);
        });
    } catch {
        select.innerHTML = '<option value="">Could not load providers</option>';
    }
}

// ============================================================
// Patient profile
// ============================================================

/**
 * Load and render everything the patient can be told about themselves.
 * The password is deliberately absent: it is stored as a salted PBKDF2 hash,
 * so there is nothing to display. The change form below is the answer to
 * having lost it.
 */
// Shows the patient their own details, records and who has access.
async function loadMyProfile() {
    const grid = document.getElementById("myProfile");
    if (!grid) return;

    try {
        const res = await fetch(`${API}/api/me`);
        if (!res.ok) {
            grid.innerHTML = '<div class="profile-empty">Could not load your details.</div>';
            return;
        }
        const me = await res.json();

        const rows = [
            ["Patient ID", me.patient_id],
            ["Username", me.username],
            ["Role", me.role],
            ["Regulatory regime", me.regulation],
            ["Registered on-chain", me.registered ? "yes" : "no"],
            ["Wallet", me.wallet],
            ["Password", me.password_note],
        ];
        grid.innerHTML = rows.map(([k, v]) => `
            <div class="profile-row">
                <span class="profile-key">${escapeHtml(k)}</span>
                <span class="profile-val">${v === null || v === undefined ? "&mdash;" : escapeHtml(v)}</span>
            </div>`).join("");

        // A patient can only ever consent for themselves, so fill the field
        // and lock it rather than inviting an id they are not allowed to use.
        const consentId = document.getElementById("accessPatientId");
        if (consentId && me.patient_id) {
            consentId.value = me.patient_id;
            consentId.readOnly = true;
        }

        const tier = document.getElementById("myTier");
        if (tier) {
            tier.textContent = `${me.records.length} record${me.records.length === 1 ? "" : "s"}`;
        }

        const recs = document.getElementById("myRecords");
        if (recs) {
            recs.innerHTML = me.records.length
                ? me.records.map((r) => `
                    <div class="profile-record">
                        <span class="mono-inline">${escapeHtml(r.record_id).slice(0, 12)}</span>
                        <span class="badge badge-${r.tier === 3 ? "red" : r.tier === 2 ? "amber" : "green"}">${escapeHtml(r.tier_name)}</span>
                        <span class="profile-meta">score ${escapeHtml(r.sensitivity_score)} &middot; ${escapeHtml(r.cipher)} ${escapeHtml(r.key_bits)}-bit</span>
                    </div>`).join("")
                : '<div class="profile-empty">No records yet.</div>';
        }

        const provs = document.getElementById("myProviders");
        if (provs) {
            provs.innerHTML = me.granted_providers.length
                ? me.granted_providers.map((p) => `
                    <div class="profile-record">
                        <span>${escapeHtml(p.username || "unknown provider")}</span>
                        <span class="mono-inline">${escapeHtml(p.address).slice(0, 12)}...</span>
                    </div>`).join("")
                : '<div class="profile-empty">You have not granted anyone access.</div>';
        }
    } catch {
        grid.innerHTML = '<div class="profile-empty">Could not reach the server.</div>';
    }
}

/** Replace the generated password with one the patient chooses. */
// Change password.
async function changePassword() {
    const current = document.getElementById("pwCurrent").value;
    const next = document.getElementById("pwNew").value;

    if (!current || !next) {
        toast("error", "Validation Error", "Enter your current and new password.");
        return;
    }
    if (next.length < 8) {
        toast("error", "Too short", "The new password must be at least 8 characters.");
        return;
    }

    const btn = event.target;
    setLoading(btn, true);
    try {
        const res = await fetch(`${API}/change-password`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ current_password: current, new_password: next }),
        });
        const data = await res.json();
        if (handledAuthFailure(res, data)) return;
        if (!res.ok) throw new Error(data.error);

        document.getElementById("pwCurrent").value = "";
        document.getElementById("pwNew").value = "";
        toast("success", "Password changed", "Use the new password from now on.");
    } catch (err) {
        toast("error", "Change failed", err.message);
    } finally {
        setLoading(btn, false);
    }
}

// ============================================================
// Toast Notifications
// ============================================================

// How long pop-up messages stay: errors longer.
//: How long a notice stays up. Errors get longer, because they carry the
//: reason something failed and that is the one message worth reading twice.
const TOAST_MS = 4000;
const ERROR_TOAST_MS = 9000;


/**
 * The centre-screen host for errors, created on first use.
 *
 * Built here rather than in the templates so both the dashboards and the
 * landing page get it from one place; they have separate markup but share
 * this file.
 *
 * The host moves into an open modal dialog when there is one. A dialog shown
 * with showModal() is painted in the browser's top layer, which sits above
 * every z-index on the page, so an error appended to the body renders behind
 * it. That hid the single most common error in the app, a failed sign-in,
 * behind the dialog that raised it. A descendant of the dialog is in the top
 * layer too, and position: fixed still centres it on the viewport rather than
 * on the dialog.
 */
// Where error pop-ups are placed so they are always visible.
function errorToastHost() {
    let host = document.getElementById("toastCentre");
    if (!host) {
        host = document.createElement("div");
        host.id = "toastCentre";
        host.className = "toast-centre";
    }

    const parent = document.querySelector("dialog[open]") || document.body;
    if (host.parentElement !== parent) {
        parent.appendChild(host);
    }
    return host;
}


/**
 * Show a notice.
 *
 * Errors are centred on screen and rendered large, because the earlier
 * treatment put them in the bottom corner at the same weight as a success,
 * where a refusal that explains itself, a quota, a role, a failed decrypt,
 * went unread. Successes stay in the corner: they confirm something the user
 * just did and do not need the middle of the screen.
 */
// Shows a pop-up message.
function toast(type, title, message) {
    const isError = type === "error";
    const container = isError
        ? errorToastHost()
        : document.getElementById("toastContainer");
    if (!container) return;

    const icons = {
        success: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 11.08V12a10 10 0 11-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`,
        error: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
        info: `<svg class="toast-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`,
    };

    const el = document.createElement("div");
    el.className = `toast toast-${type}` + (isError ? " toast-centred" : "");
    // An error interrupts, so it is announced. A success is a confirmation of
    // something the user just did, and interrupting a screen reader for it is
    // noise.
    el.setAttribute("role", isError ? "alert" : "status");
    // Titles are ours, but messages routinely carry server text and error
    // strings, so they are escaped rather than trusted.
    el.innerHTML = `
        ${icons[type] || icons.info}
        <div class="toast-body">
            <div class="toast-title">${escapeHtml(title)}</div>
            <div class="toast-message">${escapeHtml(message)}</div>
        </div>
    `;

    const dismiss = () => {
        if (el.classList.contains("removing")) return;
        el.classList.add("removing");
        setTimeout(() => el.remove(), 300);
    };

    if (isError) {
        // A centred card sits over the page, so it needs a way out that does
        // not depend on waiting. Built as an element with a listener rather
        // than inline markup, to keep new inline handlers out of the CSP.
        const close = document.createElement("button");
        close.type = "button";
        close.className = "toast-dismiss";
        close.setAttribute("aria-label", "Dismiss");
        close.textContent = "×";
        close.addEventListener("click", dismiss);
        el.appendChild(close);
    }

    container.appendChild(el);

    setTimeout(dismiss, isError ? ERROR_TOAST_MS : TOAST_MS);
}

// ============================================================
// Helpers
// ============================================================

// Puts a button into "Processing..." while waiting.
function setLoading(btn, loading) {
    if (loading) {
        btn.dataset.originalText = btn.innerHTML;
        btn.innerHTML = '<span class="spinner"></span> Processing...';
        btn.disabled = true;
    } else {
        btn.innerHTML = btn.dataset.originalText || btn.innerHTML;
        btn.disabled = false;
    }
}
