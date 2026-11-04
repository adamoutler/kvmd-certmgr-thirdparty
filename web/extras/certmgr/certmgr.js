"use strict";

import {$, tools} from "../../share/js/tools.js";
import {wm, initWindowManager} from "../../share/js/wm.js";

let __currentStatus = null;
let __dangerUnlocked = false;

export function main() {
	initWindowManager();
	__bindEvents();
	__loadAllStatus();
}

function __bindEvents() {
	tools.el.setOnClick($("card-ca"), __onOpenCaModal);
	tools.el.setOnClick($("card-server"), __onOpenServerModal);
	tools.el.setOnClick($("btn-edit-config"), __onOpenConfigModal);
	tools.el.setOnClick($("btn-generate-ca"), __onGenerateCa);
	tools.el.setOnClick($("btn-replace-server"), __onReplaceServerCert);
	tools.el.setOnClick($("btn-fleet-ca"), __onOpenFleetCaModal);
	tools.el.setOnClick($("btn-unlock-ca-replace"), __onToggleDangerZone);
	tools.el.setOnClick($("btn-replace-ca"), __onReplaceCaWithFriction);
}

function __showBanner(type, message) {
	let el = $("status-banner");
	el.className = `status-banner ${type}`;
	el.innerText = message;
}

function __getActiveConfig() {
	if (__currentStatus && __currentStatus.config) {
		return __currentStatus.config;
	}
	return {
		"country": "US",
		"state": "State",
		"locality": "City",
		"organization": "PiKVM",
		"organizational_unit": "KVM Over IP",
		"email": "admin@example.com",
		"ca_common_name": "PiKVM Root CA",
		"server_common_name": "pikvm.local",
		"dns_names": ["localhost", "pikvm", "pikvm.local"],
		"ip_addresses": ["127.0.0.1"],
	};
}

function __applyBadgeState(badgeEl, certInfo) {
	if (!certInfo || !certInfo.exists) {
		badgeEl.className = "badge badge-missing";
		badgeEl.innerText = "MISSING";
		return;
	}
	let st = certInfo.state || "VALID";
	let days = (typeof certInfo.days_remaining === "number") ? certInfo.days_remaining : null;
	if (st === "EXPIRED" || st === "INVALID") {
		badgeEl.className = "badge badge-danger";
		badgeEl.innerText = st;
	} else if (st === "EXPIRING SOON" || st === "UNTRUSTED / SELF-SIGNED") {
		badgeEl.className = "badge badge-warn";
		badgeEl.innerText = (days !== null && st === "EXPIRING SOON") ? `EXPIRING (${days}d)` : st;
	} else {
		badgeEl.className = "badge badge-ok";
		badgeEl.innerText = (days !== null) ? `VALID (${days}d)` : "VALID";
	}
}

function __loadAllStatus() {
	fetch("./api/status", {credentials: "same-origin"})
		.then((resp) => {
			if (resp.status === 401 || resp.status === 403) {
				tools.currentOpen("login");
				throw new Error("Unauthorized");
			}
			return resp.json();
		})
		.then((data) => {
			if (!data.ok) {
				__showBanner("error", data.error || "Failed to load certificate status.");
				return;
			}
			__currentStatus = data.result;
			__renderCertStatus(__currentStatus);
		})
		.catch((err) => {
			if (err.message !== "Unauthorized") {
				__showBanner("error", `Error communicating with kvmd-certmgr: ${err.message}`);
			}
		});
}

function __renderCertStatus(status) {
	let cfg = status.config || __getActiveConfig();
	let ca = status.ca || {};
	let srv = status.server || {};

	// 1-Line Compact Profile Summary
	let dnsStr = Array.isArray(cfg.dns_names) ? cfg.dns_names.join(", ") : (cfg.dns_names || "");
	let ipStr = Array.isArray(cfg.ip_addresses) ? cfg.ip_addresses.join(", ") : (cfg.ip_addresses || "");
	$("config-summary").innerHTML = `
		<div><span class="label">CN:</span> ${tools.escape(cfg.server_common_name)} &nbsp;|&nbsp; <span class="label">O:</span> ${tools.escape(cfg.organization)} (${tools.escape(cfg.locality)}, ${tools.escape(cfg.state)}) &nbsp;|&nbsp; <span class="label">SANs:</span> ${tools.escape(dnsStr)}, ${tools.escape(ipStr)}</div>
	`;

	// Compact CA Card
	__applyBadgeState($("ca-badge"), ca);
	if (ca.exists) {
		let fpShort = ca.fingerprint_sha256 ? ca.fingerprint_sha256.slice(0, 23) + "..." : "N/A";
		$("ca-meta").innerHTML = `
			<div><span class="label">CN:</span> ${tools.escape(ca.common_name || ca.subject || "N/A")}</div>
			<div><span class="label">SHA-256:</span> ${tools.escape(fpShort)}</div>
			<div><span class="label">Expires:</span> ${tools.escape(ca.not_after || "N/A")}</div>
		`;
		$("btn-generate-ca").disabled = true;
		$("btn-generate-ca").title = "Root CA already exists. Use Danger Zone below or click card to replace.";
		$("btn-replace-server").disabled = false;
		$("btn-download-ca-der").style.pointerEvents = "auto";
		$("btn-download-ca-der").style.opacity = "1.0";
	} else {
		$("ca-meta").innerHTML = `
			<div>Not generated yet.</div>
			<div>Click <b>Generate CA</b> below to initialize.</div>
		`;
		$("btn-generate-ca").disabled = false;
		$("btn-replace-server").disabled = true;
		$("btn-download-ca-der").style.pointerEvents = "none";
		$("btn-download-ca-der").style.opacity = "0.45";
	}

	// Compact Server Card
	__applyBadgeState($("server-badge"), srv);
	if (srv.exists) {
		let sansCount = (srv.sans && srv.sans.length) ? `${srv.sans.length} SANs` : "No SANs";
		let srvFpShort = srv.fingerprint_sha256 ? srv.fingerprint_sha256.slice(0, 23) + "..." : "N/A";
		$("server-meta").innerHTML = `
			<div><span class="label">CN:</span> ${tools.escape(srv.common_name || srv.subject || "N/A")} (${tools.escape(sansCount)})</div>
			<div><span class="label">SHA-256:</span> ${tools.escape(srvFpShort)}</div>
			<div><span class="label">Expires:</span> ${tools.escape(srv.not_after || "N/A")}</div>
		`;
	} else {
		$("server-meta").innerHTML = `
			<div>Missing server.crt</div>
			<div>Click <b>Re-Sign Server Cert</b> to generate.</div>
		`;
	}
}

function __postJson(url, bodyObj, busyMsg, successMsg) {
	__showBanner("info", busyMsg);
	let prevSrvFp = (__currentStatus && __currentStatus.server) ? __currentStatus.server.fingerprint_sha256 : null;
	return fetch(url, {
		method: "POST",
		credentials: "same-origin",
		headers: {
			"Content-Type": "application/json",
			"X-KVMD-CertMgr": "1",
		},
		body: JSON.stringify(bodyObj),
	})
		.then((resp) => resp.json().then((data) => ({status: resp.status, data})))
		.then(({status, data}) => {
			if (!data.ok) {
				__showBanner("error", data.error || `Request failed with HTTP ${status}`);
				return null;
			}
			__currentStatus = data.result;
			__renderCertStatus(__currentStatus);
			__showBanner("success", successMsg);
			return data.result;
		})
		.catch((err) => {
			// If nginx reloaded mid-response, poll /api/status after 1.5s to verify whether the change succeeded
			setTimeout(() => {
				fetch("./api/status", {credentials: "same-origin"})
					.then((r) => r.json())
					.then((stData) => {
						if (stData && stData.ok && stData.result) {
							__currentStatus = stData.result;
							__renderCertStatus(__currentStatus);
							let newSrvFp = (__currentStatus.server) ? __currentStatus.server.fingerprint_sha256 : null;
							if (newSrvFp && newSrvFp !== prevSrvFp) {
								__showBanner("success", `${successMsg} (Nginx reloaded TLS certificates)`);
							} else {
								__showBanner("error", `Request interrupted or failed: ${err.message}`);
							}
						}
					})
					.catch(() => {
						__showBanner("error", `Request failed: ${err.message}`);
					});
			}, 1500);
		});
}

function __onOpenCaModal() {
	let ca = (__currentStatus && __currentStatus.ca) ? __currentStatus.ca : {exists: false};
	let replacePhrase = (__currentStatus && __currentStatus.ca_replace_phrase) ? __currentStatus.ca_replace_phrase : "REPLACE CA";

	let createModal = function (el_content, el_ok_bt) {
		el_ok_bt.innerText = "Close";
		el_content.innerHTML = `
			<div style="width:550px; max-width:92vw">
				<div class="section-box" style="margin-bottom:10px">
					<div class="section-title">Root CA Certificate Details</div>
					<div class="cert-meta">
						<div><span class="label">Status:</span> <b>${tools.escape(ca.state || (ca.exists ? "VALID" : "MISSING"))}</b> ${typeof ca.days_remaining === "number" ? `(${ca.days_remaining} days remaining)` : ""}</div>
						<div><span class="label">Subject:</span> ${tools.escape(ca.subject || "Not generated")}</div>
						<div><span class="label">Valid From:</span> ${tools.escape(ca.not_before || "N/A")}</div>
						<div><span class="label">Valid Until:</span> ${tools.escape(ca.not_after || "N/A")}</div>
						<div><span class="label">Serial:</span> ${tools.escape(ca.serial || "N/A")}</div>
						<div><span class="label">SHA-256:</span> ${tools.escape(ca.fingerprint_sha256 || "N/A")}</div>
					</div>
					<div class="action-row" style="margin-top:10px">
						<a class="btn-link" href="./api/ca.crt" download style="${ca.exists ? "" : "pointer-events:none; opacity:0.4"}">Download CA (.crt PEM)</a>
						<a class="btn-link" href="./api/ca.der" download style="${ca.exists ? "" : "pointer-events:none; opacity:0.4"}">Download CA (.der)</a>
						<button type="button" id="modal-ca-sync-btn" class="key">Sync / Export CA Bundle...</button>
					</div>
				</div>

				<div class="section-box" style="margin-bottom:0">
					<div class="section-title">Manual Upload / Replace Root CA (PEM)</div>
					<p class="text" style="font-size:0.82em; margin-bottom:8px">
						Upload a custom Root CA Certificate (<code>.pem</code>/<code>.crt</code>) and Private Key (<code>.key</code>) to use on this PiKVM:
					</p>
					<div class="form-grid">
						<div class="form-field">
							<label for="up-ca-pem">CA Certificate (PEM):</label>
							<input type="file" id="up-ca-pem" accept=".pem,.crt">
						</div>
						<div class="form-field">
							<label for="up-ca-key">CA Private Key (PEM):</label>
							<input type="file" id="up-ca-key" accept=".key,.pem">
						</div>
					</div>
					<div class="${ca.exists ? "friction-box" : "hidden"}" style="margin-top:8px">
						<label style="font-size:0.8em; color:#ff7b72; display:block; margin-bottom:4px">
							Type <b><code>${tools.escape(replacePhrase)}</code></b> to confirm overwriting the existing Root CA:
						</label>
						<input type="text" id="up-ca-phrase" placeholder="${tools.escape(replacePhrase)}">
					</div>
					<div class="action-row" style="margin-top:8px">
						<button type="button" id="btn-upload-ca-pair" class="key">Upload &amp; Replace Root CA</button>
					</div>
				</div>
			</div>
		`;

		tools.el.setOnClick(el_content.querySelector("#modal-ca-sync-btn"), function () {
			el_ok_bt.click();
			setTimeout(__onOpenFleetCaModal, 100);
		});

		tools.el.setOnClick(el_content.querySelector("#btn-upload-ca-pair"), function () {
			let fPem = el_content.querySelector("#up-ca-pem").files[0];
			let fKey = el_content.querySelector("#up-ca-key").files[0];
			if (!fPem || !fKey) {
				__showBanner("error", "Please select both a CA Certificate file and a CA Private Key file.");
				return;
			}
			let phraseInp = el_content.querySelector("#up-ca-phrase");
			let phrase = phraseInp ? phraseInp.value.trim() : "";
			Promise.all([fPem.text(), fKey.text()]).then(([pemText, keyText]) => {
				el_ok_bt.click();
				__postJson(
					"./api/ca/import",
					{
						"ca_pem": pemText,
						"ca_key": keyText,
						"replace_existing": !!ca.exists,
						"confirmation_phrase": phrase,
					},
					"Uploading custom Root CA and signing local Server TLS Certificate...",
					"Custom Root CA uploaded and local Server Certificate signed!"
				);
			});
		});
	};

	wm.modal("Root CA Certificate Inspector & Management", createModal, true, false);
}

function __onOpenServerModal() {
	let srv = (__currentStatus && __currentStatus.server) ? __currentStatus.server : {exists: false};

	let createModal = function (el_content, el_ok_bt) {
		el_ok_bt.innerText = "Close";
		let sans = (srv.sans && srv.sans.length) ? srv.sans.join(", ") : "None";
		el_content.innerHTML = `
			<div style="width:550px; max-width:92vw">
				<div class="section-box" style="margin-bottom:10px">
					<div class="section-title">Server TLS Certificate Details</div>
					<div class="cert-meta">
						<div><span class="label">Status:</span> <b>${tools.escape(srv.state || (srv.exists ? "VALID" : "MISSING"))}</b> ${typeof srv.days_remaining === "number" ? `(${srv.days_remaining} days remaining)` : ""}</div>
						<div><span class="label">Subject:</span> ${tools.escape(srv.subject || "Missing")}</div>
						<div><span class="label">Issuer:</span> ${tools.escape(srv.issuer || "N/A")}</div>
						<div><span class="label">SANs:</span> ${tools.escape(sans)}</div>
						<div><span class="label">Valid From:</span> ${tools.escape(srv.not_before || "N/A")}</div>
						<div><span class="label">Valid Until:</span> ${tools.escape(srv.not_after || "N/A")}</div>
						<div><span class="label">SHA-256:</span> ${tools.escape(srv.fingerprint_sha256 || "N/A")}</div>
					</div>
					<div class="action-row" style="margin-top:10px">
						<a class="btn-link" href="./api/server.crt" download style="${srv.exists ? "" : "pointer-events:none; opacity:0.4"}">Download Server Cert (.crt)</a>
						<button type="button" id="modal-resign-srv-btn" class="key primary-btn">Re-Sign Using Local Root CA</button>
					</div>
				</div>

				<div class="section-box" style="margin-bottom:0">
					<div class="section-title">Manual Upload / Replace Server Certificate (PEM)</div>
					<p class="text" style="font-size:0.82em; margin-bottom:8px">
						Have an external certificate (e.g., Let's Encrypt or Enterprise PKI)? Upload your <code>server.crt</code> and <code>server.key</code> directly:
					</p>
					<div class="form-grid">
						<div class="form-field">
							<label for="up-srv-crt">Server Certificate (.crt / .pem):</label>
							<input type="file" id="up-srv-crt" accept=".crt,.pem">
						</div>
						<div class="form-field">
							<label for="up-srv-key">Server Private Key (.key / .pem):</label>
							<input type="file" id="up-srv-key" accept=".key,.pem">
						</div>
					</div>
					<div class="action-row" style="margin-top:8px">
						<button type="button" id="btn-upload-srv-pair" class="key">Upload &amp; Install Server Cert</button>
					</div>
				</div>
			</div>
		`;

		tools.el.setOnClick(el_content.querySelector("#modal-resign-srv-btn"), function () {
			el_ok_bt.click();
			let cfg = __getActiveConfig();
			__postJson(
				"./api/server/generate",
				{"config": cfg},
				"Re-signing Server TLS Certificate with local Root CA...",
				"New Server TLS Certificate signed and applied to kvmd-nginx!"
			);
		});

		tools.el.setOnClick(el_content.querySelector("#btn-upload-srv-pair"), function () {
			let fCrt = el_content.querySelector("#up-srv-crt").files[0];
			let fKey = el_content.querySelector("#up-srv-key").files[0];
			if (!fCrt || !fKey) {
				__showBanner("error", "Please select both a Server Certificate file and a Server Private Key file.");
				return;
			}
			Promise.all([fCrt.text(), fKey.text()]).then(([crtText, keyText]) => {
				el_ok_bt.click();
				__postJson(
					"./api/server/import",
					{"server_crt": crtText, "server_key": keyText},
					"Uploading and installing custom Server TLS Certificate...",
					"Custom Server TLS Certificate installed and applied to kvmd-nginx!"
				);
			});
		});
	};

	wm.modal("Server TLS Certificate Inspector & Management", createModal, true, false);
}

function __onOpenConfigModal() {
	let cfg = __getActiveConfig();
	let dnsVal = Array.isArray(cfg.dns_names) ? cfg.dns_names.join(", ") : (cfg.dns_names || "");
	let ipsVal = Array.isArray(cfg.ip_addresses) ? cfg.ip_addresses.join(", ") : (cfg.ip_addresses || "");
	let draft = null;

	let createModal = function (el_content, el_ok_bt) {
		el_ok_bt.innerText = "Save Info";
		el_content.innerHTML = `
			<div style="width:540px; max-width:90vw">
				<p class="text" style="font-size:0.86em; margin-bottom:8px">
					Customize the X.509 Subject and Subject Alternative Names (SANs) used when generating your Root CA and Server TLS Certificates:
				</p>
				<div class="form-grid">
					<div class="form-field">
						<label for="modal-cfg-country">Country (2-Letter Code, C)</label>
						<input type="text" id="modal-cfg-country" maxlength="2" value="${tools.escape(cfg.country || "US")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-state">State or Province (ST)</label>
						<input type="text" id="modal-cfg-state" value="${tools.escape(cfg.state || "State")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-locality">Locality / City (L)</label>
						<input type="text" id="modal-cfg-locality" value="${tools.escape(cfg.locality || "City")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-org">Organization (O)</label>
						<input type="text" id="modal-cfg-org" value="${tools.escape(cfg.organization || "PiKVM")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-ou">Organizational Unit (OU)</label>
						<input type="text" id="modal-cfg-ou" value="${tools.escape(cfg.organizational_unit || "KVM Over IP")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-email">Email Address</label>
						<input type="text" id="modal-cfg-email" value="${tools.escape(cfg.email || "admin@example.com")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-ca-cn">Root CA Common Name (CA CN)</label>
						<input type="text" id="modal-cfg-ca-cn" value="${tools.escape(cfg.ca_common_name || "PiKVM Root CA")}">
					</div>
					<div class="form-field">
						<label for="modal-cfg-srv-cn">Server Common Name (Server CN)</label>
						<input type="text" id="modal-cfg-srv-cn" value="${tools.escape(cfg.server_common_name || "pikvm.local")}">
					</div>
					<div class="form-field full-width">
						<label for="modal-cfg-dns">SAN DNS Names (comma-separated)</label>
						<input type="text" id="modal-cfg-dns" value="${tools.escape(dnsVal)}">
					</div>
					<div class="form-field full-width">
						<label for="modal-cfg-ips">SAN IP Addresses (comma-separated)</label>
						<input type="text" id="modal-cfg-ips" value="${tools.escape(ipsVal)}">
					</div>
				</div>
			</div>
		`;

		let readDraft = function () {
			draft = {
				"country": el_content.querySelector("#modal-cfg-country").value.trim(),
				"state": el_content.querySelector("#modal-cfg-state").value.trim(),
				"locality": el_content.querySelector("#modal-cfg-locality").value.trim(),
				"organization": el_content.querySelector("#modal-cfg-org").value.trim(),
				"organizational_unit": el_content.querySelector("#modal-cfg-ou").value.trim(),
				"email": el_content.querySelector("#modal-cfg-email").value.trim(),
				"ca_common_name": el_content.querySelector("#modal-cfg-ca-cn").value.trim(),
				"server_common_name": el_content.querySelector("#modal-cfg-srv-cn").value.trim(),
				"dns_names": el_content.querySelector("#modal-cfg-dns").value.trim(),
				"ip_addresses": el_content.querySelector("#modal-cfg-ips").value.trim(),
			};
		};

		readDraft();
		for (let inp of el_content.querySelectorAll("input")) {
			inp.addEventListener("input", readDraft);
			inp.addEventListener("change", readDraft);
		}
	};

	wm.modal("Personalized Certificate Information", createModal, true, true).then(function (saved) {
		if (saved && draft) {
			__postJson(
				"./api/config",
				draft,
				"Saving personalized certificate information...",
				"Personalized certificate information saved to /etc/kvmd/nginx/ssl/certmgr.json."
			);
		}
	});
}

function __onGenerateCa() {
	let cfg = __getActiveConfig();
	__postJson(
		"./api/ca/generate",
		{"config": cfg},
		"Generating 4096-bit Root CA and signing Server TLS certificate...",
		"Root CA and Server TLS Certificate generated! Download the CA (.crt) below and import it into your OS/browser."
	);
}

function __onReplaceServerCert() {
	wm.confirm(
		"Re-sign and install a new <b>Server TLS Certificate</b> using your existing Root CA?<br><br>"
		+ "This applies your personalized IP addresses, DNS names, and Subject fields without requiring clients to re-import the Root CA."
	).then(function (ok) {
		if (ok) {
			let cfg = __getActiveConfig();
			__postJson(
				"./api/server/generate",
				{"config": cfg},
				"Generating new Server TLS Certificate signed by existing Root CA...",
				"New Server TLS Certificate generated, installed, and applied to kvmd-nginx!"
			);
		}
	});
}

function __onToggleDangerZone() {
	__dangerUnlocked = !__dangerUnlocked;
	tools.hidden.setVisible($("danger-content"), __dangerUnlocked);
	$("btn-unlock-ca-replace").innerText = __dangerUnlocked ? "Lock Danger Zone" : "Unlock CA Replacement";
}

function __onOpenFleetCaModal() {
	let caExists = !!(__currentStatus && __currentStatus.ca && __currentStatus.ca.exists);
	let replacePhrase = (__currentStatus && __currentStatus.ca_replace_phrase) ? __currentStatus.ca_replace_phrase : "REPLACE CA";
	let exportPhrase = (__currentStatus && __currentStatus.ca_export_phrase) ? __currentStatus.ca_export_phrase : "EXPORT CA";

	let createModal = function (el_content, el_ok_bt) {
		el_ok_bt.innerText = "Close";
		el_content.innerHTML = `
			<div style="width:560px; max-width:92vw">
				<p class="text" style="font-size:0.84em; margin-bottom:8px">
					Share one Root CA across all your PiKVMs so you only import <code>ca.crt</code> into your browser/OS once.
					Pulling or importing a CA automatically signs a matching local Server Certificate for this PiKVM.
				</p>

				<div class="section-box" style="margin-bottom:8px; padding:8px 10px">
					<div class="section-title" style="font-size:0.92em; margin-bottom:6px">Option 1: Pull CA Directly From Another PiKVM</div>
					<div class="form-grid">
						<div class="form-field full-width">
							<label for="peer-host">Source PiKVM IP or Hostname (HTTPS)</label>
							<input type="text" id="peer-host" placeholder="192.168.1.2" autocomplete="off">
						</div>
						<div class="form-field">
							<label for="peer-user">Username</label>
							<input type="text" id="peer-user" value="admin" autocomplete="off">
						</div>
						<div class="form-field">
							<label for="peer-pass">Password</label>
							<input type="password" id="peer-pass" placeholder="admin password" autocomplete="new-password">
						</div>
						<div class="form-field full-width">
							<label for="peer-fp">Expected CA SHA-256 Fingerprint (Optional Pinning)</label>
							<input type="text" id="peer-fp" placeholder="Optional: AA:BB:CC:... from Source PiKVM CA Inspector" autocomplete="off">
						</div>
					</div>
					<div id="fleet-overwrite-box" class="${caExists ? "friction-box" : "hidden"}">
						<label style="font-size:0.8em; color:#ff7b72; display:block; margin-bottom:3px">
							This PiKVM already has a Root CA. Type <b><code>${tools.escape(replacePhrase)}</code></b> to overwrite it:
						</label>
						<input type="text" id="fleet-replace-phrase" placeholder="${tools.escape(replacePhrase)}" autocomplete="off">
					</div>
					<div class="action-row">
						<button type="button" id="btn-do-pull-ca" class="key primary-btn">Pull CA &amp; Sign Local Server Cert</button>
					</div>
				</div>

				<div class="section-box" style="margin-bottom:0; padding:8px 10px">
					<div class="section-title" style="font-size:0.92em; margin-bottom:6px">Option 2: Export / Import CA Bundle File (.json)</div>
					<div class="form-grid">
						<div class="form-field">
							<label for="export-phrase-inp">Type <code>${tools.escape(exportPhrase)}</code> to export CA bundle:</label>
							<input type="text" id="export-phrase-inp" placeholder="${tools.escape(exportPhrase)}" autocomplete="off">
							<div class="action-row">
								<button type="button" id="btn-do-export-ca" class="key" disabled>Export CA Bundle</button>
							</div>
						</div>
						<div class="form-field">
							<label for="import-bundle-file">Import <code>pikvm-ca-bundle.json</code>:</label>
							<input type="file" id="import-bundle-file" accept=".json,application/json">
							<div class="action-row">
								<button type="button" id="btn-do-import-ca" class="key">Import Bundle &amp; Sign</button>
							</div>
						</div>
					</div>
				</div>
			</div>
		`;

		let expInp = el_content.querySelector("#export-phrase-inp");
		let expBtn = el_content.querySelector("#btn-do-export-ca");
		expInp.addEventListener("input", function () {
			expBtn.disabled = (!caExists || expInp.value.trim() !== exportPhrase);
		});

		tools.el.setOnClick(expBtn, function () {
			fetch("./api/ca/export", {
				method: "POST",
				credentials: "same-origin",
				headers: {
					"Content-Type": "application/json",
					"X-KVMD-CertMgr": "1",
				},
				body: JSON.stringify({"confirmation_phrase": expInp.value.trim()}),
			})
				.then((r) => r.json())
				.then((data) => {
					if (!data.ok) {
						__showBanner("error", data.error || "Failed to export CA bundle.");
						return;
					}
					let blob = new Blob([JSON.stringify(data.result, null, 2)], {type: "application/json"});
					let blobUrl = URL.createObjectURL(blob);
					let a = document.createElement("a");
					a.href = blobUrl;
					a.download = `pikvm-ca-bundle-${window.location.hostname}.json`;
					a.click();
					setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
					__showBanner("success", "Root CA Bundle exported!");
				});
		});

		tools.el.setOnClick(el_content.querySelector("#btn-do-pull-ca"), function () {
			let peerHost = el_content.querySelector("#peer-host").value.trim();
			let peerUser = el_content.querySelector("#peer-user").value.trim();
			let peerPass = el_content.querySelector("#peer-pass").value;
			let peerFp = el_content.querySelector("#peer-fp").value.trim();
			let phrase = el_content.querySelector("#fleet-replace-phrase")
				? el_content.querySelector("#fleet-replace-phrase").value.trim()
				: "";

			el_ok_bt.click();
			__postJson(
				"./api/ca/pull",
				{
					"peer_host": peerHost,
					"username": peerUser,
					"password": peerPass,
					"expected_fingerprint": peerFp,
					"replace_existing": caExists,
					"confirmation_phrase": phrase,
				},
				`Pulling Root CA from ${peerHost} and signing local Server TLS Certificate...`,
				`Successfully pulled Root CA from ${peerHost} and signed a matching Server Certificate!`
			);
		});

		tools.el.setOnClick(el_content.querySelector("#btn-do-import-ca"), function () {
			let fileInp = el_content.querySelector("#import-bundle-file");
			if (!fileInp.files || !fileInp.files.length) {
				__showBanner("error", "Please select a pikvm-ca-bundle.json file first.");
				return;
			}
			let phrase = el_content.querySelector("#fleet-replace-phrase")
				? el_content.querySelector("#fleet-replace-phrase").value.trim()
				: "";
			let reader = new FileReader();
			reader.onload = function (ev) {
				try {
					let bundle = JSON.parse(ev.target.result);
					el_ok_bt.click();
					__postJson(
						"./api/ca/import",
						{
							"ca_pem": bundle.ca_pem,
							"ca_key": bundle.ca_key,
							"replace_existing": caExists,
							"confirmation_phrase": phrase,
						},
						"Importing Root CA bundle and signing local Server TLS Certificate...",
						"Root CA bundle imported and local Server TLS Certificate signed!"
					);
				} catch (err) {
					__showBanner("error", `Invalid CA bundle JSON file: ${err.message}`);
				}
			};
			reader.readAsText(fileInp.files[0]);
		});
	};

	wm.modal("Sync Root CA Across PiKVMs", createModal, true, false);
}

function __onReplaceCaWithFriction() {
	let phraseRequired = (__currentStatus && __currentStatus.ca_replace_phrase) ? __currentStatus.ca_replace_phrase : "REPLACE CA";
	let oldFp = (__currentStatus && __currentStatus.ca && __currentStatus.ca.fingerprint_sha256)
		? __currentStatus.ca.fingerprint_sha256
		: "None";

	let createModal = function (el_content, el_ok_bt) {
		el_ok_bt.disabled = true;
		el_ok_bt.innerText = "Replace Root CA";

		el_content.innerHTML = `
			<div style="max-width:520px">
				<p class="text" style="color:#ff7b72; font-weight:bold">
					CRITICAL SECURITY &amp; TRUST WARNING
				</p>
				<p class="text" style="font-size:0.88em">
					You are about to permanently overwrite the existing Root Certificate Authority on this PiKVM:
				</p>
				<div class="code" style="font-size:0.78em; margin:6px 0">
					Current CA SHA-256: ${tools.escape(oldFp)}
				</div>
				<ul class="friction-warning-list">
					<li>Every computer, browser, and phone that imported the previous CA will reject HTTPS connections until you re-import the new CA.</li>
					<li>If you only changed your IP or hostname, cancel and click <b>Re-Sign Server Cert</b> instead!</li>
				</ul>
				<div class="friction-box">
					<label style="display:flex; align-items:center; gap:8px; cursor:pointer; font-size:0.86em; margin-bottom:8px">
						<input type="checkbox" id="friction-ack-cb">
						<span>I understand that replacing the Root CA invalidates trust on all existing client devices.</span>
					</label>
					<div class="form-field">
						<label for="friction-phrase-input">
							Type <b><code>${tools.escape(phraseRequired)}</code></b> below to unlock Root CA replacement:
						</label>
						<input type="text" id="friction-phrase-input" autocomplete="off" placeholder="${tools.escape(phraseRequired)}">
					</div>
				</div>
			</div>
		`;

		let cb = el_content.querySelector("#friction-ack-cb");
		let inp = el_content.querySelector("#friction-phrase-input");

		function checkValidity() {
			let valid = cb.checked && (inp.value.trim() === phraseRequired);
			el_ok_bt.disabled = !valid;
		}

		cb.addEventListener("change", checkValidity);
		inp.addEventListener("input", checkValidity);
	};

	wm.modal("Danger: Replace Root CA Certificate", createModal, true, true).then(function (confirmed) {
		if (confirmed) {
			let cfg = __getActiveConfig();
			__postJson(
				"./api/ca/replace",
				{
					"config": cfg,
					"acknowledged": true,
					"confirmation_phrase": phraseRequired,
				},
				"Replacing Root CA and re-signing Server TLS Certificate...",
				"Root CA and Server TLS Certificate replaced! Download the new CA (.crt) and import it into your devices."
			);
		}
	});
}
