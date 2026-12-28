/* vault.js — Autom8ed Vault unified runtime
   Runs in all three MV3 execution worlds:
   1. Service Worker (typeof document === "undefined")
   2. Extension UI (vault.html popup & vault.html?view=manager)
   3. Page Content Script (manual injection + auto-inject on page load)
*/

"use strict";

(() => {
  const MANAGER_URL = "vault.html?view=manager";

  // ====== Shared Crypto (AES-256-GCM + PBKDF2-SHA256) ======
  const CryptoHelper = {
    ITERATIONS: 100000,
    SALT_LEN: 16,
    IV_LEN: 12,

    async deriveKey(password, salt) {
      const enc = new TextEncoder();
      const baseKey = await crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveBits", "deriveKey"]
      );
      return crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: this.ITERATIONS, hash: "SHA-256" },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
    },

    async encrypt(plaintext, password) {
      const salt = crypto.getRandomValues(new Uint8Array(this.SALT_LEN));
      const iv = crypto.getRandomValues(new Uint8Array(this.IV_LEN));
      const key = await this.deriveKey(password, salt);
      const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        new TextEncoder().encode(plaintext)
      );
      const combined = new Uint8Array(salt.length + iv.length + encrypted.byteLength);
      combined.set(salt, 0);
      combined.set(iv, salt.length);
      combined.set(new Uint8Array(encrypted), salt.length + iv.length);
      return btoa(String.fromCharCode(...combined));
    },

    async decrypt(base64Data, password) {
      try {
        const combined = new Uint8Array(atob(base64Data).split("").map(c => c.charCodeAt(0)));
        const salt = combined.slice(0, this.SALT_LEN);
        const iv = combined.slice(this.SALT_LEN, this.SALT_LEN + this.IV_LEN);
        const ciphertext = combined.slice(this.SALT_LEN + this.IV_LEN);
        const key = await this.deriveKey(password, salt);
        const decrypted = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv },
          key,
          ciphertext
        );
        return new TextDecoder().decode(decrypted);
      } catch {
        throw new Error("Decryption failed. Incorrect password or corrupted data.");
      }
    }
  };

  // ====== Shared TOTP (RFC 6238) ======
  function base32ToBytes(base32) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const cleaned = base32.replace(/\s+/g, "").replace(/=+$/, "").toUpperCase();
    let bits = "";
    for (const char of cleaned) {
      const val = alphabet.indexOf(char);
      if (val === -1) throw new Error(`Invalid Base32 character: ${char}`);
      bits += val.toString(2).padStart(5, "0");
    }
    const bytes = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) {
      bytes.push(parseInt(bits.slice(i, i + 8), 2));
    }
    return new Uint8Array(bytes);
  }

  function getTimeBuffer(period) {
    const counter = Math.floor(Math.floor(Date.now() / 1000) / period);
    const buffer = new ArrayBuffer(8);
    new DataView(buffer).setUint32(4, counter, false);
    return new Uint8Array(buffer);
  }

  async function generateTOTP(secret, digits = 6, period = 30, algo = "SHA1") {
    const keyBytes = base32ToBytes(secret);
    const timeBytes = getTimeBuffer(period);
    const upper = algo.toUpperCase();
    const hashAlgo = upper === "SHA256" ? "SHA-256" : upper === "SHA512" ? "SHA-512" : "SHA-1";

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "HMAC", hash: hashAlgo },
      false,
      ["sign"]
    );
    const bytes = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, timeBytes));
    const offset = bytes[bytes.length - 1] & 0xf;
    const binary =
      ((bytes[offset] & 0x7f) << 24) |
      ((bytes[offset + 1] & 0xff) << 16) |
      ((bytes[offset + 2] & 0xff) << 8) |
      (bytes[offset + 3] & 0xff);

    return (binary % Math.pow(10, digits)).toString().padStart(digits, "0");
  }

  // =========================================================================
  // 1. SERVICE WORKER RUNTIME
  // =========================================================================
  if (typeof document === "undefined") {
    async function migrateLegacyContentScripts() {
      try {
        const registered = await chrome.scripting.getRegisteredContentScripts();
        const legacy = registered.filter(
          s => s.id.startsWith("autoinject_") && (!Array.isArray(s.js) || s.js.length !== 1 || s.js[0] !== "vault.js")
        );
        if (legacy.length > 0) {
          await chrome.scripting.updateContentScripts(
            legacy.map(s => ({ id: s.id, js: ["vault.js"] }))
          );
        }
      } catch (err) {
        console.warn("[Autom8ed Vault] Legacy script migration skipped:", err);
      }
    }

    chrome.runtime.onInstalled.addListener((details) => {
      migrateLegacyContentScripts();
      if (details.reason === "install") {
        console.log("[Autom8ed Vault] Extension installed successfully.");
        chrome.tabs.create({ url: MANAGER_URL });
      } else if (details.reason === "update") {
        console.log(`[Autom8ed Vault] Updated to version ${chrome.runtime.getManifest().version}`);
      }
    });

    chrome.commands.onCommand.addListener((command) => {
      console.log(`[Autom8ed Vault] Command received: ${command}`);
    });

    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (message.type === "REQUEST_AUTO_INJECT") {
        handleAutoInject(message.url, sendResponse);
        return true;
      }
    });

    async function handleAutoInject(url, sendResponse) {
      try {
        const { masterPassword } = await chrome.storage.session.get(["masterPassword"]);
        if (!masterPassword) {
          sendResponse({ status: "locked" });
          return;
        }

        const { workspaces } = await chrome.storage.local.get(["workspaces"]);
        if (!workspaces) {
          sendResponse({ status: "error", message: "No workspaces" });
          return;
        }

        let targetProfile = null;
        let targetName = null;

        for (const ws of Object.values(workspaces)) {
          if (!ws.vault) continue;
          for (const [name, profile] of Object.entries(ws.vault)) {
            if (profile.autoInjectLoad && profile.autoInjectUrl) {
              let pattern = profile.autoInjectUrl;
              if (pattern.endsWith("/*")) {
                pattern = pattern.slice(0, -2);
                if (url.startsWith(pattern)) {
                  targetProfile = profile;
                  targetName = name;
                  break;
                }
              } else if (url === pattern || url.startsWith(pattern)) {
                targetProfile = profile;
                targetName = name;
                break;
              }
            }
          }
          if (targetProfile) break;
        }

        if (!targetProfile) {
          sendResponse({ status: "not_found" });
          return;
        }

        const decryptedSecret = await CryptoHelper.decrypt(targetProfile.secret, masterPassword);
        const code = await generateTOTP(
          decryptedSecret,
          targetProfile.digits || 6,
          targetProfile.period || 30,
          targetProfile.algo || "SHA1"
        );

        sendResponse({
          status: "success",
          code,
          selector: targetProfile.selector,
          autoSubmit: targetProfile.autoSubmit,
          profileName: targetName
        });
      } catch (err) {
        console.error("[Autom8ed] Auto-inject error:", err);
        sendResponse({ status: "error", message: err.message });
      }
    }

    return;
  }

  // =========================================================================
  // 2. PAGE CONTENT SCRIPT RUNTIME (Manual + Auto-Inject)
  // =========================================================================
  const isExtensionPage =
    typeof chrome !== "undefined" &&
    chrome.runtime &&
    typeof chrome.runtime.getURL === "function" &&
    location.href.startsWith(chrome.runtime.getURL(""));

  if (!isExtensionPage) {
    if (!window.autom8edInjectorReady) {
      window.autom8edInjectorReady = true;

      chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
        if (message.type === "INJECT_TOTP") {
          window.autom8edInjectCode(message.code, message.selector, message.autoSubmit, message.profileName);
          sendResponse({ status: "injected" });
        }
        return true;
      });

      window.autom8edInjectCode = async function(code, customSelector, autoSubmit, profileName) {
        console.log(`[Autom8ed Vault] Injecting TOTP for profile: ${profileName}`);

        const selectors = [
          customSelector,
          "#tokencode",
          'input[name="otp"]',
          'input[name="otpCode"]',
          'input[name="token"]',
          'input[name="code"]',
          'input[type="tel"][autocomplete="one-time-code"]',
          'input[autocomplete="one-time-code"]',
          'input[placeholder*="code" i]',
          'input[placeholder*="token" i]',
          'input[aria-label*="code" i]',
          'input[id*="otp" i]',
          'input[id*="mfa" i]',
          'input[id*="2fa" i]',
          'input[class*="otp" i]',
          'input[class*="mfa" i]'
        ].filter(Boolean);

        let targetInput = null;
        for (const sel of selectors) {
          try {
            const el = document.querySelector(sel);
            if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA")) {
              targetInput = el;
              console.log(`[Autom8ed] Found input via selector: ${sel}`);
              break;
            }
          } catch {
            // Invalid selector, skip
          }
        }

        if (!targetInput) {
          console.warn("[Autom8ed] No MFA input field found. Code copied to clipboard.");
          return;
        }

        const fillAndValidate = () => {
          targetInput.focus();
          targetInput.value = code;
          targetInput.dispatchEvent(new Event("input", { bubbles: true }));
          targetInput.dispatchEvent(new Event("change", { bubbles: true }));
          targetInput.dispatchEvent(new Event("blur", { bubbles: true }));
          targetInput.dispatchEvent(new KeyboardEvent("keydown", { bubbles: true }));
          targetInput.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true }));
        };

        fillAndValidate();
        console.log(`[Autom8ed] Code injected: ${code}`);

        setTimeout(() => {
          if (targetInput.value !== code) {
            console.log("[Autom8ed] Field was reset, re-injecting...");
            fillAndValidate();
          }
        }, 300);

        if (autoSubmit) {
          setTimeout(() => {
            const submitBtn = findSubmitButton();
            if (submitBtn) {
              console.log("[Autom8ed] Auto-submitting form...");
              submitBtn.click();
            } else {
              console.warn("[Autom8ed] No submit button found for auto-submit.");
            }
          }, 500);
        }
      };

      function findSubmitButton() {
        const buttonSelectors = [
          'button[type="submit"]',
          'input[type="submit"]',
          'button[name="_eventId_proceed"]',
          "#LogonButton"
        ];
        for (const sel of buttonSelectors) {
          try {
            const btn = document.querySelector(sel);
            if (btn && !btn.disabled) return btn;
          } catch {
            // Invalid selector
          }
        }
        const allButtons = document.querySelectorAll('button, input[type="button"], input[type="submit"]');
        for (const btn of allButtons) {
          const text = (btn.textContent || btn.value || "").toLowerCase();
          if (text.match(/submit|verify|continue|sign|log|next/i) && !btn.disabled) {
            return btn;
          }
        }
        return null;
      }

      console.log("[Autom8ed] Content script loaded and ready.");
    }

    // Auto-inject on page load (skipped when injected manually from popup)
    if (!window.__autom8edSkipAuto && !window.autom8edAutoInjected) {
      window.autom8edAutoInjected = true;
      (async () => {
        try {
          const response = await chrome.runtime.sendMessage({
            type: "REQUEST_AUTO_INJECT",
            url: location.href
          });
          if (response && response.status === "success" && typeof window.autom8edInjectCode === "function") {
            window.autom8edInjectCode(response.code, response.selector, response.autoSubmit, response.profileName);
          } else if (response && response.status === "locked") {
            console.log("[Autom8ed] Vault is locked. Cannot auto-inject.");
          }
        } catch (e) {
          console.log("[Autom8ed] Auto-inject failed or background worker not ready:", e);
        }
      })();
    }

    return;
  }

  // =========================================================================
  // 3. EXTENSION UI RUNTIME (Popup vs Manager)
  // =========================================================================
  const params = new URLSearchParams(location.search);
  const isManager = params.get("view") === "manager" || location.hash === "#manager";

  document.documentElement.setAttribute("data-view", isManager ? "manager" : "popup");
  if (isManager) {
    document.title = "Autom8ed Vault Manager";
  }

  const onReady = (fn) => {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", fn);
    } else {
      fn();
    }
  };

  if (!isManager) {
    // ====== Popup UI ======
    let vault = {};
    let profileMap = [];
    let workspaces = {};
    let activeWorkspace = "Default";
    let slotCount = 4;
    let masterPassword = "";
    const MAX_SLOTS = 20;
    const MIN_SLOTS = 1;

    onReady(async () => {
      chrome.storage.local.get(["theme"]).then(({ theme }) => {
        if (theme) document.documentElement.setAttribute("data-theme", theme);
      });

      const data = await chrome.storage.local.get([
        "vault", "profileMap", "workspaces", "activeWorkspace", "popupSlots"
      ]);

      const sessionData = await chrome.storage.session.get(["masterPassword"]);
      if (sessionData.masterPassword) {
        masterPassword = sessionData.masterPassword;
      }

      if (data.vault && !data.workspaces) {
        workspaces = { Default: { vault: data.vault, profileMap: data.profileMap || [] } };
        activeWorkspace = "Default";
        await chrome.storage.local.set({ workspaces, activeWorkspace });
        await chrome.storage.local.remove(["vault", "profileMap"]);
      } else {
        workspaces = data.workspaces || { Default: { vault: {}, profileMap: [] } };
        activeWorkspace = data.activeWorkspace || "Default";
      }

      const currentWS = workspaces[activeWorkspace] || { vault: {}, profileMap: [] };
      vault = currentWS.vault || {};
      profileMap = currentWS.profileMap || [];
      slotCount = Math.max(MIN_SLOTS, Math.min(MAX_SLOTS, data.popupSlots || 4));

      const switcher = document.getElementById("workspaceSwitcher");
      switcher.innerHTML = "";
      Object.keys(workspaces).sort().forEach(ws => {
        const opt = document.createElement("option");
        opt.value = ws;
        opt.textContent = ws;
        if (ws === activeWorkspace) opt.selected = true;
        switcher.appendChild(opt);
      });

      switcher.addEventListener("change", async () => {
        activeWorkspace = switcher.value;
        const wsData = workspaces[activeWorkspace];
        vault = wsData.vault;
        profileMap = wsData.profileMap;
        await chrome.storage.local.set({ activeWorkspace });
        renderProfiles();
      });

      if (Object.keys(vault).length === 0 || masterPassword) {
        document.getElementById("unlockScreen").style.display = "none";
        document.getElementById("vaultContent").style.display = "block";
      }

      document.getElementById("unlockBtn").addEventListener("click", onUnlock);
      document.getElementById("masterPassword").addEventListener("keypress", (e) => {
        if (e.key === "Enter") onUnlock();
      });

      document.getElementById("slotCount").value = slotCount;

      document.getElementById("slotMinus").addEventListener("click", async () => {
        if (slotCount > MIN_SLOTS) {
          slotCount--;
          document.getElementById("slotCount").value = slotCount;
          await chrome.storage.local.set({ popupSlots: slotCount });
          renderProfiles();
        }
      });

      document.getElementById("slotPlus").addEventListener("click", async () => {
        if (slotCount < MAX_SLOTS) {
          slotCount++;
          document.getElementById("slotCount").value = slotCount;
          await chrome.storage.local.set({ popupSlots: slotCount });
          renderProfiles();
        }
      });

      document.getElementById("moreToggle").addEventListener("click", () => {
        const toggle = document.getElementById("moreToggle");
        const list = document.getElementById("moreList");
        toggle.classList.toggle("open");
        list.style.display = list.style.display === "block" ? "none" : "block";
      });

      renderProfiles();
      setInterval(updateCountdowns, 1000);
    });

    async function onUnlock() {
      const pw = document.getElementById("masterPassword").value;
      if (!pw) return;

      const firstKey = Object.keys(vault)[0];
      if (firstKey) {
        try {
          await CryptoHelper.decrypt(vault[firstKey].secret, pw);
          masterPassword = pw;
          await chrome.storage.session.set({ masterPassword: pw });
          document.getElementById("unlockScreen").style.display = "none";
          document.getElementById("vaultContent").style.display = "block";
          renderProfiles();
        } catch {
          showStatus("❌ Invalid Master Password", "error");
        }
      } else {
        masterPassword = pw;
        await chrome.storage.session.set({ masterPassword: pw });
        document.getElementById("unlockScreen").style.display = "none";
        document.getElementById("vaultContent").style.display = "block";
        renderProfiles();
      }
    }

    function renderProfiles() {
      const container = document.getElementById("profileButtons");
      const moreList = document.getElementById("moreList");
      const moreToggle = document.getElementById("moreToggle");
      container.innerHTML = "";
      moreList.innerHTML = "";

      const allNames = Object.keys(vault);

      if (allNames.length === 0) {
        container.innerHTML = `
          <div class="empty-state">
            <p>📭 No profiles configured</p>
            <a href="${MANAGER_URL}" target="_blank">Create your first profile →</a>
          </div>
        `;
        moreToggle.style.display = "none";
        return;
      }

      const quickAccess = profileMap.filter(n => vault[n]).slice(0, slotCount);
      const extraProfiles = allNames.filter(n => !quickAccess.includes(n)).sort();

      if (quickAccess.length === 0) {
        container.innerHTML = `
          <div class="empty-state">
            <p>No quick-access profiles selected.</p>
            <a href="${MANAGER_URL}" target="_blank">⚙️ Select profiles with ★ in Manager</a>
          </div>
        `;
      } else {
        quickAccess.forEach(name => {
          container.appendChild(createProfileButton(name, vault[name], false));
        });
      }

      if (extraProfiles.length > 0) {
        moreToggle.style.display = "flex";
        moreToggle.querySelector(".more-count").textContent = `(${extraProfiles.length})`;
        extraProfiles.forEach(name => {
          moreList.appendChild(createProfileButton(name, vault[name], true));
        });
      } else {
        moreToggle.style.display = "none";
      }
    }

    function createProfileButton(name, profile, isExtra) {
      const btn = document.createElement("button");
      btn.className = "profile-btn" + (profile.selector ? " auto" : "") + (isExtra ? " extra" : "");
      btn.dataset.profileName = name;

      const label = document.createElement("span");
      label.textContent = profile.label || name;

      const right = document.createElement("span");
      right.style.display = "flex";
      right.style.alignItems = "center";
      right.style.gap = "8px";

      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = profile.digits || 6;

      const countdown = document.createElement("span");
      countdown.className = "countdown";
      countdown.dataset.period = profile.period || 30;
      countdown.textContent = getTimeRemaining(profile.period || 30) + "s";

      right.appendChild(badge);
      right.appendChild(countdown);
      btn.appendChild(label);
      btn.appendChild(right);

      btn.addEventListener("click", () => handleInject(name, profile));
      return btn;
    }

    function updateCountdowns() {
      document.querySelectorAll("#popupView .countdown").forEach(el => {
        const period = parseInt(el.dataset.period, 10) || 30;
        const remaining = getTimeRemaining(period);
        el.textContent = remaining + "s";
        el.style.color = remaining <= 5 ? "#ff4444" : remaining <= 10 ? "#ffaa00" : "";
      });
    }

    function getTimeRemaining(period = 30) {
      const epoch = Math.floor(Date.now() / 1000);
      return period - (epoch % period);
    }

    async function handleInject(name, profile) {
      try {
        if (!masterPassword) {
          showStatus("❌ Vault Locked", "error");
          return;
        }

        const decryptedSecret = await CryptoHelper.decrypt(profile.secret, masterPassword);
        const code = await generateTOTP(
          decryptedSecret,
          profile.digits || 6,
          profile.period || 30,
          profile.algo || "SHA1"
        );

        await navigator.clipboard.writeText(code);
        showStatus(`✅ ${code} copied to clipboard!`, "success");

        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tab?.id) {
          try {
            const args = [code, profile.selector || null, !!profile.autoSubmit, name];
            const results = await chrome.scripting.executeScript({
              target: { tabId: tab.id, allFrames: true },
              func: (c, sel, sub, pName) => {
                window.__autom8edSkipAuto = true;
                if (typeof window.autom8edInjectCode === "function") {
                  window.autom8edInjectCode(c, sel, sub, pName);
                  return true;
                }
                return false;
              },
              args
            });

            if (results.some(r => !r.result)) {
              await chrome.scripting.executeScript({
                target: { tabId: tab.id, allFrames: true },
                files: ["vault.js"]
              });
              await chrome.scripting.executeScript({
                target: { tabId: tab.id, allFrames: true },
                func: (c, sel, sub, pName) => {
                  if (typeof window.autom8edInjectCode === "function") {
                    window.autom8edInjectCode(c, sel, sub, pName);
                  }
                },
                args
              });
            }
          } catch (err) {
            console.log("[Popup] Failed to inject script:", err);
          }
        }
      } catch (e) {
        showStatus(`❌ Error: ${e.message}`, "error");
      }
    }

    function showStatus(msg, type) {
      const el = document.getElementById("statusMsg");
      el.textContent = msg;
      el.className = `status-msg ${type}`;
      el.style.display = "block";
      setTimeout(() => {
        el.style.display = "none";
      }, 3000);
    }

    return;
  }

  // =========================================================================
  // 4. MANAGER UI
  // =========================================================================
  let secretEl, digitsEl, periodEl, algoEl, msgEl, listEl, fileEl, labelEl, selectorEl, autoEl, currentEditEl;
  let autoInjectLoadEl, autoInjectUrlGroupEl, autoInjectUrlEl;
  let workspaceSelect, addWorkspaceBtn, renameWorkspaceBtn, deleteWorkspaceBtn;
  let sessionPassword = "";

  onReady(() => {
    secretEl = document.getElementById("secret");
    digitsEl = document.getElementById("digits");
    periodEl = document.getElementById("period");
    algoEl = document.getElementById("algo");
    msgEl = document.getElementById("msg");
    listEl = document.getElementById("list");
    fileEl = document.getElementById("file");
    labelEl = document.getElementById("label");
    selectorEl = document.getElementById("selector");
    autoEl = document.getElementById("autoSubmit");
    currentEditEl = document.getElementById("currentEdit");
    autoInjectLoadEl = document.getElementById("autoInjectLoad");
    autoInjectUrlGroupEl = document.getElementById("autoInjectUrlGroup");
    autoInjectUrlEl = document.getElementById("autoInjectUrl");

    autoInjectLoadEl.addEventListener("change", () => {
      autoInjectUrlGroupEl.style.display = autoInjectLoadEl.checked ? "block" : "none";
    });

    workspaceSelect = document.getElementById("workspaceSelect");
    addWorkspaceBtn = document.getElementById("addWorkspaceBtn");
    renameWorkspaceBtn = document.getElementById("renameWorkspaceBtn");
    deleteWorkspaceBtn = document.getElementById("deleteWorkspaceBtn");

    const themeSelect = document.getElementById("themeSelect");
    chrome.storage.local.get(["theme"]).then(({ theme }) => {
      if (theme) {
        themeSelect.value = theme;
        document.documentElement.setAttribute("data-theme", theme);
      }
    });
    themeSelect.addEventListener("change", async () => {
      const theme = themeSelect.value;
      document.documentElement.setAttribute("data-theme", theme);
      await chrome.storage.local.set({ theme });
    });

    document.getElementById("save").addEventListener("click", onSave);
    document.getElementById("exportBtn").addEventListener("click", onExport);
    document.getElementById("importBtn").addEventListener("click", () => fileEl.click());
    document.getElementById("clearBtn")?.addEventListener("click", clearForm);
    fileEl.addEventListener("change", onImportFile);

    workspaceSelect.addEventListener("change", async () => {
      await chrome.storage.local.set({ activeWorkspace: workspaceSelect.value });
      await refreshList();
    });

    addWorkspaceBtn.addEventListener("click", onAddWorkspace);
    renameWorkspaceBtn.addEventListener("click", onRenameWorkspace);
    deleteWorkspaceBtn.addEventListener("click", onDeleteWorkspace);

    secretEl.addEventListener("paste", () => {
      setTimeout(() => {
        const val = secretEl.value.trim();
        if (val.toLowerCase().startsWith("otpauth://")) {
          autofillFromUri(val);
        }
      }, 10);
    });

    const saveSlotsBtn = document.getElementById("saveSlotsBtn");
    const popupSlotsInput = document.getElementById("popupSlotsInput");
    const slotsMsg = document.getElementById("slotsMsg");
    if (saveSlotsBtn && popupSlotsInput) {
      chrome.storage.local.get(["popupSlots"]).then(({ popupSlots }) => {
        popupSlotsInput.value = popupSlots || 4;
      });
      saveSlotsBtn.addEventListener("click", async () => {
        const val = Math.max(1, Math.min(20, parseInt(popupSlotsInput.value, 10) || 4));
        popupSlotsInput.value = val;
        await chrome.storage.local.set({ popupSlots: val });
        if (slotsMsg) {
          slotsMsg.textContent = `Popup will show ${val} quick-access slot${val !== 1 ? "s" : ""}.`;
          slotsMsg.className = "message ok";
          setTimeout(() => { slotsMsg.textContent = ""; slotsMsg.className = "message"; }, 3000);
        }
      });
    }

    init();
  });

  async function init() {
    let { vault, profileMap, workspaces, activeWorkspace } = await chrome.storage.local.get([
      "vault", "profileMap", "workspaces", "activeWorkspace"
    ]);

    if (vault && !workspaces) {
      workspaces = { Default: { vault, profileMap: profileMap || [] } };
      activeWorkspace = "Default";
      await chrome.storage.local.set({ workspaces, activeWorkspace });
      await chrome.storage.local.remove(["vault", "profileMap"]);
    }

    if (!workspaces || Object.keys(workspaces).length === 0) {
      workspaces = { Default: { vault: {}, profileMap: [] } };
      activeWorkspace = "Default";
      await chrome.storage.local.set({ workspaces, activeWorkspace });
    }

    if (!activeWorkspace) {
      activeWorkspace = Object.keys(workspaces)[0];
      await chrome.storage.local.set({ activeWorkspace });
    }

    updateWorkspaceDropdown(workspaces, activeWorkspace);

    const sessionData = await chrome.storage.session.get(["masterPassword"]);
    if (sessionData.masterPassword) {
      sessionPassword = sessionData.masterPassword;
    }

    const currentData = workspaces[activeWorkspace];
    const keys = Object.keys(currentData.vault);
    const needsEncryption = keys.some(n => {
      const s = currentData.vault[n].secret;
      return typeof s === "string" && s.length < 40;
    });

    if (needsEncryption && keys.length > 0) {
      if (confirm("Detected unencrypted secrets in this workspace. Would you like to set a Master Password and secure your vault now?")) {
        await getSessionPassword("Set your Master Password (cannot be recovered!):");
        if (sessionPassword) {
          setMsg("Encrypting vault...");
          for (const n of keys) {
            if (currentData.vault[n].secret.length < 40) {
              currentData.vault[n].secret = await CryptoHelper.encrypt(
                currentData.vault[n].secret.replace(/\s+/g, ""),
                sessionPassword
              );
            }
          }
          workspaces[activeWorkspace] = currentData;
          await chrome.storage.local.set({ workspaces });
          setMsg("Vault secured successfully!");
        }
      }
    }

    await refreshList();
  }

  function updateWorkspaceDropdown(workspaces, active) {
    workspaceSelect.innerHTML = "";
    Object.keys(workspaces).sort().forEach(ws => {
      const opt = document.createElement("option");
      opt.value = ws;
      opt.textContent = ws;
      if (ws === active) opt.selected = true;
      workspaceSelect.appendChild(opt);
    });
  }

  async function refreshList() {
    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    const currentWS = workspaces[activeWorkspace] || { vault: {}, profileMap: [] };
    const { vault = {} } = currentWS;

    listEl.innerHTML = "";
    const names = Object.keys(vault).sort();

    if (names.length === 0) {
      listEl.innerHTML = `<div style="color:#888;padding:20px;text-align:center;">No profiles in workspace "${activeWorkspace}". Add one above!</div>`;
      return;
    }

    if (Object.values(vault).some(e => typeof e.secret === "string" && e.secret.length > 40)) {
      if (!sessionPassword) {
        const pw = await getSessionPassword("Vault is encrypted. Enter Master Password to view/edit:");
        if (!pw) return;
      }
    }

    const pm = currentWS.profileMap || [];

    for (const n of names) {
      const row = document.createElement("div");
      row.className = "item" + (pm.includes(n) ? " quick-access" : "");
      row.dataset.profileName = n;

      const star = document.createElement("button");
      star.className = "btn-star" + (pm.includes(n) ? " active" : "");
      star.textContent = pm.includes(n) ? "★" : "☆";
      star.title = pm.includes(n) ? "Remove from quick-access" : "Add to quick-access";
      star.addEventListener("click", async () => {
        const { workspaces: wsUpdate, activeWorkspace: active } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
        const currentPM = wsUpdate[active].profileMap || [];
        wsUpdate[active].profileMap = currentPM.includes(n)
          ? currentPM.filter(x => x !== n)
          : [...currentPM, n];
        await chrome.storage.local.set({ workspaces: wsUpdate });
        await refreshList();
      });

      const left = document.createElement("span");
      const entry = vault[n];
      left.textContent = `${n} ${entry.autoSubmit ? "🔄" : ""}`;

      const right = document.createElement("div");

      const edit = document.createElement("button");
      edit.textContent = "Edit";
      edit.className = "btn btn-edit";
      edit.addEventListener("click", async () => {
        const entryToLoad = { ...vault[n] };
        if (sessionPassword && typeof entryToLoad.secret === "string" && entryToLoad.secret.length > 40) {
          try {
            entryToLoad.secret = await CryptoHelper.decrypt(entryToLoad.secret, sessionPassword);
          } catch {
            alert("Decryption failed. Check password.");
            return;
          }
        }
        loadProfile(n, entryToLoad);
      });

      const del = document.createElement("button");
      del.textContent = "Delete";
      del.className = "btn btn-danger";
      del.addEventListener("click", async () => {
        if (!confirm(`Delete profile "${n}" from workspace "${activeWorkspace}"?`)) return;

        const scriptId = "autoinject_" + btoa(encodeURIComponent(n)).replace(/[^a-zA-Z0-9]/g, "");
        try { await chrome.scripting.unregisterContentScripts({ ids: [scriptId] }); } catch {}

        const { workspaces: wsDel, activeWorkspace: active } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
        delete wsDel[active].vault[n];
        wsDel[active].profileMap = (wsDel[active].profileMap || []).filter(x => x !== n);
        await chrome.storage.local.set({ workspaces: wsDel });
        clearForm();
        await refreshList();
        setMsg(`Deleted ${n}.`);
      });

      right.appendChild(edit);
      right.appendChild(del);
      row.appendChild(star);
      row.appendChild(left);
      row.appendChild(right);
      listEl.appendChild(row);
    }
  }

  function loadProfile(name, entry) {
    secretEl.value = entry.secret || "";
    digitsEl.value = entry.digits || 6;
    periodEl.value = entry.period || 30;
    algoEl.value = (entry.algo || "SHA1").toUpperCase();
    labelEl.value = entry.label || name;
    selectorEl.value = entry.selector || "";
    autoEl.checked = !!entry.autoSubmit;
    autoInjectLoadEl.checked = !!entry.autoInjectLoad;
    autoInjectUrlEl.value = entry.autoInjectUrl || "";
    autoInjectUrlGroupEl.style.display = autoInjectLoadEl.checked ? "block" : "none";

    if (currentEditEl) {
      currentEditEl.textContent = `Editing: ${name}`;
      currentEditEl.style.display = "block";
    }

    document.querySelectorAll("#managerView .item").forEach(el => el.classList.remove("editing"));
    const row = Array.from(document.querySelectorAll("#managerView .item")).find(
      el => el.dataset.profileName === name
    );
    if (row) row.classList.add("editing");

    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function clearForm() {
    secretEl.value = "";
    labelEl.value = "";
    digitsEl.value = 6;
    periodEl.value = 30;
    algoEl.value = "SHA1";
    selectorEl.value = "";
    autoEl.checked = false;
    autoInjectLoadEl.checked = false;
    autoInjectUrlEl.value = "";
    autoInjectUrlGroupEl.style.display = "none";

    if (currentEditEl) {
      currentEditEl.textContent = "";
      currentEditEl.style.display = "none";
    }

    document.querySelectorAll("#managerView .item").forEach(el => el.classList.remove("editing"));
  }

  async function onAddWorkspace() {
    const name = prompt("Enter name for new workspace (e.g. Work, Personal):");
    if (!name) return;

    const { workspaces = {} } = await chrome.storage.local.get(["workspaces"]);
    if (workspaces[name]) {
      alert("A workspace with this name already exists.");
      return;
    }

    workspaces[name] = { vault: {}, profileMap: [] };
    await chrome.storage.local.set({ workspaces, activeWorkspace: name });
    updateWorkspaceDropdown(workspaces, name);
    await refreshList();
  }

  async function onRenameWorkspace() {
    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    if (activeWorkspace === "Default") {
      alert("The Default workspace cannot be renamed.");
      return;
    }

    const newName = prompt(`Rename workspace "${activeWorkspace}" to:`, activeWorkspace);
    if (!newName || newName === activeWorkspace) return;

    if (workspaces[newName]) {
      alert("A workspace with this name already exists.");
      return;
    }

    workspaces[newName] = workspaces[activeWorkspace];
    delete workspaces[activeWorkspace];

    await chrome.storage.local.set({ workspaces, activeWorkspace: newName });
    updateWorkspaceDropdown(workspaces, newName);
    await refreshList();
  }

  async function onDeleteWorkspace() {
    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    if (activeWorkspace === "Default") {
      alert("The Default workspace cannot be deleted.");
      return;
    }

    if (!confirm(`Delete workspace "${activeWorkspace}" and ALL its accounts?`)) return;

    delete workspaces[activeWorkspace];
    const next = "Default";
    await chrome.storage.local.set({ workspaces, activeWorkspace: next });
    updateWorkspaceDropdown(workspaces, next);
    await refreshList();
  }

  async function onSave() {
    const raw = secretEl.value.trim().replace(/^["']|["']$/g, "");
    const key = (labelEl.value || "").trim();

    if (!sessionPassword) {
      const pw = await getSessionPassword("Set a Master Password to encrypt this vault (DO NOT LOSE THIS!):");
      if (!pw) return;
    }

    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    const currentWS = workspaces[activeWorkspace];

    if (/^otpauth-migration:\/\//i.test(raw)) {
      let entries;
      try {
        entries = parseMigrationUri(raw);
      } catch (e) {
        return setMsg(`Migration parse error: ${e.message || e}`, true);
      }
      if (!entries || !entries.length) return setMsg("Invalid or empty migration URI.", true);

      let imported = 0, skipped = 0, overwritten = 0;

      for (const e of entries) {
        if (!e?.secret) continue;
        if (!isValidBase32(e.secret)) {
          console.warn(`[!] Invalid Base32 secret for ${e.name || "unknown"}, skipping.`);
          skipped++;
          continue;
        }

        const label = (e.name || e.issuer || ("Imported" + Math.random().toString(36).slice(2, 6))).trim();
        if (currentWS.vault[label]) {
          if (!confirm(`Profile "${label}" already exists. Overwrite?`)) {
            skipped++;
            continue;
          }
          overwritten++;
        }

        const encryptedSecret = await CryptoHelper.encrypt(e.secret.replace(/\s+/g, ""), sessionPassword);
        currentWS.vault[label] = {
          secret: encryptedSecret,
          digits: e.digits || 6,
          period: e.period || 30,
          algo: (e.algo || "SHA1").toUpperCase(),
          label,
          selector: null,
          autoSubmit: false
        };
        imported++;
      }

      await autoAddToProfileMap(currentWS, null);
      await chrome.storage.local.set({ workspaces });

      const msg = `Imported ${imported} entr${imported !== 1 ? "ies" : "y"}${overwritten > 0 ? `, overwritten ${overwritten}` : ""}${skipped > 0 ? `, skipped ${skipped}` : ""}.`;
      setMsg(msg);
      await refreshList();
      clearForm();
      return;
    }

    if (!key) {
      if (raw.toLowerCase().startsWith("otpauth://")) {
        const autoLabel = extractLabelFromUri(raw);
        if (autoLabel) {
          labelEl.value = autoLabel;
          return setMsg("Label auto-filled from URI. Click Save again.", false);
        }
      }
      return setMsg("Display Label is required.", true);
    }

    const parsed = parseOtpAuth(raw);
    if (!parsed || !parsed.secret) {
      return setMsg("Invalid secret or otpauth URI.", true);
    }
    if (!isValidBase32(parsed.secret)) {
      return setMsg("Invalid Base32 secret. Check for invalid characters (only A-Z, 2-7 allowed).", true);
    }

    const digits = Math.max(6, Math.min(8, Number(digitsEl.value || parsed.digits || 6)));
    const period = Math.max(15, Math.min(60, Number(periodEl.value || parsed.period || 30)));
    const algo = (algoEl.value || parsed.algo || "SHA1").toUpperCase();

    if (currentWS.vault[key] && !confirm(`Overwrite existing profile "${key}" in workspace "${activeWorkspace}"?`)) return;

    const doAutoInjectLoad = !!(autoInjectLoadEl && autoInjectLoadEl.checked);
    const injectUrl = (autoInjectUrlEl?.value || "").trim();

    if (doAutoInjectLoad && !injectUrl) {
      return setMsg("Target URL is required for Auto-Inject on Page Load.", true);
    }

    const scriptId = "autoinject_" + btoa(encodeURIComponent(key)).replace(/[^a-zA-Z0-9]/g, "");
    try { await chrome.scripting.unregisterContentScripts({ ids: [scriptId] }); } catch {}

    if (doAutoInjectLoad && injectUrl) {
      try {
        const granted = await chrome.permissions.request({ origins: [injectUrl] });
        if (!granted) {
          return setMsg("Permission required for auto-inject on page load.", true);
        }
        await chrome.scripting.registerContentScripts([{
          id: scriptId,
          matches: [injectUrl],
          js: ["vault.js"],
          allFrames: true,
          runAt: "document_idle"
        }]);
      } catch (e) {
        console.error("[Autom8ed] Auto-inject setup failed:", e);
        return setMsg("Error setting up auto-inject: " + e.message, true);
      }
    }

    const encryptedSecret = await CryptoHelper.encrypt(parsed.secret.replace(/\s+/g, ""), sessionPassword);
    currentWS.vault[key] = {
      secret: encryptedSecret,
      digits,
      period,
      algo,
      label: (labelEl?.value || "").trim() || key,
      selector: (selectorEl?.value || "").trim() || null,
      autoSubmit: !!(autoEl && autoEl.checked),
      autoInjectLoad: doAutoInjectLoad,
      autoInjectUrl: injectUrl || null
    };

    await autoAddToProfileMap(currentWS, key);
    await chrome.storage.local.set({ workspaces });

    setMsg(`Saved ${key} to ${activeWorkspace}.`);
    await refreshList();
    clearForm();
  }

  async function onExport() {
    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    const data = workspaces[activeWorkspace];

    if (!data.vault || Object.keys(data.vault).length === 0) {
      return setMsg("No profiles to export.", true);
    }

    const timestamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, -5);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `mfa_vault_${activeWorkspace}_${timestamp}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setMsg("Exported successfully.");
  }

  async function onImportFile() {
    const file = fileEl.files?.[0];
    if (!file) return;

    if (!sessionPassword) {
      const pw = await getSessionPassword("Vault will be encrypted. Set Master Password for imported data:");
      if (!pw) return;
    }

    const { workspaces, activeWorkspace } = await chrome.storage.local.get(["workspaces", "activeWorkspace"]);
    const currentWS = workspaces[activeWorkspace];

    try {
      const obj = JSON.parse(await file.text());
      if (!obj.vault || typeof obj.vault !== "object") {
        return setMsg("Invalid vault format. Missing 'vault' object.", true);
      }

      let validCount = 0;
      const validVault = {};
      for (const [name, entry] of Object.entries(obj.vault)) {
        if (!entry.secret) {
          console.warn(`[!] Entry "${name}" missing secret, skipping.`);
          continue;
        }
        let secretToStore = entry.secret;
        if (isValidBase32(entry.secret) && entry.secret.length < 40) {
          secretToStore = await CryptoHelper.encrypt(entry.secret.replace(/\s+/g, ""), sessionPassword);
        }
        validVault[name] = {
          secret: secretToStore,
          digits: entry.digits || 6,
          period: entry.period || 30,
          algo: (entry.algo || "SHA1").toUpperCase(),
          label: entry.label || name,
          selector: entry.selector || null,
          autoSubmit: !!entry.autoSubmit,
          autoInjectLoad: !!(entry.autoInjectLoad && entry.autoInjectUrl),
          autoInjectUrl: entry.autoInjectUrl ? String(entry.autoInjectUrl).trim() : null
        };
        validCount++;
      }

      if (validCount === 0) {
        return setMsg("No valid entries found in import file.", true);
      }

      currentWS.vault = { ...currentWS.vault, ...validVault };
      if (Array.isArray(obj.profileMap)) {
        currentWS.profileMap = [...new Set([...(currentWS.profileMap || []), ...obj.profileMap])];
      }
      if (!Array.isArray(currentWS.profileMap) || currentWS.profileMap.length === 0) {
        currentWS.profileMap = Object.keys(currentWS.vault).slice(0, 4);
      }

      await chrome.storage.local.set({ workspaces });

      // Re-register dynamic content scripts for imported auto-inject profiles
      const autoEntries = Object.entries(validVault).filter(([, e]) => e.autoInjectLoad && e.autoInjectUrl);
      let needsPermCount = 0;
      if (autoEntries.length > 0) {
        const missingOrigins = [];
        for (const [, e] of autoEntries) {
          try {
            const has = await chrome.permissions.contains({ origins: [e.autoInjectUrl] });
            if (!has && !missingOrigins.includes(e.autoInjectUrl)) {
              missingOrigins.push(e.autoInjectUrl);
            }
          } catch {}
        }
        if (missingOrigins.length > 0) {
          try {
            await chrome.permissions.request({ origins: missingOrigins });
          } catch {
            // User gesture may have expired after password prompt; fall through and check per-origin
          }
        }
        for (const [name, e] of autoEntries) {
          try {
            const granted = await chrome.permissions.contains({ origins: [e.autoInjectUrl] });
            if (!granted) {
              needsPermCount++;
              continue;
            }
            const scriptId = "autoinject_" + btoa(encodeURIComponent(name)).replace(/[^a-zA-Z0-9]/g, "");
            try { await chrome.scripting.unregisterContentScripts({ ids: [scriptId] }); } catch {}
            await chrome.scripting.registerContentScripts([{
              id: scriptId,
              matches: [e.autoInjectUrl],
              js: ["vault.js"],
              allFrames: true,
              runAt: "document_idle"
            }]);
          } catch {
            needsPermCount++;
          }
        }
      }

      const suffix = needsPermCount > 0
        ? ` (${needsPermCount} auto-inject profile${needsPermCount !== 1 ? "s need" : " needs"} Edit → Save to grant site permission)`
        : "";
      setMsg(`Imported ${validCount} valid entr${validCount !== 1 ? "ies" : "y"}${suffix}.`);
      await refreshList();
    } catch (e) {
      setMsg(`Import failed: ${e.message || "Invalid JSON"}`, true);
    } finally {
      fileEl.value = "";
    }
  }

  async function getSessionPassword(promptMsg) {
    if (sessionPassword) return sessionPassword;
    const sessionData = await chrome.storage.session.get(["masterPassword"]);
    if (sessionData.masterPassword) {
      sessionPassword = sessionData.masterPassword;
      return sessionPassword;
    }
    const pw = prompt(promptMsg);
    if (pw) {
      sessionPassword = pw;
      await chrome.storage.session.set({ masterPassword: pw });
    }
    return sessionPassword;
  }

  function setMsg(t, isErr = false) {
    if (!msgEl) return;
    msgEl.textContent = t;
    msgEl.className = "message " + (isErr ? "warn" : "ok");
    setTimeout(() => { if (msgEl) { msgEl.textContent = ""; msgEl.className = "message"; } }, 3000);
  }

  function isValidBase32(s) {
    const cleaned = (s || "").replace(/\s+/g, "").replace(/=+$/, "");
    return /^[A-Z2-7]+$/i.test(cleaned);
  }

  async function autoAddToProfileMap(currentWS, newKey = null) {
    if (!Array.isArray(currentWS.profileMap)) {
      currentWS.profileMap = Object.keys(currentWS.vault).slice(0, 4);
      return;
    }
    if (newKey && !currentWS.profileMap.includes(newKey) && currentWS.profileMap.length < 4) {
      currentWS.profileMap.push(newKey);
    }
    if (currentWS.profileMap.length === 0) {
      currentWS.profileMap = Object.keys(currentWS.vault).slice(0, 4);
    }
  }

  function extractLabelFromUri(uri) {
    try {
      const url = new URL(uri);
      const parts = decodeURIComponent(url.pathname).split("/").filter(Boolean);
      if (parts.length > 0) {
        const labelPart = parts[parts.length - 1];
        return labelPart.includes(":") ? labelPart.split(":").slice(1).join(":") : labelPart;
      }
      return url.searchParams.get("issuer") || null;
    } catch {
      return null;
    }
  }

  function autofillFromUri(uri) {
    const parsed = parseOtpAuth(uri);
    if (!parsed) return;
    if (parsed.secret) secretEl.value = parsed.secret;
    if (parsed.digits) digitsEl.value = parsed.digits;
    if (parsed.period) periodEl.value = parsed.period;
    if (parsed.algo) algoEl.value = parsed.algo;

    const label = extractLabelFromUri(uri);
    if (label && !labelEl.value) {
      labelEl.value = label;
    }
    setMsg("Auto-filled from URI. Review and click Save.", false);
  }

  function parseOtpAuth(input) {
    const s = (input || "").trim();
    if (s.toLowerCase().startsWith("otpauth://")) {
      try {
        const params = new URL(s).searchParams;
        return {
          secret: params.get("secret") || "",
          digits: Number(params.get("digits") || 6),
          period: Number(params.get("period") || 30),
          algo: (params.get("algorithm") || "SHA1").toUpperCase()
        };
      } catch {
        return null;
      }
    }
    return { secret: s, digits: 6, period: 30, algo: "SHA1" };
  }

  function parseMigrationUri(uri) {
    if (!/^otpauth-migration:\/\//i.test(uri || "")) return null;
    const dataB64 = new URL(uri).searchParams.get("data");
    if (!dataB64) throw new Error("Missing migration data param");

    const bytes = base64ToBytes(dataB64);
    const out = [];
    let i = 0;
    while (i < bytes.length) {
      const [tag, tlen] = readVarint(bytes, i); i += tlen;
      const field = tag >>> 3;
      const wire = tag & 7;
      if (field === 1 && wire === 2) {
        const [llen, lsz] = readVarint(bytes, i); i += lsz;
        const end = i + llen;
        out.push(parseOtpParameters(bytes.slice(i, end)));
        i = end;
      } else {
        i = skipField(bytes, i, wire);
      }
    }
    return out;

    function parseOtpParameters(buf) {
      let j = 0;
      const rec = { digits: 6, period: 30, algo: "SHA1" };
      while (j < buf.length) {
        const [tag, tlen] = readVarint(buf, j); j += tlen;
        const field = tag >>> 3;
        const wire = tag & 7;
        if (field === 1 && wire === 2) {
          const [llen, lsz] = readVarint(buf, j); j += lsz;
          rec.secret = toBase32(buf.slice(j, j + llen)); j += llen;
        } else if (field === 2 && wire === 2) {
          const [llen, lsz] = readVarint(buf, j); j += lsz;
          rec.name = utf8(buf.slice(j, j + llen)); j += llen;
        } else if (field === 3 && wire === 2) {
          const [llen, lsz] = readVarint(buf, j); j += lsz;
          rec.issuer = utf8(buf.slice(j, j + llen)); j += llen;
        } else if (field === 4 && wire === 0) {
          const [v, vsz] = readVarint(buf, j); j += vsz;
          rec.algo = v === 1 ? "SHA1" : v === 2 ? "SHA256" : "SHA1";
        } else if (field === 5 && wire === 0) {
          const [v, vsz] = readVarint(buf, j); j += vsz;
          rec.digits = v || 6;
        } else if (field === 8 && wire === 0) {
          const [v, vsz] = readVarint(buf, j); j += vsz;
          rec.period = v || 30;
        } else {
          j = skipField(buf, j, wire);
        }
      }
      if (!rec.name) rec.name = rec.issuer || "Imported";
      return rec;
    }

    function readVarint(b, idx) {
      let x = 0, s = 0, i0 = idx;
      for (let k = 0; k < 10; k++) {
        const c = b[idx++]; x |= (c & 0x7f) << s; if (!(c & 0x80)) break; s += 7;
      }
      return [x >>> 0, idx - i0];
    }

    function skipField(b, idx, wire) {
      if (wire === 0) { const [, n] = readVarint(b, idx); return idx + n; }
      if (wire === 2) { const [len, n] = readVarint(b, idx); return idx + n + len; }
      if (wire === 5) return idx + 4;
      if (wire === 1) return idx + 8;
      return b.length;
    }

    function base64ToBytes(s) {
      s = s.replace(/-/g, "+").replace(/_/g, "/");
      const pad = s.length % 4; if (pad) s += "=".repeat(4 - pad);
      const bin = atob(s);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;
      return out;
    }

    function utf8(arr) {
      return new TextDecoder("utf-8").decode(arr);
    }

    function toBase32(bytes) {
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
      let bits = 0, value = 0, out = "";
      for (let i = 0; i < bytes.length; i++) {
        value = (value << 8) | bytes[i];
        bits += 8;
        while (bits >= 5) {
          out += alphabet[(value >>> (bits - 5)) & 31];
          bits -= 5;
        }
      }
      if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
      return out;
    }
  }
})();
