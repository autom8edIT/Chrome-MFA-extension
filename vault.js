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
  function normalizeDigits(d) {
    const n = Number(d);
    if (n === 1) return 6; // Google Authenticator protobuf DigitCount.SIX
    if (n === 2) return 8; // Google Authenticator protobuf DigitCount.EIGHT
    if (n >= 6 && n <= 8) return Math.round(n);
    return 6;
  }

  function normalizePeriod(p) {
    const n = Number(p);
    return (n >= 15 && n <= 60) ? Math.round(n) : 30;
  }

  const KNOWN_SITE_PRESETS = [
    { re: /\bgithub\b/i, url: "https://github.com/sessions/two-factor/*", selector: "#app_totp" },
    { re: /\b(microsoft|entra|office\s*365|o365|outlook|azure|live\.com)\b/i, url: "https://login.microsoftonline.com/*", selector: 'input[name="otc"]' },
    { re: /\b(google|gmail)\b/i, url: "https://accounts.google.com/*", selector: 'input[name="totpPin"]' },
    { re: /\b(aws|amazon\s*web\s*services)\b/i, url: "https://*.signin.aws.amazon.com/*", selector: 'input[name="mfaCode"]' },
    { re: /\bcloudflare\b/i, url: "https://dash.cloudflare.com/*", selector: 'input[autocomplete="one-time-code"]' },
    { re: /\bgitlab\b/i, url: "https://gitlab.com/*", selector: "#user_otp_attempt" },
    { re: /\bdiscord\b/i, url: "https://discord.com/*", selector: 'input[autocomplete="one-time-code"]' },
    { re: /\bbitwarden\b/i, url: "https://vault.bitwarden.com/*", selector: 'input[name="token"]' },
    { re: /\bproton\b/i, url: "https://account.proton.me/*", selector: "#totp" },
    { re: /\bhetzner\b/i, url: "https://accounts.hetzner.com/*", selector: "#input-verify-code" },
    { re: /\bnamecheap\b/i, url: "https://www.namecheap.com/*", selector: 'input[id*="code" i]' },
    { re: /\bstripe\b/i, url: "https://dashboard.stripe.com/*", selector: 'input[autocomplete="one-time-code"]' },
    { re: /\blinkedin\b/i, url: "https://www.linkedin.com/*", selector: "#input__phone_verification_pin" },
    { re: /\b(twitter|x\.com)\b/i, url: "https://x.com/*", selector: 'input[name="text"]' },
    { re: /\bslack\b/i, url: "https://*.slack.com/*", selector: 'input[name="code"]' },
    { re: /\btwitch\b/i, url: "https://www.twitch.tv/*", selector: 'input[autocomplete="one-time-code"]' },
    { re: /\bpaypal\b/i, url: "https://www.paypal.com/*", selector: 'input[autocomplete="one-time-code"]' },
    { re: /\bnpmjs?\b/i, url: "https://www.npmjs.com/*", selector: "#login_otp" },
    { re: /\bdocker\b/i, url: "https://login.docker.com/*", selector: 'input[name="code"]' }
  ];

  function matchKnownSitePreset(issuer, label) {
    const hay = `${issuer || ""} ${label || ""}`.trim();
    if (!hay) return null;
    for (const preset of KNOWN_SITE_PRESETS) {
      if (preset.re.test(hay)) return preset;
    }
    return null;
  }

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
          normalizeDigits(targetProfile.digits),
          normalizePeriod(targetProfile.period),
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
          "#app_totp",
          'input[name="app_totp"]',
          'input[name="otc"]',
          "#idTxtBx_SAOTCC_OTC",
          'input[name="totpPin"]',
          "#totpPin",
          'input[name="mfaCode"]',
          "#user_otp_attempt",
          "#validation_code",
          "#tokencode",
          'input[name="otp"]',
          'input[name="otpCode"]',
          'input[name="token"]',
          'input[name="two_factor_code"]',
          'input[name="code"]',
          'input[type="tel"][autocomplete="one-time-code"]',
          'input[autocomplete="one-time-code"]',
          'input[id*="totp" i]',
          'input[name*="totp" i]',
          'input[id*="validation_code" i]',
          'input[placeholder*="code" i]',
          'input[placeholder*="token" i]',
          'input[aria-label*="code" i]',
          'input[id*="otp" i]',
          'input[id*="mfa" i]',
          'input[id*="2fa" i]',
          'input[class*="otp" i]',
          'input[class*="mfa" i]',
          'input[inputmode="numeric"][maxlength="6"]'
        ].filter(Boolean);

        const isVisible = (el) => {
          if (!el || el.disabled || el.type === "hidden") return false;
          if (typeof el.getClientRects === "function") {
            const rects = el.getClientRects();
            if (rects && rects.length === 0) return false;
          }
          return true;
        };

        let targetInput = null;
        for (const sel of selectors) {
          try {
            const matches = document.querySelectorAll ? document.querySelectorAll(sel) : [];
            const list = matches.length ? matches : [document.querySelector(sel)].filter(Boolean);
            for (const el of list) {
              if (el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA") && isVisible(el)) {
                targetInput = el;
                console.log(`[Autom8ed] Found input via selector: ${sel}`);
                break;
              }
            }
            if (targetInput) break;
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
      badge.textContent = normalizeDigits(profile.digits);

      const countdown = document.createElement("span");
      countdown.className = "countdown";
      countdown.dataset.period = normalizePeriod(profile.period);
      countdown.textContent = getTimeRemaining(normalizePeriod(profile.period)) + "s";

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
          normalizeDigits(profile.digits),
          normalizePeriod(profile.period),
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

    secretEl.addEventListener("paste", (e) => {
      const items = e.clipboardData?.items;
      if (items) {
        for (const item of items) {
          if (item.type && item.type.startsWith("image/")) {
            const imgFile = item.getAsFile();
            if (imgFile) {
              e.preventDefault();
              handleQrImageFile(imgFile);
              return;
            }
          }
        }
      }
      setTimeout(() => {
        const val = secretEl.value.trim();
        if (val.toLowerCase().startsWith("otpauth://")) {
          autofillFromUri(val);
        }
      }, 10);
    });

    const dropZone = document.getElementById("secretDropZone");
    const scanQrBtn = document.getElementById("scanQrBtn");
    const scanCamBtn = document.getElementById("scanCamBtn");
    const stopCamBtn = document.getElementById("stopCamBtn");
    const qrFileEl = document.getElementById("qrFile");

    if (dropZone) {
      let dragDepth = 0;
      const stopDrag = (e) => { e.preventDefault(); e.stopPropagation(); };
      dropZone.addEventListener("dragenter", (e) => {
        stopDrag(e);
        dragDepth++;
        dropZone.classList.add("drag-over");
      });
      dropZone.addEventListener("dragover", (e) => {
        stopDrag(e);
        if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
      });
      dropZone.addEventListener("dragleave", (e) => {
        stopDrag(e);
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) dropZone.classList.remove("drag-over");
      });
      dropZone.addEventListener("drop", (e) => {
        stopDrag(e);
        dragDepth = 0;
        dropZone.classList.remove("drag-over");
        const dropped = e.dataTransfer?.files?.[0];
        if (dropped) {
          handleQrImageFile(dropped);
        }
      });
    }

    if (scanQrBtn && qrFileEl) {
      scanQrBtn.addEventListener("click", () => qrFileEl.click());
      qrFileEl.addEventListener("change", () => {
        const chosen = qrFileEl.files?.[0];
        if (chosen) handleQrImageFile(chosen);
        qrFileEl.value = "";
      });
    }

    if (scanCamBtn) {
      scanCamBtn.addEventListener("click", () => {
        if (qrCamStream) stopQrCamera();
        else startQrCamera();
      });
    }
    if (stopCamBtn) {
      stopCamBtn.addEventListener("click", stopQrCamera);
    }
    window.addEventListener("pagehide", stopQrCamera);
    window.addEventListener("beforeunload", stopQrCamera);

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
    digitsEl.value = normalizeDigits(entry.digits);
    periodEl.value = normalizePeriod(entry.period);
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
      const presetAutoList = [];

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

        const preset = matchKnownSitePreset(e.issuer, label);
        const encryptedSecret = await CryptoHelper.encrypt(e.secret.replace(/\s+/g, ""), sessionPassword);
        currentWS.vault[label] = {
          secret: encryptedSecret,
          digits: normalizeDigits(e.digits),
          period: normalizePeriod(e.period),
          algo: (e.algo || "SHA1").toUpperCase(),
          label,
          selector: preset ? preset.selector : null,
          autoSubmit: false,
          autoInjectLoad: false,
          autoInjectUrl: preset ? preset.url : null
        };
        if (preset) presetAutoList.push({ label, url: preset.url });
        imported++;
      }

      // Auto-register known-site page-load auto-inject if user approves origins
      let autoEnabled = 0;
      if (presetAutoList.length > 0) {
        const origins = [...new Set(presetAutoList.map(x => x.url))];
        try {
          await chrome.permissions.request({ origins });
        } catch {}
        for (const item of presetAutoList) {
          try {
            const granted = await chrome.permissions.contains({ origins: [item.url] });
            if (!granted) continue;
            const scriptId = "autoinject_" + btoa(encodeURIComponent(item.label)).replace(/[^a-zA-Z0-9]/g, "");
            try { await chrome.scripting.unregisterContentScripts({ ids: [scriptId] }); } catch {}
            await chrome.scripting.registerContentScripts([{
              id: scriptId,
              matches: [item.url],
              js: ["vault.js"],
              allFrames: true,
              runAt: "document_idle"
            }]);
            currentWS.vault[item.label].autoInjectLoad = true;
            autoEnabled++;
          } catch {}
        }
      }

      await autoAddToProfileMap(currentWS, null);
      await chrome.storage.local.set({ workspaces });

      const autoNote = autoEnabled > 0 ? `, auto-inject enabled for ${autoEnabled}` : "";
      const msg = `Imported ${imported} entr${imported !== 1 ? "ies" : "y"}${overwritten > 0 ? `, overwritten ${overwritten}` : ""}${skipped > 0 ? `, skipped ${skipped}` : ""}${autoNote}.`;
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
          digits: normalizeDigits(entry.digits),
          period: normalizePeriod(entry.period),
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
    digitsEl.value = normalizeDigits(parsed.digits);
    periodEl.value = normalizePeriod(parsed.period);
    algoEl.value = parsed.algo || "SHA1";

    const label = extractLabelFromUri(uri);
    if (label && !labelEl.value) {
      labelEl.value = label;
    }

    const preset = matchKnownSitePreset(parsed.issuer, label || labelEl.value);
    if (preset) {
      if (!selectorEl.value) selectorEl.value = preset.selector;
      if (autoInjectLoadEl && autoInjectUrlEl && !autoInjectUrlEl.value) {
        autoInjectLoadEl.checked = true;
        autoInjectUrlEl.value = preset.url;
        if (autoInjectUrlGroupEl) autoInjectUrlGroupEl.style.display = "block";
      }
      setMsg(`Auto-filled from URI + matched ${preset.url.replace("https://", "").split("/")[0]} auto-inject preset. Click Save.`, false);
      return;
    }
    setMsg("Auto-filled from URI (6 digits / 30s). Review and click Save.", false);
  }

  function parseOtpAuth(input) {
    const s = (input || "").trim();
    if (s.toLowerCase().startsWith("otpauth://")) {
      try {
        const u = new URL(s);
        const params = u.searchParams;
        const pathLabel = decodeURIComponent(u.pathname).split("/").filter(Boolean).pop() || "";
        const prefixIssuer = pathLabel.includes(":") ? pathLabel.split(":")[0] : "";
        return {
          secret: params.get("secret") || "",
          digits: normalizeDigits(params.get("digits")),
          period: normalizePeriod(params.get("period")),
          algo: (params.get("algorithm") || "SHA1").toUpperCase(),
          issuer: params.get("issuer") || prefixIssuer
        };
      } catch {
        return null;
      }
    }
    return { secret: s, digits: 6, period: 30, algo: "SHA1", issuer: "" };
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
          rec.algo = v === 2 ? "SHA256" : v === 3 ? "SHA512" : "SHA1";
        } else if (field === 5 && wire === 0) {
          const [v, vsz] = readVarint(buf, j); j += vsz;
          rec.digits = normalizeDigits(v);
        } else if (field === 8 && wire === 0) {
          const [v, vsz] = readVarint(buf, j); j += vsz;
          rec.period = normalizePeriod(v);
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

  // =========================================================================
  // OFFLINE QR CODE DECODER (ISO/IEC 18004 Versions 1..40, GF(256) RS)
  // =========================================================================
  let qrCamStream = null;
  let qrCamTimer = null;

  function stopQrCamera() {
    if (qrCamTimer) {
      clearInterval(qrCamTimer);
      qrCamTimer = null;
    }
    if (qrCamStream) {
      try { qrCamStream.getTracks().forEach(t => t.stop()); } catch {}
      qrCamStream = null;
    }
    const video = document.getElementById("qrCamVideo");
    if (video) video.srcObject = null;
    const panel = document.getElementById("qrCamPanel");
    if (panel) panel.style.display = "none";
    const btn = document.getElementById("scanCamBtn");
    if (btn) btn.textContent = "🎥 Scan Webcam";
  }

  async function startQrCamera() {
    if (!navigator.mediaDevices || typeof navigator.mediaDevices.getUserMedia !== "function") {
      return setMsg("Webcam access is not available in this browser.", true);
    }
    const panel = document.getElementById("qrCamPanel");
    const video = document.getElementById("qrCamVideo");
    const statusEl = document.getElementById("qrCamStatus");
    const btn = document.getElementById("scanCamBtn");
    if (!panel || !video) return;

    try {
      try {
        qrCamStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" }, width: { ideal: 1280 }, height: { ideal: 720 } },
          audio: false
        });
      } catch {
        qrCamStream = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
      }
    } catch (e) {
      return setMsg(`Camera permission denied or no webcam found: ${e.message || e}`, true);
    }

    video.srcObject = qrCamStream;
    panel.style.display = "block";
    if (btn) btn.textContent = "⏹ Stop Webcam";
    if (statusEl) statusEl.textContent = "Hold your phone's QR code steady inside the frame...";
    try { await video.play(); } catch {}

    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    const nativeDetector = (typeof BarcodeDetector === "function")
      ? new BarcodeDetector({ formats: ["qr_code"] })
      : null;

    let scanning = false;
    qrCamTimer = setInterval(async () => {
      if (scanning || !qrCamStream || video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
      scanning = true;
      try {
        if (nativeDetector) {
          try {
            const hits = await nativeDetector.detect(video);
            if (hits && hits.length > 0 && hits[0].rawValue) {
              const found = hits[0].rawValue.trim();
              stopQrCamera();
              applyDecodedQr(found);
              return;
            }
          } catch {}
        }

        // Unmirrored draw from live camera stream (visual CSS flip never affects canvas pixels)
        const vw = video.videoWidth;
        const vh = video.videoHeight;
        const scale = Math.min(1, 960 / Math.max(vw, vh));
        const w = Math.max(1, Math.round(vw * scale));
        const h = Math.max(1, Math.round(vh * scale));
        canvas.width = w;
        canvas.height = h;
        ctx.drawImage(video, 0, 0, w, h);

        let decoded = decodeQrImageData(ctx.getImageData(0, 0, w, h).data, w, h);
        if (!decoded) {
          // Center reticle crop retry (improves lock-on when phone is held farther from webcam)
          const cw = Math.round(vw * 0.65);
          const ch = Math.round(vh * 0.65);
          const sx = Math.round((vw - cw) / 2);
          const sy = Math.round((vh - ch) / 2);
          canvas.width = Math.min(640, cw);
          canvas.height = Math.min(640, ch);
          ctx.drawImage(video, sx, sy, cw, ch, 0, 0, canvas.width, canvas.height);
          decoded = decodeQrImageData(ctx.getImageData(0, 0, canvas.width, canvas.height).data, canvas.width, canvas.height);
        }

        if (decoded) {
          stopQrCamera();
          applyDecodedQr(decoded.trim());
        }
      } catch (err) {
        console.warn("[Autom8ed] Webcam QR frame error:", err);
      } finally {
        scanning = false;
      }
    }, 220);
  }

  async function handleQrImageFile(file) {
    if (!file || (file.type && !file.type.startsWith("image/"))) {
      return setMsg("Please drop, paste, or pick an image file containing a QR code.", true);
    }
    setMsg("Scanning QR image locally...", false);
    try {
      const decoded = await decodeQrFromBlob(file);
      if (!decoded) {
        return setMsg("No QR code detected in that image. Try cropping closer to the QR code.", true);
      }
      applyDecodedQr(decoded.trim());
    } catch (e) {
      console.error("[Autom8ed] QR scan error:", e);
      setMsg(`QR scan failed: ${e.message || e}`, true);
    }
  }

  function applyDecodedQr(decoded) {
    if (/^otpauth-migration:\/\//i.test(decoded)) {
      secretEl.value = decoded;
      try {
        const entries = parseMigrationUri(decoded);
        const count = entries ? entries.length : 0;
        if (count > 0) {
          return setMsg(`QR decoded: Google Authenticator backup (${count} account${count !== 1 ? "s" : ""}). Click Save Profile to import.`, false);
        }
      } catch {}
      return setMsg("QR decoded: Google Authenticator migration URI. Click Save Profile to import.", false);
    }
    if (/^otpauth:\/\//i.test(decoded)) {
      secretEl.value = decoded;
      autofillFromUri(decoded);
      return;
    }
    if (isValidBase32(decoded)) {
      secretEl.value = decoded.replace(/\s+/g, "").toUpperCase();
      return setMsg("QR decoded: Base32 secret filled. Enter a Display Label and click Save.", false);
    }
    secretEl.value = decoded;
    setMsg("QR decoded, but it does not look like an otpauth:// URI or Base32 secret.", true);
  }

  async function decodeQrFromBlob(blob) {
    let source, srcW, srcH, closeSource = () => {};
    if (typeof createImageBitmap === "function") {
      const bmp = await createImageBitmap(blob);
      source = bmp;
      srcW = bmp.width;
      srcH = bmp.height;
      closeSource = () => { try { bmp.close(); } catch {} };
    } else {
      const url = URL.createObjectURL(blob);
      try {
        source = await new Promise((resolve, reject) => {
          const img = new Image();
          img.onload = () => resolve(img);
          img.onerror = () => reject(new Error("Could not load image"));
          img.src = url;
        });
        srcW = source.naturalWidth || source.width;
        srcH = source.naturalHeight || source.height;
      } finally {
        URL.revokeObjectURL(url);
      }
    }

    try {
      if (typeof BarcodeDetector === "function") {
        try {
          const detector = new BarcodeDetector({ formats: ["qr_code"] });
          const hits = await detector.detect(source);
          if (hits && hits.length > 0 && hits[0].rawValue) {
            return hits[0].rawValue;
          }
        } catch {}
      }

      const maxDim = 1600;
      const scale = Math.min(1, maxDim / Math.max(srcW, srcH, 1));
      const w = Math.max(1, Math.round(srcW * scale));
      const h = Math.max(1, Math.round(srcH * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(source, 0, 0, w, h);
      const data = ctx.getImageData(0, 0, w, h).data;
      const res = decodeQrImageData(data, w, h);
      if (res) return res;

      // Retry downscaled pass if screenshot was very large / noisy
      if (Math.max(w, h) > 720) {
        const s2 = 720 / Math.max(w, h);
        const w2 = Math.max(1, Math.round(w * s2));
        const h2 = Math.max(1, Math.round(h * s2));
        canvas.width = w2;
        canvas.height = h2;
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, w2, h2);
        ctx.drawImage(source, 0, 0, w2, h2);
        return decodeQrImageData(ctx.getImageData(0, 0, w2, h2).data, w2, h2);
      }
      return null;
    } finally {
      closeSource();
    }
  }

  const decodeQrImageData = (() => {
    const GF_EXP = new Uint8Array(512);
    const GF_LOG = new Uint8Array(256);
    {
      let x = 1;
      for (let i = 0; i < 255; i++) {
        GF_EXP[i] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11d;
      }
      for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
    }
    const gfMul = (a, b) => (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
    const gfInv = (a) => GF_EXP[255 - GF_LOG[a]];

    function rsDecode(codewords, ecCount) {
      const n = codewords.length;
      const syn = new Uint8Array(ecCount);
      let hasError = false;
      for (let i = 0; i < ecCount; i++) {
        let s = 0;
        const alphaI = GF_EXP[i];
        for (let j = 0; j < n; j++) s = gfMul(s, alphaI) ^ codewords[j];
        syn[i] = s;
        if (s !== 0) hasError = true;
      }
      if (!hasError) return codewords.slice(0, n - ecCount);

      let C = [1], B = [1], L = 0, m = 1, b = 1;
      for (let r = 0; r < ecCount; r++) {
        let d = syn[r];
        for (let i = 1; i <= L; i++) d ^= gfMul(C[i], syn[r - i]);
        if (d === 0) {
          m++;
        } else {
          const T = C.slice();
          const coef = gfMul(d, gfInv(b));
          while (C.length < B.length + m) C.push(0);
          for (let i = 0; i < B.length; i++) C[i + m] ^= gfMul(coef, B[i]);
          if (2 * L <= r) {
            L = r + 1 - L;
            B = T;
            b = d;
            m = 1;
          } else {
            m++;
          }
        }
      }
      if (L * 2 > ecCount) return null;

      const errPos = [];
      const errInv = [];
      for (let i = 0; i < n; i++) {
        const xInv = GF_EXP[(255 - i) % 255];
        let sum = 0, pow = 1;
        for (let j = 0; j < C.length; j++) {
          sum ^= gfMul(C[j], pow);
          pow = gfMul(pow, xInv);
        }
        if (sum === 0) {
          errPos.push(n - 1 - i);
          errInv.push(xInv);
        }
      }
      if (errPos.length !== L) return null;

      const omega = new Uint8Array(ecCount);
      for (let i = 0; i < ecCount; i++) {
        let sum = 0;
        for (let j = 0; j <= i && j < C.length; j++) sum ^= gfMul(C[j], syn[i - j]);
        omega[i] = sum;
      }

      const out = codewords.slice();
      for (let k = 0; k < L; k++) {
        const xiInv = errInv[k];
        let num = 0, p = 1;
        for (let j = 0; j < ecCount; j++) {
          num ^= gfMul(omega[j], p);
          p = gfMul(p, xiInv);
        }
        let den = 0;
        p = 1;
        for (let j = 1; j < C.length; j += 2) {
          den ^= gfMul(C[j], p);
          p = gfMul(p, gfMul(xiInv, xiInv));
        }
        if (den === 0) return null;
        out[errPos[k]] ^= gfMul(num, gfInv(gfMul(xiInv, den)));
      }

      for (let i = 0; i < ecCount; i++) {
        let s = 0;
        const alphaI = GF_EXP[i];
        for (let j = 0; j < n; j++) s = gfMul(s, alphaI) ^ out[j];
        if (s !== 0) return null;
      }
      return out.slice(0, n - ecCount);
    }

    const ALIGN = [
      [], [], [6,18], [6,22], [6,26], [6,30], [6,34],
      [6,22,38], [6,24,42], [6,26,46], [6,28,50], [6,30,54], [6,32,58], [6,34,62],
      [6,26,46,66], [6,26,48,70], [6,26,50,74], [6,30,54,78], [6,30,56,82], [6,30,58,86], [6,34,62,90],
      [6,28,50,72,94], [6,26,50,74,98], [6,30,54,78,102], [6,28,54,80,106], [6,32,58,84,110], [6,30,58,86,114], [6,34,62,90,118],
      [6,26,50,74,98,122], [6,30,54,78,102,126], [6,26,52,78,104,130], [6,30,56,82,108,134], [6,34,60,86,112,138], [6,30,58,86,114,142], [6,34,62,90,118,146],
      [6,30,54,78,102,126,150], [6,24,50,76,102,128,154], [6,28,54,80,106,132,158], [6,32,58,84,110,136,162], [6,26,54,82,110,138,166], [6,30,58,86,114,142,170]
    ];
    const EC_PER_BLOCK = [
      [0,7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
      [0,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
      [0,13,22,18,26,18,24,18,22,20,24,28,26,24,20,30,24,28,28,26,30,28,30,30,30,30,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
      [0,17,28,22,16,22,28,26,26,24,28,24,28,22,24,24,30,28,28,26,28,30,24,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30]
    ];
    const NUM_BLOCKS = [
      [0,1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25],
      [0,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49],
      [0,1,1,2,2,4,4,6,6,8,8,8,10,12,16,12,17,16,18,21,20,23,23,25,27,29,34,34,35,38,40,43,45,48,51,53,56,59,62,65,68],
      [0,1,1,2,4,4,4,5,6,8,8,11,11,16,16,18,16,19,21,25,25,25,34,30,32,35,37,40,42,45,48,51,54,57,60,63,66,70,74,77,81]
    ];
    const FMT_EC_MAP = [1, 0, 3, 2];

    const popcount = (x) => { let c = 0; while (x) { x &= x - 1; c++; } return c; };

    const FORMAT_TABLE = [];
    for (let data = 0; data < 32; data++) {
      let rem = data << 10;
      for (let i = 4; i >= 0; i--) if (rem & (1 << (i + 10))) rem ^= 0x537 << i;
      FORMAT_TABLE.push(((data << 10) | rem) ^ 0x5412);
    }

    const VERSION_TABLE = [];
    for (let v = 7; v <= 40; v++) {
      let rem = v << 12;
      for (let i = 5; i >= 0; i--) if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i;
      VERSION_TABLE[v] = (v << 12) | rem;
    }

    function decodeFormatBits(raw15) {
      let bestDist = 4, bestData = -1;
      for (let data = 0; data < 32; data++) {
        const dist = popcount(raw15 ^ FORMAT_TABLE[data]);
        if (dist < bestDist) { bestDist = dist; bestData = data; }
      }
      return bestData < 0 ? null : { ecIdx: FMT_EC_MAP[bestData >> 3], mask: bestData & 7, dist: bestDist };
    }

    function decodeVersionBits(raw18) {
      let bestDist = 4, bestV = -1;
      for (let v = 7; v <= 40; v++) {
        const dist = popcount(raw18 ^ VERSION_TABLE[v]);
        if (dist < bestDist) { bestDist = dist; bestV = v; }
      }
      return bestV;
    }

    function maskFn(mask, r, c) {
      switch (mask) {
        case 0: return ((r + c) & 1) === 0;
        case 1: return (r & 1) === 0;
        case 2: return (c % 3) === 0;
        case 3: return ((r + c) % 3) === 0;
        case 4: return (((r >> 1) + Math.floor(c / 3)) & 1) === 0;
        case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
        case 6: return ((((r * c) % 2) + ((r * c) % 3)) & 1) === 0;
        case 7: return ((((r + c) % 2) + ((r * c) % 3)) & 1) === 0;
      }
      return false;
    }

    function buildFunctionMask(ver) {
      const dim = ver * 4 + 17;
      const fn = new Uint8Array(dim * dim);
      const mark = (r0, c0, r1, c1) => {
        for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) fn[r * dim + c] = 1;
      };
      mark(0, 0, 8, 8);
      mark(0, dim - 8, 8, dim - 1);
      mark(dim - 8, 0, dim - 1, 8);
      for (let i = 0; i < dim; i++) { fn[6 * dim + i] = 1; fn[i * dim + 6] = 1; }
      const centers = ALIGN[ver];
      for (const r of centers) {
        for (const c of centers) {
          if ((r <= 8 && c <= 8) || (r <= 8 && c >= dim - 8) || (r >= dim - 8 && c <= 8)) continue;
          mark(r - 2, c - 2, r + 2, c + 2);
        }
      }
      if (ver >= 7) {
        mark(0, dim - 11, 5, dim - 9);
        mark(dim - 11, 0, dim - 9, 5);
      }
      return fn;
    }

    function decodeMatrix(bits, dim) {
      const get = (r, c) => bits[r * dim + c];
      let f1 = 0;
      const f1Coords = [
        [8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],
        [7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]
      ];
      for (let i = 0; i < 15; i++) f1 = (f1 << 1) | get(f1Coords[i][0], f1Coords[i][1]);

      let f2 = 0;
      for (let r = dim - 1; r >= dim - 7; r--) f2 = (f2 << 1) | get(r, 8);
      for (let c = dim - 8; c < dim; c++) f2 = (f2 << 1) | get(8, c);

      const fmt1 = decodeFormatBits(f1);
      const fmt2 = decodeFormatBits(f2);
      const fmt = (fmt1 && (!fmt2 || fmt1.dist <= fmt2.dist)) ? fmt1 : fmt2;
      if (!fmt) return null;

      const ver = (dim - 17) / 4;
      if (ver < 1 || ver > 40 || (ver | 0) !== ver) return null;
      if (ver >= 7) {
        let v1 = 0, v2 = 0;
        for (let i = 5; i >= 0; i--) {
          for (let j = 2; j >= 0; j--) {
            v1 = (v1 << 1) | get(i, dim - 11 + j);
            v2 = (v2 << 1) | get(dim - 11 + j, i);
          }
        }
        const dv1 = decodeVersionBits(v1);
        const dv2 = decodeVersionBits(v2);
        const dv = dv1 > 0 ? dv1 : dv2;
        if (dv > 0 && dv !== ver) return null;
      }

      const fnMask = buildFunctionMask(ver);
      const rawBytes = [];
      let curByte = 0, bitIdx = 0, upward = true;
      for (let col = dim - 1; col > 0; col -= 2) {
        if (col === 6) col--;
        for (let step = 0; step < dim; step++) {
          const r = upward ? (dim - 1 - step) : step;
          for (let dc = 0; dc < 2; dc++) {
            const c = col - dc;
            if (fnMask[r * dim + c]) continue;
            curByte = (curByte << 1) | (get(r, c) ^ (maskFn(fmt.mask, r, c) ? 1 : 0));
            if (++bitIdx === 8) { rawBytes.push(curByte); curByte = 0; bitIdx = 0; }
          }
        }
        upward = !upward;
      }

      const ecPerBlock = EC_PER_BLOCK[fmt.ecIdx][ver];
      const numBlocks = NUM_BLOCKS[fmt.ecIdx][ver];
      const totalData = rawBytes.length - ecPerBlock * numBlocks;
      if (totalData <= 0) return null;
      const shortBlocks = numBlocks - (totalData % numBlocks);
      const shortDataLen = Math.floor(totalData / numBlocks);

      const blocks = [];
      for (let b = 0; b < numBlocks; b++) {
        blocks.push(new Uint8Array(shortDataLen + (b >= shortBlocks ? 1 : 0) + ecPerBlock));
      }
      let idx = 0;
      for (let i = 0; i < shortDataLen; i++) {
        for (let b = 0; b < numBlocks; b++) blocks[b][i] = rawBytes[idx++];
      }
      for (let b = shortBlocks; b < numBlocks; b++) blocks[b][shortDataLen] = rawBytes[idx++];
      for (let i = 0; i < ecPerBlock; i++) {
        for (let b = 0; b < numBlocks; b++) {
          const dLen = shortDataLen + (b >= shortBlocks ? 1 : 0);
          blocks[b][dLen + i] = rawBytes[idx++];
        }
      }

      const dataStream = [];
      for (let b = 0; b < numBlocks; b++) {
        const decoded = rsDecode(blocks[b], ecPerBlock);
        if (!decoded) return null;
        for (let i = 0; i < decoded.length; i++) dataStream.push(decoded[i]);
      }

      let bitPos = 0;
      const totalBits = dataStream.length * 8;
      const readBits = (n) => {
        if (bitPos + n > totalBits) return -1;
        let val = 0;
        for (let i = 0; i < n; i++) {
          val = (val << 1) | ((dataStream[bitPos >> 3] >> (7 - (bitPos & 7))) & 1);
          bitPos++;
        }
        return val;
      };
      const countBits = (mode) => {
        const tier = ver <= 9 ? 0 : (ver <= 26 ? 1 : 2);
        if (mode === 1) return [10, 12, 14][tier];
        if (mode === 2) return [9, 11, 13][tier];
        if (mode === 4) return [8, 16, 16][tier];
        return 0;
      };
      const ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
      const outBytes = [];

      while (bitPos + 4 <= totalBits) {
        const mode = readBits(4);
        if (mode === 0) break;
        if (mode === 7) {
          const b1 = readBits(8);
          if ((b1 & 0x80) !== 0) {
            if ((b1 & 0x40) === 0) readBits(8);
            else readBits(16);
          }
        } else if (mode === 1) {
          let cnt = readBits(countBits(1));
          if (cnt < 0) return null;
          while (cnt >= 3) {
            const v = readBits(10); if (v < 0 || v >= 1000) return null;
            const s = String(v).padStart(3, "0");
            outBytes.push(s.charCodeAt(0), s.charCodeAt(1), s.charCodeAt(2));
            cnt -= 3;
          }
          if (cnt === 2) {
            const v = readBits(7); if (v < 0 || v >= 100) return null;
            const s = String(v).padStart(2, "0");
            outBytes.push(s.charCodeAt(0), s.charCodeAt(1));
          } else if (cnt === 1) {
            const v = readBits(4); if (v < 0 || v >= 10) return null;
            outBytes.push(48 + v);
          }
        } else if (mode === 2) {
          let cnt = readBits(countBits(2));
          if (cnt < 0) return null;
          while (cnt >= 2) {
            const v = readBits(11); if (v < 0) return null;
            const a = Math.floor(v / 45), b = v % 45;
            if (a >= 45) return null;
            outBytes.push(ALNUM.charCodeAt(a), ALNUM.charCodeAt(b));
            cnt -= 2;
          }
          if (cnt === 1) {
            const v = readBits(6); if (v < 0 || v >= 45) return null;
            outBytes.push(ALNUM.charCodeAt(v));
          }
        } else if (mode === 4) {
          const cnt = readBits(countBits(4));
          if (cnt < 0) return null;
          for (let i = 0; i < cnt; i++) {
            const v = readBits(8); if (v < 0) return null;
            outBytes.push(v);
          }
        } else if (mode === 5 || mode === 9) {
          continue;
        } else {
          return null;
        }
      }
      return outBytes.length ? new TextDecoder("utf-8").decode(new Uint8Array(outBytes)) : null;
    }

    function binarize(rgba, w, h, invert) {
      const gray = new Uint8Array(w * h);
      for (let i = 0, p = 0; i < gray.length; i++, p += 4) {
        const a = rgba[p + 3];
        let lum = (rgba[p] * 77 + rgba[p + 1] * 150 + rgba[p + 2] * 29) >> 8;
        if (a < 255) lum = ((lum * a) + 255 * (255 - a)) >> 8;
        gray[i] = invert ? (255 - lum) : lum;
      }

      const blk = 8;
      const bw = Math.ceil(w / blk);
      const bh = Math.ceil(h / blk);
      const bMean = new Uint8Array(bw * bh);
      for (let by = 0; by < bh; by++) {
        const y0 = by * blk, y1 = Math.min(h, y0 + blk);
        for (let bx = 0; bx < bw; bx++) {
          const x0 = bx * blk, x1 = Math.min(w, x0 + blk);
          let mn = 255, mx = 0, sum = 0, cnt = 0;
          for (let y = y0; y < y1; y++) {
            let row = y * w + x0;
            for (let x = x0; x < x1; x++, row++) {
              const v = gray[row];
              if (v < mn) mn = v;
              if (v > mx) mx = v;
              sum += v;
              cnt++;
            }
          }
          let avg = (sum / cnt) | 0;
          if (mx - mn <= 24) {
            avg = mn >> 1;
            if (by > 0 && bx > 0) {
              const nb = (bMean[(by - 1) * bw + bx] + 2 * bMean[by * bw + bx - 1] + bMean[(by - 1) * bw + bx - 1]) >> 2;
              if (mn < nb) avg = nb;
            }
          }
          bMean[by * bw + bx] = avg;
        }
      }

      const bin = new Uint8Array(w * h);
      for (let by = 0; by < bh; by++) {
        const y0 = by * blk, y1 = Math.min(h, y0 + blk);
        const cy = Math.max(2, Math.min(bh - 3, by));
        for (let bx = 0; bx < bw; bx++) {
          const x0 = bx * blk, x1 = Math.min(w, x0 + blk);
          const cx = Math.max(2, Math.min(bw - 3, bx));
          let sum = 0, cnt = 0;
          for (let dy = -2; dy <= 2; dy++) {
            const yy = cy + dy;
            if (yy < 0 || yy >= bh) continue;
            for (let dx = -2; dx <= 2; dx++) {
              const xx = cx + dx;
              if (xx < 0 || xx >= bw) continue;
              sum += bMean[yy * bw + xx];
              cnt++;
            }
          }
          const thr = (sum / cnt) | 0;
          for (let y = y0; y < y1; y++) {
            let row = y * w + x0;
            for (let x = x0; x < x1; x++, row++) bin[row] = gray[row] <= thr ? 1 : 0;
          }
        }
      }
      return bin;
    }

    function checkRatio(c) {
      const total = c[0] + c[1] + c[2] + c[3] + c[4];
      if (total < 7) return false;
      const m = total / 7;
      const tol = m * 0.55;
      return (
        Math.abs(c[0] - m) < tol &&
        Math.abs(c[1] - m) < tol &&
        Math.abs(c[2] - 3 * m) < 3 * tol &&
        Math.abs(c[3] - m) < tol &&
        Math.abs(c[4] - m) < tol
      );
    }

    function crossCheckVert(bin, w, h, startY, cx, maxCount, origTotal) {
      const c = [0, 0, 0, 0, 0];
      let y = startY;
      while (y >= 0 && bin[y * w + cx]) { c[2]++; y--; }
      if (y < 0) return NaN;
      while (y >= 0 && !bin[y * w + cx] && c[1] <= maxCount) { c[1]++; y--; }
      if (y < 0 || c[1] > maxCount) return NaN;
      while (y >= 0 && bin[y * w + cx] && c[0] <= maxCount) { c[0]++; y--; }
      if (c[0] > maxCount) return NaN;

      y = startY + 1;
      while (y < h && bin[y * w + cx]) { c[2]++; y++; }
      if (y >= h) return NaN;
      while (y < h && !bin[y * w + cx] && c[3] < maxCount) { c[3]++; y++; }
      if (y >= h || c[3] >= maxCount) return NaN;
      while (y < h && bin[y * w + cx] && c[4] < maxCount) { c[4]++; y++; }
      if (c[4] >= maxCount) return NaN;

      const total = c[0] + c[1] + c[2] + c[3] + c[4];
      if (5 * Math.abs(total - origTotal) >= 2 * origTotal) return NaN;
      return checkRatio(c) ? (y - c[4] - c[3] - c[2] / 2) : NaN;
    }

    function crossCheckHoriz(bin, w, h, startX, cy, maxCount, origTotal) {
      const c = [0, 0, 0, 0, 0];
      let x = startX;
      while (x >= 0 && bin[cy * w + x]) { c[2]++; x--; }
      if (x < 0) return NaN;
      while (x >= 0 && !bin[cy * w + x] && c[1] <= maxCount) { c[1]++; x--; }
      if (x < 0 || c[1] > maxCount) return NaN;
      while (x >= 0 && bin[cy * w + x] && c[0] <= maxCount) { c[0]++; x--; }
      if (c[0] > maxCount) return NaN;

      x = startX + 1;
      while (x < w && bin[cy * w + x]) { c[2]++; x++; }
      if (x >= w) return NaN;
      while (x < w && !bin[cy * w + x] && c[3] < maxCount) { c[3]++; x++; }
      if (x >= w || c[3] >= maxCount) return NaN;
      while (x < w && bin[cy * w + x] && c[4] < maxCount) { c[4]++; x++; }
      if (c[4] >= maxCount) return NaN;

      const total = c[0] + c[1] + c[2] + c[3] + c[4];
      if (5 * Math.abs(total - origTotal) >= 2 * origTotal) return NaN;
      return checkRatio(c) ? (x - c[4] - c[3] - c[2] / 2) : NaN;
    }

    function crossCheckDiag(bin, w, h, cy, cx) {
      const c = [0, 0, 0, 0, 0];
      let i = 0;
      while (cy >= i && cx >= i && bin[(cy - i) * w + (cx - i)]) { c[2]++; i++; }
      if (c[2] === 0) return false;
      while (cy >= i && cx >= i && !bin[(cy - i) * w + (cx - i)]) { c[1]++; i++; }
      if (c[1] === 0) return false;
      while (cy >= i && cx >= i && bin[(cy - i) * w + (cx - i)]) { c[0]++; i++; }
      if (c[0] === 0) return false;

      i = 1;
      while (cy + i < h && cx + i < w && bin[(cy + i) * w + (cx + i)]) { c[2]++; i++; }
      while (cy + i < h && cx + i < w && !bin[(cy + i) * w + (cx + i)]) { c[3]++; i++; }
      if (c[3] === 0) return false;
      while (cy + i < h && cx + i < w && bin[(cy + i) * w + (cx + i)]) { c[4]++; i++; }
      return c[4] > 0 && checkRatio(c);
    }

    function findFinders(bin, w, h) {
      const centers = [];
      const step = Math.max(1, Math.min(3, Math.floor(h / 200)));
      for (let y = step - 1; y < h; y += step) {
        const c = [0, 0, 0, 0, 0];
        let st = 0;
        const row = y * w;
        for (let x = 0; x < w; x++) {
          if (bin[row + x]) {
            if ((st & 1) === 1) st++;
            c[st]++;
          } else if ((st & 1) === 0) {
            if (st === 4) {
              if (checkRatio(c)) {
                handleCandidate(c, y, x);
                st = 0; c[0] = c[1] = c[2] = c[3] = c[4] = 0;
              } else {
                c[0] = c[2]; c[1] = c[3]; c[2] = c[4]; c[3] = 1; c[4] = 0;
                st = 3;
              }
            } else {
              c[++st]++;
            }
          } else {
            c[st]++;
          }
        }
        if (checkRatio(c)) handleCandidate(c, y, w);
      }

      function handleCandidate(c, y, endX) {
        const total = c[0] + c[1] + c[2] + c[3] + c[4];
        let cx = endX - c[4] - c[3] - c[2] / 2;
        const cy = crossCheckVert(bin, w, h, y, Math.floor(cx), c[2], total);
        if (Number.isNaN(cy)) return;
        cx = crossCheckHoriz(bin, w, h, Math.floor(cx), Math.floor(cy), c[2], total);
        if (Number.isNaN(cx)) return;
        if (!crossCheckDiag(bin, w, h, Math.floor(cy), Math.floor(cx))) return;

        const mod = total / 7;
        for (const p of centers) {
          if (Math.abs(p.x - cx) <= mod && Math.abs(p.y - cy) <= mod && Math.abs(p.mod - mod) <= Math.max(1, p.mod)) {
            const n = p.count + 1;
            p.x = (p.x * p.count + cx) / n;
            p.y = (p.y * p.count + cy) / n;
            p.mod = (p.mod * p.count + mod) / n;
            p.count = n;
            return;
          }
        }
        centers.push({ x: cx, y: cy, mod, count: 1 });
      }

      centers.sort((a, b) => b.count - a.count);
      return centers.slice(0, 12);
    }

    function solveHomography(src, dst) {
      const A = [], b = [];
      for (let i = 0; i < 4; i++) {
        const [x, y] = src[i];
        const [u, v] = dst[i];
        A.push([x, y, 1, 0, 0, 0, -u * x, -u * y]);
        b.push(u);
        A.push([0, 0, 0, x, y, 1, -v * x, -v * y]);
        b.push(v);
      }
      for (let i = 0; i < 8; i++) {
        let piv = i;
        for (let r = i + 1; r < 8; r++) if (Math.abs(A[r][i]) > Math.abs(A[piv][i])) piv = r;
        if (Math.abs(A[piv][i]) < 1e-12) return null;
        [A[i], A[piv]] = [A[piv], A[i]];
        [b[i], b[piv]] = [b[piv], b[i]];
        const div = A[i][i];
        for (let c = i; c < 8; c++) A[i][c] /= div;
        b[i] /= div;
        for (let r = 0; r < 8; r++) {
          if (r === i) continue;
          const f = A[r][i];
          for (let c = i; c < 8; c++) A[r][c] -= f * A[i][c];
          b[r] -= f * b[i];
        }
      }
      return [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], 1];
    }

    function findAlignment(bin, w, h, estX, estY, modSize) {
      const rad = Math.max(8, Math.round(modSize * 5));
      const x0 = Math.max(2, Math.floor(estX - rad));
      const x1 = Math.min(w - 3, Math.ceil(estX + rad));
      const y0 = Math.max(2, Math.floor(estY - rad));
      const y1 = Math.min(h - 3, Math.ceil(estY + rad));
      let best = null, bestScore = Infinity;

      for (let y = y0; y <= y1; y++) {
        const c = [0, 0, 0];
        let st = 0;
        const row = y * w;
        for (let x = x0; x <= x1; x++) {
          const dark = bin[row + x];
          if (st === 0) {
            if (!dark) c[0]++;
            else if (c[0] > 0) { st = 1; c[1] = 1; }
          } else if (st === 1) {
            if (dark) c[1]++;
            else { st = 2; c[2] = 1; }
          } else if (!dark) {
            c[2]++;
          } else {
            const m = (c[0] + c[1] + c[2]) / 3;
            const tol = m * 0.55;
            if (m >= modSize * 0.5 && m <= modSize * 1.8 &&
                Math.abs(c[0] - m) < tol && Math.abs(c[1] - m) < tol && Math.abs(c[2] - m) < tol) {
              const cx = x - c[2] - c[1] / 2;
              let u = 0, dn = 0, yy = y;
              while (yy >= y0 && bin[yy * w + Math.round(cx)]) { u++; yy--; }
              yy = y + 1;
              while (yy <= y1 && bin[yy * w + Math.round(cx)]) { dn++; yy++; }
              const vh = u + dn;
              if (Math.abs(vh - modSize) < modSize * 0.7) {
                const cy = y - u + vh / 2 + 0.5;
                const d2 = Math.round(modSize * 2);
                const rx = Math.round(cx), ry = Math.round(cy);
                if (rx - d2 >= 0 && rx + d2 < w && ry - d2 >= 0 && ry + d2 < h &&
                    bin[ry * w + (rx - d2)] && bin[ry * w + (rx + d2)] &&
                    bin[(ry - d2) * w + rx] && bin[(ry + d2) * w + rx]) {
                  const dist = Math.hypot(cx - estX, cy - estY);
                  if (dist < bestScore) { bestScore = dist; best = { x: cx, y: cy }; }
                }
              }
            }
            c[0] = c[2]; c[1] = 1; c[2] = 0; st = 1;
          }
        }
      }
      return best;
    }

    function tryTriplet(bin, w, h, pA, pB, pC) {
      const dAB = Math.hypot(pA.x - pB.x, pA.y - pB.y);
      const dBC = Math.hypot(pB.x - pC.x, pB.y - pC.y);
      const dCA = Math.hypot(pC.x - pA.x, pC.y - pA.y);
      let tl, p1, p2;
      if (dBC >= dAB && dBC >= dCA) { tl = pA; p1 = pB; p2 = pC; }
      else if (dCA >= dAB && dCA >= dBC) { tl = pB; p1 = pA; p2 = pC; }
      else { tl = pC; p1 = pA; p2 = pB; }

      const cross = (p1.x - tl.x) * (p2.y - tl.y) - (p1.y - tl.y) * (p2.x - tl.x);
      const tr = cross > 0 ? p1 : p2;
      const bl = cross > 0 ? p2 : p1;

      const mod = (tl.mod + tr.mod + bl.mod) / 3;
      if (mod < 0.8) return null;
      const dTop = Math.hypot(tr.x - tl.x, tr.y - tl.y);
      const dLeft = Math.hypot(bl.x - tl.x, bl.y - tl.y);
      if (Math.max(dTop, dLeft) / Math.max(1, Math.min(dTop, dLeft)) > 1.35) return null;

      const estDim = Math.round(((dTop + dLeft) / 2) / mod) + 7;
      const baseVer = Math.max(1, Math.min(40, Math.round((estDim - 17) / 4)));

      for (const ver of [baseVer, baseVer - 1, baseVer + 1]) {
        if (ver < 1 || ver > 40) continue;
        const dim = ver * 4 + 17;
        const brX = tr.x + bl.x - tl.x;
        const brY = tr.y + bl.y - tl.y;

        const targets = [];
        if (ver >= 2) {
          const frac = (dim - 10) / (dim - 7);
          const estAx = tl.x + (brX - tl.x) * frac;
          const estAy = tl.y + (brY - tl.y) * frac;
          const aligned = findAlignment(bin, w, h, estAx, estAy, mod);
          if (aligned) targets.push({ src: [dim - 6.5, dim - 6.5], dst: [aligned.x, aligned.y] });
        }
        targets.push({ src: [dim - 3.5, dim - 3.5], dst: [brX, brY] });

        for (const t4 of targets) {
          const H = solveHomography(
            [[3.5, 3.5], [dim - 3.5, 3.5], [3.5, dim - 3.5], t4.src],
            [[tl.x, tl.y], [tr.x, tr.y], [bl.x, bl.y], t4.dst]
          );
          if (!H) continue;

          const bits = new Uint8Array(dim * dim);
          for (let r = 0; r < dim; r++) {
            const sy = r + 0.5;
            for (let c = 0; c < dim; c++) {
              const sx = c + 0.5;
              const denom = H[6] * sx + H[7] * sy + H[8];
              const ix = Math.round((H[0] * sx + H[1] * sy + H[2]) / denom);
              const iy = Math.round((H[3] * sx + H[4] * sy + H[5]) / denom);
              if (ix >= 0 && ix < w && iy >= 0 && iy < h) bits[r * dim + c] = bin[iy * w + ix];
            }
          }
          const text = decodeMatrix(bits, dim);
          if (text !== null) return text;
        }
      }
      return null;
    }

    return function decode(rgba, w, h) {
      for (const invert of [false, true]) {
        const bin = binarize(rgba, w, h, invert);
        const finders = findFinders(bin, w, h);
        if (finders.length < 3) continue;
        for (let i = 0; i < finders.length; i++) {
          for (let j = i + 1; j < finders.length; j++) {
            for (let k = j + 1; k < finders.length; k++) {
              const res = tryTriplet(bin, w, h, finders[i], finders[j], finders[k]);
              if (res !== null) return res;
            }
          }
        }
      }
      return null;
    };
  })();

  window.__autom8edDecodeQrImageData = decodeQrImageData;
})();
