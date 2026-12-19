/**
 * FlareSuite Unified Web Dashboard Controller.
 * Powers FlareRedirect, FlarePilot, and IndexRadar with zero latency.
 */

// Global App State
const state = {
  currentTab: 'redirect',
  domains: [],
  targets: {},
  redirectChecks: {},
  selectedZoneIds: new Set(),
  currentPage: 1,
  pageSize: 100,
  searchQuery: '',
  targetFilter: '',
  accountFilter: 'all',
  statusFilter: 'all',
  activeProfile: '',
  accounts: [],
  pilotTaskId: null,
  pilotPollTimer: null,
  radarPollTimer: null,
  isRadarRunning: false,
  activeLiveCheckTaskId: null,
  liveCheckPollTimer: null,
  activeBulkRedirectTaskId: null,
  bulkRedirectPollTimer: null,
  activeDeleteBulkTaskId: null,
  deleteBulkPollTimer: null,
  checkerResults: [],
  checkerStats: {},
  checkerFilter: 'all',
  checkerSearch: '',
  checkerPollTimer: null,
  pilotQueue: [],
  portfolio: {
    filter: 'all',
    registrar: '',
    search: '',
    page: 1,
    pageSize: 50,
    total: 0,
    domains: [],
    accounts: [],
    stats: {},
    syncPollTimer: null
  }
};

// ==========================================
// TOAST NOTIFICATIONS (WITH DEDUPLICATION & SPAM PROTECTION)
// ==========================================
const recentToasts = new Map();

function showToast(message, type = 'info') {
  const container = document.getElementById('toastContainer');
  if (!container || !message) return;

  const now = Date.now();
  const cacheKey = `${type}:${message.trim()}`;

  // Spam prevention: ignore identical toast message within 2.5 seconds
  if (recentToasts.has(cacheKey)) {
    const lastTime = recentToasts.get(cacheKey);
    if (now - lastTime < 2500) {
      return;
    }
  }
  recentToasts.set(cacheKey, now);

  // Clean old keys from cache
  if (recentToasts.size > 50) {
    for (const [k, t] of recentToasts.entries()) {
      if (now - t > 10000) recentToasts.delete(k);
    }
  }

  // Enforce max 3 visible toasts to prevent vertical screen overflow
  const existingToasts = container.querySelectorAll('.toast');
  if (existingToasts.length >= 3) {
    for (let i = 0; i <= existingToasts.length - 3; i++) {
      existingToasts[i].remove();
    }
  }

  const toast = document.createElement('div');
  toast.className = 'toast';
  
  let iconSvg = '<svg class="svg-icon svg-icon-sm" style="color: #7dd3fc;" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>';
  if (type === 'success') {
    iconSvg = '<svg class="svg-icon svg-icon-sm" style="color: #34d399;" viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"/></svg>';
  } else if (type === 'error') {
    iconSvg = '<svg class="svg-icon svg-icon-sm" style="color: #f87171;" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>';
  } else if (type === 'warning') {
    iconSvg = '<svg class="svg-icon svg-icon-sm" style="color: #fbbf24;" viewBox="0 0 24 24"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
  }

  toast.innerHTML = `${iconSvg}<span>${escapeHtml(message)}</span>`;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transform = 'translateX(20px)';
    toast.style.transition = 'all 0.15s ease';
    setTimeout(() => toast.remove(), 160);
  }, 3500);
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function safeHref(url) {
  if (!url) return '#';
  const trimmed = String(url).trim();
  if (/^https?:\/\//i.test(trimmed)) return escapeHtml(trimmed);
  return '#';
}

function formatDateDDMMYYYY(val, includeTime = false) {
  if (!val) return '-';
  const s = String(val).trim();
  if (!s || s === '-') return '-';
  const m = s.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}:\d{2}(?::\d{2})?))?/);
  if (m) {
    const datePart = `${m[3]}/${m[2]}/${m[1]}`;
    if (includeTime && m[4]) return `${datePart} ${m[4].slice(0, 5)}`;
    return datePart;
  }
  return s;
}

async function copyTextToClipboard(text, successMsg = 'Berhasil disalin ke clipboard!') {
  if (!text) {
    showToast('Tidak ada teks untuk disalin.', 'warning');
    return false;
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      throw new Error('Clipboard API unavailable');
    }
    showToast(successMsg, 'success');
    return true;
  } catch (err) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (ok) {
        showToast(successMsg, 'success');
        return true;
      }
    } catch (e2) {}
    showToast('Gagal menyalin ke clipboard.', 'error');
    return false;
  }
}

// ==========================================
// MODAL CONTROLS
// ==========================================
function openModal(id) {
  const modal = document.getElementById(id);
  if (modal) modal.classList.add('open');
}

function closeModal(id) {
  const modal = document.getElementById(id);
  if (modal) modal.classList.remove('open');
}

document.querySelectorAll('.modal-close').forEach(btn => {
  btn.addEventListener('click', (e) => {
    const modal = e.target.closest('.modal-overlay');
    if (modal) modal.classList.remove('open');
  });
});

window.addEventListener('click', (e) => {
  if (e.target.classList.contains('modal-overlay')) {
    e.target.classList.remove('open');
  }
});

// ==========================================
// UNIVERSAL SAFETY CONFIRMATION SYSTEM
// ==========================================
let pendingConfirmCallback = null;

function showActionConfirmation({
  title = 'Konfirmasi Tindakan',
  icon = '',
  summary = '',
  details = [],
  warning = 'Tindakan ini akan langsung dieksekusi ke server Cloudflare. Pastikan konfigurasi Anda sudah benar.',
  confirmText = 'Ya, Lanjutkan',
  confirmClass = 'btn-danger',
  onConfirm = null
}) {
  const titleEl = document.getElementById('confirmModalTitleText');
  const iconEl = document.getElementById('confirmModalIcon');
  const sumEl = document.getElementById('confirmModalSummary');
  const detBox = document.getElementById('confirmModalDetailsBox');
  const warnEl = document.getElementById('confirmModalWarningText');
  const btnExec = document.getElementById('btnExecuteConfirmAction');

  if (titleEl) titleEl.textContent = title;
  if (iconEl) iconEl.textContent = icon;
  if (sumEl) sumEl.innerHTML = summary;
  if (warnEl) warnEl.textContent = warning;

  if (detBox) {
    if (details && details.length > 0) {
      detBox.style.display = 'block';
      detBox.innerHTML = details.map(d => `<div style="padding: 2px 0;">${escapeHtml(d)}</div>`).join('');
    } else {
      detBox.style.display = 'none';
    }
  }

  if (btnExec) {
    btnExec.textContent = confirmText;
    btnExec.className = `btn ${confirmClass}`;
  }

  pendingConfirmCallback = onConfirm;
  openModal('modalConfirmAction');
}

document.getElementById('btnExecuteConfirmAction')?.addEventListener('click', () => {
  closeModal('modalConfirmAction');
  if (typeof pendingConfirmCallback === 'function') {
    const cb = pendingConfirmCallback;
    pendingConfirmCallback = null;
    cb();
  }
});

// Alias for compatibility
function openConfirmModal(opts) {
  showActionConfirmation({
    title: opts.title,
    summary: opts.summary,
    details: opts.details,
    warning: opts.warning || 'Pastikan tindakan ini sudah benar sebelum melanjutkan.',
    confirmText: opts.btnText || opts.confirmText || 'Ya, Lanjutkan',
    confirmClass: opts.confirmClass || 'btn-danger',
    onConfirm: opts.onConfirm,
  });
}

// ==========================================
// UNIVERSAL STYLED INPUT MODAL (REPLACES NATIVE window.prompt)
// ==========================================
let pendingInputCallback = null;

function showInputModal({
  title = 'Masukkan Nilai',
  label = 'Nilai:',
  placeholder = '',
  defaultValue = '',
  confirmText = 'Simpan',
  onConfirm = null,
}) {
  const titleEl = document.getElementById('inputModalTitle');
  const labelEl = document.getElementById('inputModalLabel');
  const fieldEl = document.getElementById('inputModalField');
  const btnEl = document.getElementById('btnSubmitUniversalInput');

  if (titleEl) titleEl.textContent = title;
  if (labelEl) labelEl.textContent = label;
  if (fieldEl) {
    fieldEl.value = defaultValue || '';
    fieldEl.placeholder = placeholder || '';
  }
  if (btnEl) btnEl.textContent = confirmText;

  pendingInputCallback = onConfirm;
  openModal('modalUniversalInput');
  if (fieldEl) {
    setTimeout(() => {
      fieldEl.focus();
      fieldEl.select();
    }, 60);
  }
}

function submitUniversalInputModal() {
  const fieldEl = document.getElementById('inputModalField');
  const val = fieldEl ? fieldEl.value : '';
  closeModal('modalUniversalInput');
  if (typeof pendingInputCallback === 'function') {
    const cb = pendingInputCallback;
    pendingInputCallback = null;
    cb(val);
  }
}

document.getElementById('btnSubmitUniversalInput')?.addEventListener('click', submitUniversalInputModal);
document.getElementById('inputModalField')?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    submitUniversalInputModal();
  }
});

// ==========================================
// TAB NAVIGATION
// ==========================================
const tabButtons = document.querySelectorAll('.tab-btn');
const tabPanels = document.querySelectorAll('.tab-panel');

tabButtons.forEach(btn => {
  btn.addEventListener('click', () => {
    const target = btn.getAttribute('data-tab');
    switchTab(target);
  });
});

const TAB_TITLES = {
  redirect: 'Redirect',
  checker: 'Redirect Checker',
  portfolio: 'Expired Domain',
  pilot: 'Pointer Domain',
  indexradar: 'Domain Radar',
  abuse: 'Abuse Radar',
  settings: 'Pengaturan',
  changelog: 'Log Update',
};

function initSidebarShell() {
  try {
    if (localStorage.getItem('flaresuite_sidebar_collapsed') === '1') {
      document.body.classList.add('sidebar-collapsed');
    }
  } catch (e) {}

  document.getElementById('btnToggleSidebar')?.addEventListener('click', () => {
    if (window.innerWidth <= 960) {
      document.body.classList.remove('sidebar-mobile-open');
      return;
    }
    const isCollapsed = document.body.classList.toggle('sidebar-collapsed');
    try {
      localStorage.setItem('flaresuite_sidebar_collapsed', isCollapsed ? '1' : '0');
    } catch (e) {}
  });

  document.getElementById('btnMobileSidebar')?.addEventListener('click', () => {
    document.body.classList.toggle('sidebar-mobile-open');
  });

  document.getElementById('sidebarBackdrop')?.addEventListener('click', () => {
    document.body.classList.remove('sidebar-mobile-open');
  });
}

function switchTab(tabName) {
  state.currentTab = tabName;
  try {
    localStorage.setItem('flaresuite_active_tab', tabName);
  } catch (e) {}

  document.body.classList.remove('sidebar-mobile-open');
  const titleEl = document.getElementById('activePageTitle');
  if (titleEl) titleEl.textContent = TAB_TITLES[tabName] || 'FlareSuite';

  tabButtons.forEach(b => {
    b.classList.toggle('active', b.getAttribute('data-tab') === tabName);
  });
  tabPanels.forEach(p => {
    p.classList.toggle('active', p.id === `panel-${tabName}`);
  });

  if (tabName === 'redirect') {
    loadCachedDomains();
  } else if (tabName === 'checker') {
    checkAndResumeRedirectChecker();
  } else if (tabName === 'portfolio') {
    loadPortfolioData();
  } else if (tabName === 'indexradar') {
    check2CaptchaBalance();
    checkAndResumeIndexRadar();
  } else if (tabName === 'abuse') {
    checkAndResumeAbuseRadar();
  } else if (tabName === 'pilot') {
    checkAndResumePilot();
  } else if (tabName === 'settings') {
    loadAccountsAndSettings();
  }
}

// ==========================================
// CORE INITIALIZATION
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  initSidebarShell();
  initAppHeader();
  loadCachedDomains();
  loadAccountsAndSettings();
  initRedirectEventListeners();
  initSyncZonesDropdown();
  initRedirectCheckerEventListeners();
  initPortfolioEventListeners();
  initPilotEventListeners();
  initIndexRadarEventListeners();
  initAbuseRadarEventListeners();
  initPortfolioExpiryCheckListeners();
  initSettingsEventListeners();

  // Restore saved active tab after page refresh
  try {
    const savedTab = localStorage.getItem('flaresuite_active_tab');
    if (savedTab && ['redirect', 'checker', 'portfolio', 'pilot', 'indexradar', 'abuse', 'settings', 'changelog'].includes(savedTab)) {
      switchTab(savedTab);
    }
  } catch (e) {}

  // Auto-reconnect running background tasks across tabs
  checkAndResumeRedirectChecker();
  checkAndResumeIndexRadar();
  checkAndResumePilot();
  checkAndResumeBulkRedirect();
});

function isAnyBackgroundTaskRunning() {
  return !!(
    state.activeBulkRedirectTaskId ||
    state.activeDeleteBulkTaskId ||
    state.activeLiveCheckTaskId ||
    (state.checker && state.checker.isRunning) ||
    state.pilotTaskId ||
    state.isRadarRunning
  );
}

// Safety protection: warn user if trying to close tab while bulk operations are running
window.addEventListener('beforeunload', (e) => {
  if (isAnyBackgroundTaskRunning()) {
    e.preventDefault();
    e.returnValue = 'Proses background sedang berjalan (Bulk Redirect / Delete / Checker). Jika ditutup sekarang, proses belum selesai. Anda yakin ingin keluar?';
    return e.returnValue;
  }
});

async function initAppHeader() {
  try {
    const res = await fetch('/api/status');
    const data = await res.json();
    const lbl = document.getElementById('activeProfileLabel');
    if (lbl) {
      if (data.total_profiles > 1) {
        lbl.textContent = `${data.total_profiles} Akun CF Aktif (Global)`;
      } else if (data.current_profile) {
        lbl.textContent = `Akun: ${data.current_profile}`;
      } else {
        lbl.textContent = 'Belum Ada Akun';
      }
    }
  } catch (err) {
    console.error('Error fetching status:', err);
  }
}

function renderSyncZonesDropdown() {
  const dropdown = document.getElementById('syncSpecificDropdown');
  if (!dropdown) return;

  const accounts = state.accounts || [];

  let html = `
    <div style="padding: 10px 14px 6px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; color: var(--text-muted); font-weight: 700; border-bottom: 1px solid var(--border-subtle);">
      Pilih Akun yang Ingin Disinkronkan:
    </div>
  `;

  if (accounts.length > 0) {
    accounts.forEach(acc => {
      html += `
        <div class="sync-account-item" data-account="${escapeHtml(acc.id)}" data-label="${escapeHtml(acc.label)}" style="padding: 10px 14px; cursor: pointer; display: flex; align-items: center; justify-content: space-between; font-size: 13px; color: var(--text-primary); transition: background 0.15s; border-bottom: 1px solid rgba(255,255,255,0.03);">
          <div style="display: flex; align-items: center; gap: 8px;">
            <svg class="svg-icon" viewBox="0 0 24 24" style="width: 14px; height: 14px; color: var(--text-muted); flex-shrink: 0;"><path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
            <span style="font-weight: 500;">${escapeHtml(acc.label)}</span>
          </div>
          <span class="badge" style="font-size: 10px; background: rgba(255,255,255,0.06); color: var(--text-muted);">${acc.auth_method === 'token' ? 'API Token' : 'Global Key'}</span>
        </div>
      `;
    });
  } else {
    html += `
      <div style="padding: 14px; font-size: 12px; color: var(--text-muted); text-align: center;">
        Belum ada akun Cloudflare tersimpan.
      </div>
    `;
  }

  dropdown.innerHTML = html;

  dropdown.querySelectorAll('.sync-account-item').forEach(item => {
    item.addEventListener('mouseenter', () => {
      item.style.background = 'rgba(255, 255, 255, 0.08)';
    });
    item.addEventListener('mouseleave', () => {
      item.style.background = 'transparent';
    });
    item.addEventListener('click', async (e) => {
      e.stopPropagation();
      dropdown.style.display = 'none';
      const targetAcc = item.getAttribute('data-account');
      const targetLabel = item.getAttribute('data-label') || 'Akun';
      await runSyncZones(targetAcc, targetLabel);
    });
  });
}

async function runSyncZones(targetAcc, targetLabel) {
  const isAll = (targetAcc === 'all');
  const toastMsg = isAll
    ? 'Memulai sinkronisasi domain dari seluruh akun Cloudflare...'
    : `Memulai sinkronisasi domain untuk akun '${targetLabel}'...`;

  showToast(toastMsg, 'info');

  try {
    const res = await fetch('/api/domains/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ account_id: targetAcc })
    });
    const data = await res.json();
    if (res.ok) {
      const finishMsg = isAll
        ? `Sinkronisasi selesai! ${data.total_zones} domain ditemukan dari seluruh akun.`
        : `Sinkronisasi selesai! ${data.total_zones} domain ditemukan untuk akun '${targetLabel}'.`;
      showToast(finishMsg, 'success');
      loadCachedDomains();
    } else {
      showToast(data.error || 'Gagal sinkronisasi.', 'error');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal sinkronisasi');
    showToast(`Error: ${msg}`, 'error');
  }
}

function initSyncZonesDropdown() {
  // 1. Direct 1-click for Sync Semua Akun
  const btnSyncAll = document.getElementById('btnSyncAllAccounts');
  if (btnSyncAll) {
    btnSyncAll.addEventListener('click', async () => {
      await runSyncZones('all', 'Semua Akun');
    });
  }

  // 2. Dropdown for Sync Akun Tertentu
  const btnSyncSpecific = document.getElementById('btnSyncSpecificAccount');
  const dropdown = document.getElementById('syncSpecificDropdown');
  if (btnSyncSpecific && dropdown) {
    btnSyncSpecific.addEventListener('click', async (e) => {
      e.stopPropagation();
      if (!state.accounts || state.accounts.length === 0) {
        try {
          const res = await fetch('/api/accounts');
          const data = await res.json();
          state.accounts = data.accounts || [];
        } catch (err) {}
      }
      renderSyncZonesDropdown();
      const isVisible = dropdown.style.display === 'block';
      dropdown.style.display = isVisible ? 'none' : 'block';
    });

    document.addEventListener('click', (e) => {
      if (dropdown && !dropdown.contains(e.target) && e.target !== btnSyncSpecific) {
        dropdown.style.display = 'none';
      }
    });
  }
}

// ==========================================
// MODULE 1: FLAREREDIRECT LOGIC
// ==========================================
function showRedirectProgress(label, current, total, onCancel) {
  const box = document.getElementById('redirectProgressBox');
  const lbl = document.getElementById('redirectProgressLabel');
  const count = document.getElementById('redirectProgressCount');
  const bar = document.getElementById('redirectProgressBar');
  const btnCancel = document.getElementById('btnCancelRedirectTask');
  const dot = document.getElementById('redirectProgressDot');
  if (!box) return;

  box.style.display = 'block';
  if (lbl) lbl.textContent = label;
  const pct = total > 0 ? Math.min(100, Math.round((current / total) * 100)) : 0;
  if (count) count.textContent = `${current} / ${total} (${pct}%)`;
  if (bar) bar.style.width = `${pct}%`;

  if (dot) {
    dot.className = 'status-dot redirect';
  }

  // Global header indicator
  const gBadge = document.getElementById('globalTaskBadge');
  const gLabel = document.getElementById('globalTaskLabel');
  if (gBadge && gLabel) {
    gBadge.style.display = 'inline-flex';
    const shortLabel = label.split('(')[0].replace('...', '').trim();
    gLabel.textContent = `${shortLabel}: ${current}/${total} (${pct}%)`;
  }

  if (btnCancel) {
    if (onCancel) {
      btnCancel.onclick = onCancel;
      btnCancel.style.display = 'inline-flex';
    } else {
      btnCancel.style.display = 'none';
    }
  }
}

function updateRedirectProgressCompleted(label, current, total) {
  const box = document.getElementById('redirectProgressBox');
  const lbl = document.getElementById('redirectProgressLabel');
  const count = document.getElementById('redirectProgressCount');
  const bar = document.getElementById('redirectProgressBar');
  const btnCancel = document.getElementById('btnCancelRedirectTask');
  const dot = document.getElementById('redirectProgressDot');
  if (!box) return;

  box.style.display = 'block';
  if (lbl) lbl.textContent = label;
  if (count) count.textContent = `${current} / ${total} (100%)`;
  if (bar) bar.style.width = '100%';
  if (dot) dot.className = 'status-dot ok';
  if (btnCancel) btnCancel.style.display = 'none';

  const gBadge = document.getElementById('globalTaskBadge');
  if (gBadge) gBadge.style.display = 'none';
}

function hideRedirectProgress() {
  const box = document.getElementById('redirectProgressBox');
  if (box) box.style.display = 'none';
  const gBadge = document.getElementById('globalTaskBadge');
  if (gBadge) gBadge.style.display = 'none';
}

function extractCleanHost(urlOrDomain) {
  if (!urlOrDomain) return '';
  let str = String(urlOrDomain).trim().toLowerCase();
  if (str.startsWith('https://')) str = str.slice(8);
  else if (str.startsWith('http://')) str = str.slice(7);
  if (str.startsWith('www.')) str = str.slice(4);
  return str.split('/')[0].split('?')[0].split(':')[0].trim();
}

function matchesTargetDestination(destUrl, targetQuery) {
  if (!destUrl || !targetQuery) return false;
  const destStr = String(destUrl).trim().toLowerCase();
  const queryStr = String(targetQuery).trim().toLowerCase();

  // Exact match
  if (destStr === queryStr) return true;

  const cleanQueryHost = extractCleanHost(queryStr);
  const isDomainQuery = cleanQueryHost.includes('.');

  let queryPath = '';
  const rawNoProto = queryStr.replace(/^https?:\/\//i, '');
  if (rawNoProto.includes('/')) {
    const parts = rawNoProto.split('/');
    if (parts.length > 1 && parts.slice(1).join('/').trim()) {
      queryPath = '/' + parts.slice(1).join('/').trim().replace(/\/+$/, '');
    }
  }

  const destHost = extractCleanHost(destStr);

  if (isDomainQuery) {
    const hostMatches = (destHost === cleanQueryHost) || destHost.endsWith('.' + cleanQueryHost);
    if (!hostMatches) return false;

    if (queryPath) {
      return destStr.includes(queryPath);
    }
    return true;
  } else {
    return destStr.includes(queryStr) || (cleanQueryHost && destHost.includes(cleanQueryHost));
  }
}

function isSameSiteCanonical(fromHostOrUrl, toHostOrUrl) {
  if (!fromHostOrUrl || !toHostOrUrl) return false;
  const h1 = extractCleanHost(fromHostOrUrl);
  const h2 = extractCleanHost(toHostOrUrl);
  return Boolean(h1 && h2 && h1 === h2);
}

function updateKpis() {
  const total = state.domains.length;
  let single = 0;
  let multiple = 0;
  let none = 0;

  state.domains.forEach(d => {
    const name = (d.name || '').toLowerCase();
    const chk = state.redirectChecks[name];
    if (chk) {
      const isSelfCanon = isSameSiteCanonical(name, chk.target_url) || isSameSiteCanonical(name, chk.final_url);
      if (!isSelfCanon && (chk.is_multiple || (chk.hops && chk.hops > 1))) {
        multiple++;
      } else if (!isSelfCanon && (chk.hops === 1 || chk.has_redirect)) {
        single++;
      } else if (isSelfCanon || (!chk.has_redirect && !chk.error)) {
        none++;
      }
    }
  });

  const accSet = new Set();
  state.domains.forEach(d => {
    if (d.account_label) accSet.add(d.account_label);
    else if (d.account_id) accSet.add(d.account_id);
  });
  const accCount = state.accounts && state.accounts.length ? state.accounts.length : accSet.size;

  const elTotal = document.getElementById('kpiTotalDomains');
  if (elTotal) elTotal.textContent = total.toLocaleString();

  const elSingle = document.getElementById('kpiSingleRedirects');
  if (elSingle) elSingle.textContent = single.toLocaleString();

  const elMultiple = document.getElementById('kpiMultipleRedirects');
  if (elMultiple) elMultiple.textContent = multiple.toLocaleString();

  const elNone = document.getElementById('kpiNoRedirects');
  if (elNone) elNone.textContent = none.toLocaleString();

  const elAcc = document.getElementById('kpiAccountsCount');
  if (elAcc) elAcc.textContent = accCount.toLocaleString();
}

function populateAccountFilter() {
  const select = document.getElementById('accountFilterSelect');
  if (!select) return;
  const currentVal = select.value;
  const accounts = new Set();
  state.domains.forEach(d => {
    if (d.account_label) accounts.add(d.account_label);
    else if (d.account_id) accounts.add(d.account_id);
  });
  let html = '<option value="all">Semua Akun</option>';
  Array.from(accounts).sort().forEach(acc => {
    html += `<option value="${escapeHtml(acc)}">${escapeHtml(acc)}</option>`;
  });
  select.innerHTML = html;
  if (currentVal && (currentVal === 'all' || accounts.has(currentVal))) {
    select.value = currentVal;
  }
}

async function loadCachedDomains() {
  try {
    const res = await fetch('/api/domains');
    const data = await res.json();
    state.domains = data.zones || [];
    state.targets = data.targets || {};
    state.ips = data.ips || {};
    state.redirectChecks = data.redirect_checks || {};
    populateAccountFilter();
    updateKpis();
    renderDomainsTable();
  } catch (err) {
    console.error('Error loading domains:', err);
  }
}

function getFilteredDomains() {
  let list = state.domains;

  // 1. Source search filter
  if (state.searchQuery) {
    const q = state.searchQuery.toLowerCase();
    const cleanQ = extractCleanHost(q);
    const apexQ = cleanQ.startsWith('www.') ? cleanQ.slice(4) : cleanQ;
    list = list.filter(d => {
      const name = (d.name || '').toLowerCase();
      const matchRaw = name.includes(q);
      const matchClean = cleanQ && name.includes(cleanQ);
      const matchApex = apexQ && (name === apexQ || name.includes(apexQ));
      const matchSub = cleanQ && cleanQ.endsWith('.' + name);
      const matchAcc = (d.account_label || '').toLowerCase().includes(q);
      const cachedIp = ((state.ips && state.ips[name]) || '').toLowerCase();
      const matchIp = cachedIp && cachedIp.includes(q);
      return matchRaw || matchClean || matchApex || matchSub || matchAcc || matchIp;
    });
  }

  // 2. Destination / Target URL filter (Reverse redirect search)
  if (state.targetFilter) {
    const tq = state.targetFilter.trim().toLowerCase();
    list = list.filter(d => {
      const zid = d.id;
      const name = (d.name || '').toLowerCase();
      const candidates = [];

      // Cloudflare rule target
      const cfTarget = state.targets[zid] || state.targets[name];
      if (cfTarget && typeof cfTarget === 'string' && cfTarget.trim()) {
        candidates.push(cfTarget.trim());
      }

      // Live HTTP redirect target
      const chk = state.redirectChecks[name];
      if (chk) {
        const isLiveRedirect = Boolean(
          chk.has_redirect ||
          (chk.hops && chk.hops > 0) ||
          (chk.target_url && chk.target_url.trim()) ||
          [301, 302, 303, 307, 308].includes(chk.status_code)
        );

        if (isLiveRedirect) {
          if (chk.target_url && typeof chk.target_url === 'string' && chk.target_url.trim()) {
            candidates.push(chk.target_url.trim());
          }
          if (chk.final_url && typeof chk.final_url === 'string' && chk.final_url.trim()) {
            candidates.push(chk.final_url.trim());
          }
          if (Array.isArray(chk.chain)) {
            chk.chain.forEach(c => {
              if (c && typeof c === 'string' && c.trim()) candidates.push(c.trim());
            });
          }
        }
      }

      if (candidates.length === 0) return false;
      return candidates.some(cand => matchesTargetDestination(cand, tq));
    });
  }

  // 3. Account filter
  if (state.accountFilter && state.accountFilter !== 'all') {
    const af = state.accountFilter.toLowerCase();
    list = list.filter(d => ((d.account_label || d.account_id || '')).toLowerCase() === af);
  }

  // 4. Status filter
  if (state.statusFilter !== 'all') {
    list = list.filter(d => {
      const name = (d.name || '').toLowerCase();
      const check = state.redirectChecks[name];
      if (state.statusFilter === 'untested') return !check;
      if (!check) return false;

      const isSelfCanon = isSameSiteCanonical(name, check.target_url) || isSameSiteCanonical(name, check.final_url);
      const isRealMultiple = !isSelfCanon && (check.is_multiple || (check.hops && check.hops > 1));
      const isRealNormal = !isSelfCanon && (check.has_redirect && !isRealMultiple);
      const isDirect = isSelfCanon || !check.has_redirect;

      if (state.statusFilter === 'normal') return isRealNormal;
      if (state.statusFilter === 'multiple') return isRealMultiple;
      if (state.statusFilter === 'no_redirect') return isDirect;
      return true;
    });
  }

  // Update Target Search Banner UI
  const banner = document.getElementById('targetSearchBanner');
  const bannerQuery = document.getElementById('targetSearchQueryText');
  const bannerCount = document.getElementById('targetSearchCount');
  const clearBtn = document.getElementById('clearTargetSearchBtn');

  if (state.targetFilter) {
    if (banner) banner.style.display = 'flex';
    if (bannerQuery) bannerQuery.textContent = state.targetFilter;
    if (bannerCount) bannerCount.textContent = list.length.toLocaleString();
    if (clearBtn) clearBtn.style.display = 'block';
  } else {
    if (banner) banner.style.display = 'none';
    if (clearBtn) clearBtn.style.display = 'none';
  }

  return list;
}

function renderDomainsTable() {
  const tbody = document.getElementById('domainsTableBody');
  if (!tbody) return;

  const filtered = getFilteredDomains();
  const total = filtered.length;

  let pageItems = filtered;
  let totalPages = 1;

  if (state.pageSize !== 'all') {
    const size = parseInt(state.pageSize, 10);
    totalPages = Math.max(1, Math.ceil(total / size));
    if (state.currentPage > totalPages) state.currentPage = totalPages;
    const start = (state.currentPage - 1) * size;
    pageItems = filtered.slice(start, start + size);
  }

  // Update table info & badge
  const info = document.getElementById('tableInfoText');
  if (info) info.textContent = `Menampilkan ${pageItems.length} dari ${total} domain (Terpilih: ${state.selectedZoneIds.size})`;

  const pageNum = document.getElementById('pageNumberText');
  if (pageNum) pageNum.textContent = `${state.currentPage} / ${totalPages}`;

  updateSelectedCountDisplay();
  updateKpis();

  if (pageItems.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 40px;">
          Tidak ada domain ditemukan yang sesuai dengan kriteria filter atau pencarian Anda.
        </td>
      </tr>
    `;
    return;
  }

  let html = '';
  pageItems.forEach(d => {
    const zid = d.id;
    const name = d.name || '';
    const accLabel = d.account_label || 'Default';
    const check = state.redirectChecks[name.toLowerCase()];
    let resolvedTarget = state.targets[zid] || state.targets[name.toLowerCase()] || '';
    if (!resolvedTarget && check && (check.has_redirect || (check.status_code >= 300 && check.status_code < 400))) {
      resolvedTarget = check.target_url
        || (check.chain && check.chain.length > 0 ? check.chain[check.chain.length - 1] : '')
        || check.final_url
        || '';
    }
    // Self-canonical check: if target only points to itself or www, do not display as redirect target
    if (resolvedTarget && isSameSiteCanonical(name, resolvedTarget)) {
      resolvedTarget = '';
    }
    const target = resolvedTarget || '-';
    const isChecked = state.selectedZoneIds.has(zid);

    let statusBadge = '<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">Belum Dicek</span></span>';
    if (check) {
      const isSelfCanon = isSameSiteCanonical(name, check.target_url) || isSameSiteCanonical(name, check.final_url);
      if (check.is_multiple && !isSelfCanon) {
        statusBadge = `<span class="status-indicator" title="${escapeHtml(check.chain?.join(' -> ') || '')}"><span class="status-dot redirect"></span><span class="status-text redirect">Multiple (${check.hops}x)</span></span>`;
      } else if (check.has_redirect && !isSelfCanon) {
        statusBadge = `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Normal 301</span></span>`;
      } else {
        statusBadge = `<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Direct 200</span></span>`;
      }
    }

    html += `
      <tr>
        <td style="text-align: center;">
          <input type="checkbox" class="row-checkbox" data-zid="${escapeHtml(zid)}" data-name="${escapeHtml(name)}" data-acc="${escapeHtml(d.account_id || '')}" ${isChecked ? 'checked' : ''}>
        </td>
        <td>
          <span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(name)}" title="Klik untuk copy ${escapeHtml(name)}">${escapeHtml(name)}</span>
        </td>
        <td style="color: var(--text-muted); font-size: 12px;">${escapeHtml(accLabel)}</td>
        <td style="text-align: center;">
          <button type="button" class="btn btn-sm btn-ghost btn-check-domain-ip" data-zid="${escapeHtml(zid)}" data-name="${escapeHtml(name)}" data-acc="${escapeHtml(d.account_id || '')}" title="${state.ips && state.ips[name.toLowerCase()] ? 'IP: ' + escapeHtml(state.ips[name.toLowerCase()]) + ' (klik detail)' : 'Cek IP &amp; DNS'}" style="padding: 2px 8px; height: 24px; font-size: 11px; font-weight: 600; letter-spacing: 0.03em;">CEK</button>
        </td>
        <td>${statusBadge}</td>
        <td style="font-family: var(--font-mono); font-size: 12px; max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${target !== '-' ? escapeHtml(target) : ''}">
          ${target !== '-' ? `
            <div style="display: inline-flex; align-items: center; gap: 6px; max-width: 100%;">
              <a href="${safeHref(target)}" target="_blank" rel="noopener noreferrer" style="color: var(--text-primary); text-decoration: underline dotted var(--text-muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(target)}</a>
              <button class="btn btn-sm btn-ghost btn-copy-target" data-target="${escapeHtml(target)}" title="Copy target pengalihan (${escapeHtml(target)})" style="padding: 2px 5px; height: 22px; border-radius: 4px; flex-shrink: 0; opacity: 0.7;">
                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24" style="width: 12px; height: 12px;"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
              </button>
              <button class="btn btn-sm btn-ghost btn-filter-target" data-target="${escapeHtml(target)}" title="Filter domain yang mengarah ke target ini" style="padding: 2px 5px; height: 22px; flex-shrink: 0; opacity: 0.7;">
                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24" style="width: 12px; height: 12px;"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
              </button>
            </div>
          ` : '<span style="color: var(--text-muted);">-</span>'}
        </td>
        <td style="text-align: right;">
          <div style="display: inline-flex; gap: 6px;">
            <button class="btn btn-sm btn-ghost btn-action-subdomain" data-name="${escapeHtml(name)}" title="Buat Subdomain untuk ${escapeHtml(name)}">
              <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M12 5v14"/><path d="M5 12h14"/></svg>
            </button>
            <button class="btn btn-sm btn-ghost btn-action-trace" data-name="${name}" title="Lacak Live">
              <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
            </button>
            <button class="btn btn-sm btn-ghost btn-action-view" data-zid="${zid}" data-name="${name}" title="Lihat Rules">
              <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><polyline points="14 2 14 8 20 8"/><line x1="16" x2="8" y1="13" y2="13"/><line x1="16" x2="8" y1="17" y2="17"/></svg>
            </button>
            <button class="btn btn-sm btn-danger btn-action-del" data-zid="${zid}" data-name="${name}" data-acc="${d.account_id || ''}" title="Hapus Redirect">
              <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
            </button>
          </div>
        </td>
      </tr>
    `;
  });

  tbody.innerHTML = html;
  bindTableEvents();
}

function bindTableEvents() {
  // Row checkboxes
  document.querySelectorAll('.row-checkbox').forEach(cb => {
    cb.addEventListener('change', (e) => {
      const zid = e.target.getAttribute('data-zid');
      if (e.target.checked) {
        state.selectedZoneIds.add(zid);
      } else {
        state.selectedZoneIds.delete(zid);
      }
      updateSelectAllCheckbox();
      updateSelectedCountDisplay();
    });
  });

  // Action: Copy Source Domain (inline & action button)
  document.querySelectorAll('.btn-copy-source, .btn-action-copy').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const dom = btn.getAttribute('data-name');
      if (dom) copyDomainsList([dom], `Domain '${dom}' berhasil disalin ke clipboard!`);
    });
  });

  // Action: Copy Target Destination
  document.querySelectorAll('.btn-copy-target').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const targetUrl = btn.getAttribute('data-target');
      if (targetUrl && targetUrl !== '-') {
        copyDomainsList([targetUrl], `Target URL '${targetUrl}' berhasil disalin ke clipboard!`);
      }
    });
  });

  // Action: Filter Target Click
  document.querySelectorAll('.btn-filter-target').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const targetUrl = btn.getAttribute('data-target');
      filterByTargetDestination(targetUrl);
    });
  });

  // Action: Trace Single
  document.querySelectorAll('.btn-action-trace').forEach(btn => {
    btn.addEventListener('click', async () => {
      const dom = btn.getAttribute('data-name');
      quickTraceDomain(dom);
    });
  });

  // Action: View Rules
  document.querySelectorAll('.btn-action-view').forEach(btn => {
    btn.addEventListener('click', async () => {
      const zid = btn.getAttribute('data-zid');
      const name = btn.getAttribute('data-name');
      viewZoneRules(zid, name);
    });
  });

  // Action: Delete Single Redirect
  document.querySelectorAll('.btn-action-del').forEach(btn => {
    btn.addEventListener('click', async () => {
      const zid = btn.getAttribute('data-zid');
      const name = btn.getAttribute('data-name');
      const acc = btn.getAttribute('data-acc');
      deleteSingleZoneRedirect(zid, name, acc);
    });
  });
}

function updateSelectAllCheckbox() {
  const selectAll = document.getElementById('selectAllCheckbox');
  if (!selectAll) return;
  const filtered = getFilteredDomains();
  if (filtered.length === 0) {
    selectAll.checked = false;
    return;
  }
  const allSelected = filtered.every(d => state.selectedZoneIds.has(d.id));
  selectAll.checked = allSelected;
}

function updateSelectedCountDisplay() {
  const info = document.getElementById('tableInfoText');
  const filtered = getFilteredDomains();
  if (info) {
    info.textContent = `Menampilkan ${filtered.length} domain (Terpilih: ${state.selectedZoneIds.size})`;
  }
  const copyBadge = document.getElementById('copySelectedCount');
  if (copyBadge) {
    copyBadge.textContent = state.selectedZoneIds.size.toLocaleString();
  }
}

// Copy Domain Functions
async function copyDomainsList(domainNames, toastMsg) {
  const uniqueNames = Array.from(new Set((domainNames || []).filter(Boolean)));
  if (uniqueNames.length === 0) {
    showToast('Tidak ada domain untuk disalin.', 'warning');
    return;
  }
  const text = uniqueNames.join('\n');
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    showToast(toastMsg || `${uniqueNames.length} domain berhasil disalin ke clipboard!`, 'success');
  } catch (err) {
    showToast('Gagal menyalin ke clipboard: ' + err.message, 'error');
  }
}

function copySelectedDomains() {
  if (state.selectedZoneIds.size === 0) {
    showToast('Silakan centang satu atau beberapa domain pada tabel terlebih dahulu.', 'warning');
    return;
  }
  const selectedNames = state.domains.filter(d => state.selectedZoneIds.has(d.id)).map(d => d.name);
  copyDomainsList(selectedNames, `${selectedNames.length} domain terpilih disalin ke clipboard!`);
}

function copyFilteredDomains() {
  const filtered = getFilteredDomains();
  if (!filtered || filtered.length === 0) {
    showToast('Tidak ada domain pada daftar yang sedang tampil.', 'warning');
    return;
  }
  const names = filtered.map(d => d.name);
  copyDomainsList(names, `${names.length} domain dari daftar yang tampil disalin ke clipboard!`);
}

// Target Explorer Modal Functions
function openTargetExplorerModal() {
  const searchInput = document.getElementById('targetExplorerSearchInput');
  if (searchInput) searchInput.value = '';
  renderTargetExplorerTable();
  openModal('modalTargetExplorer');
}

function renderTargetExplorerTable() {
  const tbody = document.getElementById('targetExplorerTableBody');
  if (!tbody) return;

  const searchInput = document.getElementById('targetExplorerSearchInput');
  const query = (searchInput ? searchInput.value : '').trim().toLowerCase();
  const targetMapCount = {};

  state.domains.forEach(d => {
    const zid = d.id;
    const name = (d.name || '').toLowerCase();
    const chk = state.redirectChecks[name];
    const isLive = chk && Boolean(
      chk.has_redirect ||
      (chk.hops && chk.hops > 0) ||
      (chk.target_url && chk.target_url.trim()) ||
      [301, 302, 303, 307, 308].includes(chk.status_code)
    );

    const rawTarget = isLive
      ? (chk.final_url || chk.target_url)
      : (state.targets[zid] || state.targets[name] || '');

    if (rawTarget && typeof rawTarget === 'string' && rawTarget.trim()) {
      const host = extractCleanHost(rawTarget);
      if (host) {
        if (!targetMapCount[host]) {
          targetMapCount[host] = { host: host, sampleUrl: rawTarget.trim(), count: 0 };
        }
        targetMapCount[host].count++;
      }
    }
  });

  let sortedTargets = Object.values(targetMapCount).sort((a, b) => b.count - a.count);
  if (query) {
    sortedTargets = sortedTargets.filter(item => matchesTargetDestination(item.sampleUrl, query) || item.host.includes(query));
  }

  tbody.innerHTML = '';
  if (sortedTargets.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--text-muted); padding: 24px;">Tidak ada domain target tujuan yang ditemukan.</td></tr>`;
    return;
  }

  let html = '';
  sortedTargets.forEach((item, idx) => {
    html += `
      <tr>
        <td style="text-align: center; color: var(--text-muted);">${idx + 1}</td>
        <td>
          <div class="domain-text domain-copyable" data-copy-domain="${escapeHtml(item.host)}" title="Klik untuk copy ${escapeHtml(item.host)}">${escapeHtml(item.host)}</div>
          <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); margin-top: 2px;">${escapeHtml(item.sampleUrl)}</div>
        </td>
        <td style="text-align: center;">
          <span style="display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; background: rgba(52, 211, 153, 0.15); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.3);">
            ${item.count.toLocaleString()} domain
          </span>
        </td>
        <td style="text-align: right;">
          <button class="btn btn-sm btn-action-filter-target" data-host="${escapeHtml(item.host)}" style="padding: 3px 8px; font-size: 11px;">
            Filter
          </button>
        </td>
      </tr>
    `;
  });
  tbody.innerHTML = html;

  tbody.querySelectorAll('.btn-action-filter-target').forEach(btn => {
    btn.addEventListener('click', () => {
      const host = btn.getAttribute('data-host');
      selectTargetFromExplorer(host);
    });
  });
}

function selectTargetFromExplorer(host) {
  closeModal('modalTargetExplorer');
  const targetInput = document.getElementById('searchTargetInput');
  if (targetInput) targetInput.value = host;
  state.targetFilter = host;
  state.currentPage = 1;
  renderDomainsTable();
  showToast(`Menampilkan domain yang mengarah ke '${host}'`, 'info');
}

function filterByTargetDestination(rawUrl) {
  if (!rawUrl || rawUrl === '-') return;
  const host = extractCleanHost(rawUrl);
  if (!host) return;
  const targetInput = document.getElementById('searchTargetInput');
  if (targetInput) targetInput.value = host;
  state.targetFilter = host;
  state.currentPage = 1;
  renderDomainsTable();
  showToast(`Memfilter domain yang mengarah ke '${host}'`, 'info');
}

function initRedirectEventListeners() {
  // Target Explorer Button
  document.getElementById('btnOpenTargetExplorer')?.addEventListener('click', openTargetExplorerModal);

  // Target Explorer Search Input
  document.getElementById('targetExplorerSearchInput')?.addEventListener('input', renderTargetExplorerTable);

  // Copy Selected Domains
  document.getElementById('btnCopySelectedDomains')?.addEventListener('click', copySelectedDomains);

  // Copy Filtered Domains
  document.getElementById('btnCopyFilteredDomains')?.addEventListener('click', copyFilteredDomains);

  // Target Search Input
  document.getElementById('searchTargetInput')?.addEventListener('input', (e) => {
    state.targetFilter = e.target.value.trim();
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Clear Target Search Button
  document.getElementById('clearTargetSearchBtn')?.addEventListener('click', () => {
    const input = document.getElementById('searchTargetInput');
    if (input) input.value = '';
    state.targetFilter = '';
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Reset Target Filter Button
  document.getElementById('btnResetTargetFilter')?.addEventListener('click', () => {
    const input = document.getElementById('searchTargetInput');
    if (input) input.value = '';
    state.targetFilter = '';
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Account Filter Select
  document.getElementById('accountFilterSelect')?.addEventListener('change', (e) => {
    state.accountFilter = e.target.value;
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Search input
  document.getElementById('domainSearchInput')?.addEventListener('input', (e) => {
    state.searchQuery = e.target.value.trim();
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Status Filter
  document.getElementById('statusFilterSelect')?.addEventListener('change', (e) => {
    state.statusFilter = e.target.value;
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Page Size
  document.getElementById('pageSizeSelect')?.addEventListener('change', (e) => {
    state.pageSize = e.target.value;
    state.currentPage = 1;
    renderDomainsTable();
  });

  // Select All Checkbox
  document.getElementById('selectAllCheckbox')?.addEventListener('change', (e) => {
    const checked = e.target.checked;
    const filtered = getFilteredDomains();
    filtered.forEach(d => {
      if (checked) {
        state.selectedZoneIds.add(d.id);
      } else {
        state.selectedZoneIds.delete(d.id);
      }
    });
    renderDomainsTable();
  });

  // Pagination buttons
  document.getElementById('btnPrevPage')?.addEventListener('click', () => {
    if (state.currentPage > 1) {
      state.currentPage--;
      renderDomainsTable();
    }
  });

  document.getElementById('btnNextPage')?.addEventListener('click', () => {
    const filtered = getFilteredDomains();
    const size = state.pageSize === 'all' ? filtered.length : parseInt(state.pageSize, 10);
    const totalPages = Math.max(1, Math.ceil(filtered.length / size));
    if (state.currentPage < totalPages) {
      state.currentPage++;
      renderDomainsTable();
    }
  });

  // Quick Trace
  document.getElementById('btnQuickTrace')?.addEventListener('click', () => {
    const dom = document.getElementById('quickTraceInput')?.value.trim();
    if (dom) quickTraceDomain(dom);
  });

  document.getElementById('quickTraceInput')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const dom = e.target.value.trim();
      if (dom) quickTraceDomain(dom);
    }
  });

  // Modals trigger
  document.getElementById('btnOpenSingleModal')?.addEventListener('click', () => {
    openModal('modalSingleRedirect');
  });

  document.getElementById('btnOpenBulkModal')?.addEventListener('click', () => {
    const gt = document.getElementById('bulkGlobalTargetInput');
    const ci = document.getElementById('bulkCustomItemsInput');
    const fp = document.getElementById('bulkForeignRulePolicySelect');
    if (gt) gt.value = '';
    if (ci) ci.value = '';
    if (fp) fp.value = 'skip';
    openModal('modalBulkRedirect');
  });

  // Toolbar: Ganti IP & Subdomain langsung dari tabel Redirect
  document.getElementById('btnRedirectBulkUpdateIp')?.addEventListener('click', () => {
    const selectedNames = [];
    state.selectedZoneIds.forEach(zid => {
      const d = (state.domains || []).find(x => x.id === zid);
      if (d && d.name) selectedNames.push(d.name);
    });
    const ta = document.getElementById('pilotUpdateIpInput');
    if (ta && selectedNames.length > 0) ta.value = selectedNames.join('\n');
    openModal('modalPilotUpdateIp');
  });

  document.getElementById('btnRedirectBulkSubdomain')?.addEventListener('click', () => {
    const selectedNames = [];
    state.selectedZoneIds.forEach(zid => {
      const d = (state.domains || []).find(x => x.id === zid);
      if (d && d.name) selectedNames.push(d.name);
    });
    const rootsInput = document.getElementById('pilotSubGenRoots');
    if (rootsInput && selectedNames.length > 0) rootsInput.value = selectedNames.join(', ');
    openModal('modalPilotSubdomains');
  });

  // Single Redirect Submit
  document.getElementById('btnSubmitSingleRedirect')?.addEventListener('click', submitSingleRedirect);

  // Bulk Redirect Submit
  document.getElementById('btnSubmitBulkRedirect')?.addEventListener('click', submitBulkRedirect);

  // Direct Live Check All
  document.getElementById('btnCheckLiveAll')?.addEventListener('click', startLiveCheckAll);

  // Delete Bulk Redirects
  document.getElementById('btnDeleteBulkRedirects')?.addEventListener('click', submitDeleteBulkRedirects);

  // Clean Cache
  document.getElementById('btnCleanCacheRedirect')?.addEventListener('click', () => {
    showActionConfirmation({
      title: 'Bersihkan Cache Domain Yatim',
      summary: 'Apakah Anda yakin ingin membersihkan data cache lama yang domainnya sudah tidak ada di Cloudflare?',
      warning: 'Domain yang sudah dihapus dari Cloudflare akan dihilangkan dari tabel cache lokal.',
      confirmText: 'Ya, Bersihkan Cache',
      confirmClass: 'btn-danger',
      onConfirm: async () => {
        try {
          const res = await fetch('/api/domains/clean-cache', { method: 'POST' });
          const data = await res.json();
          if (res.ok) {
            showToast(`Cache dibersihkan: ${data.removed} domain yatim dihapus.`, 'success');
            loadCachedDomains();
          } else {
            showToast(data.error || 'Gagal membersihkan cache.', 'error');
          }
        } catch (err) {
          showToast(`Error: ${err.message}`, 'error');
        }
      }
    });
  });
}

async function quickTraceDomain(domain) {
  const box = document.getElementById('quickTraceResult');
  if (!box) return;

  box.style.display = 'block';
  box.innerHTML = `<span style="color: var(--text-muted);">Melacak live redirect untuk <strong>${escapeHtml(domain)}</strong>...</span>`;

  try {
    const res = await fetch('/api/redirect/trace-single', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await res.json();
    if (data.has_redirect) {
      const hopsBadge = data.is_multiple
        ? `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Multiple (${data.hops}x)</span></span>`
        : `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Normal (1x)</span></span>`;
      box.innerHTML = `${hopsBadge} Status: <strong>${data.status_code}</strong> &rarr; Target: <span style="color: var(--text-primary); font-family: var(--font-mono);">${escapeHtml(data.target_url)}</span>`;
    } else {
      box.innerHTML = `<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Direct 200</span></span> Status: <strong>${data.status_code || 200} OK</strong>`;
    }
    // Update local cache
    state.redirectChecks[domain.toLowerCase()] = data;
    // Update local cache (including clearing stale target when Direct 200)
    const domKey = domain.toLowerCase();
    const matchedZone = (state.domains || []).find(d => (d.name || '').toLowerCase() === domKey);
    const matchedZid = matchedZone ? matchedZone.id : null;
    state.redirectChecks[domKey] = data;
    if (data.has_redirect && data.target_url) {
      state.targets[domain.toLowerCase()] = data.target_url;
      state.targets[domKey] = data.target_url;
      if (matchedZid) state.targets[matchedZid] = data.target_url;
    } else if (!data.error) {
      delete state.targets[domKey];
      if (matchedZid) delete state.targets[matchedZid];
    }
    renderDomainsTable();
    if (typeof updateRedirectKpis === 'function') updateRedirectKpis();
  } catch (err) {
    box.innerHTML = `<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Error Lacak</span></span> ${escapeHtml(err.message)}`;
  }
}

async function submitSingleRedirect() {
  const source = document.getElementById('singleSourceInput')?.value.trim();
  const target = document.getElementById('singleTargetInput')?.value.trim();
  const coverage = document.getElementById('singleCoverageSelect')?.value || 'all';

  if (!source || !target) {
    showToast('Domain asal dan target pengalihan wajib diisi!', 'warning');
    return;
  }

  // Find zone_id
  const matching = state.domains.find(d => (d.name || '').toLowerCase() === source.toLowerCase());
  const zone_id = matching ? matching.id : '';
  const account_id = matching ? matching.account_id : null;

  showToast(`Menerapkan redirect 301 untuk ${source}...`, 'info');
  try {
    const singlePayload = {
      zone_id,
      source,
      target,
      coverage,
      preserve_path: false,
      account_id,
      foreign_rule_policy: 'skip',
    };
    const res = await fetch('/api/redirect/single', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(singlePayload),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(`Redirect berhasil dipasang untuk ${source}! Memverifikasi live respon...`, 'success');
      closeModal('modalSingleRedirect');
      loadCachedDomains();
      setTimeout(() => {
        startLiveCheckForDomains([source], `Memverifikasi live HTTP 301 untuk ${source}...`);
      }, 800);
    } else if (res.status === 409 && data.conflict) {
      closeModal('modalSingleRedirect');
      openForeignConflictModal([{
        zone_id: data.zone_id || zone_id,
        account_id: data.account_id || account_id,
        source: data.domain || source,
        target: data.target_url || target,
        foreign_rules: data.foreign_rules || [],
      }], 'single', singlePayload);
    } else {
      showToast(data.error || 'Gagal memasang redirect', 'error');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

async function submitBulkRedirect() {
  const globalTarget = document.getElementById('bulkGlobalTargetInput')?.value.trim();
  const customLines = document.getElementById('bulkCustomItemsInput')?.value.trim();
  const foreignPolicy = document.getElementById('bulkForeignRulePolicySelect')?.value || 'skip';

  const items = [];

  // If custom lines entered
  if (customLines) {
    const lines = customLines.split('\n');
    for (const line of lines) {
      const parts = line.split(/[,\s\t]+/).map(s => s.trim()).filter(Boolean);
      if (parts.length >= 2) {
        items.push({ source: parts[0], target: parts[1] });
      } else if (parts.length === 1 && globalTarget) {
        items.push({ source: parts[0], target: globalTarget });
      }
    }
  } else if (globalTarget && state.selectedZoneIds.size > 0) {
    // From selected checkboxes
    state.selectedZoneIds.forEach(zid => {
      const d = state.domains.find(x => x.id === zid);
      if (d) {
        items.push({ zone_id: zid, source: d.name, target: globalTarget, account_id: d.account_id });
      }
    });
  }

  if (items.length === 0) {
    showToast('Tentukan domain asal dan target URL (pilih domain atau tempel baris redirect)!', 'warning');
    return;
  }

  const executeBulk = async () => {
    closeModal('modalBulkRedirect');
    showToast(`Memulai Bulk Redirect untuk ${items.length} domain...`, 'info');
    showRedirectProgress(`Mempersiapkan redirect ${items.length} domain...`, 0, items.length);

    try {
      const res = await fetch('/api/redirect/bulk/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ items, preserve_path: false, foreign_rule_policy: foreignPolicy }),
      });
      const data = await res.json();
      if (res.ok) {
        state.activeBulkRedirectTaskId = data.task_id;
        pollBulkRedirectStatus(data.task_id);
      } else {
        hideRedirectProgress();
        showToast(data.error || 'Gagal memulai bulk redirect', 'error');
      }
    } catch (err) {
      hideRedirectProgress();
      showToast(`Error: ${err.message}`, 'error');
    }
  };

  if (foreignPolicy === 'replace') {
    openConfirmModal({
      title: 'Konfirmasi Paksa Timpa Rule Non-FlareSuite',
      summary: `Anda memilih kebijakan <strong>Paksa Timpa</strong> untuk <strong>${items.length} domain</strong>. Semua rule redirect lama (termasuk rule manual/proyek lain di luar FlareSuite) akan <strong>dihapus permanen</strong> lalu diganti rule 301 FlareSuite baru.`,
      details: ['Lanjutkan hanya jika Anda yakin ingin menimpa seluruh rule lama pada domain-domain tersebut.'],
      btnText: 'Ya, Paksa Timpa Semua',
      onConfirm: executeBulk,
    });
    return;
  }

  await executeBulk();
}

let _foreignConflictCtx = { mode: 'bulk', items: [], meta: {} };

function openForeignConflictModal(conflicts, mode = 'bulk', meta = {}) {
  _foreignConflictCtx = { mode, items: conflicts || [], meta };
  const titleEl = document.getElementById('foreignConflictTitle');
  const tbody = document.getElementById('foreignConflictTableBody');
  const selAll = document.getElementById('foreignConflictSelectAll');
  const btnAppend = document.getElementById('btnForeignConflictAppend');
  const btnReplace = document.getElementById('btnForeignConflictReplace');
  if (!tbody) return;

  if (titleEl) {
    titleEl.textContent = `Konflik Rule Non-FlareSuite (${conflicts.length} Domain Ditahan)`;
  }
  if (selAll) selAll.checked = true;
  if (btnAppend) btnAppend.style.display = mode === 'single' ? 'inline-flex' : 'none';
  if (btnReplace) {
    btnReplace.textContent = mode === 'single'
      ? 'Hapus Rule Asing & Buat 301 Baru'
      : `Hapus Rule Asing & Buat 301 Baru (${conflicts.length})`;
  }

  let html = '';
  conflicts.forEach((c, idx) => {
    const rulesHtml = (c.foreign_rules || []).map(r => {
      const stColor = r.status_code === 302 ? '#f59e0b' : '#38bdf8';
      return `<div style="margin-bottom: 4px; font-size: 12px;">
        <span style="font-weight: 600; color: #fff;">${escapeHtml(r.description || '(Tanpa Nama)')}</span>
        <span style="font-family: var(--font-mono); font-size: 11px; color: ${stColor}; margin-left: 4px;">[${escapeHtml(r.status_code)}]</span>
        <div style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); word-break: break-all;">&rarr; ${escapeHtml(r.destination_url || '-')}</div>
      </div>`;
    }).join('') || '<span style="color: var(--text-muted);">-</span>';

    html += `
      <tr>
        <td style="text-align: center;">
          <input type="checkbox" class="foreign-conflict-cb" data-idx="${idx}" checked>
        </td>
        <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(c.source || '')}" title="Klik untuk copy ${escapeHtml(c.source || '')}">${escapeHtml(c.source || '')}</span></td>
        <td>${rulesHtml}</td>
        <td style="font-family: var(--font-mono); font-size: 12px; color: #34d399; word-break: break-all;">${escapeHtml(c.target || '')}</td>
      </tr>
    `;
  });
  tbody.innerHTML = html;

  const updateReplaceBtnLabel = () => {
    const checkedCount = tbody.querySelectorAll('.foreign-conflict-cb:checked').length;
    if (btnReplace) {
      btnReplace.disabled = checkedCount === 0;
      btnReplace.textContent = mode === 'single'
        ? 'Hapus Rule Asing & Buat 301 Baru'
        : `Hapus Rule Asing & Buat 301 Baru (${checkedCount})`;
    }
  };

  if (selAll) {
    selAll.onchange = () => {
      tbody.querySelectorAll('.foreign-conflict-cb').forEach(cb => { cb.checked = selAll.checked; });
      updateReplaceBtnLabel();
    };
  }
  tbody.querySelectorAll('.foreign-conflict-cb').forEach(cb => {
    cb.onchange = updateReplaceBtnLabel;
  });

  const btnCopy = document.getElementById('btnCopyForeignConflictDomains');
  if (btnCopy) {
    btnCopy.onclick = () => {
      const doms = conflicts.map(x => x.source).filter(Boolean).join('\n');
      copyTextToClipboard(doms, `${conflicts.length} domain konflik disalin ke clipboard!`);
    };
  }

  const runSingleOverride = async (policy) => {
    const p = Object.assign({}, _foreignConflictCtx.meta, { foreign_rule_policy: policy });
    closeModal('modalForeignRuleConflict');
    showToast(`Memproses ${p.source} dengan kebijakan '${policy}'...`, 'info');
    try {
      const res = await fetch('/api/redirect/single', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(p),
      });
      const data = await res.json();
      if (res.ok) {
        showToast(`Redirect 301 berhasil dipasang untuk ${p.source}!`, 'success');
        loadCachedDomains();
        setTimeout(() => startLiveCheckForDomains([p.source], `Memverifikasi live HTTP 301 untuk ${p.source}...`), 800);
      } else {
        showToast(data.error || 'Gagal memasang redirect', 'error');
      }
    } catch (err) {
      showToast(`Error: ${err.message}`, 'error');
    }
  };

  if (btnAppend) {
    btnAppend.onclick = () => runSingleOverride('append');
  }

  if (btnReplace) {
    btnReplace.onclick = async () => {
      if (_foreignConflictCtx.mode === 'single') {
        await runSingleOverride('replace');
        return;
      }
      const selectedItems = [];
      tbody.querySelectorAll('.foreign-conflict-cb:checked').forEach(cb => {
        const c = _foreignConflictCtx.items[Number(cb.dataset.idx)];
        if (c) {
          selectedItems.push({
            zone_id: c.zone_id,
            account_id: c.account_id,
            source: c.source,
            target: c.target,
          });
        }
      });
      if (selectedItems.length === 0) return;

      closeModal('modalForeignRuleConflict');
      showToast(`Menghapus rule asing & memasang 301 baru untuk ${selectedItems.length} domain...`, 'info');
      showRedirectProgress(`Menimpa rule asing (${selectedItems.length} domain)...`, 0, selectedItems.length);
      try {
        const res = await fetch('/api/redirect/bulk/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            items: selectedItems,
            preserve_path: false,
            foreign_rule_policy: 'replace',
          }),
        });
        const data = await res.json();
        if (res.ok) {
          state.activeBulkRedirectTaskId = data.task_id;
          pollBulkRedirectStatus(data.task_id);
        } else {
          hideRedirectProgress();
          showToast(data.error || 'Gagal memproses konflik', 'error');
        }
      } catch (err) {
        hideRedirectProgress();
        showToast(`Error: ${err.message}`, 'error');
      }
    };
  }

  openModal('modalForeignRuleConflict');
}

function pollBulkRedirectStatus(taskId) {
  if (state.bulkRedirectPollTimer) {
    clearInterval(state.bulkRedirectPollTimer);
    state.bulkRedirectPollTimer = null;
  }
  state.activeBulkRedirectTaskId = taskId;

  let isPolling = false;
  let completionNotified = false;

  const cancelFn = async () => {
    try {
      await fetch('/api/redirect/bulk/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_id: taskId })
      });
      showToast('Bulk Redirect sedang dibatalkan...', 'info');
    } catch (e) {}
  };

  state.bulkRedirectPollTimer = setInterval(async () => {
    if (isPolling) return;
    isPolling = true;

    try {
      const res = await fetch(`/api/redirect/bulk/status?task_id=${taskId}`);
      if (!res.ok) return;
      const task = await res.json();

      const current = task.current || 0;
      const total = task.total || 0;
      const curDom = task.current_domain ? ` (${task.current_domain})` : '';

      showRedirectProgress(`Membuat Redirect di Cloudflare${curDom}...`, current, total, cancelFn);

      if (task.status === 'completed') {
        clearInterval(state.bulkRedirectPollTimer);
        state.bulkRedirectPollTimer = null;
        state.activeBulkRedirectTaskId = null;
        const skippedF = task.skipped_foreign || 0;
        const summaryTxt = skippedF > 0
          ? `Bulk Redirect selesai! Sukses: ${task.success || 0}, Ditahan (Rule Asing): ${skippedF}, Gagal: ${task.failed || 0}`
          : `Bulk Redirect selesai! Sukses: ${task.success || 0}, Gagal: ${task.failed || 0}`;
        updateRedirectProgressCompleted(summaryTxt, total, total);
        if (!completionNotified) {
          completionNotified = true;
          showToast(skippedF > 0 ? `${summaryTxt}. Membuka review konflik...` : `Bulk Redirect selesai! Memverifikasi status live HTTP...`, skippedF > 0 ? 'warning' : 'success');
        }
        state.selectedZoneIds.clear();
        updateSelectAllCheckbox();
        updateSelectedCountDisplay();
        const gt = document.getElementById('bulkGlobalTargetInput');
        const ci = document.getElementById('bulkCustomItemsInput');
        if (gt) gt.value = '';
        if (ci) ci.value = '';
        loadCachedDomains();

        if (task.foreign_conflicts && task.foreign_conflicts.length > 0) {
          openForeignConflictModal(task.foreign_conflicts, 'bulk', { preserve_path: Boolean(task.preserve_path) });
        }

        const failedItems = (task.failed_items && task.failed_items.length > 0)
          ? task.failed_items
          : (task.errors || []).map(errStr => {
              const sepIdx = String(errStr).indexOf(':');
              const src = sepIdx > 0 ? String(errStr).slice(0, sepIdx).trim() : String(errStr);
              const rsn = sepIdx > 0 ? String(errStr).slice(sepIdx + 1).trim() : 'Gagal';
              const low = rsn.toLowerCase();
              const cat = (low.includes('tidak ditemukan') || low.includes('tidak terhubung')) ? 'not_found' : 'error';
              return { source: src, target: '-', category: cat, reason: rsn };
            });
        if (failedItems.length > 0) {
          openBulkRedirectReportModal(task, failedItems);
        }

        // Auto trigger direct live check on redirected domains
        const appliedDoms = (task.applied_items || []).map(x => x.source || x.domain).filter(Boolean);
        if (appliedDoms.length > 0) {
          setTimeout(() => {
            startLiveCheckForDomains(appliedDoms, `Memverifikasi live respon 301 (${appliedDoms.length} domain)...`);
          }, 800);
        } else {
          setTimeout(() => hideRedirectProgress(), 4000);
        }
      } else if (task.status === 'error' || task.status === 'cancelled') {
        clearInterval(state.bulkRedirectPollTimer);
        state.bulkRedirectPollTimer = null;
        state.activeBulkRedirectTaskId = null;
        hideRedirectProgress();
        if (!completionNotified) {
          completionNotified = true;
          showToast(task.status === 'cancelled' ? 'Bulk Redirect dibatalkan.' : `Bulk Redirect error: ${task.error || 'Gagal'}`, 'error');
        }
        loadCachedDomains();
      }
    } catch (err) {
      clearInterval(state.bulkRedirectPollTimer);
      state.bulkRedirectPollTimer = null;
      state.activeBulkRedirectTaskId = null;
    } finally {
      isPolling = false;
    }
  }, 700);
}

async function checkAndResumeBulkRedirect() {
  try {
    const res = await fetch('/api/redirect/bulk/status');
    if (res.ok) {
      const task = await res.json();
      if (task.status === 'running') {
        pollBulkRedirectStatus(task.task_id);
      }
    }
  } catch (e) {}

  try {
    const res = await fetch('/api/redirect/delete-bulk/status');
    if (res.ok) {
      const task = await res.json();
      if (task.status === 'running') {
        pollDeleteBulkStatus(task.task_id);
      }
    }
  } catch (e) {}

  try {
    const res = await fetch('/api/redirect/check-live/status');
    if (res.ok) {
      const task = await res.json();
      if (task.status === 'running') {
        pollLiveCheckStatus(task.task_id);
      }
    }
  } catch (e) {}
}

async function startLiveCheckForDomains(domainsList = null, customLabel = null) {
  const doms = domainsList && domainsList.length > 0
    ? domainsList
    : state.domains.map(d => d.name).filter(Boolean);

  if (doms.length === 0) {
    showToast('Belum ada domain untuk dicek.', 'warning');
    return;
  }

  const lbl = customLabel || `Memulai Direct Live HTTP Check untuk ${doms.length} domain...`;
  showToast(lbl, 'info');
  showRedirectProgress(lbl, 0, doms.length);

  try {
    const res = await fetch('/api/redirect/check-live', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domains: doms }),
    });
    const data = await res.json();
    if (res.ok) {
      state.activeLiveCheckTaskId = data.task_id;
      pollLiveCheckStatus(data.task_id);
    } else {
      hideRedirectProgress();
      showToast(data.error || 'Gagal menjalankan live check', 'error');
    }
  } catch (err) {
    hideRedirectProgress();
    showToast(`Error: ${err.message}`, 'error');
  }
}

function startLiveCheckAll() {
  // 1. If user checked specific checkboxes, prioritize checking selected domains
  if (state.selectedDomains && state.selectedDomains.size > 0) {
    const selectedDoms = Array.from(state.selectedDomains);
    return startLiveCheckForDomains(
      selectedDoms,
      `Memulai Direct Live HTTP Check untuk ${selectedDoms.length} domain terpilih...`
    );
  }

  // 2. Otherwise, check only the currently filtered / displayed domains
  const filtered = getFilteredDomains();
  const isFiltered = Boolean(
    (state.searchQuery && state.searchQuery.trim()) ||
    (state.targetFilter && state.targetFilter.trim()) ||
    (state.accountFilter && state.accountFilter !== 'all') ||
    (state.statusFilter && state.statusFilter !== 'all')
  );

  const doms = filtered.map(d => d.name).filter(Boolean);

  if (doms.length === 0) {
    showToast('Tidak ada domain yang cocok dengan filter saat ini.', 'warning');
    return;
  }

  const label = isFiltered
    ? `Memulai Direct Live HTTP Check untuk ${doms.length} domain terfilter...`
    : `Memulai Direct Live HTTP Check untuk seluruh ${doms.length} domain...`;

  return startLiveCheckForDomains(doms, label);
}

function pollLiveCheckStatus(taskId) {
  if (state.liveCheckPollTimer) {
    clearInterval(state.liveCheckPollTimer);
    state.liveCheckPollTimer = null;
  }
  state.activeLiveCheckTaskId = taskId;

  let isPolling = false;
  let completionNotified = false;

  const cancelFn = async () => {
    try {
      await fetch('/api/redirect/check-live/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_id: taskId })
      });
      showToast('Live check sedang dibatalkan...', 'info');
    } catch (e) {}
  };

  state.liveCheckPollTimer = setInterval(async () => {
    if (isPolling) return;
    isPolling = true;

    try {
      const res = await fetch(`/api/redirect/check-live/status?task_id=${taskId}`);
      if (!res.ok) return;
      const task = await res.json();

      const current = task.current || 0;
      const total = task.total || 0;

      showRedirectProgress('Memeriksa live HTTP redirect domain...', current, total, cancelFn);

      if (task.results && Object.keys(task.results).length > 0) {
        Object.assign(state.redirectChecks, task.results);
        for (const [domKey, r] of Object.entries(task.results)) {
          if (r && r.has_redirect && r.target_url) {
            state.targets[domKey] = r.target_url;
          }
        }
        renderDomainsTable();
      }

      if (task.status === 'completed') {
        clearInterval(state.liveCheckPollTimer);
        state.liveCheckPollTimer = null;
        state.activeLiveCheckTaskId = null;
        updateRedirectProgressCompleted(`Selesai! ${total} domain berhasil diverifikasi live.`, total, total);
        if (!completionNotified) {
          completionNotified = true;
          showToast('Direct Live Check selesai! Semua respon berhasil diperbarui.', 'success');
        }
        loadCachedDomains();
        setTimeout(() => hideRedirectProgress(), 4000);
      } else if (task.status === 'error' || task.status === 'cancelled') {
        clearInterval(state.liveCheckPollTimer);
        state.liveCheckPollTimer = null;
        state.activeLiveCheckTaskId = null;
        hideRedirectProgress();
        if (!completionNotified) {
          completionNotified = true;
          showToast(task.status === 'cancelled' ? 'Live check dibatalkan.' : `Live check error: ${task.error || 'Gagal'}`, 'info');
        }
        loadCachedDomains();
      }
    } catch (err) {
      clearInterval(state.liveCheckPollTimer);
      state.liveCheckPollTimer = null;
      state.activeLiveCheckTaskId = null;
    } finally {
      isPolling = false;
    }
  }, 900);
}

async function viewZoneRules(zoneId, domainName) {
  const title = document.getElementById('viewRulesetTitle');
  const body = document.getElementById('viewRulesetBody');
  if (title) title.textContent = `Aturan Redirect Cloudflare: ${domainName}`;
  if (body) body.innerHTML = `<div style="color: var(--text-muted); padding: 20px;">Mengambil aturan redirect dari Cloudflare API...</div>`;

  openModal('modalViewRuleset');

  try {
    const res = await fetch(`/api/redirect/zone-rules?zone_id=${zoneId}`);
    const data = await res.json();
    if (res.ok && data.rules && data.rules.length > 0) {
      let html = '<div style="display: flex; flex-direction: column; gap: 10px;">';
      data.rules.forEach((r, idx) => {
        html += `
          <div style="background: var(--raised); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 12px;">
            <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
              <span style="font-weight: 600; color: #fff;">#${idx + 1} ${escapeHtml(r.description || 'Redirect Rule')}</span>
              <span class="badge ${r.enabled ? 'badge-success' : 'badge-neutral'}">${r.enabled ? 'Aktif' : 'Non-aktif'}</span>
            </div>
            <div style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted); margin-bottom: 6px;">
              Ekspresi: <code>${escapeHtml(r.expression)}</code>
            </div>
            <div style="font-size: 12px; color: var(--accent-blue);">
              Target: <strong>${escapeHtml(r.destination_url)}</strong> (Status: ${r.status_code || 301})
            </div>
          </div>
        `;
      });
      html += '</div>';
      body.innerHTML = html;
    } else {
      body.innerHTML = `<div style="text-align: center; color: var(--text-muted); padding: 30px;">Tidak ada Single Redirect Rules pada domain ini.</div>`;
    }
  } catch (err) {
    body.innerHTML = `<div style="color: var(--negative); padding: 20px;">Gagal mengambil rules: ${escapeHtml(err.message)}</div>`;
  }
}

async function deleteSingleZoneRedirect(zoneId, domainName, accountId) {
  showActionConfirmation({
    title: 'Hapus Aturan Redirect Cloudflare',
    summary: `Apakah Anda yakin ingin menghapus aturan redirect untuk domain <strong>${escapeHtml(domainName)}</strong>?`,
    details: [`Domain: ${domainName}`, `Zone ID: ${zoneId}`],
    warning: 'Aturan dengan label "FlareSuite" akan langsung dihapus. Jika ditemukan aturan Non-FlareSuite (seperti "Redirect" / buatan manual), sistem akan meminta konfirmasi ulang.',
    confirmText: 'Ya, Hapus Redirect',
    confirmClass: 'btn-danger',
    onConfirm: async () => {
      showRedirectProgress(`Menghapus redirect Cloudflare (${domainName})...`, 0, 1);
      try {
        const res = await fetch('/api/redirect/delete-bulk/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            zones: [{ zone_id: zoneId, domain: domainName, account_id: accountId }]
          }),
        });
        const data = await res.json();
        if (res.ok && data.task_id) {
          state.activeDeleteBulkTaskId = data.task_id;
          pollDeleteBulkStatus(data.task_id);
        } else {
          hideRedirectProgress();
          showToast(data.error || 'Gagal menghapus redirect', 'error');
        }
      } catch (err) {
        hideRedirectProgress();
        showToast(`Error: ${err.message}`, 'error');
      }
    }
  });
}

async function submitDeleteBulkRedirects() {
  if (state.selectedZoneIds.size === 0) {
    showToast('Pilih setidaknya 1 domain yang ingin dihapus redirectnya.', 'warning');
    return;
  }

  const zonesToDel = [];
  state.selectedZoneIds.forEach(zid => {
    const d = state.domains.find(x => x.id === zid);
    if (d) {
      zonesToDel.push({ zone_id: zid, domain: d.name, account_id: d.account_id || '' });
    }
  });

  if (zonesToDel.length === 0) {
    showToast('Tidak ada data domain valid yang terpilih.', 'warning');
    return;
  }

  const detailsList = zonesToDel.map(z => z.domain);
  const displayDetails = detailsList.length > 10
    ? [...detailsList.slice(0, 10), `... dan ${detailsList.length - 10} domain lainnya`]
    : detailsList;

  showActionConfirmation({
    title: 'Konfirmasi Hapus Redirect Terpilih',
    summary: `Apakah Anda yakin ingin menghapus seluruh redirect rule untuk <strong>${zonesToDel.length} domain</strong> yang dicentang?`,
    details: displayDetails,
    warning: 'Hanya aturan redirect dengan label "FlareSuite" yang akan dihapus dari Cloudflare. Aturan di luar project FlareSuite akan tetap dipertahankan dengan aman.',
    confirmText: `Ya, Hapus ${zonesToDel.length} Redirect`,
    confirmClass: 'btn-danger',
    onConfirm: async () => {
      showToast(`Mempersiapkan penghapusan redirect untuk ${zonesToDel.length} domain...`, 'info');
      showRedirectProgress(`Menghapus redirect Cloudflare (${zonesToDel[0].domain})...`, 0, zonesToDel.length);

      try {
        const res = await fetch('/api/redirect/delete-bulk/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ zones: zonesToDel }),
        });
        const data = await res.json();
        if (res.ok && data.task_id) {
          state.activeDeleteBulkTaskId = data.task_id;
          pollDeleteBulkStatus(data.task_id);
        } else {
          hideRedirectProgress();
          showToast(data.error || 'Gagal memulai hapus redirect', 'error');
        }
      } catch (err) {
        hideRedirectProgress();
        showToast(`Error: ${err.message}`, 'error');
      }
    }
  });
}

function pollDeleteBulkStatus(taskId) {
  if (state.deleteBulkPollTimer) {
    clearInterval(state.deleteBulkPollTimer);
    state.deleteBulkPollTimer = null;
  }
  state.activeDeleteBulkTaskId = taskId;

  let isPolling = false;
  let completionNotified = false;

  const cancelFn = async () => {
    try {
      await fetch('/api/redirect/delete-bulk/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ task_id: taskId })
      });
      showToast('Penghapusan redirect sedang dibatalkan...', 'info');
    } catch (e) {}
  };

  state.deleteBulkPollTimer = setInterval(async () => {
    if (isPolling) return;
    isPolling = true;

    try {
      const res = await fetch(`/api/redirect/delete-bulk/status?task_id=${taskId}`);
      if (!res.ok) return;
      const task = await res.json();

      const current = task.current || 0;
      const total = task.total || 0;
      const curDom = task.current_domain ? ` (${task.current_domain})` : '';

      showRedirectProgress(`Menghapus Redirect Cloudflare${curDom}...`, current, total, cancelFn);

      if (task.status === 'completed') {
        clearInterval(state.deleteBulkPollTimer);
        state.deleteBulkPollTimer = null;
        state.activeDeleteBulkTaskId = null;
        const foreignList = task.foreign_conflicts || [];
        const delCount = task.deleted_rules_count || 0;
        const summaryTxt = foreignList.length > 0
          ? `Selesai! ${delCount} rule FlareSuite dihapus, ${foreignList.length} domain memiliki rule Non-FlareSuite.`
          : `Selesai! ${delCount} redirect rules berhasil dihapus (${total} domain).`;
        updateRedirectProgressCompleted(summaryTxt, total, total);
        if (!completionNotified) {
          completionNotified = true;
          showToast(summaryTxt, foreignList.length > 0 ? 'warning' : 'success');
        }
        state.selectedZoneIds.clear();
        updateSelectAllCheckbox();
        updateSelectedCountDisplay();
        const gt = document.getElementById('bulkGlobalTargetInput');
        const ci = document.getElementById('bulkCustomItemsInput');
        if (gt) gt.value = '';
        if (ci) ci.value = '';
        loadCachedDomains();
        setTimeout(() => hideRedirectProgress(), 3500);

        if (foreignList.length > 0) {
          const detailLines = [];
          foreignList.forEach(item => {
            (item.foreign_rules || []).forEach(fr => {
              const rName = fr.description || '(Tanpa Nama)';
              const rDest = fr.destination_url || '-';
              detailLines.push(`${item.domain} — Rule: "${rName}" [${fr.status_code || 301}] → ${rDest}`);
            });
          });
          const zonesRetry = foreignList.map(item => ({
            zone_id: item.zone_id,
            domain: item.domain,
            account_id: item.account_id || ''
          }));
          showActionConfirmation({
            title: 'Konfirmasi Hapus Rule Non-FlareSuite',
            summary: `Ditemukan aturan redirect <strong>di luar FlareSuite</strong> pada <strong>${foreignList.length} domain</strong> (judul rule bukan "FlareSuite"). Apakah Anda ingin menghapus aturan tersebut juga?`,
            details: detailLines,
            warning: 'PERHATIAN: Aturan di atas bukan dibuat oleh FlareSuite (misal: berjudul "Redirect" atau buatan manual di Cloudflare). Pastikan Anda benar-benar ingin menghapusnya.',
            confirmText: `Ya, Hapus Rule Asing (${foreignList.length} Domain)`,
            confirmClass: 'btn-danger',
            onConfirm: async () => {
              showRedirectProgress(`Menghapus rule Non-FlareSuite (${zonesRetry[0].domain})...`, 0, zonesRetry.length);
              try {
                const res2 = await fetch('/api/redirect/delete-bulk/start', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ zones: zonesRetry, include_foreign: true }),
                });
                const d2 = await res2.json();
                if (res2.ok && d2.task_id) {
                  state.activeDeleteBulkTaskId = d2.task_id;
                  pollDeleteBulkStatus(d2.task_id);
                } else {
                  hideRedirectProgress();
                  showToast(d2.error || 'Gagal menghapus rule asing', 'error');
                }
              } catch (err2) {
                hideRedirectProgress();
                showToast(`Error: ${err2.message}`, 'error');
              }
            }
          });
        }
      } else if (task.status === 'error' || task.status === 'cancelled') {
        clearInterval(state.deleteBulkPollTimer);
        state.deleteBulkPollTimer = null;
        state.activeDeleteBulkTaskId = null;
        hideRedirectProgress();
        if (!completionNotified) {
          completionNotified = true;
          showToast(task.status === 'cancelled' ? 'Hapus redirect dibatalkan.' : `Hapus redirect error: ${task.error || 'Gagal'}`, task.status === 'cancelled' ? 'info' : 'error');
        }
        loadCachedDomains();
      }
    } catch (err) {
      clearInterval(state.deleteBulkPollTimer);
      state.deleteBulkPollTimer = null;
      state.activeDeleteBulkTaskId = null;
    } finally {
      isPolling = false;
    }
  }, 700);
}

// ==========================================
// MODULE 2: FLAREPILOT LOGIC & QUEUE SYSTEM
// ==========================================

function initPilotEventListeners() {
  // Clear Input
  document.getElementById('btnPilotClearInput')?.addEventListener('click', () => {
    const el = document.getElementById('pilotDomainsInput');
    if (el) el.value = '';
    showToast('Kotak input domain dibersihkan.', 'info');
  });

  // Load to Queue
  document.getElementById('btnPilotLoadQueue')?.addEventListener('click', loadPilotDomainsToQueue);

  // Clear Queue
  document.getElementById('btnPilotClearQueue')?.addEventListener('click', () => {
    if (!state.pilotQueue || state.pilotQueue.length === 0) {
      showToast('Antrian domain sudah kosong.', 'info');
      return;
    }
    showActionConfirmation({
      title: 'Kosongkan Antrian FlarePilot',
      summary: `Apakah Anda yakin ingin mengosongkan <strong>${state.pilotQueue.length} domain</strong> dari antrian saat ini?`,
      warning: 'Seluruh daftar domain di tabel antrian akan dibersihkan.',
      confirmText: 'Ya, Kosongkan Antrian',
      confirmClass: 'btn-danger',
      onConfirm: async () => {
        state.pilotQueue = [];
        const progBox = document.getElementById('pilotProgressBox');
        if (progBox) progBox.style.display = 'none';
        try {
          await fetch('/api/pilot/task/clear', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({})
          });
        } catch (e) {}
        renderPilotQueueTable();
        showToast('Antrian Pointer Domain telah dikosongkan.', 'info');
      }
    });
  });

  // Action: Point Domain IP
  document.getElementById('btnPilotPointIp')?.addEventListener('click', () => {
    if (!state.pilotQueue || state.pilotQueue.length === 0) {
      showToast('Antrian domain kosong! Masukkan domain dan klik "Masukkan ke Antrian Domain" terlebih dahulu.', 'warning');
      return;
    }

    const pendingItems = getPendingPilotQueueItems();
    if (pendingItems.length === 0) {
      showToast('Semua domain di antrian sudah berstatus Sukses. Tambahkan domain baru atau edit IP jika ingin memproses ulang.', 'info');
      return;
    }

    const missingIp = pendingItems.filter(q => !q.ip || !q.ip.trim());
    if (missingIp.length > 0) {
      showToast(`Ada ${missingIp.length} domain tanpa Target IP! Atur Target IP default atau edit per domain.`, 'warning');
      return;
    }

    const skippedOk = state.pilotQueue.length - pendingItems.length;
    const skipNote = skippedOk > 0 ? ` (${skippedOk} domain yang sudah Sukses dilewati)` : '';
    const details = pendingItems.map(q => `${q.domain} -> ${q.ip} (${q.profile || 'auto'}${q.proxied ? ', Proxy' : ''})`);
    showActionConfirmation({
      title: 'Konfirmasi Pointing IP (A Record)',
      summary: `Anda akan menjalankan <strong>Pointing IP</strong> untuk <strong>${pendingItems.length} domain</strong>${skipNote}.`,
      details: details,
      warning: 'Perubahan A Record di Cloudflare akan langsung diterapkan secara live dan mengarahkan trafik domain ke IP tujuan.',
      confirmText: `Ya, Jalankan Pointing (${pendingItems.length} Domain)`,
      confirmClass: 'btn-primary',
      onConfirm: () => executePilotOperation('point_ip')
    });
  });

  // Action: Bulk Add Zones
  document.getElementById('btnPilotAddZones')?.addEventListener('click', () => {
    if (!state.pilotQueue || state.pilotQueue.length === 0) {
      showToast('Antrian domain kosong! Masukkan domain dan klik "Masukkan ke Antrian Domain" terlebih dahulu.', 'warning');
      return;
    }

    const pendingItems = getPendingPilotQueueItems();
    if (pendingItems.length === 0) {
      showToast('Semua domain di antrian sudah berstatus Sukses.', 'info');
      return;
    }

    const details = pendingItems.map(q => `${q.domain} (${q.profile || 'auto'})`);
    showActionConfirmation({
      title: 'Konfirmasi Bulk Add Zones',
      summary: `Anda akan mendaftarkan <strong>${pendingItems.length} zone/domain baru</strong> ke akun Cloudflare.`,
      details: details,
      warning: 'Zone baru akan dibuat di Cloudflare. Pastikan domain belum terdaftar pada akun lain.',
      confirmText: `Ya, Daftarkan Zones (${pendingItems.length} Domain)`,
      confirmClass: 'btn-primary',
      onConfirm: () => executePilotOperation('add_zones')
    });
  });

  // Action: Set SSL Flexible Saja
  document.getElementById('btnPilotSetSslOnly')?.addEventListener('click', () => {
    if (!state.pilotQueue || state.pilotQueue.length === 0) {
      showToast('Antrian domain kosong! Masukkan domain dan klik "Masukkan ke Antrian Domain" terlebih dahulu.', 'warning');
      return;
    }

    const pendingItems = getPendingPilotQueueItems();
    if (pendingItems.length === 0) {
      showToast('Semua domain di antrian sudah berstatus Sukses.', 'info');
      return;
    }

    showActionConfirmation({
      title: 'Konfirmasi Pengaturan SSL Cloudflare',
      summary: `Ubah mode SSL ke <strong>Flexible</strong> dan aktifkan <strong>Always Use HTTPS</strong> untuk <strong>${pendingItems.length} domain</strong> di antrian?`,
      details: pendingItems.map(q => q.domain),
      warning: 'Konfigurasi SSL seluruh zone terkait di Cloudflare akan diperbarui.',
      confirmText: 'Ya, Terapkan SSL',
      confirmClass: 'btn-primary',
      onConfirm: () => executePilotOperation('set_ssl')
    });
  });

  // Action: Ekstrak Nameservers
  document.getElementById('btnPilotExtractNs')?.addEventListener('click', () => {
    if (!state.pilotQueue || state.pilotQueue.length === 0) {
      showToast('Antrian domain kosong! Masukkan domain dan klik "Masukkan ke Antrian Domain" terlebih dahulu.', 'warning');
      return;
    }

    const pendingItems = getPendingPilotQueueItems();
    if (pendingItems.length === 0) {
      showToast('Semua domain di antrian sudah berstatus Sukses.', 'info');
      return;
    }

    showActionConfirmation({
      title: 'Konfirmasi Ekstrak Nameservers',
      summary: `Ambil data Nameserver resmi Cloudflare untuk <strong>${pendingItems.length} domain</strong> di antrian?`,
      details: pendingItems.map(q => q.domain),
      warning: 'Sistem akan mengecek zone Cloudflare dan mengambil NS resmi untuk setiap domain.',
      confirmText: 'Ya, Ambil Nameservers',
      confirmClass: 'btn-primary',
      onConfirm: () => executePilotOperation('nameservers')
    });
  });

  // Copy NS & Export
  document.getElementById('btnPilotCopyNs')?.addEventListener('click', copyPilotNameservers);

  // Open Classic FlarePilot Modals (Bulk Subdomain, Ganti IP Massal, Cek IP & Akun CF)
  document.getElementById('btnPilotOpenSubdomains')?.addEventListener('click', () => {
    const globalIp = document.getElementById('pilotGlobalIpInput')?.value?.trim() || '';
    const subIp = document.getElementById('pilotSubDefaultIp');
    if (subIp && !subIp.value.trim() && globalIp) subIp.value = globalIp;
    document.getElementById('modalPilotSubdomains')?.classList.add('open');
  });

  document.getElementById('btnPilotOpenUpdateIp')?.addEventListener('click', () => {
    const globalIp = document.getElementById('pilotGlobalIpInput')?.value?.trim() || '';
    const updIp = document.getElementById('pilotUpdateIpDefault');
    if (updIp && !updIp.value.trim() && globalIp) updIp.value = globalIp;
    document.getElementById('modalPilotUpdateIp')?.classList.add('open');
  });

  document.getElementById('btnPilotOpenCheckIp')?.addEventListener('click', () => {
    document.getElementById('modalPilotCheckIp')?.classList.add('open');
  });

  // Bulk Subdomain: Prefix Generator & Execution
  document.getElementById('btnPilotSubGenerate')?.addEventListener('click', () => {
    const prefRaw = document.getElementById('pilotSubGenPrefixes')?.value || '';
    const rootRaw = document.getElementById('pilotSubGenRoots')?.value || '';
    const prefixes = prefRaw.split(/[\s,;]+/).map(s => s.trim().toLowerCase().replace(/^\.+|\.+$/g, '')).filter(Boolean);
    const roots = rootRaw.split(/[\s,;]+/).map(s => s.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]).filter(Boolean);
    if (!prefixes.length || !roots.length) {
      showToast('Isi prefix dan domain induk terlebih dahulu.', 'warning');
      return;
    }
    const ta = document.getElementById('pilotSubdomainsInput');
    const existing = new Set((ta.value || '').split(/\r?\n/).map(l => l.trim().toLowerCase()).filter(Boolean));
    let added = 0;
    const lines = ta.value.trim() ? ta.value.trim().split(/\r?\n/) : [];
    roots.forEach(r => {
      prefixes.forEach(p => {
        const sub = `${p}.${r}`;
        if (!existing.has(sub)) {
          existing.add(sub);
          lines.push(sub);
          added++;
        }
      });
    });
    ta.value = lines.join('\n');
    showToast(`Berhasil generate ${added} subdomain.`, 'success');
  });

  document.getElementById('btnPilotSubClear')?.addEventListener('click', () => {
    const ta = document.getElementById('pilotSubdomainsInput');
    if (ta) ta.value = '';
    const tbody = document.getElementById('pilotSubResultsBody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 24px;">Hasil pembuatan subdomain akan muncul di sini.</td></tr>';
  });

  document.getElementById('btnPilotRunSubdomains')?.addEventListener('click', runPilotBulkSubdomains);

  // Bulk Update IP
  document.getElementById('btnPilotUpdateIpClear')?.addEventListener('click', () => {
    const ta = document.getElementById('pilotUpdateIpInput');
    if (ta) ta.value = '';
    const tbody = document.getElementById('pilotUpdateIpResultsBody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 24px;">Hasil perubahan IP akan muncul di sini.</td></tr>';
  });

  document.getElementById('btnPilotRunUpdateIp')?.addEventListener('click', runPilotBulkUpdateIp);

  // Cek IP & Akun CF
  document.getElementById('btnPilotRunCheckIp')?.addEventListener('click', runPilotCheckIp);
  document.getElementById('btnPilotCheckIpCopy')?.addEventListener('click', copyPilotCheckIpResults);
  document.getElementById('btnPilotCheckIpExport')?.addEventListener('click', exportPilotCheckIpCsv);
  document.getElementById('btnPilotExportResults')?.addEventListener('click', exportPilotResultsCsv);
  document.getElementById('btnPilotCancelTask')?.addEventListener('click', cancelPilotTask);
}

function loadPilotDomainsToQueue() {
  const raw = document.getElementById('pilotDomainsInput')?.value.trim() || '';
  if (!raw) {
    showToast('Ketik atau tempel setidaknya 1 domain pada kotak input terlebih dahulu.', 'warning');
    return;
  }

  const globalIp = document.getElementById('pilotGlobalIp')?.value.trim() || '';
  const profile = document.getElementById('pilotProfileSelect')?.value || 'auto';
  const proxied = document.getElementById('pilotProxiedCheck')?.checked ?? true;
  const pointWww = document.getElementById('pilotPointWwwCheck')?.checked ?? true;

  const lines = raw.split('\n');
  const existingSet = new Set((state.pilotQueue || []).map(q => q.domain.toLowerCase()));
  let addedCount = 0;

  if (!state.pilotQueue) state.pilotQueue = [];

  lines.forEach(line => {
    const trimmed = line.trim();
    if (!trimmed) return;

    // Support comma or whitespace separated: domain.com, 1.2.3.4 or domain.com 1.2.3.4
    const parts = trimmed.split(/[,\s\t]+/).filter(Boolean);
    const domain = parts[0].replace(/^(https?:\/\/)?(www\.)?/i, '').replace(/\/.*$/, '').toLowerCase().trim();
    if (!domain || !domain.includes('.')) return;

    if (existingSet.has(domain)) return; // prevent duplicate in same queue

    const lineIp = parts.length >= 2 ? parts[1].trim() : '';
    const targetIp = lineIp || globalIp;

    state.pilotQueue.push({
      domain: domain,
      ip: targetIp,
      profile: profile,
      proxied: proxied,
      point_www: pointWww,
      status: 'pending',
      detail: 'Menunggu perintah eksekusi',
      nameservers: []
    });
    existingSet.add(domain);
    addedCount++;
  });

  renderPilotQueueTable();

  if (addedCount > 0) {
    showToast(`Berhasil menambahkan ${addedCount} domain ke antrian! Total antrian: ${state.pilotQueue.length}`, 'success');
  } else {
    showToast('Tidak ada domain baru yang ditambahkan (mungkin sudah ada di antrian atau format salah).', 'info');
  }
}

function renderPilotQueueTable() {
  const tbody = document.getElementById('pilotQueueTableBody');
  const countBadge = document.getElementById('pilotQueueCountBadge');
  const btnCopyNs = document.getElementById('btnPilotCopyNs');
  const btnExport = document.getElementById('btnPilotExportResults');

  const queue = state.pilotQueue || [];

  if (countBadge) {
    countBadge.textContent = `${queue.length} Domain`;
  }

  if (queue.length === 0) {
    if (tbody) {
      tbody.innerHTML = `
        <tr>
          <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 50px;">
            <div style="font-weight: 600; font-size: 13px; color: #fff;">Antrian Domain Kosong</div>
            <div style="font-size: 11px; margin-top: 4px;">Ketik atau tempel daftar domain pada panel sebelah kiri, lalu klik <strong>Masukkan ke Antrian Domain</strong>.</div>
          </td>
        </tr>
      `;
    }
    if (btnCopyNs) btnCopyNs.disabled = true;
    if (btnExport) btnExport.disabled = true;
    return;
  }

  let hasAnyResult = false;
  let html = '';

  queue.forEach((item, idx) => {
    let statusBadge = '';
    if (item.status === 'pending') {
      statusBadge = '<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">Menunggu</span></span>';
    } else if (item.status === 'running') {
      statusBadge = '<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Memproses...</span></span>';
    } else if (item.status === 'Success' || item.status === 'success') {
      statusBadge = '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Sukses</span></span>';
      hasAnyResult = true;
    } else if (item.status === 'Failed' || item.status === 'failed' || item.status === 'error') {
      statusBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Gagal</span></span>';
      hasAnyResult = true;
    } else {
      statusBadge = `<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">${escapeHtml(item.status)}</span></span>`;
    }

    const ipDisplay = item.ip ?
      `<span style="font-family: var(--font-sans); font-size: 12.5px; color: #e5e7eb; font-weight: 500;">${escapeHtml(item.ip)}</span>` :
      `<span style="color: #f87171; font-size: 11px; font-style: italic;">Belum diatur</span>`;

    const proxyDotTitle = item.proxied ? 'Cloudflare Proxy: ON (Proxied)' : 'Cloudflare Proxy: OFF (DNS Only)';
    const proxyDotHtml = `<span class="status-dot ${item.proxied ? 'redirect' : 'neutral'}" title="${proxyDotTitle}" style="flex-shrink: 0;"></span>`;

    const isFail = (item.status === 'Failed' || item.status === 'failed' || item.status === 'error');
    const nsList = (item.nameservers && item.nameservers.length > 0) ? item.nameservers.slice(0, 2) : [];
    const copyIconSvg = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
    const nsDisplay = nsList.length > 0
      ? `<div class="pilot-ns-wrap">${nsList.map(n => `<button type="button" class="ns-chip-copy" data-ns="${escapeHtml(n)}" title="Klik untuk copy ${escapeHtml(n)}">${copyIconSvg}<span>${escapeHtml(n)}</span></button>`).join('')}</div>`
      : `<span style="color: var(--text-muted); font-size: 12px;">-</span>`;

    const detailDisplay = item.detail
      ? `<div class="pilot-detail-text ${isFail ? 'is-error' : ''}" title="${escapeHtml(item.detail)}">${escapeHtml(item.detail)}</div>`
      : `<span style="color: var(--text-muted); font-size: 12px;">-</span>`;

    html += `
      <tr>
        <td style="text-align: center; color: var(--text-muted); font-size: 12px;">${idx + 1}</td>
        <td>
          <span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(item.domain)}" title="Klik untuk copy ${escapeHtml(item.domain)}">${escapeHtml(item.domain)}</span>
        </td>
        <td>
          <div style="display: flex; align-items: center; gap: 6px;">
            ${proxyDotHtml}
            ${ipDisplay}
            <button type="button" class="btn btn-sm btn-ghost btn-edit-pilot-ip" data-idx="${idx}" style="padding: 1px 5px; font-size: 11px; margin-left: auto;" title="Edit IP domain ini">
              <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M17 3a2.85 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5Z"/></svg>
            </button>
          </div>
        </td>
        <td style="font-size: 12px; color: var(--text-secondary); white-space: nowrap;">${escapeHtml(item.profile || 'auto')}</td>
        <td style="white-space: nowrap;">${statusBadge}</td>
        <td>${nsDisplay}</td>
        <td>${detailDisplay}</td>
        <td style="text-align: right;">
          <button type="button" class="btn btn-sm btn-danger btn-remove-pilot-item" data-idx="${idx}" style="padding: 2px 6px;" title="Hapus dari antrian">
            <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
          </button>
        </td>
      </tr>
    `;
  });

  if (tbody) tbody.innerHTML = html;
  if (btnCopyNs) btnCopyNs.disabled = !hasAnyResult;
  if (btnExport) btnExport.disabled = !hasAnyResult;
}

function copyPilotNsChip(btn) {
  const ns = btn?.getAttribute('data-ns');
  if (!ns) return;
  copyTextToClipboard(ns).then(() => {
    btn.classList.add('copied');
    showToast(`Nameserver disalin: ${ns}`, 'success');
    setTimeout(() => btn.classList.remove('copied'), 1200);
  });
}

function editPilotQueueIp(index) {
  if (!state.pilotQueue || !state.pilotQueue[index]) return;
  const currentIp = state.pilotQueue[index].ip || '';
  const domName = state.pilotQueue[index].domain || '';
  showInputModal({
    title: 'Edit Target IPv4',
    label: `Masukkan Target IPv4 untuk ${domName}:`,
    placeholder: 'cth: 103.123.45.6',
    defaultValue: currentIp,
    confirmText: 'Simpan IP',
    onConfirm: (newIp) => {
      state.pilotQueue[index].ip = (newIp || '').trim();
      state.pilotQueue[index].status = 'pending';
      state.pilotQueue[index].detail = 'IP diubah, menunggu eksekusi';
      renderPilotQueueTable();
    },
  });
}

function removePilotQueueItem(index) {
  if (!state.pilotQueue || !state.pilotQueue[index]) return;
  state.pilotQueue.splice(index, 1);
  renderPilotQueueTable();
}

function getPendingPilotQueueItems() {
  return (state.pilotQueue || []).filter(item => {
    const st = String(item.status || 'pending').toLowerCase();
    return st !== 'success';
  });
}

async function executePilotOperation(mode) {
  if (!state.pilotQueue || state.pilotQueue.length === 0) {
    showToast('Antrian domain kosong!', 'warning');
    return;
  }

  const targetQueue = getPendingPilotQueueItems();
  if (targetQueue.length === 0) {
    showToast('Semua domain di antrian sudah berstatus Sukses.', 'info');
    return;
  }

  const globalIp = document.getElementById('pilotGlobalIp')?.value.trim() || '';
  const proxied = document.getElementById('pilotProxiedCheck')?.checked ?? true;
  const pointWww = document.getElementById('pilotPointWwwCheck')?.checked ?? true;
  const autoSsl = document.getElementById('pilotAutoSslCheck')?.checked ?? true;
  const alwaysHttps = document.getElementById('pilotAlwaysHttpsCheck')?.checked ?? true;

  // Mark ONLY pending/failed items as running (preserve already succeeded items)
  targetQueue.forEach(item => {
    item.status = 'running';
    item.detail = 'Sedang diproses...';
  });
  renderPilotQueueTable();

  const items = targetQueue.map(q => ({
    domain: q.domain,
    ip: q.ip,
    profile: q.profile
  }));

  const payload = {
    mode,
    items,
    global_ip: globalIp,
    proxied,
    point_www: pointWww,
    ssl_mode: autoSsl ? 'flexible' : '',
    always_https: alwaysHttps,
  };

  showToast(`Menjalankan tugas Pointer Domain (${mode}) untuk ${items.length} domain...`, 'info');
  document.getElementById('btnPilotCancelTask').style.display = 'inline-flex';

  try {
    const res = await fetch('/api/pilot/execute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (res.ok) {
      state.pilotTaskId = data.task_id;
      startPilotPolling(data.task_id);
    } else {
      showToast(data.error || 'Gagal memulai tugas Pointer Domain', 'error');
      targetQueue.forEach(item => { item.status = 'pending'; item.detail = 'Gagal memulai'; });
      renderPilotQueueTable();
    }
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
    targetQueue.forEach(item => { item.status = 'pending'; item.detail = 'Error koneksi'; });
    renderPilotQueueTable();
  }
}

function startPilotPolling(taskId) {
  const box = document.getElementById('pilotProgressBox');
  const bar = document.getElementById('pilotProgressBar');
  const count = document.getElementById('pilotProgressCount');
  if (box) box.style.display = 'block';

  if (state.pilotPollTimer) clearInterval(state.pilotPollTimer);

  state.pilotPollTimer = setInterval(async () => {
    try {
      const res = await fetch(`/api/pilot/task/status?task_id=${taskId}`);
      const task = await res.json();
      if (!res.ok) {
        clearInterval(state.pilotPollTimer);
        return;
      }

      const total = task.total || 1;
      const current = task.current || 0;
      const pct = Math.min(100, Math.round((current / total) * 100));

      if (bar) bar.style.width = `${pct}%`;
      if (count) count.textContent = `${current} / ${total} (${pct}%)`;

      // Update pilot queue with latest live results
      if (task.results && task.results.length > 0) {
        task.results.forEach(r => {
          const matched = (state.pilotQueue || []).find(q => q.domain.toLowerCase() === (r.domain || '').toLowerCase());
          if (matched) {
            matched.status = r.status;
            matched.detail = r.details || '';
            if (r.nameservers && r.nameservers.length > 0) {
              matched.nameservers = r.nameservers;
            }
          }
        });
        renderPilotQueueTable();
      }

      if (task.status === 'completed' || task.status === 'error' || task.status === 'cancelled') {
        clearInterval(state.pilotPollTimer);
        document.getElementById('btnPilotCancelTask').style.display = 'none';
        renderPilotQueueTable();
        if (task.status === 'completed') {
          showToast(`Tugas FlarePilot selesai! Sukses: ${task.success}, Gagal: ${task.failed}`, 'success');
        } else {
          showToast(`Tugas FlarePilot dihentikan: ${task.error || 'Dibatalkan'}`, 'info');
        }
      }
    } catch (err) {
      clearInterval(state.pilotPollTimer);
    }
  }, 1000);
}

async function checkAndResumePilot() {
  try {
    const res = await fetch('/api/pilot/task/status');
    if (res.ok) {
      const task = await res.json();
      if (task.results && task.results.length > 0) {
        // If queue is empty, populate from resumed task
        if (!state.pilotQueue || state.pilotQueue.length === 0) {
          state.pilotQueue = task.results.map(r => ({
            domain: r.domain || r.subdomain || '',
            ip: r.ip || r.new_ip || '',
            profile: r.profile || 'auto',
            proxied: r.proxied !== undefined ? !!r.proxied : true,
            status: r.status,
            detail: r.details || '',
            nameservers: r.nameservers || []
          }));
        }
        renderPilotQueueTable();
      }
      if (task.status === 'running') {
        state.pilotTaskId = task.task_id;
        document.getElementById('btnPilotCancelTask').style.display = 'inline-flex';
        startPilotPolling(task.task_id);
      }
    }
  } catch (e) {}
}

async function cancelPilotTask() {
  if (!state.pilotTaskId) return;
  try {
    await fetch('/api/pilot/task/cancel', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ task_id: state.pilotTaskId }),
    });
    showToast('Tugas FlarePilot dibatalkan.', 'info');
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

function copyPilotNameservers() {
  const queue = state.pilotQueue || [];
  const nsList = [];
  queue.forEach(q => {
    if (q.nameservers && q.nameservers.length > 0) {
      nsList.push(`${q.domain} : ${q.nameservers.join(', ')}`);
    }
  });

  if (nsList.length === 0) {
    showToast('Belum ada nameserver yang berhasil diekstrak.', 'warning');
    return;
  }

  navigator.clipboard.writeText(nsList.join('\n'));
  showToast(`${nsList.length} baris nameserver disalin ke clipboard!`, 'success');
}

function exportPilotResultsCsv() {
  const queue = state.pilotQueue || [];
  if (queue.length === 0) {
    showToast('Antrian domain kosong.', 'warning');
    return;
  }

  const lines = ['Domain,Target IPv4,Profil CF,Proxy,Status,Nameservers,Keterangan'];
  queue.forEach(q => {
    const nsStr = (q.nameservers || []).join('; ');
    lines.append ? null : lines.push(`"${q.domain}","${q.ip || ''}","${q.profile || ''}","${q.proxied ? '1' : '0'}","${q.status || ''}","${nsStr}","${(q.detail || '').replace(/"/g, '""')}"`);
  });

  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `flarepilot_results_${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('Hasil FlarePilot berhasil diekspor ke CSV!', 'success');
}

// ==========================================
// MODULE 3: INDEXRADAR LOGIC
// ==========================================
function initIndexRadarEventListeners() {
  document.getElementById('btnRadarStart')?.addEventListener('click', startIndexRadar);
  document.getElementById('btnRadarPause')?.addEventListener('click', togglePauseIndexRadar);
  document.getElementById('btnRadarStop')?.addEventListener('click', stopIndexRadar);
  document.getElementById('btnRadarReset')?.addEventListener('click', resetIndexRadar);

  document.getElementById('btnRadarCopyIndexed')?.addEventListener('click', () => copyIndexRadarResults('INDEX'));
  document.getElementById('btnRadarCopyUnindexed')?.addEventListener('click', () => copyIndexRadarResults('NO INDEX'));
  document.getElementById('btnRadarExportCsv')?.addEventListener('click', () => {
    window.location.href = '/api/indexradar/export';
  });
}

async function check2CaptchaBalance(keyParam = null, showToastFeedback = false) {
  const badge = document.getElementById('radar2CaptchaBalanceBadge');
  const statusBox = document.getElementById('settingCaptchaStatus');
  const inputKey = document.getElementById('settingCaptchaKey')?.value.trim();
  const testKey = (keyParam !== null && typeof keyParam === 'string') ? keyParam.trim() : inputKey;

  if (statusBox) {
    statusBox.style.display = 'block';
    statusBox.innerHTML = '<span style="color: var(--warning);">Menghubungi 2Captcha...</span>';
  }
  if (badge) {
    badge.className = 'badge badge-warning';
    badge.textContent = '2Captcha: Mengecek...';
  }

  try {
    const url = testKey ? `/api/indexradar/balance?key=${encodeURIComponent(testKey)}` : '/api/indexradar/balance';
    const res = await fetch(url);
    const data = await res.json();

    if (data.valid && data.balance !== null) {
      const balStr = `$${data.balance.toFixed(2)}`;
      if (badge) {
        badge.className = 'badge badge-success';
        badge.textContent = `2Captcha Saldo: ${balStr}`;
      }
      if (statusBox) {
        statusBox.innerHTML = `<span style="color: #34d399; font-weight: 500;">✓ API Key Valid & Terhubung! Saldo: <strong>${balStr}</strong></span>`;
      }
      if (showToastFeedback) {
        showToast(`2Captcha API Key valid! Saldo: ${balStr}`, 'success');
      }
    } else {
      const errMsg = data.error || data.message || 'Key tidak valid / error';
      if (badge) {
        badge.className = data.configured ? 'badge badge-danger' : 'badge badge-neutral';
        badge.textContent = `2Captcha: ${data.message || 'Belum Diatur'}`;
      }
      if (statusBox) {
        statusBox.innerHTML = `<span style="color: #f87171;">✕ ${escapeHtml(errMsg)}</span>`;
      }
      if (showToastFeedback) {
        showToast(errMsg, 'error');
      }
    }
  } catch (err) {
    if (badge) {
      badge.className = 'badge badge-danger';
      badge.textContent = '2Captcha: Error';
    }
    if (statusBox) {
      statusBox.innerHTML = '<span style="color: #f87171;">✕ Gagal menghubungi server FlareSuite.</span>';
    }
    if (showToastFeedback) {
      showToast('Koneksi ke backend server gagal.', 'error');
    }
  }
}

async function startIndexRadar() {
  const raw = document.getElementById('radarDomainsInput')?.value.trim() || '';
  if (!raw) {
    showToast('Masukkan daftar domain yang ingin dicek indeks Google-nya!', 'warning');
    return;
  }

  const lines = raw.split('\n').map(s => s.trim()).filter(Boolean);
  const threads = parseInt(document.getElementById('radarThreadsInput')?.value || '2', 10);
  const delay = parseFloat(document.getElementById('radarDelayInput')?.value || '2.0');
  const useCaptcha = document.getElementById('radarUseCaptchaCheck')?.checked ?? true;

  document.getElementById('btnRadarStart').disabled = true;
  document.getElementById('btnRadarPause').disabled = false;
  document.getElementById('btnRadarStop').disabled = false;

  showToast(`Memulai crawler IndexRadar untuk ${lines.length} domain...`, 'info');
  showRadarProgress(`Menyiapkan browser crawler untuk ${lines.length} domain...`, 0, lines.length);

  try {
    const res = await fetch('/api/indexradar/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        domains: lines,
        threads,
        delay,
        use_captcha: useCaptcha,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      startIndexRadarStatusPolling();
    } else {
      showToast(data.error || 'Gagal memulai IndexRadar', 'error');
      checkAndResumeIndexRadar();
    }
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
    checkAndResumeIndexRadar();
  }
}

// IndexRadar Visual Progress Functions
function _setRadarLiveStatusPill(mode, text) {
  const pill = document.getElementById('radarLiveStatusPill');
  const dot = document.getElementById('radarLiveStatusDot');
  const txt = document.getElementById('radarLiveStatusText');
  if (!pill || !dot || !txt) return;
  txt.textContent = text;
  if (mode === 'running') {
    pill.className = 'badge badge-warning';
    dot.className = 'status-dot redirect';
  } else if (mode === 'done') {
    pill.className = 'badge badge-success';
    dot.className = 'status-dot ok';
  } else if (mode === 'paused') {
    pill.className = 'badge badge-neutral';
    dot.className = 'status-dot neutral';
  } else if (mode === 'stopped') {
    pill.className = 'badge badge-danger';
    dot.className = 'status-dot error';
  } else {
    pill.className = 'badge badge-neutral';
    dot.className = 'status-dot neutral';
  }
}

function showRadarProgress(label, current, total) {
  const box = document.getElementById('radarProgressBox');
  const lbl = document.getElementById('radarProgressLabel');
  const count = document.getElementById('radarProgressCount');
  const bar = document.getElementById('radarProgressBar');
  const dot = document.getElementById('radarProgressDot');
  if (!box) return;

  box.style.display = 'block';
  if (lbl) lbl.textContent = label;
  const pct = total > 0 ? Math.min(100, Math.round((current / total) * 100)) : 0;
  if (count) count.textContent = `${current} / ${total} (${pct}%)`;
  if (bar) {
    bar.style.width = `${pct}%`;
    bar.style.background = 'var(--accent)';
  }
  if (dot) dot.className = 'status-dot redirect';

  _setRadarLiveStatusPill(
    label.includes('Dijeda') ? 'paused' : 'running',
    label.includes('Dijeda') ? `Dijeda — ${current}/${total} (${pct}%)` : `Berjalan — ${current}/${total} (${pct}%)`
  );

  // Global header indicator
  const gBadge = document.getElementById('globalTaskBadge');
  const gLabel = document.getElementById('globalTaskLabel');
  if (gBadge && gLabel) {
    gBadge.style.display = 'inline-flex';
    gLabel.textContent = `Domain Radar: ${current}/${total} (${pct}%)`;
  }
}

function updateRadarProgressCompleted(label, total, indexed, unindexed) {
  const box = document.getElementById('radarProgressBox');
  const lbl = document.getElementById('radarProgressLabel');
  const count = document.getElementById('radarProgressCount');
  const bar = document.getElementById('radarProgressBar');
  const dot = document.getElementById('radarProgressDot');
  if (!box) return;

  box.style.display = 'block';
  if (lbl) lbl.textContent = label;
  if (count) count.textContent = `${total} / ${total} (100%)`;
  if (bar) {
    bar.style.width = '100%';
    bar.style.background = '#10B981';
  }
  if (dot) dot.className = 'status-dot ok';

  _setRadarLiveStatusPill('done', `Selesai — ${total}/${total} (${indexed} INDEX, ${unindexed} NO INDEX)`);

  // Global header indicator
  const gBadge = document.getElementById('globalTaskBadge');
  const gLabel = document.getElementById('globalTaskLabel');
  if (gBadge && gLabel) {
    gLabel.textContent = `Domain Radar: Selesai (${total} Domain)`;
    setTimeout(() => {
      if (!isAnyBackgroundTaskRunning()) {
        gBadge.style.display = 'none';
      }
    }, 4000);
  }
}

function startIndexRadarStatusPolling() {
  if (state.radarPollTimer) {
    clearInterval(state.radarPollTimer);
    state.radarPollTimer = null;
  }
  state.isRadarRunning = true;

  let isPolling = false;
  let completionNotified = false;

  state.radarPollTimer = setInterval(async () => {
    if (isPolling) return; // Prevent overlapping HTTP polling requests
    isPolling = true;

    try {
      const res = await fetch('/api/indexradar/status');
      if (!res.ok) {
        isPolling = false;
        return;
      }
      const data = await res.json();

      updateRadarStats(data.stats || {});
      renderRadarTable(data.results || []);

      const btnStart = document.getElementById('btnRadarStart');
      const btnPause = document.getElementById('btnRadarPause');
      const btnStop = document.getElementById('btnRadarStop');

      if (btnPause) {
        btnPause.textContent = data.is_paused ? '▶ Lanjutkan' : '⏸ Pause';
      }

      const stats = data.stats || {};
      const current = stats.checked || 0;
      const total = stats.total || 0;

      if (data.is_running) {
        state.isRadarRunning = true;
        if (btnStart) btnStart.disabled = true;
        if (btnPause) btnPause.disabled = false;
        if (btnStop) btnStop.disabled = false;

        const currentItem = (data.results || []).find(r => r.status === 'CHECKING');
        const currentDom = currentItem ? currentItem.domain : '';
        const label = data.is_paused
          ? `Pengecekan Dijeda (Pause): ${current}/${total}`
          : (currentDom ? `Sedang memeriksa indeks Google: ${currentDom}` : `Memeriksa indeks Google (${current}/${total})...`);
        showRadarProgress(label, current, total);
      } else {
        clearInterval(state.radarPollTimer);
        state.radarPollTimer = null;
        state.isRadarRunning = false;
        if (btnStart) btnStart.disabled = false;
        if (btnPause) btnPause.disabled = true;
        if (btnStop) btnStop.disabled = true;

        if (total > 0 && current >= total) {
          updateRadarProgressCompleted(
            `Selesai! ${total} domain berhasil diperiksa (${stats.indexed || 0} terindeks, ${stats.unindexed || 0} tidak terindeks).`,
            total,
            stats.indexed || 0,
            stats.unindexed || 0
          );
          if (!completionNotified) {
            completionNotified = true;
            showToast(`Pengecekan IndexRadar selesai! ${total} domain berhasil diperiksa.`, 'success');
          }
        } else {
          const box = document.getElementById('radarProgressBox');
          if (box) box.style.display = 'none';
          const gBadge = document.getElementById('globalTaskBadge');
          if (gBadge && !isAnyBackgroundTaskRunning()) gBadge.style.display = 'none';
        }
      }
    } catch (err) {
      clearInterval(state.radarPollTimer);
      state.radarPollTimer = null;
      state.isRadarRunning = false;
    } finally {
      isPolling = false;
    }
  }, 1000);
}

async function checkAndResumeIndexRadar() {
  try {
    const res = await fetch('/api/indexradar/status');
    const data = await res.json();
    updateRadarStats(data.stats || {});
    if (data.results && data.results.length > 0) {
      renderRadarTable(data.results);
    }
    const btnStart = document.getElementById('btnRadarStart');
    const btnPause = document.getElementById('btnRadarPause');
    const btnStop = document.getElementById('btnRadarStop');

    if (data.is_running) {
      state.isRadarRunning = true;
      if (btnStart) btnStart.disabled = true;
      if (btnPause) {
        btnPause.disabled = false;
        btnPause.textContent = data.is_paused ? '▶ Lanjutkan' : '⏸ Pause';
      }
      if (btnStop) btnStop.disabled = false;
      if (!state.radarPollTimer) {
        startIndexRadarStatusPolling();
      }
    } else {
      state.isRadarRunning = false;
      if (btnStart) btnStart.disabled = false;
      if (btnPause) btnPause.disabled = true;
      if (btnStop) btnStop.disabled = true;

      const stats = data.stats || {};
      if (stats.total > 0 && stats.checked >= stats.total) {
        updateRadarProgressCompleted(
          `Selesai! ${stats.total} domain berhasil diperiksa (${stats.indexed || 0} terindeks, ${stats.unindexed || 0} tidak terindeks).`,
          stats.total,
          stats.indexed || 0,
          stats.unindexed || 0
        );
      }
    }
  } catch (err) {
    console.warn('Error checking indexradar status:', err);
  }
}

async function resetIndexRadar() {
  try {
    const res = await fetch('/api/indexradar/reset', { method: 'POST' });
    if (res.ok) {
      if (state.radarPollTimer) clearInterval(state.radarPollTimer);
      state.isRadarRunning = false;
      updateRadarStats({});
      renderRadarTable([]);
      const box = document.getElementById('radarProgressBox');
      if (box) box.style.display = 'none';
      _setRadarLiveStatusPill('idle', 'Siap');
      const gBadge = document.getElementById('globalTaskBadge');
      if (gBadge && !isAnyBackgroundTaskRunning()) gBadge.style.display = 'none';
      const btnStart = document.getElementById('btnRadarStart');
      const btnPause = document.getElementById('btnRadarPause');
      const btnStop = document.getElementById('btnRadarStop');
      if (btnStart) btnStart.disabled = false;
      if (btnPause) btnPause.disabled = true;
      if (btnStop) btnStop.disabled = true;
      showToast('Antrean IndexRadar berhasil di-reset.', 'info');
    }
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
  }
}

function updateRadarStats(stats) {
  document.getElementById('radarStatTotal').textContent = stats.total || 0;
  document.getElementById('radarStatChecked').textContent = stats.checked || 0;
  document.getElementById('radarStatIndexed').textContent = stats.indexed || 0;
  document.getElementById('radarStatUnindexed').textContent = stats.unindexed || 0;
  document.getElementById('radarStatCaptcha').textContent = stats.captcha || 0;
  document.getElementById('radarStatFailed').textContent = stats.failed || 0;
}

function renderRadarTable(results) {
  const tbody = document.getElementById('radarResultsTableBody');
  if (!tbody) return;

  if (results.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 40px;">
          Antrian kosong.
        </td>
      </tr>
    `;
    return;
  }

  let html = '';
  results.forEach(r => {
    let badge = `<span class="badge badge-neutral">${escapeHtml(r.status)}</span>`;
    if (r.status === 'INDEX') badge = `<span class="badge badge-success">INDEX</span>`;
    else if (r.status === 'NO INDEX') badge = `<span class="badge badge-neutral">NO INDEX</span>`;
    else if (r.status === 'CAPTCHA') badge = `<span class="badge badge-warning">CAPTCHA</span>`;
    else if (r.status === 'FAILED') badge = `<span class="badge badge-danger">GAGAL</span>`;
    else if (r.status === 'CHECKING') badge = `<span class="badge badge-blue">CHECKING...</span>`;

    html += `
      <tr>
        <td style="color: var(--text-muted);">${r.id}</td>
        <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.domain)}" title="Klik untuk copy ${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</span></td>
        <td>${badge}</td>
        <td style="font-family: var(--font-mono); font-size: 12px;">${escapeHtml(r.pages || '-')}</td>
        <td style="font-size: 12px; color: var(--text-subtle);">${escapeHtml(r.details || '')}</td>
        <td style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">${escapeHtml(r.timestamp || '-')}</td>
      </tr>
    `;
  });

  tbody.innerHTML = html;
}

async function togglePauseIndexRadar() {
  const btn = document.getElementById('btnRadarPause');
  const isCurrentlyPaused = btn?.textContent?.includes('Lanjutkan');
  const endpoint = isCurrentlyPaused ? '/api/indexradar/resume' : '/api/indexradar/pause';
  try {
    await fetch(endpoint, { method: 'POST' });
    if (btn) btn.textContent = isCurrentlyPaused ? '⏸ Pause' : '▶ Lanjutkan';
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

async function stopIndexRadar() {
  try {
    await fetch('/api/indexradar/cancel', { method: 'POST' });
    showToast('Pengecekan IndexRadar dihentikan.', 'info');
    state.isRadarRunning = false;
    const box = document.getElementById('radarProgressBox');
    if (box) box.style.display = 'none';
    const gBadge = document.getElementById('globalTaskBadge');
    if (gBadge && !isAnyBackgroundTaskRunning()) gBadge.style.display = 'none';
    const btnStart = document.getElementById('btnRadarStart');
    const btnPause = document.getElementById('btnRadarPause');
    const btnStop = document.getElementById('btnRadarStop');
    if (btnStart) btnStart.disabled = false;
    if (btnPause) btnPause.disabled = true;
    if (btnStop) btnStop.disabled = true;
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
  }
}

function copyIndexRadarResults(filterStatus) {
  const rows = document.querySelectorAll('#radarResultsTableBody tr');
  const domains = [];
  rows.forEach(r => {
    const dom = r.cells[1]?.textContent?.trim();
    const statusText = r.cells[2]?.textContent?.trim();
    if (dom && statusText === filterStatus) {
      domains.push(dom);
    }
  });

  if (domains.length === 0) {
    showToast(`Tidak ada domain berstatus ${filterStatus} untuk disalin.`, 'warning');
    return;
  }

  navigator.clipboard.writeText(domains.join('\n'));
  showToast(`${domains.length} domain (${filterStatus}) berhasil disalin!`, 'success');
}

// ==========================================
// MODULE 4: AKUN & PENGATURAN LOGIC
// ==========================================
function initSettingsEventListeners() {
  document.getElementById('btnTestTokenPerms')?.addEventListener('click', testTokenPermissions);
  document.getElementById('btnSaveAccount')?.addEventListener('click', saveNewAccount);
  document.getElementById('btnRefreshAccounts')?.addEventListener('click', loadAccountsAndSettings);
  document.getElementById('btnSaveGeneralSettings')?.addEventListener('click', saveGeneralSettings);
  document.getElementById('btnCheck2CaptchaBal')?.addEventListener('click', () => {
    const key = document.getElementById('settingCaptchaKey')?.value.trim();
    check2CaptchaBalance(key, true);
  });
}

async function loadAccountsAndSettings() {
  try {
    const res = await fetch('/api/accounts');
    const data = await res.json();
    state.accounts = data.accounts || [];
    state.activeProfile = data.current_profile || '';

    // Populate pilot dropdown
    const pilotSel = document.getElementById('pilotProfileSelect');
    if (pilotSel) {
      let selHtml = '<option value="auto">Auto-Detect (Cari di semua akun)</option>';
      state.accounts.forEach(a => {
        selHtml += `<option value="${escapeHtml(a.id)}">${escapeHtml(a.label)}</option>`;
      });
      pilotSel.innerHTML = selHtml;
    }

    // Populate accounts card
    renderAccountsList(data.accounts || [], data.current_profile || '');
    renderSyncZonesDropdown();

    // Populate general settings inputs
    const s = data.settings || {};
    const capKey = document.getElementById('settingCaptchaKey');
    const bSize = document.getElementById('settingBatchSize');
    const dDelay = document.getElementById('settingDelay');
    if (capKey) {
      capKey.value = '';
      capKey.placeholder = s.captcha_configured
        ? '•••••••• (Tersimpan — isi hanya jika ingin mengganti)'
        : 'Masukkan 2Captcha API Key...';
    }
    if (bSize) bSize.value = s.batch_size || 10;
    if (dDelay) dDelay.value = s.delay || 2.0;

  } catch (err) {
    console.error('Error loading accounts:', err);
  }
}

function renderAccountsList(accounts, currentProfile) {
  const container = document.getElementById('accountsListContainer');
  if (!container) return;

  if (accounts.length === 0) {
    container.innerHTML = `
      <div style="color: var(--text-muted); font-size: 13px; padding: 20px 0; text-align: center;">
        Belum ada akun tersimpan. Masukkan API Token baru Anda di sebelah kiri.
      </div>
    `;
    return;
  }

  let html = `
    <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px; display: flex; align-items: center; gap: 6px;">
      <svg class="svg-icon" viewBox="0 0 24 24" style="width: 14px; height: 14px; color: #10b981; flex-shrink: 0;"><circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/></svg>
      <span>Seluruh akun terhubung aktif secara global (multi-account engine) di semua modul.</span>
    </div>
  `;
  accounts.forEach(acc => {
    html += `
      <div style="background: var(--raised); border: 1px solid var(--border); border-radius: var(--radius-md); padding: 12px; display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px;">
        <div>
          <div style="font-weight: 600; color: #fff; display: flex; align-items: center; gap: 8px;">
            ${escapeHtml(acc.label)}
            <span class="badge badge-success" style="font-size: 11px;">Aktif (Global)</span>
          </div>
          <div style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono); margin-top: 2px;">
            Metode: ${acc.auth_method === 'token' ? 'API Token' : 'Global Key'}
          </div>
        </div>
        <div style="display: flex; gap: 6px;">
          <button class="btn btn-sm btn-ghost btn-action-sync-acc" data-name="${acc.id}" data-label="${acc.label}" title="Sinkronkan domain akun '${escapeHtml(acc.label)}' saja" style="display: flex; align-items: center; gap: 4px;">
            <svg class="svg-icon" viewBox="0 0 24 24" style="width: 12px; height: 12px;"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 21h5v-5"/></svg>
            <span>Sync</span>
          </button>
          <button class="btn btn-sm btn-danger btn-action-del-acc" data-name="${acc.id}">Hapus</button>
        </div>
      </div>
    `;
  });

  container.innerHTML = html;

  // Bind actions
  container.querySelectorAll('.btn-action-sync-acc').forEach(btn => {
    btn.addEventListener('click', async () => {
      const pName = btn.getAttribute('data-name');
      const pLabel = btn.getAttribute('data-label') || pName;
      await runSyncZones(pName, pLabel);
    });
  });

  container.querySelectorAll('.btn-action-del-acc').forEach(btn => {
    btn.addEventListener('click', () => {
      const pName = btn.getAttribute('data-name');
      deleteAccount(pName);
    });
  });
}

async function testTokenPermissions() {
  const token = document.getElementById('accTokenInput')?.value.trim();
  if (!token) {
    showToast('Masukkan Cloudflare API Token terlebih dahulu!', 'warning');
    return;
  }

  const box = document.getElementById('tokenTestBox');
  const list = document.getElementById('tokenPermList');
  const notice = document.getElementById('tokenSummaryNotice');

  box.style.display = 'block';
  list.innerHTML = `<div style="color: var(--text-muted); padding: 10px;">Menguji token ke Cloudflare API...</div>`;
  notice.innerHTML = '';

  try {
    const res = await fetch('/api/accounts/test-token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token }),
    });
    const report = await res.json();

    if (!report.valid) {
      list.innerHTML = `<div style="color: #f87171; padding: 10px;">${escapeHtml(report.error || 'Token tidak valid')}</div>`;
      return;
    }

    const p = report.permissions || {};
    const items = [
      { label: 'Token Valid & Terautentikasi', passed: p.auth },
      { label: 'Zone: DNS: Edit (Pointing IP & A Record)', passed: p.dns_read },
      { label: 'Zone: Single Redirect: Edit (Aturan 301 Redirect)', passed: p.redirect_rules_read },
      { label: 'Zone: Zone: Read/Edit (Daftar & Tambah domain)', passed: p.zone_read },
      { label: 'Zone: Zone Settings: Edit (Flexible SSL & HTTPS)', passed: p.ssl_settings_read },
      { label: 'Account: Read (Info Akun - Opsional)', passed: p.account_read, optional: true },
    ];

    let html = '';
    items.forEach(it => {
      const isOk = it.passed;
      const isOpt = it.optional && !isOk;
      const dotClass = isOk ? 'ok' : (isOpt ? 'neutral' : 'error');
      const badgeClass = isOk ? 'badge-success' : (isOpt ? 'badge-neutral' : 'badge-danger');
      const badgeText = isOk ? 'AKTIF' : (isOpt ? 'OPSIONAL' : 'KURANG');
      html += `
        <div class="perm-item ${isOk ? 'passed' : (isOpt ? '' : 'failed')}">
          <span style="display: flex; align-items: center; gap: 8px;">
            <span class="status-dot ${dotClass}"></span>
            ${escapeHtml(it.label)}
          </span>
          <span class="badge ${badgeClass}">${badgeText}</span>
        </div>
      `;
    });

    list.innerHTML = html;

    if (report.all_passed) {
      notice.innerHTML = `<div style="color: #34d399; font-weight: 500;">Token memiliki semua izin yang dibutuhkan FlareSuite.</div>`;
    } else {
      notice.innerHTML = `<div style="color: #fbbf24;">Token bisa digunakan, tapi ada izin yang belum lengkap: ${report.missing_permissions?.join(', ')}</div>`;
    }

  } catch (err) {
    list.innerHTML = `<div style="color: var(--negative); padding: 10px;">Error koneksi: ${escapeHtml(err.message)}</div>`;
  }
}

async function saveNewAccount() {
  const label = document.getElementById('accLabelInput')?.value.trim();
  const token = document.getElementById('accTokenInput')?.value.trim();

  if (!label || !token) {
    showToast('Nama profil dan API Token wajib diisi!', 'warning');
    return;
  }

  showToast('Menyimpan akun Cloudflare...', 'info');
  try {
    const res = await fetch('/api/accounts/add', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        label,
        auth_method: 'token',
        token,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(`Akun '${label}' berhasil disimpan!`, 'success');
      document.getElementById('accLabelInput').value = '';
      document.getElementById('accTokenInput').value = '';
      document.getElementById('tokenTestBox').style.display = 'none';
      loadAccountsAndSettings();
      initAppHeader();
    } else {
      showToast(data.error || 'Gagal menyimpan akun', 'error');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

async function switchAccount(profileName) {
  try {
    const res = await fetch('/api/accounts/switch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile_name: profileName }),
    });
    const data = await res.json();
    if (res.ok) {
      showToast(`Profil aktif beralih ke '${profileName}'`, 'success');
      loadAccountsAndSettings();
      initAppHeader();
    } else {
      showToast(data.error || 'Gagal beralih profil', 'error');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

async function deleteAccount(profileName) {
  showActionConfirmation({
    title: 'Hapus Profil Akun Cloudflare',
    summary: `Apakah Anda yakin ingin menghapus profil akun <strong>${escapeHtml(profileName)}</strong>?`,
    details: [`Profil: ${profileName}`],
    warning: 'Kredensial API profil ini akan dihapus dari konfigurasi lokal.',
    confirmText: 'Ya, Hapus Profil',
    confirmClass: 'btn-danger',
    onConfirm: async () => {
      try {
        const res = await fetch('/api/accounts/delete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ profile_name: profileName }),
        });
        const data = await res.json();
        if (res.ok) {
          const rm = data.removed_domains || 0;
          showToast(
            rm > 0
              ? `Profil '${profileName}' dihapus & ${rm} domain terkait dibersihkan dari daftar.`
              : `Profil '${profileName}' berhasil dihapus.`,
            'info'
          );
          if (state.selectedZoneIds) state.selectedZoneIds.clear();
          loadAccountsAndSettings();
          loadCachedDomains();
          initAppHeader();
        } else {
          showToast(data.error || 'Gagal menghapus profil', 'error');
        }
      } catch (err) {
        showToast(`Error: ${err.message}`, 'error');
      }
    }
  });
}

async function saveGeneralSettings() {
  const capKey = document.getElementById('settingCaptchaKey')?.value.trim() || '';
  const batchSize = document.getElementById('settingBatchSize')?.value || 10;
  const delay = document.getElementById('settingDelay')?.value || 2.0;

  try {
    const res = await fetch('/api/settings/save', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        captcha_api_key: capKey,
        batch_size: batchSize,
        delay,
      }),
    });
    if (res.ok) {
      showToast('Pengaturan umum berhasil disimpan!', 'success');
      check2CaptchaBalance();
    } else {
      showToast('Gagal menyimpan pengaturan.', 'error');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

// ==========================================
// MODULE: REDIRECT CHECKER (BULK & SINGLE)
// ==========================================
function initRedirectCheckerEventListeners() {
  document.getElementById('btnCheckerSingleTrace')?.addEventListener('click', executeCheckerSingleTrace);
  document.getElementById('checkerSingleInput')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') executeCheckerSingleTrace();
  });

  document.getElementById('btnCheckerStartBulk')?.addEventListener('click', startCheckerBulk);
  document.getElementById('btnCheckerStopBulk')?.addEventListener('click', stopCheckerBulk);
  document.getElementById('btnCheckerReset')?.addEventListener('click', resetCheckerBulk);
  document.getElementById('btnCheckerClearInput')?.addEventListener('click', () => {
    const el = document.getElementById('checkerBulkInput');
    if (el) el.value = '';
  });

  document.getElementById('btnCheckerExportCsv')?.addEventListener('click', () => {
    window.location.href = '/api/checker/export';
  });

  document.getElementById('btnCheckerCopyFinalUrls')?.addEventListener('click', copyCheckerFinalUrls);
  document.getElementById('btnCheckerCopyMultiple')?.addEventListener('click', copyCheckerMultipleUrls);

  // Filter buttons
  document.querySelectorAll('.btn-checker-filter').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.btn-checker-filter').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.checkerFilter = btn.getAttribute('data-filter') || 'all';
      renderCheckerTable(state.checkerResults);
    });
  });

  // Filter search
  document.getElementById('checkerSearchTable')?.addEventListener('input', (e) => {
    state.checkerSearch = e.target.value.trim().toLowerCase();
    renderCheckerTable(state.checkerResults);
  });
}

async function executeCheckerSingleTrace() {
  const url = document.getElementById('checkerSingleInput')?.value.trim();
  const box = document.getElementById('checkerSingleResultBox');
  if (!url) {
    showToast('Masukkan URL atau domain terlebih dahulu!', 'warning');
    return;
  }

  if (box) {
    box.style.display = 'block';
    box.innerHTML = `<span style="color: var(--text-muted);">Melacak redirect untuk <strong>${escapeHtml(url)}</strong>...</span>`;
  }

  try {
    const res = await fetch('/api/checker/single', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json();

    if (!box) return;

    if (data.error && !data.has_redirect) {
      box.innerHTML = `<div style="color: #f87171;">Error: ${escapeHtml(data.error)}</div>`;
      return;
    }

    let badge = '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Direct 200</span></span>';
    if (data.redirect_type === 'direct') {
      badge = '<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Direct 1x Redirect</span></span>';
    } else if (data.redirect_type === 'multiple') {
      badge = `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Multiple Redirect (${data.hops}x)</span></span>`;
    } else if (data.redirect_type === 'loop') {
      badge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Redirect Loop</span></span>';
    }

    let chainHtml = '';
    if (data.chain && data.chain.length > 0) {
      chainHtml = '<div style="margin-top: 10px; display: flex; flex-direction: column; gap: 6px;">';
      data.chain.forEach(c => {
        chainHtml += `
          <div style="font-size: 12px; font-family: var(--font-mono); color: var(--text-muted); display: flex; align-items: center; gap: 8px;">
            <span class="status-indicator"><span class="status-dot ${c.status === 301 ? 'redirect' : 'neutral'}"></span><span class="status-text ${c.status === 301 ? 'redirect' : 'neutral'}">${c.status}</span></span>
            <span style="color: #fff;">${escapeHtml(c.from)}</span>
            <span>&rarr;</span>
            <span style="color: var(--text-primary);">${escapeHtml(c.to)}</span>
            <span style="font-size: 11px; color: var(--text-muted);">(${c.ms}ms)</span>
          </div>
        `;
      });
      chainHtml += '</div>';
    }

    box.innerHTML = `
      <div style="display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
        <div style="display: flex; align-items: center; gap: 10px;">
          ${badge}
          <span style="font-family: var(--font-mono); font-size: 13px;">Status Awal: <strong>${data.initial_status}</strong> &rarr; Akhir: <strong>${data.final_status}</strong></span>
        </div>
        <span style="font-size: 11px; color: var(--text-muted);">Total Waktu: <strong>${data.total_time_ms} ms</strong></span>
      </div>
      <div style="margin-top: 8px; font-size: 13px;">
        Target Akhir: <a href="${safeHref(data.final_url)}" target="_blank" rel="noopener noreferrer" style="color: var(--text-primary); text-decoration: none; font-weight: 500; font-family: var(--font-mono);">${escapeHtml(data.final_url)}</a>
      </div>
      ${chainHtml}
    `;

  } catch (err) {
    if (box) box.innerHTML = `<div style="color: var(--negative);">Error koneksi: ${escapeHtml(err.message)}</div>`;
  }
}

async function startCheckerBulk() {
  const raw = document.getElementById('checkerBulkInput')?.value.trim() || '';
  if (!raw) {
    showToast('Masukkan daftar URL atau domain pada kotak input!', 'warning');
    return;
  }

  const lines = raw.split('\n').map(s => s.trim()).filter(Boolean);
  const threads = parseInt(document.getElementById('checkerThreadsSelect')?.value || '10', 10);
  const timeout = parseFloat(document.getElementById('checkerTimeoutSelect')?.value || '6.0');

  document.getElementById('btnCheckerStartBulk').disabled = true;
  document.getElementById('btnCheckerStopBulk').disabled = false;
  document.getElementById('checkerProgressBox').style.display = 'block';

  showToast(`Memulai pemeriksaan redirect untuk ${lines.length} target...`, 'info');

  try {
    const res = await fetch('/api/checker/bulk/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        items: lines,
        threads,
        timeout,
      }),
    });
    const data = await res.json();
    if (res.ok) {
      startCheckerPolling();
    } else {
      showToast(data.error || 'Gagal memulai bulk check', 'error');
      // If a task is already running, immediately reconnect to it
      checkAndResumeRedirectChecker();
    }
  } catch (err) {
    showToast(`Error: ${err.message}`, 'error');
    checkAndResumeRedirectChecker();
  }
}

function startCheckerPolling() {
  if (state.checkerPollTimer) clearInterval(state.checkerPollTimer);

  state.checkerPollTimer = setInterval(async () => {
    try {
      const res = await fetch('/api/checker/bulk/status');
      const data = await res.json();

      state.checkerResults = data.results || [];
      state.checkerStats = data.stats || {};

      updateCheckerStats(data.stats || {});
      renderCheckerTable(data.results || []);

      const btnStart = document.getElementById('btnCheckerStartBulk');
      const btnStop = document.getElementById('btnCheckerStopBulk');
      const box = document.getElementById('checkerProgressBox');
      const bar = document.getElementById('checkerProgressBar');
      const count = document.getElementById('checkerProgressCount');
      const total = data.stats?.total || 1;
      const checked = data.stats?.checked || 0;
      const pct = Math.min(100, Math.round((checked / total) * 100));

      if (box) box.style.display = 'block';
      if (bar) bar.style.width = `${pct}%`;
      if (count) count.textContent = `${checked} / ${total} (${pct}%)`;

      if (data.is_running) {
        if (btnStart) btnStart.disabled = true;
        if (btnStop) btnStop.disabled = false;
      } else {
        clearInterval(state.checkerPollTimer);
        if (btnStart) btnStart.disabled = false;
        if (btnStop) btnStop.disabled = true;
        if (count && checked > 0) {
          count.textContent = `${checked} / ${total} (Selesai 100%)`;
        }
      }
    } catch (err) {
      clearInterval(state.checkerPollTimer);
    }
  }, 1000);
}

async function checkAndResumeRedirectChecker() {
  try {
    const res = await fetch('/api/checker/bulk/status');
    const data = await res.json();

    state.checkerResults = data.results || [];
    state.checkerStats = data.stats || {};

    updateCheckerStats(data.stats || {});
    if (data.results && data.results.length > 0) {
      renderCheckerTable(data.results);
    }

    const btnStart = document.getElementById('btnCheckerStartBulk');
    const btnStop = document.getElementById('btnCheckerStopBulk');
    const box = document.getElementById('checkerProgressBox');
    const bar = document.getElementById('checkerProgressBar');
    const count = document.getElementById('checkerProgressCount');
    const total = data.stats?.total || 0;
    const checked = data.stats?.checked || 0;
    const pct = total > 0 ? Math.min(100, Math.round((checked / total) * 100)) : 0;

    if (data.is_running) {
      if (btnStart) btnStart.disabled = true;
      if (btnStop) btnStop.disabled = false;
      if (box) box.style.display = 'block';
      if (bar) bar.style.width = `${pct}%`;
      if (count) count.textContent = `${checked} / ${total} (${pct}%)`;
      startCheckerPolling();
    } else {
      if (btnStart) btnStart.disabled = false;
      if (btnStop) btnStop.disabled = true;
      if (checked > 0 && box) {
        box.style.display = 'block';
        if (bar) bar.style.width = `${pct}%`;
        if (count) count.textContent = `${checked} / ${total} (Selesai 100%)`;
      }
    }
  } catch (err) {
    console.warn('Error checking redirect checker status:', err);
  }
}

async function stopCheckerBulk() {
  try {
    await fetch('/api/checker/bulk/cancel', { method: 'POST' });
    showToast('Pemeriksaan redirect dihentikan.', 'info');
    checkAndResumeRedirectChecker();
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

async function resetCheckerBulk() {
  try {
    const res = await fetch('/api/checker/bulk/reset', { method: 'POST' });
    if (res.ok) {
      if (state.checkerPollTimer) clearInterval(state.checkerPollTimer);
      state.checkerResults = [];
      state.checkerStats = {};
      updateCheckerStats({});
      renderCheckerTable([]);
      const btnStart = document.getElementById('btnCheckerStartBulk');
      const btnStop = document.getElementById('btnCheckerStopBulk');
      const box = document.getElementById('checkerProgressBox');
      if (btnStart) btnStart.disabled = false;
      if (btnStop) btnStop.disabled = true;
      if (box) box.style.display = 'none';
      showToast('Antrean pemeriksaan redirect berhasil di-reset.', 'info');
    }
  } catch (err) {
    const msg = (err && err.message && err.message.includes('fetch'))
      ? 'Koneksi ke backend server terputus. Pastikan server FlareSuite sedang aktif.'
      : (err.message || 'Gagal menyimpan akun');
    showToast(`Error: ${msg}`, 'error');
  }
}

function updateCheckerStats(stats) {
  document.getElementById('checkerStatTotal').textContent = stats.total || 0;
  document.getElementById('checkerStatChecked').textContent = stats.checked || 0;
  document.getElementById('checkerStatDirect').textContent = stats.direct || 0;
  document.getElementById('checkerStatMultiple').textContent = stats.multiple || 0;
  document.getElementById('checkerStatNoRedirect').textContent = stats.no_redirect || 0;
  document.getElementById('checkerStatError').textContent = stats.error || 0;
}

function renderCheckerTable(results) {
  const tbody = document.getElementById('checkerResultsTableBody');
  if (!tbody) return;

  if (results.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 40px;">
          Antrian kosong. Masukkan daftar target dan klik "▶ Mulai Cek Redirect".
        </td>
      </tr>
    `;
    return;
  }

  // Filter
  let filtered = results;
  const f = state.checkerFilter;
  if (f === 'redirect') {
    filtered = filtered.filter(r => r.redirect_type === 'direct');
  } else if (f === 'multiple') {
    filtered = filtered.filter(r => r.redirect_type === 'multiple');
  } else if (f === 'no_redirect') {
    filtered = filtered.filter(r => r.redirect_type === 'no_redirect');
  } else if (f === 'error') {
    filtered = filtered.filter(r => r.redirect_type === 'error' || r.redirect_type === 'loop');
  }

  // Search
  if (state.checkerSearch) {
    const q = state.checkerSearch;
    filtered = filtered.filter(r =>
      (r.input || '').toLowerCase().includes(q) ||
      (r.final_url || '').toLowerCase().includes(q)
    );
  }

  if (filtered.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8" style="text-align: center; color: var(--text-muted); padding: 30px;">
          Tidak ada hasil yang cocok dengan filter saat ini.
        </td>
      </tr>
    `;
    return;
  }

  let html = '';
  filtered.forEach(r => {
    let initBadge = `<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">${escapeHtml(r.initial_status || '-')}</span></span>`;
    if (r.initial_status === 301) {
      initBadge = '<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">301</span></span>';
    } else if (r.initial_status === 302 || r.initial_status === 307) {
      initBadge = `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">${r.initial_status}</span></span>`;
    } else if (r.initial_status === 200) {
      initBadge = '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">200 OK</span></span>';
    } else if (r.initial_status >= 400 || r.initial_status === 0) {
      initBadge = `<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">${r.initial_status || 'Gagal'}</span></span>`;
    }

    let finalBadge = `<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">${escapeHtml(r.final_status || '-')}</span></span>`;
    if (r.final_status === 200) {
      finalBadge = '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">200 OK</span></span>';
    } else if (r.final_status >= 300 && r.final_status < 400) {
      finalBadge = `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">${r.final_status}</span></span>`;
    } else if (r.final_status >= 400 || r.final_status === 0) {
      finalBadge = `<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">${r.final_status || 'ERR'}</span></span>`;
    }

    const hasExternalHops = (r.hops && r.hops > 0) || (r.chain || []).some(h => !h.is_canonical && !isSameSiteCanonical(h.from, h.to));
    const isSelfCanon = !hasExternalHops && r.redirect_type !== 'error' && (r.chain && r.chain.length > 0) && isSameSiteCanonical(r.input, r.final_url);
    if (isSelfCanon) {
      r.redirect_type = 'no_redirect';
      r.hops = 0;
    }

    let typeBadge = '<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">Tanpa Redirect</span></span>';
    if (r.redirect_type === 'direct') {
      typeBadge = '<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">1x Redirect</span></span>';
    } else if (r.redirect_type === 'multiple') {
      typeBadge = `<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Multiple (${r.hops}x)</span></span>`;
    } else if (r.redirect_type === 'loop') {
      typeBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Loop</span></span>';
    } else if (r.redirect_type === 'error') {
      typeBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Error</span></span>';
    } else if (r.redirect_type === 'waiting') {
      typeBadge = '<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">Menunggu</span></span>';
    } else if (r.redirect_type === 'no_redirect') {
      if (r.final_status === 200 || isSelfCanon) {
        typeBadge = '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Direct 200</span></span>';
      } else if (r.final_status === 403) {
        typeBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">403 Forbidden</span></span>';
      } else if (r.final_status === 404) {
        typeBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">404 Not Found</span></span>';
      } else if (r.final_status >= 500) {
        typeBadge = '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Server Error</span></span>';
      }
    }

    const hasChain = (r.chain && r.chain.length > 0);

    html += `
      <tr>
        <td style="color: var(--text-muted); font-family: var(--font-mono); font-size: 11px;">${r.id}</td>
        <td>
          <span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.input)}" title="Klik untuk copy ${escapeHtml(r.input)}">${escapeHtml(r.input)}</span>
        </td>
        <td>${initBadge}</td>
        <td>${finalBadge}</td>
        <td>${typeBadge}</td>
        <td style="font-family: var(--font-mono); font-size: 12px; color: ${r.final_url !== '-' ? 'var(--text-primary)' : 'var(--text-muted)'}; max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
          <a href="${safeHref(r.final_url)}" target="_blank" rel="noopener noreferrer" style="color: inherit; text-decoration: none;" title="${escapeHtml(r.final_url)}">${escapeHtml(r.final_url)}</a>
        </td>
        <td style="font-family: var(--font-mono); font-size: 11px; color: var(--text-muted);">${r.time_ms ? r.time_ms + 'ms' : '-'}</td>
        <td style="text-align: right;">
          ${hasChain ? `<button class="btn btn-sm btn-ghost btn-action-view-chain" data-id="${r.id}"><svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg> <span>Lihat Rantai</span></button>` : '-'}
        </td>
      </tr>
    `;
  });

  tbody.innerHTML = html;

  // Bind view chain modal
  tbody.querySelectorAll('.btn-action-view-chain').forEach(btn => {
    btn.addEventListener('click', () => {
      const id = parseInt(btn.getAttribute('data-id'), 10);
      const item = state.checkerResults.find(x => x.id === id);
      if (item) openHopChainModal(item);
    });
  });
}

function openHopChainModal(item) {
  const title = document.getElementById('viewHopChainTitle');
  const body = document.getElementById('viewHopChainBody');
  if (!body) return;

  if (title) title.textContent = `Rantai Lengkap Redirect: ${item.input}`;

  const hasExternalHops = (item.hops && item.hops > 0) || (item.chain || []).some(h => !h.is_canonical && !isSameSiteCanonical(h.from, h.to));
  const isSelfCanon = !hasExternalHops && item.redirect_type !== 'error' && (item.chain && item.chain.length > 0) && isSameSiteCanonical(item.input, item.final_url);
  const displayHops = isSelfCanon ? 0 : item.hops;
  const hopsLabel = isSelfCanon
    ? '<span style="color: #34d399;">0 Lompatan (Direct 200 OK)</span>'
    : `${displayHops} Lompatan (${item.time_ms || 0} ms)`;

  let html = `
    <div style="margin-bottom: 16px; padding: 12px 16px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-md); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;">
      <div>
        <div style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">URL Awal Input</div>
        <div style="font-weight: 600; font-family: var(--font-mono); color: #fff;">${escapeHtml(item.input)}</div>
      </div>
      <div>
        <div style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">Tujuan Akhir</div>
        <div style="font-weight: 600; font-family: var(--font-mono); color: var(--accent-blue);">${escapeHtml(item.final_url)}</div>
      </div>
      <div>
        <div style="font-size: 11px; color: var(--text-muted); text-transform: uppercase;">Total External Hops</div>
        <div style="font-weight: 600; font-family: var(--font-mono); color: #fff;">${hopsLabel}</div>
      </div>
    </div>
  `;

  if (isSelfCanon) {
    html += `
      <div style="margin-bottom: 14px; padding: 10px 14px; background: rgba(52, 211, 153, 0.1); border: 1px solid rgba(52, 211, 153, 0.3); border-radius: 6px; font-size: 12px; color: #34d399; display: flex; align-items: center; gap: 8px;">
        <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24" style="color: #34d399; width: 14px; height: 14px;"><polyline points="20 6 9 17 4 12"/></svg>
        <span>Domain ini hanya mengarah ke www miliknya sendiri (Internal Canonical). Dihitung sebagai <strong>Direct 200 (Tanpa Redirect)</strong>.</span>
      </div>
    `;
  }

  if (item.chain && item.chain.length > 0) {
    html += '<div style="display: flex; flex-direction: column; gap: 8px;">';
    item.chain.forEach((h, idx) => {
      const is301 = h.status === 301;
      const isHopCanon = h.is_canonical || isSameSiteCanonical(h.from, h.to);
      const hopBadge = isHopCanon
        ? `<span class="badge" style="background: rgba(52, 211, 153, 0.15); color: #34d399; border: 1px solid rgba(52, 211, 153, 0.3);">${h.status} Canonical (Apex ↔ WWW)</span>`
        : `<span class="badge ${is301 ? 'badge-success' : 'badge-warning'}">${h.status} ${is301 ? 'Permanent Redirect' : 'Redirect'}</span>`;

      html += `
        <div class="hop-card">
          <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-weight: 700; color: #fff;">Hop #${h.hop}</span>
              ${hopBadge}
            </div>
            <span style="font-size: 11px; color: var(--text-muted); font-family: var(--font-mono);">${h.ms} ms</span>
          </div>
          <div style="font-size: 12px; font-family: var(--font-mono); color: var(--text-muted); margin-bottom: 4px;">
            Dari: <span style="color: #fff;">${escapeHtml(h.from)}</span>
          </div>
          <div style="font-size: 12px; font-family: var(--font-mono); color: var(--accent-blue);">
            Menuju: <strong>${escapeHtml(h.to)}</strong>
          </div>
        </div>
      `;
    });
    html += '</div>';
  } else {
    html += `<div style="text-align: center; color: var(--text-muted); padding: 20px;">Tidak ada perantara redirect (Langsung menuju URL tujuan).</div>`;
  }

  if (item.error) {
    html += `<div style="margin-top: 12px; padding: 10px 14px; background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.22); color: #f87171; border-radius: 6px; font-size: 12px;">${escapeHtml(item.error)}</div>`;
  }

  body.innerHTML = html;
  openModal('modalViewHopChain');
}

function copyCheckerFinalUrls() {
  const finals = state.checkerResults
    .map(r => r.final_url)
    .filter(u => u && u !== '-');

  if (finals.length === 0) {
    showToast('Tidak ada URL tujuan akhir untuk disalin.', 'warning');
    return;
  }

  navigator.clipboard.writeText(finals.join('\n'));
  showToast(`${finals.length} URL tujuan akhir disalin ke clipboard!`, 'success');
}

function copyCheckerMultipleUrls() {
  const multiples = state.checkerResults
    .filter(r => r.redirect_type === 'multiple')
    .map(r => `${r.input} -> ${r.final_url} (${r.hops}x hops)`);

  if (multiples.length === 0) {
    showToast('Tidak ada domain/URL dengan multiple redirects (>1x).', 'info');
    return;
  }

  navigator.clipboard.writeText(multiples.join('\n'));
  showToast(`${multiples.length} item multiple redirect disalin!`, 'success');
}

// =====================================================================
// DOMAIN PORTFOLIO CONTROLLER
// =====================================================================

function initPortfolioEventListeners() {
  if (!state.portfolio.selectedIds) state.portfolio.selectedIds = new Set();
  if (state.portfolio.account_id === undefined) state.portfolio.account_id = '';
  if (state.portfolio.ns === undefined) state.portfolio.ns = '';

  // Filter Pills (Semua, Hari Ini, <=7h, <=30h, <=60h, Sudah Lewat, Drop, Favorit)
  const pills = document.querySelectorAll('#portfolioFilterPills .portfolio-pill');
  pills.forEach(btn => {
    btn.addEventListener('click', () => {
      pills.forEach(p => p.classList.remove('active', 'btn-primary'));
      btn.classList.add('active', 'btn-primary');
      state.portfolio.filter = btn.getAttribute('data-filter') || 'all';
      state.portfolio.page = 1;
      state.portfolio.selectedIds.clear();
      updatePortfolioBulkBar();
      loadPortfolioData();
    });
  });

  // Search Input with Debounce
  let searchTimeout = null;
  const searchInput = document.getElementById('portfolioSearchInput');
  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      clearTimeout(searchTimeout);
      searchTimeout = setTimeout(() => {
        state.portfolio.search = e.target.value.trim();
        state.portfolio.page = 1;
        loadPortfolioData();
      }, 300);
    });
  }

  // Registrar Dropdown Filter
  const regFilter = document.getElementById('portfolioRegistrarFilter');
  if (regFilter) {
    regFilter.addEventListener('change', (e) => {
      state.portfolio.registrar = e.target.value;
      state.portfolio.page = 1;
      loadPortfolioData();
    });
  }

  // Account Dropdown Filter
  const accFilter = document.getElementById('portfolioAccountFilter');
  if (accFilter) {
    accFilter.addEventListener('change', (e) => {
      state.portfolio.account_id = e.target.value;
      state.portfolio.page = 1;
      loadPortfolioData();
    });
  }

  // Nameserver Profile Dropdown Filter
  const nsFilter = document.getElementById('portfolioNsFilter');
  if (nsFilter) {
    nsFilter.addEventListener('change', (e) => {
      state.portfolio.ns = e.target.value;
      state.portfolio.page = 1;
      loadPortfolioData();
    });
  }

  // Reset Filters Button
  const btnReset = document.getElementById('btnResetPortfolioFilters');
  if (btnReset) {
    btnReset.addEventListener('click', () => {
      if (searchInput) searchInput.value = '';
      if (regFilter) regFilter.value = '';
      if (accFilter) accFilter.value = '';
      if (nsFilter) nsFilter.value = '';
      state.portfolio.search = '';
      state.portfolio.registrar = '';
      state.portfolio.account_id = '';
      state.portfolio.ns = '';
      state.portfolio.filter = 'all';
      state.portfolio.page = 1;
      state.portfolio.selectedIds.clear();
      updatePortfolioBulkBar();
      pills.forEach(p => {
        p.classList.toggle('active', p.getAttribute('data-filter') === 'all');
        p.classList.toggle('btn-primary', p.getAttribute('data-filter') === 'all');
      });
      loadPortfolioData();
    });
  }

  // Bulk Select All Checkbox
  const selAllCb = document.getElementById('pfSelectAllCheckbox');
  if (selAllCb) {
    selAllCb.addEventListener('change', () => {
      const cbs = document.querySelectorAll('#tbodyPortfolioDomains .pf-row-cb');
      cbs.forEach(cb => {
        cb.checked = selAllCb.checked;
        const id = Number(cb.dataset.id);
        if (selAllCb.checked) state.portfolio.selectedIds.add(id);
        else state.portfolio.selectedIds.delete(id);
      });
      updatePortfolioBulkBar();
    });
  }

  // Bulk Toolbar Buttons
  document.getElementById('btnPfBulkCopyDomains')?.addEventListener('click', () => portfolioBulkCopy(false));
  document.getElementById('btnPfBulkCopyWithExpiry')?.addEventListener('click', () => portfolioBulkCopy(true));
  document.getElementById('btnPfBulkAddTag')?.addEventListener('click', () => portfolioBulkTag('add_tag'));
  document.getElementById('btnPfBulkRemoveTag')?.addEventListener('click', () => portfolioBulkTag('remove_tag'));
  document.getElementById('btnPfBulkDrop')?.addEventListener('click', () => portfolioBulkWontRenew(true));
  document.getElementById('btnPfBulkRestore')?.addEventListener('click', () => portfolioBulkWontRenew(false));

  // Nameserver Profiles Modal & Auto DoH Backfill
  document.getElementById('btnOpenPortfolioNsProfiles')?.addEventListener('click', openPortfolioNsProfilesModal);
  document.getElementById('btnPfRunNsBackfill')?.addEventListener('click', startPortfolioNsBackfill);

  // Pagination Buttons
  const btnPrev = document.getElementById('btnPortfolioPrevPage');
  if (btnPrev) {
    btnPrev.addEventListener('click', () => {
      if (state.portfolio.page > 1) {
        state.portfolio.page--;
        loadPortfolioData();
      }
    });
  }

  const btnNext = document.getElementById('btnPortfolioNextPage');
  if (btnNext) {
    btnNext.addEventListener('click', () => {
      const maxPages = Math.ceil(state.portfolio.total / state.portfolio.pageSize);
      if (state.portfolio.page < maxPages) {
        state.portfolio.page++;
        loadPortfolioData();
      }
    });
  }

  // Action Buttons
  const btnSyncAll = document.getElementById('btnPortfolioSyncAll');
  if (btnSyncAll) {
    btnSyncAll.addEventListener('click', () => startPortfolioSync());
  }

  const btnUploadExcel = document.getElementById('btnPortfolioUploadExcel');
  if (btnUploadExcel) {
    btnUploadExcel.addEventListener('click', () => openPortfolioImportModal('excel'));
  }

  const btnOpenImport = document.getElementById('btnOpenPortfolioImport');
  if (btnOpenImport) {
    btnOpenImport.addEventListener('click', () => openPortfolioImportModal('excel'));
  }

  // Import Modal Tab Switchers & Dropzone
  document.getElementById('btnImportTabExcel')?.addEventListener('click', () => setPortfolioImportMode('excel'));
  document.getElementById('btnImportTabText')?.addEventListener('click', () => setPortfolioImportMode('text'));

  const fileInput = document.getElementById('importExcelFileInput');
  const dropzone = document.getElementById('importExcelDropzone');
  const fileInfoBox = document.getElementById('selectedFileInfoBox');
  const fileNameLabel = document.getElementById('selectedFileNameLabel');
  const btnClearFile = document.getElementById('btnClearSelectedFile');

  if (dropzone && fileInput) {
    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.style.borderColor = 'var(--accent)';
      dropzone.style.background = 'rgba(255, 255, 255, 0.04)';
    });
    dropzone.addEventListener('dragleave', () => {
      dropzone.style.borderColor = 'var(--border-default)';
      dropzone.style.background = 'rgba(255, 255, 255, 0.01)';
    });
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.style.borderColor = 'var(--border-default)';
      dropzone.style.background = 'rgba(255, 255, 255, 0.01)';
      if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        handleExcelFileSelected(e.dataTransfer.files[0]);
      }
    });

    fileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files.length > 0) {
        handleExcelFileSelected(e.target.files[0]);
      }
    });
  }

  if (btnClearFile && fileInput) {
    btnClearFile.addEventListener('click', (e) => {
      e.stopPropagation();
      currentImportFile = null;
      fileInput.value = '';
      if (fileInfoBox) fileInfoBox.style.display = 'none';
      const dropzoneTitle = document.getElementById('excelDropzoneTitle');
      if (dropzoneTitle) dropzoneTitle.textContent = 'Klik atau Seret File Excel / CSV ke sini';
    });
  }

  function handleExcelFileSelected(file) {
    const fn = file.name.toLowerCase();
    if (!fn.endsWith('.xlsx') && !fn.endsWith('.xls') && !fn.endsWith('.csv')) {
      return showToast('Format file tidak didukung! Gunakan file .xlsx, .xls, atau .csv.', 'error');
    }
    currentImportFile = file;
    const sizeKb = Math.round(file.size / 1024);
    if (fileNameLabel) fileNameLabel.textContent = `File siap: ${file.name} (${sizeKb} KB)`;
    if (fileInfoBox) fileInfoBox.style.display = 'flex';
    const dropzoneTitle = document.getElementById('excelDropzoneTitle');
    if (dropzoneTitle) dropzoneTitle.textContent = `✓ ${file.name} (${sizeKb} KB)`;
    showToast(`File ${file.name} terpilih. Klik 'Mulai Import' untuk memproses.`, 'info');
  }

  const btnOpenMissing = document.getElementById('btnOpenPortfolioMissingFinder');
  if (btnOpenMissing) {
    btnOpenMissing.addEventListener('click', () => openPortfolioMissingFinderModal());
  }

  const btnOpenAccounts = document.getElementById('btnOpenPortfolioAccounts');
  if (btnOpenAccounts) {
    btnOpenAccounts.addEventListener('click', () => openPortfolioAccountsModal());
  }

  const btnExport = document.getElementById('btnPortfolioExportCsv');
  if (btnExport) {
    btnExport.addEventListener('click', () => {
      const f = encodeURIComponent(state.portfolio.filter);
      const r = encodeURIComponent(state.portfolio.registrar);
      window.open(`/api/portfolio/export?filter=${f}&registrar=${r}`, '_blank');
    });
  }

  // Registrar Account Dynamic Inputs
  const selRegCode = document.getElementById('accFormRegistrarCode');
  if (selRegCode) {
    selRegCode.addEventListener('change', updateRegistrarFormFields);
  }

  const btnTestConn = document.getElementById('btnTestRegistrarConnection');
  if (btnTestConn) {
    btnTestConn.addEventListener('click', testRegistrarAccountConnection);
  }

  const btnSaveAcc = document.getElementById('btnSaveRegistrarAccount');
  if (btnSaveAcc) {
    btnSaveAcc.addEventListener('click', saveRegistrarAccount);
  }

  // Bulk Search (Missing Finder)
  const btnRunBulkSearch = document.getElementById('btnRunBulkSearchMissing');
  if (btnRunBulkSearch) {
    btnRunBulkSearch.addEventListener('click', runPortfolioBulkSearch);
  }

  const btnClearBulkSearch = document.getElementById('btnClearBulkSearch');
  if (btnClearBulkSearch) {
    btnClearBulkSearch.addEventListener('click', () => {
      const ta = document.getElementById('bulkSearchTextarea');
      if (ta) ta.value = '';
      const box = document.getElementById('bulkSearchResultsBox');
      if (box) box.style.display = 'none';
    });
  }

  const btnCopyFound = document.getElementById('btnCopyFoundDomains');
  if (btnCopyFound) {
    btnCopyFound.addEventListener('click', () => {
      const txt = document.getElementById('foundDomainsText').value;
      if (!txt) return showToast('Daftar domain kosong.', 'warning');
      navigator.clipboard.writeText(txt);
      showToast('Domain yang ditemukan disalin ke clipboard!', 'success');
    });
  }

  const btnCopyMissing = document.getElementById('btnCopyMissingDomains');
  if (btnCopyMissing) {
    btnCopyMissing.addEventListener('click', () => {
      const txt = document.getElementById('missingDomainsText').value;
      if (!txt) return showToast('Daftar missing domain kosong.', 'warning');
      navigator.clipboard.writeText(txt);
      showToast('Domain yang hilang disalin ke clipboard!', 'success');
    });
  }

  const btnAddMissing = document.getElementById('btnAddMissingToPortfolio');
  if (btnAddMissing) {
    btnAddMissing.addEventListener('click', () => {
      const txt = document.getElementById('missingDomainsText').value;
      if (!txt) return showToast('Tidak ada domain hilang untuk dimasukkan.', 'warning');
      closeModal('modalPortfolioBulkSearch');
      openPortfolioImportModal(txt);
    });
  }

  // Import Domain Submit
  const btnSubmitImport = document.getElementById('btnSubmitPortfolioImport');
  if (btnSubmitImport) {
    btnSubmitImport.addEventListener('click', submitPortfolioImport);
  }

  // Save Edit Domain Details
  const btnSaveDomain = document.getElementById('btnSaveDomainDetails');
  if (btnSaveDomain) {
    btnSaveDomain.addEventListener('click', savePortfolioDomainDetails);
  }
}

async function loadPortfolioData() {
  try {
    if (!state.portfolio.selectedIds) state.portfolio.selectedIds = new Set();

    // 1. Fetch Stats + Filter Dropdown Options in parallel
    const [statsRes, accRes, nsRes] = await Promise.all([
      fetch('/api/portfolio/stats'),
      fetch('/api/portfolio/accounts'),
      fetch('/api/portfolio/ns-profiles'),
    ]);

    if (statsRes.ok) {
      const stats = await statsRes.json();
      state.portfolio.stats = stats;
      renderPortfolioStats(stats);
    }
    if (accRes.ok) {
      const accData = await accRes.json();
      state.portfolio.accounts = accData.accounts || [];
      populatePortfolioAccountFilter(state.portfolio.accounts);
    }
    if (nsRes.ok) {
      const nsData = await nsRes.json();
      state.portfolio.nsProfiles = nsData.profiles || [];
      populatePortfolioNsFilter(state.portfolio.nsProfiles);
    }

    // 2. Fetch Domains with Filter, Registrar, Account, NS, and Pagination
    const offset = (state.portfolio.page - 1) * state.portfolio.pageSize;
    const params = new URLSearchParams({
      filter: state.portfolio.filter || 'all',
      registrar: state.portfolio.registrar || '',
      account_id: state.portfolio.account_id || '',
      ns: state.portfolio.ns || '',
      search: state.portfolio.search || '',
      limit: String(state.portfolio.pageSize),
      offset: String(offset),
    });

    const sortHint = document.getElementById('pfSortHint');
    if (sortHint) {
      sortHint.textContent = state.portfolio.filter === 'expired'
        ? 'Urutan: Baru Expired → Paling Lama'
        : 'Urutan: Terdekat Expired';
    }

    const domainsRes = await fetch(`/api/portfolio/domains?${params.toString()}`);
    if (domainsRes.ok) {
      const data = await domainsRes.json();
      state.portfolio.domains = data.domains || [];
      state.portfolio.total = data.total_filtered || 0;
      renderPortfolioDomainsTable(data);
    }
  } catch (err) {
    console.error('Error loading portfolio data:', err);
    showToast('Gagal memuat data portofolio domain.', 'error');
  }
}

function populatePortfolioAccountFilter(accounts) {
  const sel = document.getElementById('portfolioAccountFilter');
  if (!sel) return;
  const prev = state.portfolio.account_id || '';
  let html = '<option value="">Semua Akun Registrar</option>';
  accounts.forEach(a => {
    const selected = String(a.id) === String(prev) ? 'selected' : '';
    html += `<option value="${a.id}" ${selected}>${escapeHtml(a.label)} (${escapeHtml((a.registrar_code || '').toUpperCase())})</option>`;
  });
  sel.innerHTML = html;
}

function populatePortfolioNsFilter(profiles) {
  const sel = document.getElementById('portfolioNsFilter');
  if (!sel) return;
  const prev = state.portfolio.ns || '';
  let html = `<option value="">Semua Nameserver</option>`;
  html += `<option value="__empty__" ${prev === '__empty__' ? 'selected' : ''}>Tanpa NS (Kosong)</option>`;
  profiles.forEach(p => {
    const selected = p.fingerprint === prev ? 'selected' : '';
    const nsArr = Array.isArray(p.nameservers) ? p.nameservers : [];
    const isPark = nsArr.some(ns => String(ns).toLowerCase().includes('domaincontrol.co'));
    const fallbackLabel = isPark ? 'Parkir Registrar (domaincontrol)' : (nsArr[0] || p.fingerprint);
    const display = p.label ? `${p.label} (${p.domain_count})` : `${fallbackLabel} (${p.domain_count})`;
    html += `<option value="${escapeHtml(p.fingerprint)}" ${selected}>${escapeHtml(display)}</option>`;
  });
  sel.innerHTML = html;
}

function renderPortfolioStats(stats) {
  const setVal = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = Number(val || 0).toLocaleString();
  };

  setVal('metricPortfolioTotal', stats.total_domains);
  setVal('metricPortfolioExpToday', stats.exp_today);
  setVal('metricPortfolioExp7', stats.exp_7_days);
  setVal('metricPortfolioExp30', stats.exp_30_days);
  setVal('metricPortfolioWontRenew', stats.wont_renew_count);
  setVal('metricPortfolioAccounts', stats.total_accounts);

  setVal('pillCountAll', stats.total_domains);
  setVal('pillCountToday', stats.exp_today);
  setVal('pillCountExp7', stats.exp_7_days);
  setVal('pillCountExp30', stats.exp_30_days);
  setVal('pillCountExp60', stats.exp_60_days);
  setVal('pillCountExpired', stats.expired_count);
  setVal('pillCountWontRenew', stats.wont_renew_count);
  setVal('pillCountFavorites', stats.favorites_count);
  setVal('pfMissingNsCount', stats.missing_ns_count);
}

function updatePortfolioBulkBar() {
  const count = state.portfolio.selectedIds ? state.portfolio.selectedIds.size : 0;
  const countEl = document.getElementById('pfSelectedCount');
  if (countEl) countEl.textContent = String(count);
  const btnIds = [
    'btnPfBulkCopyDomains', 'btnPfBulkCopyWithExpiry',
    'btnPfBulkAddTag', 'btnPfBulkRemoveTag',
    'btnPfBulkDrop', 'btnPfBulkRestore',
  ];
  btnIds.forEach(id => {
    const b = document.getElementById(id);
    if (b) b.disabled = count === 0;
  });
}

function portfolioBulkCopy(withExpiry) {
  const selIds = state.portfolio.selectedIds || new Set();
  if (selIds.size === 0) return;
  const selectedRows = (state.portfolio.domains || []).filter(d => selIds.has(d.id));
  if (selectedRows.length === 0) return showToast('Pilih domain pada halaman ini untuk disalin.', 'warning');
  const lines = selectedRows.map(d => withExpiry ? `${d.domain}\t${formatDateDDMMYYYY(d.expiry_date)}` : d.domain);
  copyTextToClipboard(lines.join('\n'), `${selectedRows.length} domain${withExpiry ? ' (+ expired)' : ''} disalin ke clipboard!`);
}

async function portfolioBulkWontRenew(isDrop) {
  const ids = Array.from(state.portfolio.selectedIds || []);
  if (ids.length === 0) return;
  const action = isDrop ? 'wont_renew' : 'restore';
  try {
    const res = await fetch('/api/portfolio/domains/bulk-action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, domain_ids: ids }),
    });
    const data = await res.json();
    if (res.ok && data.success) {
      showToast(data.message || 'Status berhasil diperbarui.', 'success');
      state.portfolio.selectedIds.clear();
      updatePortfolioBulkBar();
      loadPortfolioData();
    } else {
      showToast(data.error || 'Gagal memperbarui domain terpilih.', 'error');
    }
  } catch (err) {
    showToast('Gagal menghubungi server.', 'error');
  }
}

function portfolioBulkTag(action) {
  const ids = Array.from(state.portfolio.selectedIds || []);
  if (ids.length === 0) return;
  const isAdd = action === 'add_tag';
  showInputModal({
    title: isAdd ? 'Tambah Tag Massal' : 'Hapus Tag Massal',
    label: isAdd
      ? `Masukkan nama tag untuk ditambahkan ke ${ids.length} domain:`
      : `Masukkan nama tag yang ingin dihapus dari ${ids.length} domain:`,
    placeholder: 'cth: money-site, prioritas, client-a',
    defaultValue: '',
    confirmText: isAdd ? 'Tambahkan Tag' : 'Hapus Tag',
    onConfirm: async (tag) => {
      if (!tag || !tag.trim()) return;
      try {
        const res = await fetch('/api/portfolio/domains/bulk-action', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ action, domain_ids: ids, tag: tag.trim() }),
        });
        const data = await res.json();
        if (res.ok && data.success) {
          showToast(data.message || 'Tag berhasil diperbarui.', 'success');
          loadPortfolioData();
        } else {
          showToast(data.error || 'Gagal memproses tag.', 'error');
        }
      } catch (err) {
        showToast('Gagal menghubungi server.', 'error');
      }
    },
  });
}

async function openPortfolioNsProfilesModal() {
  openModal('modalPortfolioNsProfiles');
  await loadPortfolioNsProfilesTable();
}

async function loadPortfolioNsProfilesTable() {
  const tbody = document.getElementById('tbodyPortfolioNsProfiles');
  if (!tbody) return;
  try {
    const [nsRes, statsRes] = await Promise.all([
      fetch('/api/portfolio/ns-profiles'),
      fetch('/api/portfolio/stats'),
    ]);
    if (statsRes.ok) {
      const st = await statsRes.json();
      const missEl = document.getElementById('pfMissingNsCount');
      if (missEl) missEl.textContent = Number(st.missing_ns_count || 0).toLocaleString();
    }
    const data = await nsRes.json();
    const profiles = data.profiles || [];
    state.portfolio.nsProfiles = profiles;
    populatePortfolioNsFilter(profiles);

    if (profiles.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; padding: 28px; color: var(--text-muted);">Belum ada pasangan Nameserver terdeteksi. Klik <strong>Cek NS Kosong (Auto DoH)</strong> atau lakukan Sync akun registrar dulu.</td></tr>`;
      return;
    }

    let html = '';
    profiles.forEach(p => {
      const nsChips = (p.nameservers || []).map(ns => `<span class="ns-chip">${escapeHtml(ns)}</span>`).join(' ');
      html += `
        <tr>
          <td>
            <input type="text" class="input pf-ns-label-input" data-fp="${escapeHtml(p.fingerprint)}"
              value="${escapeHtml(p.label || '')}" placeholder="cth: CF GC ASLI..."
              style="height: 30px; font-size: 12px;">
          </td>
          <td>${nsChips || '-'}</td>
          <td style="text-align: center;">
            <button class="btn btn-sm btn-ghost btn-pf-filter-ns" data-fp="${escapeHtml(p.fingerprint)}" title="Filter tabel dengan pasangan NS ini">
              <strong>${Number(p.domain_count || 0).toLocaleString()}</strong> domain
            </button>
          </td>
          <td style="text-align: right;">
            <button class="btn btn-sm btn-primary btn-pf-save-ns" data-fp="${escapeHtml(p.fingerprint)}">Simpan</button>
          </td>
        </tr>
      `;
    });
    tbody.innerHTML = html;

    if (!tbody.dataset.nsDelegated) {
      tbody.dataset.nsDelegated = '1';
      const saveNs = async (fp) => {
        const inp = tbody.querySelector(`.pf-ns-label-input[data-fp="${CSS.escape(fp)}"]`);
        const label = inp ? inp.value.trim() : '';
        try {
          const res = await fetch('/api/portfolio/ns-profiles/save', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ fingerprint: fp, label }),
          });
          const d = await res.json();
          if (res.ok && d.success) {
            showToast(d.message || 'Alias NS tersimpan.', 'success');
            loadPortfolioData();
          } else {
            showToast(d.error || 'Gagal menyimpan alias NS.', 'error');
          }
        } catch (err) {
          showToast('Gagal menyimpan alias NS.', 'error');
        }
      };

      tbody.addEventListener('click', (e) => {
        const saveBtn = e.target.closest('.btn-pf-save-ns');
        if (saveBtn) {
          saveNs(saveBtn.dataset.fp || '');
          return;
        }
        const filterBtn = e.target.closest('.btn-pf-filter-ns');
        if (filterBtn) {
          const fp = filterBtn.dataset.fp || '';
          state.portfolio.ns = fp;
          state.portfolio.page = 1;
          const sel = document.getElementById('portfolioNsFilter');
          if (sel) sel.value = fp;
          closeModal('modalPortfolioNsProfiles');
          loadPortfolioData();
        }
      });

      tbody.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' && e.target.classList.contains('pf-ns-label-input')) {
          saveNs(e.target.dataset.fp || '');
        }
      });
    }
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--status-danger);">Gagal memuat profil Nameserver.</td></tr>`;
  }
}

async function startPortfolioNsBackfill() {
  const btn = document.getElementById('btnPfRunNsBackfill');
  const statusEl = document.getElementById('pfNsBackfillStatus');
  if (btn) btn.disabled = true;
  try {
    const res = await fetch('/api/portfolio/ns-backfill/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!data.started) {
      showToast(data.message || 'Tidak ada domain tanpa NS.', 'info');
      if (btn) btn.disabled = false;
      return;
    }
    showToast(data.message || 'Memulai pengecekan NS via DoH...', 'info');
    if (state.portfolio.nsBackfillTimer) clearInterval(state.portfolio.nsBackfillTimer);
    state.portfolio.nsBackfillTimer = setInterval(async () => {
      try {
        const sr = await fetch('/api/portfolio/ns-backfill/status');
        if (!sr.ok) return;
        const st = await sr.json();
        if (statusEl) {
          statusEl.textContent = st.is_running
            ? `Cek DoH: ${st.current}/${st.total} (ditemukan ${st.updated})...`
            : `Selesai: ${st.updated}/${st.total} NS diperbarui.`;
        }
        if (!st.is_running) {
          clearInterval(state.portfolio.nsBackfillTimer);
          state.portfolio.nsBackfillTimer = null;
          if (btn) btn.disabled = false;
          showToast(`Cek NS DoH selesai! ${st.updated} domain diperbarui.`, 'success');
          loadPortfolioNsProfilesTable();
          loadPortfolioData();
        }
      } catch (e) {}
    }, 900);
  } catch (err) {
    if (btn) btn.disabled = false;
    showToast('Gagal memulai pengecekan NS DoH.', 'error');
  }
}

function renderPortfolioDomainsTable(data) {
  const tbody = document.getElementById('tbodyPortfolioDomains');
  if (!tbody) return;

  const domains = data.domains || [];
  const total = data.total_filtered || 0;
  const offset = (state.portfolio.page - 1) * state.portfolio.pageSize;

  // Update Page Indicator
  const rangeStart = total === 0 ? 0 : offset + 1;
  const rangeEnd = Math.min(offset + domains.length, total);
  const rangeEl = document.getElementById('portfolioPageRange');
  if (rangeEl) rangeEl.textContent = `${rangeStart} - ${rangeEnd}`;
  const totalEl = document.getElementById('portfolioTotalFiltered');
  if (totalEl) totalEl.textContent = total.toLocaleString();

  const maxPages = Math.ceil(total / state.portfolio.pageSize) || 1;
  const curPageEl = document.getElementById('portfolioCurrentPage');
  if (curPageEl) curPageEl.textContent = `${state.portfolio.page} / ${maxPages}`;

  const btnPrev = document.getElementById('btnPortfolioPrevPage');
  if (btnPrev) btnPrev.disabled = state.portfolio.page <= 1;
  const btnNext = document.getElementById('btnPortfolioNextPage');
  if (btnNext) btnNext.disabled = state.portfolio.page >= maxPages;

  if (domains.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" style="text-align: center; padding: 36px; color: var(--text-muted);">
          <div style="font-weight: 600; font-size: 14px; color: #fff;">Tidak Ada Domain Ditemukan</div>
          <div style="font-size: 12px; margin-top: 4px;">
            ${state.portfolio.search ? `Tidak ada domain yang cocok dengan pencarian "${escapeHtml(state.portfolio.search)}".` : 'Belum ada domain terdaftar pada filter ini. Buka <strong>Kelola Akun &amp; Sync</strong> untuk sinkronisasi per akun atau upload CSV Gname.'}
          </div>
        </td>
      </tr>
    `;
    return;
  }

  let html = '';
  domains.forEach((d, idx) => {
    const no = offset + idx + 1;
    const isWontRenew = Boolean(d.wont_renew);
    const daysLeft = d.days_left;

    // Compact single-line Expiry + Sisa Hari
    let sisaHtml = '';
    if (daysLeft === null || daysLeft === undefined) {
      sisaHtml = `<span style="color: var(--text-muted);">-</span>`;
    } else if (daysLeft < 0) {
      sisaHtml = `<span style="color: #f87171; font-weight: 600;">(${Math.abs(daysLeft)} hr lalu)</span>`;
    } else if (daysLeft === 0) {
      sisaHtml = `<span style="color: #f87171; font-weight: 600;">(Hari Ini!)</span>`;
    } else if (daysLeft <= 7) {
      sisaHtml = `<span style="color: #f87171; font-weight: 600;">(${daysLeft} hr)</span>`;
    } else if (daysLeft <= 30) {
      sisaHtml = `<span style="color: #fbbf24; font-weight: 500;">(${daysLeft} hr)</span>`;
    } else {
      sisaHtml = `<span style="color: var(--text-muted);">(${daysLeft} hr)</span>`;
    }

    // Registrar & Account compact badge
    const regName = (d.registrar_code || 'manual').toUpperCase();
    const accPart = d.account_label ? ` • ${d.account_label}` : '';
    const regBadge = `<span class="registrar-badge">${escapeHtml(regName + accPart)}</span>`;

    // Nameserver Display:
    // 1. User-defined CF alias label (d.ns_label)
    // 2. Auto-detect domaincontrol.co* -> "Parkir Registrar"
    // 3. Otherwise -> NS 1 only (full list on hover)
    let nsDisplay = '<span style="color: var(--text-muted);">-</span>';
    const nsArr = Array.isArray(d.nameservers) ? d.nameservers : [];
    const fullNsTooltip = nsArr.join('\n');
    const isRegistrarPark = nsArr.some(ns => String(ns).toLowerCase().includes('domaincontrol.co'));

    if (d.ns_label) {
      nsDisplay = `<span class="badge" style="background: rgba(139, 0, 0, 0.25); color: #fca5a5; border: 1px solid rgba(139, 0, 0, 0.55); font-weight: 600; padding: 2px 7px; font-size: 11px;" title="${escapeHtml(fullNsTooltip)}">${escapeHtml(d.ns_label)}</span>`;
    } else if (isRegistrarPark) {
      nsDisplay = `<span class="badge" style="background: rgba(245, 158, 11, 0.14); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.35); padding: 2px 7px; font-size: 11px;" title="${escapeHtml(fullNsTooltip)}">Parkir Registrar</span>`;
    } else if (nsArr.length > 0) {
      nsDisplay = `<span class="ns-chip" title="${escapeHtml(fullNsTooltip)}">${escapeHtml(nsArr[0])}</span>`;
    }

    const isChecked = state.portfolio.selectedIds && state.portfolio.selectedIds.has(d.id);
    const dropTag = isWontRenew ? ` <span style="font-size: 10px; color: #f87171; border: 1px solid rgba(248,113,113,0.35); border-radius: 3px; padding: 0 4px;">DROP</span>` : '';

    html += `
      <tr style="${isWontRenew ? 'opacity: 0.65;' : ''}">
        <td style="text-align: center;">
          <input type="checkbox" class="pf-row-cb" data-id="${d.id}" ${isChecked ? 'checked' : ''}>
        </td>
        <td style="text-align: center; color: var(--text-muted); font-size: 11px; font-family: var(--font-mono);">${no}</td>
        <td>
          <span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(d.domain)}" title="${escapeHtml(['Klik untuk copy ' + d.domain, d.tags, d.notes].filter(Boolean).join(' — '))}">${escapeHtml(d.domain)}</span>${dropTag}
        </td>
        <td>${regBadge}</td>
        <td style="font-family: var(--font-mono); font-size: 12px;">
          <span style="color: var(--text-primary);">${escapeHtml(formatDateDDMMYYYY(d.expiry_date))}</span> ${sisaHtml}
        </td>
        <td>${nsDisplay}</td>
      </tr>
    `;
  });

  tbody.innerHTML = html;
  const selAllCb = document.getElementById('pfSelectAllCheckbox');
  if (selAllCb) {
    const allChecked = domains.length > 0 && domains.every(d => state.portfolio.selectedIds && state.portfolio.selectedIds.has(d.id));
    selAllCb.checked = allChecked;
  }
  updatePortfolioBulkBar();

  if (!tbody.dataset.pfDelegated) {
    tbody.dataset.pfDelegated = '1';
    tbody.addEventListener('change', (e) => {
      if (e.target.classList.contains('pf-row-cb')) {
        const id = Number(e.target.dataset.id);
        if (e.target.checked) state.portfolio.selectedIds.add(id);
        else state.portfolio.selectedIds.delete(id);
        updatePortfolioBulkBar();
      }
    });
    tbody.addEventListener('click', (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      if (btn.classList.contains('btn-pf-copy')) {
        copyTextToClipboard(btn.dataset.domain || '', `Domain ${btn.dataset.domain} disalin!`);
      } else if (btn.classList.contains('btn-pf-wont-renew')) {
        portfolioToggleWontRenew(Number(btn.dataset.id), btn.dataset.wont === 'true', btn.dataset.domain || '');
      } else if (btn.classList.contains('btn-pf-fav')) {
        portfolioToggleFavorite(Number(btn.dataset.id), btn.dataset.fav === 'true');
      } else if (btn.classList.contains('btn-pf-check')) {
        portfolioCheckRedirect(btn.dataset.domain || '');
      } else if (btn.classList.contains('btn-pf-pilot')) {
        portfolioPointPilot(btn.dataset.domain || '');
      } else if (btn.classList.contains('btn-pf-edit')) {
        portfolioOpenEditDomain(Number(btn.dataset.id), btn.dataset.domain || '', btn.dataset.notes || '', btn.dataset.tags || '');
      } else if (btn.classList.contains('btn-pf-delete')) {
        portfolioDeleteDomain(Number(btn.dataset.id), btn.dataset.domain || '');
      }
    });
  }
}

// ==========================================
// PORTFOLIO QUICK ACTIONS
// ==========================================

function portfolioCheckRedirect(domain) {
  switchTab('checker');
  const inputEl = document.getElementById('checkerDomainInput');
  if (inputEl) {
    inputEl.value = domain;
  }
  showToast(`Domain "${domain}" dimuat ke Redirect Checker.`, 'info');
}

function portfolioPointPilot(domain) {
  switchTab('pilot');
  const inputEl = document.getElementById('pilotDomainInput');
  if (inputEl) {
    inputEl.value = domain;
  }
  showToast(`Domain "${domain}" dimuat ke FlarePilot.`, 'info');
}

async function portfolioToggleWontRenew(domainId, currentVal, domainName = '') {
  const doToggle = async () => {
    try {
      const res = await fetch('/api/portfolio/domains/toggle-wont-renew', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({domain_id: domainId, wont_renew: !currentVal})
      });
      const data = await res.json();
      if (data.success) {
        showToast(data.wont_renew ? `Domain "${domainName || 'ini'}" ditandai Won't Renew (Drop).` : `Domain "${domainName || 'ini'}" dikembalikan ke status Keep.`, 'info');
        loadPortfolioData();
      }
    } catch (err) {
      showToast('Gagal mengubah status Won\'t Renew.', 'error');
    }
  };

  if (!currentVal) {
    showActionConfirmation({
      title: 'Tandai Domain Drop (Won\'t Renew)',
      summary: `Tandai domain <strong>${escapeHtml(domainName || 'ini')}</strong> sebagai <strong>Won't Renew (Drop)</strong>?`,
      details: [`Domain: ${domainName}`],
      warning: 'Domain ini akan ditandai untuk dilepas / tidak diperpanjang saat masa aktif habis.',
      confirmText: 'Ya, Tandai Drop',
      confirmClass: 'btn-danger',
      onConfirm: doToggle
    });
  } else {
    doToggle();
  }
}

async function portfolioToggleFavorite(domainId, currentVal) {
  try {
    const res = await fetch('/api/portfolio/domains/toggle-favorite', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain_id: domainId, is_favorite: !currentVal})
    });
    const data = await res.json();
    if (data.success) {
      loadPortfolioData();
    }
  } catch (err) {
    showToast('Gagal mengubah status favorit.', 'error');
  }
}

function portfolioOpenEditDomain(domainId, domainName, notes, tags) {
  document.getElementById('editDomainId').value = domainId;
  document.getElementById('editDomainName').value = domainName;
  document.getElementById('editDomainNotes').value = notes;
  document.getElementById('editDomainTags').value = tags;
  openModal('modalPortfolioEditDomain');
}

async function savePortfolioDomainDetails() {
  const domainId = document.getElementById('editDomainId').value;
  const notes = document.getElementById('editDomainNotes').value.trim();
  const tags = document.getElementById('editDomainTags').value.trim();

  try {
    const res = await fetch('/api/portfolio/domains/update-notes', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({domain_id: domainId, notes: notes, tags: tags})
    });
    const data = await res.json();
    if (data.success) {
      closeModal('modalPortfolioEditDomain');
      showToast('Catatan domain berhasil disimpan.', 'success');
      loadPortfolioData();
    } else {
      showToast(data.error || 'Gagal menyimpan catatan.', 'error');
    }
  } catch (err) {
    showToast('Terjadi kesalahan koneksi server.', 'error');
  }
}

async function portfolioDeleteDomain(domainId, domainName) {
  showActionConfirmation({
    title: 'Hapus Domain dari Portofolio',
    summary: `Apakah Anda yakin ingin menghapus domain <strong>${escapeHtml(domainName)}</strong> dari database portofolio?`,
    details: [`Domain: ${domainName}`],
    warning: 'Data domain ini akan dihapus permanen dari portofolio lokal dan tidak dapat di-undo.',
    confirmText: 'Ya, Hapus Domain',
    confirmClass: 'btn-danger',
    onConfirm: async () => {
      try {
        const res = await fetch('/api/portfolio/domains/delete', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({domain_id: domainId})
        });
        const data = await res.json();
        if (data.success) {
          showToast(`Domain "${domainName}" telah dihapus.`, 'success');
          loadPortfolioData();
        } else {
          showToast(data.error || 'Gagal menghapus domain.', 'error');
        }
      } catch (err) {
        showToast('Gagal menghubungi server.', 'error');
      }
    }
  });
}

// ==========================================
// BACKGROUND MULTI-REGISTRAR SYNC
// ==========================================

async function startPortfolioSync(accountId = null) {
  const spinner = document.getElementById('syncSpinner');
  if (spinner) spinner.style.display = 'inline-block';

  try {
    const res = await fetch('/api/portfolio/sync/start', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({account_id: accountId})
    });
    const data = await res.json();

    if (!res.ok) {
      if (spinner) spinner.style.display = 'none';
      showToast(data.error || 'Gagal memulai sinkronisasi.', 'warning');
      return;
    }

    openModal('modalPortfolioSyncProgress');
    pollPortfolioSyncProgress();
  } catch (err) {
    if (spinner) spinner.style.display = 'none';
    showToast('Koneksi terputus saat memulai sync.', 'error');
  }
}

function pollPortfolioSyncProgress() {
  clearInterval(state.portfolio.syncPollTimer);

  const check = async () => {
    try {
      const res = await fetch('/api/portfolio/sync/status');
      if (!res.ok) return;
      const data = await res.json();

      const accLabel = document.getElementById('syncStatusAccountLabel');
      const pctLabel = document.getElementById('syncStatusProgressPercent');
      const bar = document.getElementById('syncProgressBar');
      const logBox = document.getElementById('syncConsoleLog');

      const current = data.current || 0;
      const total = data.total || 1;
      const pct = Math.round((current / (total || 1)) * 100);

      if (accLabel) accLabel.textContent = data.current_account ? `Sinkronisasi: ${data.current_account}` : 'Menyiapkan...';
      if (pctLabel) pctLabel.textContent = `${pct}% (${current}/${total})`;
      if (bar) bar.style.width = `${pct}%`;

      if (logBox && data.logs && data.logs.length > 0) {
        logBox.innerHTML = data.logs.map(l => `<div>${escapeHtml(l)}</div>`).join('');
        logBox.scrollTop = logBox.scrollHeight;
      }

      if (!data.is_running) {
        clearInterval(state.portfolio.syncPollTimer);
        const spinner = document.getElementById('syncSpinner');
        if (spinner) spinner.style.display = 'none';
        
        if (data.error) {
          showToast(`Sinkronisasi selesai dengan peringatan: ${data.error}`, 'warning');
        } else {
          showToast('Sinkronisasi portofolio selesai dengan sukses!', 'success');
        }
        loadPortfolioData();
      }
    } catch (e) {
      console.warn('Sync poll error', e);
    }
  };

  check();
  state.portfolio.syncPollTimer = setInterval(check, 900);
}

// ==========================================
// REGISTRAR ACCOUNTS MANAGEMENT
// ==========================================

async function openPortfolioAccountsModal() {
  openModal('modalPortfolioAccounts');
  loadPortfolioAccountsList();
  updateRegistrarFormFields();
}

async function loadPortfolioAccountsList() {
  const tbody = document.getElementById('tbodyPortfolioAccountsList');
  if (!tbody) return;

  try {
    const res = await fetch('/api/portfolio/accounts');
    const data = await res.json();
    const accounts = data.accounts || [];
    state.portfolio.accounts = accounts;

    // Update Registrar Health Counters
    const okCount = accounts.filter(a => a.status === 'active' || a.status === 'connected').length;
    const failCount = accounts.filter(a => a.status === 'error' || a.status === 'failed').length;
    const unkCount = Math.max(0, accounts.length - okCount - failCount);
    const setH = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = String(v); };
    setH('pfHealthConnected', okCount);
    setH('pfHealthFailed', failCount);
    setH('pfHealthUnknown', unkCount);

    if (accounts.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color: var(--text-muted); padding: 18px;">Belum ada akun registrar tersimpan. Silakan isi form di bawah.</td></tr>`;
      return;
    }

    let html = '';
    accounts.forEach(acc => {
      const isOnline = acc.status === 'active' || acc.status === 'connected';
      const isErr = acc.status === 'error' || acc.status === 'failed';
      const isGname = (acc.registrar_code || '').toLowerCase() === 'gname';
      let statusBadge = '';
      if (isGname) {
        statusBadge = `<span class="badge" style="background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3);">Manual CSV/Excel</span>`;
      } else if (isOnline) {
        statusBadge = `<span class="badge badge-success">Connected</span>`;
      } else if (isErr) {
        statusBadge = `<span class="badge" style="background: rgba(198, 40, 40, 0.2); color: #f87171; border: 1px solid rgba(198, 40, 40, 0.4);" title="${escapeHtml(acc.last_error || '')}">Failed</span>`;
      } else {
        statusBadge = `<span class="badge badge-warning">${escapeHtml(acc.status || 'Belum Dicek')}</span>`;
      }
      const errSub = acc.last_error
        ? `<div style="font-size: 10px; color: #f87171; margin-top: 2px; max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(acc.last_error)}">${escapeHtml(acc.last_error)}</div>`
        : '';

      const testBtn = !isGname
        ? `<button class="btn btn-sm btn-ghost btn-pf-test-acc" style="padding: 2px 7px; font-size: 11px;" data-id="${acc.id}" title="Tes koneksi akun ini">Test</button>`
        : '';

      const syncBtn = isGname ?
        `<button type="button" class="btn btn-sm btn-pf-upload-excel" data-acc-id="${acc.id}" style="padding: 2px 8px; font-size: 11px; background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.3);" title="Upload File CSV/Excel Gname">
           <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>
           <span>Upload</span>
         </button>` :
        `<button type="button" class="btn btn-sm btn-ghost btn-pf-sync-acc" data-acc-id="${acc.id}" style="padding: 2px 8px; font-size: 11px;" title="Sinkronkan akun ini">
           <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>
           <span>Sync</span>
         </button>`;

      html += `
        <tr>
          <td><strong style="color:#fff;">${escapeHtml(acc.registrar_code.toUpperCase())}</strong></td>
          <td>${escapeHtml(acc.label)}</td>
          <td>${statusBadge}${errSub}</td>
          <td><strong style="color:var(--accent);">${acc.actual_domain_count || 0}</strong> domain</td>
          <td style="font-family:var(--font-mono); font-size:11px; color:var(--text-muted);">${escapeHtml(formatDateDDMMYYYY(acc.last_checked_at, true))}</td>
          <td style="text-align: right;">
            <div style="display: flex; gap: 4px; justify-content: flex-end;">
              ${testBtn}
              ${syncBtn}
              <button class="btn btn-sm btn-danger btn-pf-del-acc" style="padding: 2px 6px; font-size: 11px;" data-id="${acc.id}" data-label="${escapeHtml(acc.label)}" title="Hapus akun">
                <svg class="svg-icon svg-icon-sm" viewBox="0 0 24 24"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>
              </button>
            </div>
          </td>
        </tr>
      `;
    });
    tbody.innerHTML = html;
    if (!tbody.dataset.pfAccDelegated) {
      tbody.dataset.pfAccDelegated = '1';
      tbody.addEventListener('click', async (e) => {
        const delBtn = e.target.closest('.btn-pf-del-acc');
        if (delBtn) {
          deletePortfolioAccount(Number(delBtn.dataset.id), delBtn.dataset.label || '');
          return;
        }
        const testBtn = e.target.closest('.btn-pf-test-acc');
        if (testBtn) {
          const accId = Number(testBtn.dataset.id);
          testBtn.disabled = true;
          testBtn.textContent = '...';
          try {
            const tr = await fetch('/api/portfolio/accounts/test-saved', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ account_id: accId }),
            });
            const td = await tr.json();
            showToast(td.message || (td.ok ? 'Koneksi berhasil!' : 'Koneksi gagal.'), td.ok ? 'success' : 'error');
            loadPortfolioAccountsList();
          } catch (err) {
            showToast('Gagal mengetes koneksi akun.', 'error');
            testBtn.disabled = false;
            testBtn.textContent = 'Test';
          }
        }
      });
    }
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" style="color:var(--status-danger); text-align:center;">Gagal memuat akun registrar.</td></tr>`;
  }
}

function updateRegistrarFormFields() {
  const code = document.getElementById('accFormRegistrarCode').value;
  const lblApiKey = document.getElementById('lblAccApiKey');
  const lblApiSecret = document.getElementById('lblAccApiSecret');
  const groupUsername = document.getElementById('groupAccUsername');
  const groupExtra = document.getElementById('groupAccExtra');
  const lblExtra = document.getElementById('lblAccExtra');
  const extraInput = document.getElementById('accFormExtra');

  if (code === 'godaddy') {
    lblApiKey.textContent = 'API Key (GoDaddy Production):';
    lblApiSecret.textContent = 'API Secret (GoDaddy Production):';
    groupUsername.style.display = 'none';
    groupExtra.style.display = 'none';
  } else if (code === 'spaceship') {
    lblApiKey.textContent = 'X-Api-Key (Spaceship):';
    lblApiSecret.textContent = 'X-Api-Secret (Spaceship):';
    groupUsername.style.display = 'none';
    groupExtra.style.display = 'none';
  } else if (code === 'namecheap') {
    lblApiKey.textContent = 'API Key (Namecheap):';
    lblApiSecret.textContent = 'ApiSecret (Abaikan jika tidak ada):';
    groupUsername.style.display = 'block';
    groupExtra.style.display = 'block';
    lblExtra.textContent = 'Client IP (IP Server Whitelist):';
    if (extraInput && !extraInput.value) extraInput.value = '{"client_ip": "127.0.0.1"}';
  } else if (code === 'dynadot') {
    lblApiKey.textContent = 'API Key (Dynadot RESTful v1):';
    lblApiSecret.textContent = 'API Secret (Kosongkan jika tidak ada):';
    groupUsername.style.display = 'none';
    groupExtra.style.display = 'none';
  } else if (code === 'domainesia') {
    lblApiKey.textContent = 'API Token (Domainesia):';
    lblApiSecret.textContent = 'API Secret:';
    groupUsername.style.display = 'none';
    groupExtra.style.display = 'block';
    lblExtra.textContent = 'Custom Base URL (Opsional):';
  } else if (code === 'namebright') {
    lblApiKey.textContent = 'Client Name (NameBright OAuth):';
    lblApiSecret.textContent = 'Secret Key:';
    groupUsername.style.display = 'block';
    groupExtra.style.display = 'none';
  } else if (code === 'gname') {
    lblApiKey.textContent = 'AppID (Gname):';
    lblApiSecret.textContent = 'AppSecret (Token):';
    groupUsername.style.display = 'none';
    groupExtra.style.display = 'none';
  } else {
    lblApiKey.textContent = 'API Key:';
    lblApiSecret.textContent = 'API Secret:';
    groupUsername.style.display = 'block';
    groupExtra.style.display = 'block';
    lblExtra.textContent = 'Extra Parameters (JSON):';
  }
}

async function testRegistrarAccountConnection() {
  const code = document.getElementById('accFormRegistrarCode').value;
  const apiKey = document.getElementById('accFormApiKey').value.trim();
  const apiSecret = document.getElementById('accFormApiSecret').value.trim();
  const username = document.getElementById('accFormUsername').value.trim();
  const extraRaw = document.getElementById('accFormExtra').value.trim();
  const alertBox = document.getElementById('accTestResultAlert');

  if (!apiKey && code !== 'manual') {
    return showToast('Masukkan API Key terlebih dahulu untuk pengujian.', 'warning');
  }

  alertBox.style.display = 'block';
  alertBox.style.background = 'rgba(255,255,255,0.05)';
  alertBox.style.color = '#fff';
  alertBox.textContent = '⏳ Menghubungi API registrar...';

  let extra = {};
  if (extraRaw) {
    try {
      extra = JSON.parse(extraRaw);
    } catch (e) {
      extra = {raw: extraRaw};
    }
  }

  try {
    const res = await fetch('/api/portfolio/accounts/test', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        registrar_code: code,
        api_key: apiKey,
        api_secret: apiSecret,
        api_username: username,
        extra: extra
      })
    });
    const data = await res.json();
    if (data.ok) {
      alertBox.style.background = 'rgba(16, 185, 129, 0.1)';
      alertBox.style.color = '#34d399';
      alertBox.innerHTML = `<strong>Berhasil:</strong> ${escapeHtml(data.message || 'Koneksi terhubung.')}`;
    } else {
      alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
      alertBox.style.color = '#f87171';
      alertBox.innerHTML = `<strong>Gagal:</strong> ${escapeHtml(data.message || 'Koneksi ditolak.')}`;
    }
  } catch (err) {
    alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
    alertBox.style.color = '#f87171';
    alertBox.textContent = 'Gagal terhubung ke web server.';
  }
}

async function saveRegistrarAccount() {
  const code = document.getElementById('accFormRegistrarCode').value;
  const label = document.getElementById('accFormLabel').value.trim();
  const apiKey = document.getElementById('accFormApiKey').value.trim();
  const apiSecret = document.getElementById('accFormApiSecret').value.trim();
  const username = document.getElementById('accFormUsername').value.trim();
  const extraRaw = document.getElementById('accFormExtra').value.trim();

  if (!label) {
    return showToast('Harap beri nama Label Akun (cth: "GoDaddy Akun 1").', 'warning');
  }

  let extra = {};
  if (extraRaw) {
    try {
      extra = JSON.parse(extraRaw);
    } catch (e) {
      extra = {value: extraRaw};
    }
  }

  try {
    const res = await fetch('/api/portfolio/accounts/save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({
        registrar_code: code,
        label: label,
        api_key: apiKey,
        api_secret: apiSecret,
        api_username: username,
        extra: extra
      })
    });
    const data = await res.json();
    if (data.success) {
      showToast(`Akun "${label}" berhasil disimpan!`, 'success');
      // Reset form
      document.getElementById('accFormLabel').value = '';
      document.getElementById('accFormApiKey').value = '';
      document.getElementById('accFormApiSecret').value = '';
      document.getElementById('accFormUsername').value = '';
      document.getElementById('accTestResultAlert').style.display = 'none';

      loadPortfolioAccountsList();
      loadPortfolioData();
    } else {
      showToast(data.error || 'Gagal menyimpan akun registrar.', 'error');
    }
  } catch (err) {
    showToast('Terjadi kesalahan koneksi server.', 'error');
  }
}

async function deletePortfolioAccount(accId, label) {
  showActionConfirmation({
    title: 'Hapus Akun Registrar',
    summary: `Apakah Anda yakin ingin menghapus akun registrar <strong>${escapeHtml(label)}</strong> beserta seluruh domain yang terdaftar di bawah akun ini?`,
    details: [`Label: ${label}`, `Account ID: ${accId}`],
    warning: 'Seluruh riwayat domain dan kredensial API akun ini akan dihapus permanen dari database portofolio lokal.',
    confirmText: 'Ya, Hapus Akun',
    confirmClass: 'btn-danger',
    onConfirm: async () => {
      try {
        const res = await fetch('/api/portfolio/accounts/delete', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({account_id: accId})
        });
        const data = await res.json();
        if (data.success) {
          showToast(`Akun "${label}" berhasil dihapus.`, 'success');
          loadPortfolioAccountsList();
          loadPortfolioData();
        } else {
          showToast(data.error || 'Gagal menghapus akun.', 'error');
        }
      } catch (err) {
        showToast('Gagal menghubungi server.', 'error');
      }
    }
  });
}

// ==========================================
// BULK & EXCEL IMPORT DOMAINS (GNAME & MULTI-REGISTRAR)
// ==========================================

let currentImportFile = null;
let currentImportMode = 'excel';

function setPortfolioImportMode(mode) {
  currentImportMode = mode;
  const btnExcel = document.getElementById('btnImportTabExcel');
  const btnText = document.getElementById('btnImportTabText');
  const secExcel = document.getElementById('sectionImportExcel');
  const secText = document.getElementById('sectionImportText');

  if (mode === 'excel') {
    if (btnExcel) { btnExcel.classList.add('btn-primary'); btnExcel.classList.remove('btn-ghost'); }
    if (btnText) { btnText.classList.add('btn-ghost'); btnText.classList.remove('btn-primary'); }
    if (secExcel) secExcel.style.display = 'block';
    if (secText) secText.style.display = 'none';
  } else {
    if (btnText) { btnText.classList.add('btn-primary'); btnText.classList.remove('btn-ghost'); }
    if (btnExcel) { btnExcel.classList.add('btn-ghost'); btnExcel.classList.remove('btn-primary'); }
    if (secExcel) secExcel.style.display = 'none';
    if (secText) secText.style.display = 'block';
  }
}

async function openPortfolioImportModal(initialMode = 'excel', preselectedAccountId = null) {
  openModal('modalPortfolioImport');
  const alertBox = document.getElementById('importResultAlert');
  if (alertBox) alertBox.style.display = 'none';

  // Reset file selection
  currentImportFile = null;
  const fileInput = document.getElementById('importExcelFileInput');
  if (fileInput) fileInput.value = '';
  const fileInfo = document.getElementById('selectedFileInfoBox');
  if (fileInfo) fileInfo.style.display = 'none';
  const dropzoneTitle = document.getElementById('excelDropzoneTitle');
  if (dropzoneTitle) dropzoneTitle.textContent = 'Klik atau Seret File Excel / CSV ke sini';

  // Mode setup
  if (typeof initialMode === 'string' && initialMode.includes('.')) {
    // String contains domains (fallback from missing finder)
    setPortfolioImportMode('text');
    const ta = document.getElementById('importDomainTextarea');
    if (ta) ta.value = initialMode;
  } else {
    setPortfolioImportMode(initialMode === 'text' ? 'text' : 'excel');
  }

  // Populate Accounts dropdown
  const selAcc = document.getElementById('importAccountSelect');
  const selReg = document.getElementById('importRegistrarSelect');
  if (selAcc) {
    try {
      const res = await fetch('/api/portfolio/accounts');
      const data = await res.json();
      const accounts = data.accounts || [];
      let optHtml = `<option value="">-- Tanpa Akun Tertentu --</option>`;
      accounts.forEach(a => {
        const isSel = preselectedAccountId && a.id === parseInt(preselectedAccountId) ? 'selected' : '';
        optHtml += `<option value="${a.id}" ${isSel}>${escapeHtml(a.label)} (${a.registrar_code})</option>`;
      });
      selAcc.innerHTML = optHtml;

      if (preselectedAccountId && selReg) {
        const matchingAcc = accounts.find(a => a.id === parseInt(preselectedAccountId));
        if (matchingAcc && matchingAcc.registrar_code) {
          selReg.value = matchingAcc.registrar_code;
        }
      }
    } catch (e) {}
  }
}

async function submitPortfolioImport() {
  const regCode = document.getElementById('importRegistrarSelect')?.value || 'gname';
  const accId = document.getElementById('importAccountSelect')?.value;
  const tags = document.getElementById('importTagsInput')?.value.trim() || '';
  const notes = document.getElementById('importNotesInput')?.value.trim() || '';
  const alertBox = document.getElementById('importResultAlert');

  if (alertBox) {
    alertBox.style.display = 'block';
    alertBox.style.background = 'rgba(255,255,255,0.05)';
    alertBox.style.color = '#fff';
    alertBox.textContent = 'Memproses data domain...';
  }

  if (currentImportMode === 'excel') {
    if (!currentImportFile) {
      if (alertBox) alertBox.style.display = 'none';
      return showToast('Pilih file Excel (.xlsx, .xls) atau CSV terlebih dahulu!', 'warning');
    }

    try {
      // Read file to Base64
      const reader = new FileReader();
      reader.onload = async () => {
        try {
          const base64Data = reader.result.split(',')[1];
          const res = await fetch('/api/portfolio/domains/upload-excel', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              filename: currentImportFile.name,
              content_base64: base64Data,
              registrar_code: regCode,
              account_id: accId ? parseInt(accId) : null,
              tags: tags,
              notes: notes,
            }),
          });
          const data = await res.json();
          if (res.ok && data.success) {
            alertBox.style.background = 'rgba(16, 185, 129, 0.1)';
            alertBox.style.color = '#34d399';
            alertBox.innerHTML = `<strong>Sukses:</strong> Berhasil memproses <strong>${data.imported}</strong> domain dari <code>${escapeHtml(data.filename)}</code>.`;
            showToast(`Berhasil mengimpor ${data.imported} domain dari Excel!`, 'success');
            loadPortfolioData();
          } else {
            alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
            alertBox.style.color = '#f87171';
            alertBox.textContent = data.error || 'Gagal memproses file Excel.';
          }
        } catch (fetchErr) {
          alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
          alertBox.style.color = '#f87171';
          alertBox.textContent = `Kesalahan: ${fetchErr.message}`;
        }
      };
      reader.onerror = () => {
        alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
        alertBox.style.color = '#f87171';
        alertBox.textContent = 'Gagal membaca file lokal.';
      };
      reader.readAsDataURL(currentImportFile);
    } catch (e) {
      if (alertBox) {
        alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
        alertBox.style.color = '#f87171';
        alertBox.textContent = 'Terjadi kesalahan sistem.';
      }
    }
  } else {
    // TEXT IMPORT MODE
    const rawText = document.getElementById('importDomainTextarea')?.value.trim();
    if (!rawText) {
      if (alertBox) alertBox.style.display = 'none';
      return showToast('Masukkan setidaknya 1 domain untuk diimpor.', 'warning');
    }

    try {
      const res = await fetch('/api/portfolio/domains/import', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          raw_text: rawText,
          registrar_code: regCode,
          account_id: accId ? parseInt(accId) : null,
          tags: tags,
          notes: notes,
        }),
      });
      const data = await res.json();
      if (data.success) {
        const imported = data.data.imported || 0;
        alertBox.style.background = 'rgba(16, 185, 129, 0.1)';
        alertBox.style.color = '#34d399';
        alertBox.innerHTML = `<strong>Berhasil:</strong> ${imported} domain diimpor.`;
        showToast(`Berhasil menambahkan ${imported} domain ke portofolio!`, 'success');
        loadPortfolioData();
      } else {
        alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
        alertBox.style.color = '#f87171';
        alertBox.textContent = data.error || 'Gagal mengimpor domain.';
      }
    } catch (err) {
      alertBox.style.background = 'rgba(239, 68, 68, 0.1)';
      alertBox.style.color = '#f87171';
      alertBox.textContent = 'Terjadi kesalahan server.';
    }
  }
}

// ==========================================
// BULK SEARCH & MISSING DOMAIN FINDER
// ==========================================

function openPortfolioMissingFinderModal() {
  openModal('modalPortfolioBulkSearch');
}

async function runPortfolioBulkSearch() {
  const ta = document.getElementById('bulkSearchTextarea');
  const rawText = ta ? ta.value.trim() : '';

  if (!rawText) {
    return showToast('Tempel daftar domain yang ingin dicek terlebih dahulu.', 'warning');
  }

  const resultsBox = document.getElementById('bulkSearchResultsBox');
  const btnRun = document.getElementById('btnRunBulkSearchMissing');
  if (btnRun) btnRun.disabled = true;

  try {
    const res = await fetch('/api/portfolio/bulk-search', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({raw_domains: rawText})
    });
    const data = await res.json();

    if (data.success) {
      const info = data.data;
      if (resultsBox) resultsBox.style.display = 'block';

      const foundCount = document.getElementById('foundDomainsCount');
      const foundText = document.getElementById('foundDomainsText');
      if (foundCount) foundCount.textContent = info.found_count;
      if (foundText) {
        foundText.value = (info.found || []).map(f => `${f.domain} (${f.registrar_code})`).join('\n');
      }

      const missingCount = document.getElementById('missingDomainsCount');
      const missingText = document.getElementById('missingDomainsText');
      if (missingCount) missingCount.textContent = info.missing_count;
      if (missingText) {
        missingText.value = (info.missing || []).join('\n');
      }

      showToast(`Selesai! Ditemukan ${info.found_count} domain, ${info.missing_count} domain hilang/belum ada.`, 'info');
    } else {
      showToast(data.error || 'Gagal memeriksa domain.', 'error');
    }
  } catch (err) {
    showToast('Terjadi kesalahan koneksi server.', 'error');
  } finally {
    if (btnRun) btnRun.disabled = false;
  }
}




// ==========================================
// FLAREPILOT CLASSIC TOOLS:
// 1. Bulk Subdomain, 2. Bulk Update IP, 3. Cek IP & Akun CF
// ==========================================
function _parsePilotDomainIpLines(rawText, defaultIp) {
  const lines = (rawText || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
  const items = [];
  const seen = new Set();
  for (const line of lines) {
    const parts = line.split(/[,\t; ]+/).map(s => s.trim()).filter(Boolean);
    if (!parts.length) continue;
    let host = parts[0].toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    if (!host || !host.includes('.')) continue;
    const ip = parts[1] || defaultIp || '';
    const key = `${host}|${ip}`;
    if (seen.has(key)) continue;
    seen.add(key);
    items.push({ domain: host, subdomain: host, ip });
  }
  return items;
}

const _pilotToolTimers = {};

function _pollPilotToolTask(taskId, { onProgress, onDone, onError, toolKey = 'default' }) {
  if (_pilotToolTimers[toolKey]) {
    clearInterval(_pilotToolTimers[toolKey]);
    delete _pilotToolTimers[toolKey];
  }
  let consecutiveErrors = 0;
  const timer = setInterval(async () => {
    try {
      const res = await fetch(`/api/pilot/task/status?task_id=${encodeURIComponent(taskId)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      consecutiveErrors = 0;
      const data = await res.json();
      if (onProgress) onProgress(data);
      if (data.status === 'completed' || data.status === 'cancelled' || data.status === 'error') {
        clearInterval(timer);
        if (_pilotToolTimers[toolKey] === timer) delete _pilotToolTimers[toolKey];
        if (data.status === 'error') {
          if (onError) onError(data.error || 'Terjadi kesalahan saat memproses.');
        } else {
          if (onDone) onDone(data);
        }
      }
    } catch (err) {
      consecutiveErrors += 1;
      if (consecutiveErrors >= 5) {
        clearInterval(timer);
        if (_pilotToolTimers[toolKey] === timer) delete _pilotToolTimers[toolKey];
        if (onError) onError(err.message || 'Gagal membaca status proses.');
      }
    }
  }, 650);
  _pilotToolTimers[toolKey] = timer;
}

async function runPilotBulkSubdomains() {
  const raw = document.getElementById('pilotSubdomainsInput')?.value || '';
  const defaultIp = document.getElementById('pilotSubDefaultIp')?.value?.trim() || '';
  const proxied = !!document.getElementById('pilotSubProxied')?.checked;
  const items = _parsePilotDomainIpLines(raw, defaultIp);
  if (!items.length) {
    showToast('Masukkan minimal satu subdomain yang valid.', 'warning');
    return;
  }
  const missingIp = items.find(i => !i.ip);
  if (missingIp) {
    showToast(`IPv4 belum diisi untuk ${missingIp.subdomain}. Isi Target IPv4 Default atau sertakan IP per baris.`, 'warning');
    return;
  }

  const btn = document.getElementById('btnPilotRunSubdomains');
  const progBox = document.getElementById('pilotSubProgressBox');
  const progLabel = document.getElementById('pilotSubProgressLabel');
  const progCount = document.getElementById('pilotSubProgressCount');
  const progBar = document.getElementById('pilotSubProgressBar');
  const tbody = document.getElementById('pilotSubResultsBody');

  if (btn) btn.disabled = true;
  if (progBox) progBox.style.display = 'block';
  if (progLabel) progLabel.textContent = 'Membuat DNS A-Record subdomain...';
  if (progCount) progCount.textContent = `0 / ${items.length}`;
  if (progBar) progBar.style.width = '0%';
  if (tbody) tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; color:var(--text-muted); padding:20px;">Memproses...</td></tr>';

  try {
    const res = await fetch('/api/pilot/subdomains', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items, default_ip: defaultIp, proxied })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memulai proses subdomain');

    const renderRows = (results) => {
      if (!tbody || !results) return;
      tbody.innerHTML = results.map((r, i) => {
        const ok = r.status === 'Success';
        const stBadge = ok
          ? '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Sukses</span></span>'
          : '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Gagal</span></span>';
        return `
          <tr>
            <td style="text-align:center; color:var(--text-muted); font-size:12px;">${i + 1}</td>
            <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.subdomain)}" title="Klik untuk copy ${escapeHtml(r.subdomain)}">${escapeHtml(r.subdomain)}</span></td>
            <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(r.profile || '-')}</td>
            <td style="font-size:12px; color:#e5e7eb;">${escapeHtml(r.ip || '-')}</td>
            <td>${stBadge}</td>
            <td><div class="pilot-detail-text ${ok ? '' : 'is-error'}" title="${escapeHtml(r.details || '')}">${escapeHtml(r.details || '-')}</div></td>
          </tr>`;
      }).join('');
    };

    _pollPilotToolTask(data.task_id, {
      toolKey: 'subdomains',
      onProgress: (t) => {
        const pct = t.total ? Math.round((t.current / t.total) * 100) : 0;
        if (progCount) progCount.textContent = `${t.current} / ${t.total} (${pct}%)`;
        if (progBar) progBar.style.width = `${pct}%`;
        if (t.results && t.results.length) renderRows(t.results);
      },
      onDone: (t) => {
        if (btn) btn.disabled = false;
        if (progLabel) progLabel.textContent = `Selesai — Sukses: ${t.success}, Gagal: ${t.failed}`;
        renderRows(t.results || []);
        showToast(`Bulk Subdomain selesai (${t.success} sukses, ${t.failed} gagal).`, t.failed ? 'warning' : 'success');
      },
      onError: (msg) => {
        if (btn) btn.disabled = false;
        showToast(msg, 'error');
      }
    });
  } catch (err) {
    if (btn) btn.disabled = false;
    showToast(err.message || 'Gagal memproses subdomain.', 'error');
  }
}

async function runPilotBulkUpdateIp() {
  const raw = document.getElementById('pilotUpdateIpInput')?.value || '';
  const defaultIp = document.getElementById('pilotUpdateIpDefault')?.value?.trim() || '';
  const proxied = !!document.getElementById('pilotUpdateIpProxied')?.checked;
  const updateWww = !!document.getElementById('pilotUpdateIpWww')?.checked;
  const items = _parsePilotDomainIpLines(raw, defaultIp);
  if (!items.length) {
    showToast('Masukkan minimal satu domain atau subdomain.', 'warning');
    return;
  }
  const missingIp = items.find(i => !i.ip);
  if (missingIp) {
    showToast(`Target IPv4 baru belum diisi untuk ${missingIp.domain}.`, 'warning');
    return;
  }

  const btn = document.getElementById('btnPilotRunUpdateIp');
  const progBox = document.getElementById('pilotUpdateIpProgressBox');
  const progLabel = document.getElementById('pilotUpdateIpProgressLabel');
  const progCount = document.getElementById('pilotUpdateIpProgressCount');
  const progBar = document.getElementById('pilotUpdateIpProgressBar');
  const tbody = document.getElementById('pilotUpdateIpResultsBody');

  if (btn) btn.disabled = true;
  if (progBox) progBox.style.display = 'block';
  if (progLabel) progLabel.textContent = 'Memperbarui IPv4 di Cloudflare...';
  if (progCount) progCount.textContent = `0 / ${items.length}`;
  if (progBar) progBar.style.width = '0%';
  if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color:var(--text-muted); padding:20px;">Memproses...</td></tr>';

  try {
    const res = await fetch('/api/pilot/update-ip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items, default_ip: defaultIp, proxied, update_www: updateWww })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memulai update IP');

    const renderRows = (results) => {
      if (!tbody || !results) return;
      tbody.innerHTML = results.map((r, i) => {
        const ok = r.status === 'Success';
        const stBadge = ok
          ? '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Sukses</span></span>'
          : '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Gagal</span></span>';
        return `
          <tr>
            <td style="text-align:center; color:var(--text-muted); font-size:12px;">${i + 1}</td>
            <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.domain)}" title="Klik untuk copy ${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</span></td>
            <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(r.profile || '-')}</td>
            <td style="font-size:12px; color:var(--text-muted);">${escapeHtml(r.old_ip || '-')}</td>
            <td style="font-size:12px; color:#34d399; font-weight:500;">${escapeHtml(r.new_ip || '-')}</td>
            <td>${stBadge}</td>
            <td><div class="pilot-detail-text ${ok ? '' : 'is-error'}" title="${escapeHtml(r.details || '')}">${escapeHtml(r.details || '-')}</div></td>
          </tr>`;
      }).join('');
    };

    _pollPilotToolTask(data.task_id, {
      toolKey: 'subdomains',
      onProgress: (t) => {
        const pct = t.total ? Math.round((t.current / t.total) * 100) : 0;
        if (progCount) progCount.textContent = `${t.current} / ${t.total} (${pct}%)`;
        if (progBar) progBar.style.width = `${pct}%`;
        if (t.results && t.results.length) renderRows(t.results);
      },
      onDone: (t) => {
        if (btn) btn.disabled = false;
        if (progLabel) progLabel.textContent = `Selesai — Sukses: ${t.success}, Gagal: ${t.failed}`;
        renderRows(t.results || []);
        showToast(`Update IP selesai (${t.success} sukses, ${t.failed} gagal).`, t.failed ? 'warning' : 'success');
      },
      onError: (msg) => {
        if (btn) btn.disabled = false;
        showToast(msg, 'error');
      }
    });
  } catch (err) {
    if (btn) btn.disabled = false;
    showToast(err.message || 'Gagal memperbarui IP.', 'error');
  }
}

let _lastPilotCheckIpResults = [];

async function runPilotCheckIp() {
  const raw = document.getElementById('pilotCheckIpInput')?.value || '';
  const domains = [...new Set(
    raw.split(/\r?\n/)
      .map(l => l.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0])
      .filter(d => d && d.includes('.'))
  )];
  if (!domains.length) {
    showToast('Masukkan minimal satu domain yang valid.', 'warning');
    return;
  }

  const btn = document.getElementById('btnPilotRunCheckIp');
  const btnCopy = document.getElementById('btnPilotCheckIpCopy');
  const btnExp = document.getElementById('btnPilotCheckIpExport');
  const progBox = document.getElementById('pilotCheckIpProgressBox');
  const progLabel = document.getElementById('pilotCheckIpProgressLabel');
  const progCount = document.getElementById('pilotCheckIpProgressCount');
  const progBar = document.getElementById('pilotCheckIpProgressBar');
  const tbody = document.getElementById('pilotCheckIpResultsBody');

  _lastPilotCheckIpResults = [];
  if (btn) btn.disabled = true;
  if (btnCopy) btnCopy.disabled = true;
  if (btnExp) btnExp.disabled = true;
  if (progBox) progBox.style.display = 'block';
  if (progLabel) progLabel.textContent = 'Mengecek IP Publik & profil Cloudflare...';
  if (progCount) progCount.textContent = `0 / ${domains.length}`;
  if (progBar) progBar.style.width = '0%';
  if (tbody) tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; color:var(--text-muted); padding:20px;">Memeriksa...</td></tr>';

  try {
    const res = await fetch('/api/pilot/check-ip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domains })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memulai pengecekan IP');

    const copyIconSvg = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;

    const renderRows = (results) => {
      _lastPilotCheckIpResults = results || [];
      if (!tbody) return;
      tbody.innerHTML = _lastPilotCheckIpResults.map((r, i) => {
        const found = r.status === 'Ditemukan';
        const stBadge = found
          ? '<span class="status-indicator"><span class="status-dot ok"></span><span class="status-text ok">Di CF</span></span>'
          : '<span class="status-indicator"><span class="status-dot neutral"></span><span class="status-text neutral">Tidak di CF</span></span>';
        const proxyDot = r.proxied === true
          ? '<span class="status-dot redirect" title="Cloudflare Proxy: ON" style="margin-right:5px;"></span>'
          : (r.proxied === false ? '<span class="status-dot neutral" title="DNS Only (Proxy OFF)" style="margin-right:5px;"></span>' : '');
        const nsList = (r.nameservers || []).slice(0, 2);
        const nsHtml = nsList.length
          ? `<div class="pilot-ns-wrap">${nsList.map(n => `<button type="button" class="ns-chip-copy" data-ns="${escapeHtml(n)}" title="Klik untuk copy ${escapeHtml(n)}">${copyIconSvg}<span>${escapeHtml(n)}</span></button>`).join('')}</div>`
          : '<span style="color:var(--text-muted); font-size:12px;">-</span>';
        return `
          <tr>
            <td style="text-align:center; color:var(--text-muted); font-size:12px;">${i + 1}</td>
            <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.domain)}" title="Klik untuk copy ${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</span></td>
            <td style="font-size:12px; color:var(--text-secondary);">${escapeHtml(r.public_ip || '-')}</td>
            <td style="font-size:12px; color:#e5e7eb; white-space:nowrap;">${proxyDot}${escapeHtml(r.cf_dns_ip || '-')}</td>
            <td style="font-size:12px; color:${found ? '#34d399' : 'var(--text-muted)'}; font-weight:${found ? '500' : '400'};">${escapeHtml(r.profile || '-')}</td>
            <td>${nsHtml}</td>
            <td style="white-space:nowrap;">${stBadge}</td>
          </tr>`;
      }).join('');
    };

    _pollPilotToolTask(data.task_id, {
      toolKey: 'subdomains',
      onProgress: (t) => {
        const pct = t.total ? Math.round((t.current / t.total) * 100) : 0;
        if (progCount) progCount.textContent = `${t.current} / ${t.total} (${pct}%)`;
        if (progBar) progBar.style.width = `${pct}%`;
        if (t.results && t.results.length) renderRows(t.results);
      },
      onDone: (t) => {
        if (btn) btn.disabled = false;
        renderRows(t.results || []);
        if (btnCopy) btnCopy.disabled = _lastPilotCheckIpResults.length === 0;
        if (btnExp) btnExp.disabled = _lastPilotCheckIpResults.length === 0;
        if (progLabel) progLabel.textContent = `Selesai — Ditemukan di CF: ${t.success}, Tidak ditemukan: ${t.failed}`;
        showToast(`Cek IP selesai (${t.success} ditemukan di CF).`, 'success');
      },
      onError: (msg) => {
        if (btn) btn.disabled = false;
        showToast(msg, 'error');
      }
    });
  } catch (err) {
    if (btn) btn.disabled = false;
    showToast(err.message || 'Gagal mengecek IP.', 'error');
  }
}

function copyPilotCheckIpResults() {
  if (!_lastPilotCheckIpResults.length) return;
  const lines = _lastPilotCheckIpResults.map(r =>
    `${r.domain}\t${r.public_ip}\t${r.cf_dns_ip}\t${r.profile}\t${(r.nameservers || []).join(', ')}`
  );
  copyTextToClipboard(lines.join('\n')).then(() => {
    showToast(`${_lastPilotCheckIpResults.length} baris hasil Cek IP berhasil disalin.`, 'success');
  });
}

function exportPilotCheckIpCsv() {
  if (!_lastPilotCheckIpResults.length) return;
  const esc = (v) => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const header = ['Domain', 'IP Publik', 'IP Origin (CF)', 'Proxy', 'Profil Akun CF', 'Nameservers', 'Status'].join(',');
  const rows = _lastPilotCheckIpResults.map(r => [
    esc(r.domain),
    esc(r.public_ip),
    esc(r.cf_dns_ip),
    esc(r.proxied === true ? 'ON' : (r.proxied === false ? 'OFF' : '-')),
    esc(r.profile),
    esc((r.nameservers || []).join('; ')),
    esc(r.status)
  ].join(','));
  const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `flaresuite-check-ip.csv`;
  a.click();
  URL.revokeObjectURL(url);
}


// ==========================================
// SYSTEM AUTO-UPDATE GUARD & LOG UPDATE TAB
// ==========================================
let _lastUpdateStatusData = null;
const UPDATE_SNOOZE_KEY = 'flaresuite_update_snooze_until';
const UPDATE_REMINDER_MS = 2 * 60 * 60 * 1000; // 2 jam

async function fetchSystemUpdateStatus(force = false) {
  try {
    const res = await fetch(`/api/system/update-status${force ? '?force=1' : ''}`);
    if (!res.ok) return null;
    const data = await res.json();
    _lastUpdateStatusData = data;
    renderSystemUpdateUi(data);

    if (data.checking_remote && !force) {
      setTimeout(() => fetchSystemUpdateStatus(false), 2500);
    }

    if (data.force_update) {
      // Sudah >= 7 hari belum update -> paksa update (tidak bisa ditutup)
      showForceUpdateModal(data, true);
    } else if (data.update_available) {
      // Masih dalam masa tenggang (< 7 hari) -> ingatkan setiap 2 jam sekali
      const snoozeUntil = Number(localStorage.getItem(UPDATE_SNOOZE_KEY) || 0);
      if (Date.now() >= snoozeUntil) {
        showForceUpdateModal(data, false);
      }
    }
    return data;
  } catch (err) {
    return null;
  }
}

function renderSystemUpdateUi(data) {
  if (!data) return;
  const verBadge = document.getElementById('appVersionBadge');
  if (verBadge) verBadge.textContent = `v${data.local_version || '2.1.0'}`;

  const logLocalVer = document.getElementById('logLocalVersionBadge');
  if (logLocalVer) logLocalVer.textContent = `v${data.local_version || '2.1.0'}`;

  const statusBadge = document.getElementById('logUpdateStatusBadge');
  const btnApplyLog = document.getElementById('btnApplyUpdateFromLog');
  if (statusBadge) {
    if (data.checking_remote) {
      statusBadge.className = 'badge badge-neutral';
      statusBadge.textContent = 'Mengecek GitHub...';
      if (btnApplyLog) btnApplyLog.style.display = 'none';
    } else if (data.force_update) {
      statusBadge.className = 'badge badge-danger';
      statusBadge.textContent = `Wajib Update (v${data.remote_version})`;
      if (btnApplyLog) btnApplyLog.style.display = 'inline-flex';
    } else if (data.update_available) {
      statusBadge.className = 'badge badge-warning';
      statusBadge.textContent = `Update Tersedia v${data.remote_version} (Wajib dalam ${data.grace_days_left} hari)`;
      if (btnApplyLog) btnApplyLog.style.display = 'inline-flex';
    } else if (data.check_error) {
      statusBadge.className = 'badge badge-warning';
      statusBadge.textContent = 'Offline / Gagal Cek GitHub';
      if (btnApplyLog) btnApplyLog.style.display = 'none';
    } else {
      statusBadge.className = 'badge badge-success';
      statusBadge.textContent = 'Versi Terbaru';
      if (btnApplyLog) btnApplyLog.style.display = 'none';
    }
  }

  const metaEl = document.getElementById('logUpdateMeta');
  if (metaEl) {
    metaEl.textContent = `Repo: ${data.repo} (${data.branch}) • Commit lokal: ${data.local_sha || '-'} • GitHub: ${data.remote_sha || '-'} • Dicek: ${data.checked_at || '-'}`;
  }

  const timeline = document.getElementById('changelogTimelineContainer');
  if (timeline) {
    const list = (data.changelog && data.changelog.length) ? data.changelog : (data.remote_changelog || []);
    if (!list.length) {
      timeline.innerHTML = '<div style="color:var(--text-muted); font-size:12px;">Belum ada catatan perubahan.</div>';
    } else {
      timeline.innerHTML = list.map((entry, idx) => `
        <div style="background: rgba(255,255,255,0.025); border: 1px solid ${idx === 0 ? 'rgba(139,0,0,0.45)' : 'var(--border-subtle)'}; border-radius: 6px; padding: 12px 14px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
            <div style="font-size:13.5px; font-weight:600; color:#fff;">
              <span class="badge ${idx === 0 ? 'badge-danger' : 'badge-neutral'}" style="margin-right:6px;">v${escapeHtml(entry.version)}</span>
              ${escapeHtml(entry.title || '')}
            </div>
            <span style="font-size:11.5px; color:var(--text-muted); white-space:nowrap;">${escapeHtml(entry.date || '')}</span>
          </div>
          <ul style="margin: 6px 0 0 18px; padding: 0; font-size: 12.5px; color: var(--text-secondary); line-height: 1.55;">
            ${(entry.changes || []).map(ch => `<li style="margin-bottom:3px;">${escapeHtml(ch)}</li>`).join('')}
          </ul>
        </div>
      `).join('');
    }
  }

  const commitsEl = document.getElementById('gitCommitsContainer');
  if (commitsEl) {
    const commits = data.git_commits || [];
    if (!commits.length) {
      commitsEl.innerHTML = '<div style="color:var(--text-muted); font-size:12px;">Riwayat commit Git tidak tersedia.</div>';
    } else {
      commitsEl.innerHTML = commits.map(c => `
        <div style="display:flex; align-items:flex-start; gap:8px; padding:7px 9px; background:rgba(255,255,255,0.02); border:1px solid var(--border-subtle); border-radius:5px; font-size:12px;">
          <span style="font-family:var(--font-mono); font-size:11px; color:#f87171; background:rgba(139,0,0,0.2); padding:1px 6px; border-radius:3px; flex-shrink:0;">${escapeHtml(c.hash)}</span>
          <div style="flex:1; min-width:0; color:#e5e7eb; line-height:1.35;">${escapeHtml(c.message)}</div>
          <span style="font-size:11px; color:var(--text-muted); flex-shrink:0;">${escapeHtml(c.date)}</span>
        </div>
      `).join('');
    }
  }
}

function showForceUpdateModal(data, isMandatory = false) {
  const modal = document.getElementById('modalForceUpdate');
  if (!modal) return;
  modal.dataset.mandatory = isMandatory ? '1' : '0';

  const titleEl = document.getElementById('forceUpdateModalTitle');
  const descEl = document.getElementById('forceUpdateDescText');
  const btnLater = document.getElementById('btnForceUpdateLater');
  const btnNow = document.getElementById('btnForceUpdateNow');
  const localEl = document.getElementById('forceUpdateLocalVer');
  const remoteEl = document.getElementById('forceUpdateRemoteVer');
  const boxEl = document.getElementById('forceUpdateChangelogBox');

  if (isMandatory) {
    if (titleEl) titleEl.textContent = 'Pembaruan Wajib Tersedia (Batas 7 Hari Terlewati)';
    if (descEl) descEl.innerHTML = `Sudah lebih dari <strong>7 hari</strong> sejak versi terbaru <strong>FlareSuite</strong> dirilis di GitHub. Untuk menjaga kestabilan dan keseragaman fitur, Anda wajib memperbarui script sebelum melanjutkan.`;
    if (btnLater) btnLater.style.display = 'none';
    if (btnNow) btnNow.style.width = '100%';
  } else {
    const daysLeft = data.grace_days_left ?? 7;
    if (titleEl) titleEl.textContent = 'Pengingat Pembaruan FlareSuite (GitHub)';
    if (descEl) descEl.innerHTML = `Terdapat versi terbaru <strong>FlareSuite</strong> di GitHub. Anda dapat memperbarui sekarang atau menunda sementara — pembaruan akan menjadi wajib dalam <strong>${daysLeft} hari lagi</strong>.`;
    if (btnLater) btnLater.style.display = 'inline-flex';
    if (btnNow) btnNow.style.width = 'auto';
  }

  if (localEl) localEl.textContent = `v${data.local_version || '-'} (${data.local_sha || '-'})`;
  if (remoteEl) remoteEl.textContent = `v${data.remote_version || '-'} (${data.remote_sha || '-'})`;

  if (boxEl) {
    const remoteList = data.remote_changelog || [];
    const latest = remoteList[0];
    let html = '';
    if (data.remote_commit_msg) {
      html += `<div style="margin-bottom:8px; color:#fff;"><strong>Commit Terbaru (${escapeHtml(data.remote_commit_date || '')}):</strong> ${escapeHtml(data.remote_commit_msg)}</div>`;
    }
    if (latest && latest.changes && latest.changes.length) {
      html += `<div style="font-weight:600; color:#e5e7eb; margin-bottom:4px;">v${escapeHtml(latest.version)} — ${escapeHtml(latest.title || '')}</div>`;
      html += `<ul style="margin:0 0 0 18px; padding:0;">${latest.changes.map(c => `<li style="margin-bottom:3px;">${escapeHtml(c)}</li>`).join('')}</ul>`;
    }
    boxEl.innerHTML = html || 'Pembaruan terbaru tersedia di repositori GitHub.';
  }

  modal.classList.add('open');
}

async function triggerSystemGitUpdate(btnEl) {
  const statusBox = document.getElementById('forceUpdateStatusMsg');
  if (btnEl) {
    btnEl.disabled = true;
    btnEl.textContent = 'Menarik update dari GitHub...';
  }
  if (statusBox) {
    statusBox.style.display = 'block';
    statusBox.style.background = 'rgba(245, 158, 11, 0.12)';
    statusBox.style.color = '#fbbf24';
    statusBox.textContent = 'Menjalankan git pull origin main... Mohon tunggu.';
  }

  try {
    const res = await fetch('/api/system/apply-update', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    const data = await res.json();
    if (!res.ok || !data.success) {
      throw new Error(data.error || 'Gagal menarik update.');
    }
    if (statusBox) {
      statusBox.style.background = 'rgba(52, 211, 153, 0.12)';
      statusBox.style.color = '#34d399';
      statusBox.textContent = `Update berhasil ke v${data.new_version || ''}! Server sedang restart, halaman akan dimuat ulang otomatis...`;
    }
    showToast('Update berhasil! Memuat ulang FlareSuite...', 'success');
    setTimeout(() => window.location.reload(), 3200);
  } catch (err) {
    if (btnEl) {
      btnEl.disabled = false;
      btnEl.textContent = 'Coba Update Lagi';
    }
    if (statusBox) {
      statusBox.style.background = 'rgba(239, 68, 68, 0.14)';
      statusBox.style.color = '#f87171';
      statusBox.textContent = err.message || 'Gagal melakukan update otomatis.';
    }
    showToast(err.message || 'Gagal melakukan update otomatis.', 'error');
  }
}

document.addEventListener('DOMContentLoaded', () => {
  // Block Escape key ONLY when modal is in mandatory (>= 7 days) mode
  document.addEventListener('keydown', (e) => {
    const forceModal = document.getElementById('modalForceUpdate');
    if (e.key === 'Escape' && forceModal && forceModal.classList.contains('open')) {
      if (forceModal.dataset.mandatory === '1') {
        e.preventDefault();
        e.stopImmediatePropagation();
      } else {
        localStorage.setItem(UPDATE_SNOOZE_KEY, String(Date.now() + UPDATE_REMINDER_MS));
        forceModal.classList.remove('open');
      }
    }
  }, true);

  document.getElementById('btnForceUpdateLater')?.addEventListener('click', () => {
    localStorage.setItem(UPDATE_SNOOZE_KEY, String(Date.now() + UPDATE_REMINDER_MS));
    document.getElementById('modalForceUpdate')?.classList.remove('open');
    showToast('Pengingat update ditunda. Anda akan diingatkan kembali dalam 2 jam.', 'info');
  });

  document.getElementById('appVersionBadge')?.addEventListener('click', () => {
    document.getElementById('navTabChangelog')?.click();
  });

  document.getElementById('navTabChangelog')?.addEventListener('click', () => {
    if (_lastUpdateStatusData) renderSystemUpdateUi(_lastUpdateStatusData);
    fetchSystemUpdateStatus(false);
  });

  document.getElementById('btnCheckUpdateNow')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnCheckUpdateNow');
    if (btn) { btn.disabled = true; btn.textContent = 'Mengecek...'; }
    localStorage.removeItem(UPDATE_SNOOZE_KEY);
    const res = await fetchSystemUpdateStatus(true);
    if (btn) { btn.disabled = false; btn.textContent = 'Cek Update Sekarang'; }
    if (res && !res.update_available && !res.check_error) {
      showToast(`FlareSuite sudah menggunakan versi terbaru (v${res.local_version}).`, 'success');
    } else if (res && res.check_error) {
      showToast(res.check_error, 'warning');
    }
  });

  document.getElementById('btnApplyUpdateFromLog')?.addEventListener('click', (e) => {
    triggerSystemGitUpdate(e.currentTarget);
  });

  document.getElementById('btnForceUpdateNow')?.addEventListener('click', (e) => {
    triggerSystemGitUpdate(e.currentTarget);
  });

  // Initial check on load + periodic check every 15 minutes (reminder snooze is 2 hours)
  fetchSystemUpdateStatus(false);
  setInterval(() => fetchSystemUpdateStatus(true), 15 * 60 * 1000);
});



// ==========================================
// FLAREREDIRECT: BULK REDIRECT FAILURE REPORT MODAL
// ==========================================
let _lastBulkReportFailedItems = [];

function openBulkRedirectReportModal(task, failedItems) {
  _lastBulkReportFailedItems = failedItems || [];
  const summaryBar = document.getElementById('bulkReportSummaryBar');
  const tbody = document.getElementById('bulkReportTableBody');
  const btnCopyNotFound = document.getElementById('btnBulkReportCopyNotFound');
  const btnCopyAll = document.getElementById('btnBulkReportCopyAllFailed');

  const notFoundItems = _lastBulkReportFailedItems.filter(i => i.category === 'not_found');
  const otherErrItems = _lastBulkReportFailedItems.filter(i => i.category !== 'not_found');

  if (summaryBar) {
    summaryBar.innerHTML = `
      <span class="badge badge-success">Sukses: ${task.success || 0}</span>
      <span class="badge badge-warning">Tidak Ada di Akun CF: ${notFoundItems.length}</span>
      ${otherErrItems.length > 0 ? `<span class="badge badge-danger">Error Lain: ${otherErrItems.length}</span>` : ''}
      ${(task.skipped_foreign || 0) > 0 ? `<span class="badge badge-neutral">Ditahan Rule Asing: ${task.skipped_foreign}</span>` : ''}
    `;
  }

  if (tbody) {
    tbody.innerHTML = _lastBulkReportFailedItems.map((item, idx) => {
      const isNotFound = item.category === 'not_found';
      const stBadge = isNotFound
        ? '<span class="status-indicator"><span class="status-dot redirect"></span><span class="status-text redirect">Tidak Ada di CF</span></span>'
        : '<span class="status-indicator"><span class="status-dot error"></span><span class="status-text error">Gagal / Error</span></span>';
      return `
        <tr>
          <td style="text-align:center; color:var(--text-muted); font-size:12px;">${idx + 1}</td>
          <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(item.source || '')}" title="Klik untuk copy ${escapeHtml(item.source || '')}">${escapeHtml(item.source || '-')}</span></td>
          <td style="font-size:12px; color:var(--text-secondary); max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(item.target || '-')}">${escapeHtml(item.target || '-')}</td>
          <td style="white-space:nowrap;">${stBadge}</td>
          <td><div class="pilot-detail-text is-error" title="${escapeHtml(item.reason || '')}">${escapeHtml(item.reason || '-')}</div></td>
        </tr>`;
    }).join('');
  }

  if (btnCopyNotFound) {
    btnCopyNotFound.disabled = notFoundItems.length === 0;
    btnCopyNotFound.textContent = `Copy Domain Tidak Ada di CF (${notFoundItems.length})`;
  }
  if (btnCopyAll) {
    btnCopyAll.disabled = _lastBulkReportFailedItems.length === 0;
    btnCopyAll.textContent = `Copy Semua Gagal (${_lastBulkReportFailedItems.length})`;
  }

  openModal('modalBulkRedirectReport');
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btnBulkReportCopyNotFound')?.addEventListener('click', () => {
    const doms = _lastBulkReportFailedItems
      .filter(i => i.category === 'not_found')
      .map(i => i.source)
      .filter(Boolean);
    if (!doms.length) return;
    copyTextToClipboard(doms.join('\n')).then(() => {
      showToast(`${doms.length} domain tidak ditemukan di CF berhasil disalin.`, 'success');
    });
  });

  document.getElementById('btnBulkReportCopyAllFailed')?.addEventListener('click', () => {
    const doms = _lastBulkReportFailedItems.map(i => i.source).filter(Boolean);
    if (!doms.length) return;
    copyTextToClipboard(doms.join('\n')).then(() => {
      showToast(`${doms.length} domain gagal berhasil disalin.`, 'success');
    });
  });
});


// ==========================================
// GLOBAL CLICK-TO-COPY DOMAIN & QUICK IP POPUP HANDLER
// ==========================================
let _activeDnsInfoCtx = null;

async function openDomainDnsInfoModal(zoneId, domainName, accountId) {
  _activeDnsInfoCtx = { zoneId, domainName, accountId };
  const titleEl = document.getElementById('dnsInfoModalDomain');
  const accEl = document.getElementById('dnsInfoModalAccBadge');
  const loadEl = document.getElementById('dnsInfoLoadingBox');
  const contentEl = document.getElementById('dnsInfoContentBox');
  const newIpEl = document.getElementById('dnsInfoNewIpInput');
  const subPrefEl = document.getElementById('dnsInfoSubPrefix');
  const subIpEl = document.getElementById('dnsInfoSubIp');

  if (titleEl) titleEl.textContent = domainName;
  if (accEl) accEl.textContent = '...';
  if (loadEl) { loadEl.style.display = 'block'; loadEl.textContent = `Memuat IP & DNS untuk ${domainName}...`; }
  if (contentEl) contentEl.style.display = 'none';
  if (newIpEl) newIpEl.value = '';
  if (subPrefEl) subPrefEl.value = '';
  if (subIpEl) subIpEl.value = '';

  openModal('modalDomainDnsInfo');

  try {
    const q = new URLSearchParams({ zone_id: zoneId || '', domain: domainName || '', account_id: accountId || '' });
    const res = await fetch(`/api/domain/dns-info?${q.toString()}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memuat DNS');

    if (accEl) accEl.textContent = data.account_label || '-';
    const copyIconSvg = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;

    const ipWrap = document.getElementById('dnsInfoIpChipWrap');
    const ipv4 = data.ipv4 && data.ipv4 !== '-' ? data.ipv4 : '';
    if (ipv4) {
      if (!state.ips) state.ips = {};
      state.ips[domainName.toLowerCase()] = ipv4;
      if (subIpEl) subIpEl.value = ipv4.split(',')[0].trim();
      const proxBadge = data.proxied === true
        ? '<span class="status-dot redirect" title="Proxied (CDN ON)" style="margin-right:6px;"></span>'
        : (data.proxied === false ? '<span class="status-dot neutral" title="DNS Only" style="margin-right:6px;"></span>' : '');
      if (ipWrap) {
        ipWrap.innerHTML = `<div style="display:flex; align-items:center; flex-wrap:wrap; gap:6px;">${proxBadge}<button type="button" class="ns-chip-copy" data-ns="${escapeHtml(ipv4)}" title="Klik untuk copy IP">${copyIconSvg}<span style="font-size:13px; font-weight:500;">${escapeHtml(ipv4)}</span></button></div>`;
      }
    } else if (ipWrap) {
      ipWrap.innerHTML = '<span style="font-size:12px; color:var(--text-muted);">Belum ada A Record apex</span>';
    }

    const nsWrap = document.getElementById('dnsInfoNsWrap');
    if (nsWrap) {
      const nsList = (data.nameservers || []).slice(0, 2);
      nsWrap.innerHTML = nsList.length
        ? nsList.map(n => `<button type="button" class="ns-chip-copy" data-ns="${escapeHtml(n)}" title="Klik untuk copy ${escapeHtml(n)}">${copyIconSvg}<span>${escapeHtml(n)}</span></button>`).join('')
        : '<span style="font-size:12px; color:var(--text-muted);">-</span>';
    }

    const tbody = document.getElementById('dnsInfoRecordsBody');
    if (tbody) {
      const recs = data.records || [];
      tbody.innerHTML = recs.length
        ? recs.map(r => `
            <tr>
              <td><span class="badge badge-neutral" style="font-size:10px;">${escapeHtml(r.type)}</span></td>
              <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.name)}" title="Klik untuk copy">${escapeHtml(r.name)}</span></td>
              <td><span class="domain-copyable" data-copy-domain="${escapeHtml(r.content)}" title="Klik untuk copy" style="font-size:12px; color:#e5e7eb;">${escapeHtml(r.content)}</span></td>
              <td style="text-align:center;"><span class="status-dot ${r.proxied ? 'redirect' : 'neutral'}" title="${r.proxied ? 'Proxied' : 'DNS Only'}"></span></td>
            </tr>`).join('')
        : '<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:16px;">Belum ada A / CNAME record.</td></tr>';
    }

    if (loadEl) loadEl.style.display = 'none';
    if (contentEl) contentEl.style.display = 'block';
  } catch (err) {
    if (loadEl) loadEl.textContent = `Gagal memuat info DNS: ${err.message}`;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btnDnsInfoUpdateIp')?.addEventListener('click', async () => {
    if (!_activeDnsInfoCtx) return;
    const newIp = document.getElementById('dnsInfoNewIpInput')?.value?.trim() || '';
    if (!newIp) { showToast('Masukkan IPv4 baru terlebih dahulu.', 'warning'); return; }
    const btn = document.getElementById('btnDnsInfoUpdateIp');
    if (btn) { btn.disabled = true; btn.textContent = 'Menyimpan...'; }
    try {
      const res = await fetch('/api/pilot/update-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          items: [{ domain: _activeDnsInfoCtx.domainName, ip: newIp }],
          default_ip: newIp,
          proxied: true,
          update_www: true
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Gagal update IP');
      _pollPilotToolTask(data.task_id, {
        toolKey: 'quick_dns_ip',
        onDone: (t) => {
          if (btn) { btn.disabled = false; btn.textContent = 'Simpan IP'; }
          if (t.failed > 0) {
            showToast((t.errors && t.errors[0]) || 'Gagal memperbarui IP.', 'error');
          } else {
            showToast(`IP ${_activeDnsInfoCtx.domainName} diperbarui ke ${newIp}.`, 'success');
            openDomainDnsInfoModal(_activeDnsInfoCtx.zoneId, _activeDnsInfoCtx.domainName, _activeDnsInfoCtx.accountId);
          }
        },
        onError: (msg) => {
          if (btn) { btn.disabled = false; btn.textContent = 'Simpan IP'; }
          showToast(msg, 'error');
        }
      });
    } catch (err) {
      if (btn) { btn.disabled = false; btn.textContent = 'Simpan IP'; }
      showToast(err.message || 'Gagal update IP.', 'error');
    }
  });

  document.getElementById('btnDnsInfoAddSub')?.addEventListener('click', async () => {
    if (!_activeDnsInfoCtx) return;
    const pref = (document.getElementById('dnsInfoSubPrefix')?.value || '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
    const ip = (document.getElementById('dnsInfoSubIp')?.value || '').trim();
    if (!pref || !ip) { showToast('Isi prefix subdomain dan IPv4 terlebih dahulu.', 'warning'); return; }
    const fullSub = pref.includes('.') ? pref : `${pref}.${_activeDnsInfoCtx.domainName}`;
    const btn = document.getElementById('btnDnsInfoAddSub');
    if (btn) { btn.disabled = true; btn.textContent = 'Memproses...'; }
    try {
      const res = await fetch('/api/pilot/subdomains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ items: [{ subdomain: fullSub, ip }], default_ip: ip, proxied: true })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Gagal menambah subdomain');
      _pollPilotToolTask(data.task_id, {
        toolKey: 'quick_dns_sub',
        onDone: (t) => {
          if (btn) { btn.disabled = false; btn.textContent = 'Tambah'; }
          if (t.failed > 0) {
            showToast((t.errors && t.errors[0]) || 'Gagal menambah subdomain.', 'error');
          } else {
            showToast(`Subdomain ${fullSub} → ${ip} berhasil dibuat.`, 'success');
            openDomainDnsInfoModal(_activeDnsInfoCtx.zoneId, _activeDnsInfoCtx.domainName, _activeDnsInfoCtx.accountId);
          }
        },
        onError: (msg) => {
          if (btn) { btn.disabled = false; btn.textContent = 'Tambah'; }
          showToast(msg, 'error');
        }
      });
    } catch (err) {
      if (btn) { btn.disabled = false; btn.textContent = 'Tambah'; }
      showToast(err.message || 'Gagal menambah subdomain.', 'error');
    }
  });
});

document.addEventListener('click', (e) => {
  const nsChip = e.target.closest('.ns-chip-copy');
  if (nsChip) {
    e.preventDefault();
    copyPilotNsChip(nsChip);
    return;
  }

  const editIpBtn = e.target.closest('.btn-edit-pilot-ip');
  if (editIpBtn) {
    e.preventDefault();
    const idx = parseInt(editIpBtn.getAttribute('data-idx') || '', 10);
    if (!Number.isNaN(idx)) editPilotQueueIp(idx);
    return;
  }

  const rmPilotBtn = e.target.closest('.btn-remove-pilot-item');
  if (rmPilotBtn) {
    e.preventDefault();
    const idx = parseInt(rmPilotBtn.getAttribute('data-idx') || '', 10);
    if (!Number.isNaN(idx)) removePilotQueueItem(idx);
    return;
  }

  const pfUploadBtn = e.target.closest('.btn-pf-upload-excel');
  if (pfUploadBtn) {
    e.preventDefault();
    const accId = parseInt(pfUploadBtn.getAttribute('data-acc-id') || '', 10);
    if (!Number.isNaN(accId)) openPortfolioImportModal('excel', accId);
    return;
  }

  const pfSyncBtn = e.target.closest('.btn-pf-sync-acc');
  if (pfSyncBtn) {
    e.preventDefault();
    const accId = parseInt(pfSyncBtn.getAttribute('data-acc-id') || '', 10);
    if (!Number.isNaN(accId)) startPortfolioSync(accId);
    return;
  }

  const abuseTplBtn = e.target.closest('.btn-abuse-template');
  if (abuseTplBtn) {
    e.preventDefault();
    const dom = (abuseTplBtn.getAttribute('data-domain') || '').trim();
    if (dom) openAbuseTemplateModal(dom);
    return;
  }

  const subBtn = e.target.closest('.btn-action-subdomain');
  if (subBtn) {
    e.preventDefault();
    const dom = (subBtn.getAttribute('data-name') || '').trim();
    const rootsInput = document.getElementById('pilotSubGenRoots');
    const subIp = document.getElementById('pilotSubDefaultIp');
    const ta = document.getElementById('pilotSubdomainsInput');
    if (rootsInput && dom) rootsInput.value = dom;
    if (ta) ta.value = '';
    const cachedIp = (state.ips && dom && state.ips[dom.toLowerCase()]) ? state.ips[dom.toLowerCase()].split(',')[0].trim() : '';
    if (subIp && cachedIp) subIp.value = cachedIp;
    openModal('modalPilotSubdomains');
    return;
  }

  const cekBtn = e.target.closest('.btn-check-domain-ip');
  if (cekBtn) {
    e.preventDefault();
    openDomainDnsInfoModal(
      cekBtn.getAttribute('data-zid') || '',
      cekBtn.getAttribute('data-name') || '',
      cekBtn.getAttribute('data-acc') || ''
    );
    return;
  }

  const el = e.target.closest('.domain-copyable');
  if (!el) return;
  const dom = (el.getAttribute('data-copy-domain') || el.textContent || '').trim();
  if (!dom || dom === '-') return;
  e.preventDefault();
  copyTextToClipboard(dom).then(() => {
    el.classList.add('copied');
    showToast(`Disalin: ${dom}`, 'success');
    setTimeout(() => el.classList.remove('copied'), 900);
  });
});

// ==========================================
// ABUSE RADAR (REGISTRAR, NS & HOSTING)
// ==========================================
let _abuseResultsCache = [];
let _abuseActiveFilter = 'all';
let _abusePollTimer = null;

function _loadAbuseBrandProfile() {
  try {
    const saved = JSON.parse(localStorage.getItem('flaresuite_abuse_brand') || '{}');
    const nameEl = document.getElementById('abuseBrandName');
    const urlEl = document.getElementById('abuseBrandUrl');
    const emailEl = document.getElementById('abuseBrandEmail');
    const proofEl = document.getElementById('abuseBrandProof');
    const reasonEl = document.getElementById('abuseReasonType');
    if (nameEl && saved.name) nameEl.value = saved.name;
    if (urlEl && saved.url) urlEl.value = saved.url;
    if (emailEl && saved.email) emailEl.value = saved.email;
    if (proofEl && saved.proof) proofEl.value = saved.proof;
    if (reasonEl && saved.reason) reasonEl.value = saved.reason;
  } catch (e) {}
}

function _saveAbuseBrandProfile() {
  try {
    localStorage.setItem('flaresuite_abuse_brand', JSON.stringify({
      name: (document.getElementById('abuseBrandName')?.value || '').trim(),
      url: (document.getElementById('abuseBrandUrl')?.value || '').trim(),
      email: (document.getElementById('abuseBrandEmail')?.value || '').trim(),
      proof: (document.getElementById('abuseBrandProof')?.value || '').trim(),
      reason: document.getElementById('abuseReasonType')?.value || 'phishing',
    }));
  } catch (e) {}
}

function initAbuseRadarEventListeners() {
  _loadAbuseBrandProfile();
  ['abuseBrandName', 'abuseBrandUrl', 'abuseBrandEmail', 'abuseBrandProof', 'abuseReasonType'].forEach(id => {
    document.getElementById(id)?.addEventListener('change', _saveAbuseBrandProfile);
    document.getElementById(id)?.addEventListener('input', _saveAbuseBrandProfile);
  });

  document.getElementById('btnAbuseClearInput')?.addEventListener('click', () => {
    const ta = document.getElementById('abuseDomainsInput');
    if (ta) ta.value = '';
  });

  document.getElementById('btnAbuseStart')?.addEventListener('click', startAbuseRadarScan);
  document.getElementById('btnAbuseCancel')?.addEventListener('click', cancelAbuseRadarScan);
  document.getElementById('btnAbuseReset')?.addEventListener('click', resetAbuseRadarScan);
  document.getElementById('btnAbuseExportCsv')?.addEventListener('click', () => {
    if (_abuseResultsCache.length === 0) {
      showToast('Belum ada hasil untuk diexport.', 'info');
      return;
    }
    window.location.href = '/api/abuse/export';
  });

  document.getElementById('btnAbuseCopyEmails')?.addEventListener('click', () => {
    const emails = new Set();
    _abuseResultsCache.forEach(r => {
      if (r.registrar?.abuse_email) emails.add(r.registrar.abuse_email);
      if (r.ns_provider?.abuse_email) emails.add(r.ns_provider.abuse_email);
      if (r.hosting?.abuse_email) emails.add(r.hosting.abuse_email);
    });
    if (emails.size === 0) {
      showToast('Belum ada email abuse yang ditemukan.', 'info');
      return;
    }
    copyTextToClipboard(Array.from(emails).join('\n')).then(() => {
      showToast(`${emails.size} email abuse disalin ke clipboard.`, 'success');
    });
  });

  document.getElementById('abuseFilterBar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('.abuse-filter-btn');
    if (!btn) return;
    _abuseActiveFilter = btn.getAttribute('data-filter') || 'all';
    document.querySelectorAll('.abuse-filter-btn').forEach(b => {
      const isAct = b.getAttribute('data-filter') === _abuseActiveFilter;
      b.classList.toggle('btn-primary', isAct);
      b.classList.toggle('btn-ghost', !isAct);
    });
    renderAbuseRadarTable();
  });

  document.getElementById('abuseSearchInput')?.addEventListener('input', () => {
    renderAbuseRadarTable();
  });

  document.getElementById('btnAbuseTplCopySubject')?.addEventListener('click', () => {
    const val = document.getElementById('abuseTplSubject')?.value || '';
    if (!val) return;
    copyTextToClipboard(val).then(() => showToast('Subject laporan disalin.', 'success'));
  });

  document.getElementById('btnAbuseTplCopyBody')?.addEventListener('click', () => {
    const val = document.getElementById('abuseTplBody')?.value || '';
    if (!val) return;
    copyTextToClipboard(val).then(() => showToast('Isi laporan abuse disalin.', 'success'));
  });
}

async function startAbuseRadarScan() {
  const ta = document.getElementById('abuseDomainsInput');
  const raw = (ta?.value || '').trim();
  const domains = raw.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (domains.length === 0) {
    showToast('Masukkan minimal 1 domain phishing terlebih dahulu.', 'error');
    return;
  }
  _saveAbuseBrandProfile();
  const threads = parseInt(document.getElementById('abuseThreads')?.value || '8', 10);
  const timeout = parseFloat(document.getElementById('abuseTimeout')?.value || '8');

  try {
    const res = await fetch('/api/abuse/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domains, threads, timeout }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memulai scan abuse.');
    showToast(`Memindai ${data.total} domain (Registrar, NS & Hosting)...`, 'info');
    pollAbuseRadarStatus();
  } catch (err) {
    showToast(err.message || 'Gagal memulai scan abuse.', 'error');
  }
}

async function cancelAbuseRadarScan() {
  try {
    await fetch('/api/abuse/cancel', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    showToast('Scan Abuse Radar dibatalkan.', 'info');
    pollAbuseRadarStatus();
  } catch (e) {}
}

async function resetAbuseRadarScan() {
  if (_abusePollTimer) { clearTimeout(_abusePollTimer); _abusePollTimer = null; }
  try {
    await fetch('/api/abuse/reset', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  } catch (e) {}
  _abuseResultsCache = [];
  updateAbuseRadarUI({ status: 'idle', total: 0, completed: 0, cloudflare_count: 0, with_form_count: 0, with_email_count: 0, direct_hosting_count: 0, results: [] });
}

async function checkAndResumeAbuseRadar() {
  await pollAbuseRadarStatus();
}

async function pollAbuseRadarStatus() {
  if (_abusePollTimer) { clearTimeout(_abusePollTimer); _abusePollTimer = null; }
  try {
    const res = await fetch('/api/abuse/status');
    if (!res.ok) return;
    const data = await res.json();
    _abuseResultsCache = data.results || [];
    updateAbuseRadarUI(data);
    if (data.status === 'running') {
      _abusePollTimer = setTimeout(pollAbuseRadarStatus, 900);
    }
  } catch (e) {}
}

function updateAbuseRadarUI(data) {
  const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
  setTxt('abuseStatTotal', data.completed || 0);
  setTxt('abuseStatCloudflare', data.cloudflare_count || 0);
  setTxt('abuseStatForms', data.with_form_count || 0);
  setTxt('abuseStatDirectHosting', data.direct_hosting_count || 0);

  const btnStart = document.getElementById('btnAbuseStart');
  const btnCancel = document.getElementById('btnAbuseCancel');
  const pill = document.getElementById('abuseLiveStatusPill');
  const progWrap = document.getElementById('abuseProgressWrap');
  const progBar = document.getElementById('abuseProgressBar');
  const progCnt = document.getElementById('abuseProgressCount');
  const progLbl = document.getElementById('abuseProgressLabel');

  const isRunning = data.status === 'running';
  if (btnStart) btnStart.disabled = isRunning;
  if (btnCancel) btnCancel.disabled = !isRunning;

  if (pill) {
    if (isRunning) {
      pill.className = 'badge badge-warning';
      pill.textContent = `Memindai (${data.completed}/${data.total})...`;
    } else if (data.status === 'completed') {
      pill.className = 'badge badge-success';
      pill.textContent = `Selesai (${data.completed})`;
    } else if (data.status === 'cancelled') {
      pill.className = 'badge badge-danger';
      pill.textContent = 'Dibatalkan';
    } else {
      pill.className = 'badge badge-neutral';
      pill.textContent = 'Siap';
    }
  }

  if (progWrap) {
    if (data.total > 0) {
      progWrap.style.display = 'block';
      const pct = Math.min(100, Math.round(((data.completed || 0) / data.total) * 100));
      if (progBar) progBar.style.width = `${pct}%`;
      if (progCnt) progCnt.textContent = `${data.completed || 0} / ${data.total} (${pct}%)`;
      if (progLbl) progLbl.textContent = isRunning ? 'Memindai RDAP Registrar, NS Provider & IP Hosting...' : (data.status === 'completed' ? 'Scan selesai.' : 'Scan dihentikan.');
    } else {
      progWrap.style.display = 'none';
    }
  }

  renderAbuseRadarTable();
}

function renderAbuseRadarTable() {
  const tbody = document.getElementById('abuseResultsTableBody');
  if (!tbody) return;
  const q = (document.getElementById('abuseSearchInput')?.value || '').trim().toLowerCase();

  const filtered = _abuseResultsCache.filter(r => {
    if (_abuseActiveFilter === 'cloudflare' && !r.uses_cloudflare) return false;
    if (_abuseActiveFilter === 'form' && !r.has_any_form) return false;
    if (_abuseActiveFilter === 'direct' && (!r.hosting?.ip || r.hosting?.is_cloudflare_proxy)) return false;
    if (q) {
      const hay = [
        r.domain,
        r.registrar?.name, r.registrar?.abuse_email,
        r.ns_provider?.name, ...(r.ns_provider?.nameservers || []),
        r.hosting?.provider_name, r.hosting?.ip, r.hosting?.abuse_email
      ].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 40px;">${_abuseResultsCache.length === 0 ? 'Belum ada data hasil scan.' : 'Tidak ada hasil yang cocok dengan filter.'}</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered.map((r, idx) => {
    const reg = r.registrar || {};
    const nsp = r.ns_provider || {};
    const hst = r.hosting || {};

    const regForm = reg.form_url ? `<a href="${safeHref(reg.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill">Form Abuse</a>` : '';
    const regEmail = reg.abuse_email ? `<span class="abuse-email-chip domain-copyable" data-copy-domain="${escapeHtml(reg.abuse_email)}" title="Klik copy email">${escapeHtml(reg.abuse_email)}</span>` : '';
    const regIana = reg.iana_id ? ` <span class="abuse-meta-sub">IANA #${escapeHtml(reg.iana_id)}</span>` : '';

    const nsForm = nsp.form_url ? `<a href="${safeHref(nsp.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill ${nsp.is_cloudflare ? 'cf-pill' : ''}">${nsp.is_cloudflare ? 'Form Cloudflare' : 'Form NS'}</a>` : '';
    const nsEmail = nsp.abuse_email ? `<span class="abuse-email-chip domain-copyable" data-copy-domain="${escapeHtml(nsp.abuse_email)}" title="Klik copy email">${escapeHtml(nsp.abuse_email)}</span>` : '';
    const nsFirst = (nsp.nameservers && nsp.nameservers.length) ? `<div class="abuse-meta-sub" title="${escapeHtml(nsp.nameservers.join(', '))}">${escapeHtml(nsp.nameservers[0])}</div>` : '';

    const hstForm = hst.form_url ? `<a href="${safeHref(hst.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill ${hst.is_cloudflare_proxy ? 'cf-pill' : ''}">${hst.is_cloudflare_proxy ? 'Form Cloudflare' : 'Form Hosting'}</a>` : '';
    const hstEmail = hst.abuse_email ? `<span class="abuse-email-chip domain-copyable" data-copy-domain="${escapeHtml(hst.abuse_email)}" title="Klik copy email">${escapeHtml(hst.abuse_email)}</span>` : '';
    const hstIp = hst.ip ? `<span class="abuse-meta-sub domain-copyable" data-copy-domain="${escapeHtml(hst.ip)}" title="Klik copy IP">${escapeHtml(hst.ip)}${hst.country ? ' (' + escapeHtml(hst.country) + ')' : ''}</span>` : '<span class="abuse-meta-sub">Tidak ada A Record</span>';

    const regDate = r.registered_at ? `<div class="abuse-meta-sub">Daftar: ${escapeHtml(r.registered_at)}</div>` : '';

    return `
      <tr>
        <td style="text-align: center; color: var(--text-muted); font-size: 12px;">${idx + 1}</td>
        <td>
          <div class="abuse-cell-stack" style="min-width: 140px;">
            <span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.domain)}" title="Klik untuk copy ${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</span>
            ${regDate}
          </div>
        </td>
        <td>
          <div class="abuse-cell-stack">
            <div class="abuse-provider-title">${escapeHtml(reg.name || 'Tidak Diketahui')}${regIana}</div>
            <div class="abuse-actions-row">${regForm}${regEmail || (!regForm ? '<span class="abuse-meta-sub">-</span>' : '')}</div>
          </div>
        </td>
        <td>
          <div class="abuse-cell-stack">
            <div class="abuse-provider-title">${escapeHtml(nsp.name || 'Tidak Diketahui')}</div>
            ${nsFirst}
            <div class="abuse-actions-row">${nsForm}${nsEmail}</div>
          </div>
        </td>
        <td>
          <div class="abuse-cell-stack">
            <div class="abuse-provider-title">${escapeHtml(hst.provider_name || 'Tidak Diketahui')}</div>
            <div>${hstIp}</div>
            <div class="abuse-actions-row">${hstForm}${hstEmail}</div>
          </div>
        </td>
        <td style="text-align: right;">
          <button type="button" class="btn btn-sm btn-ghost btn-abuse-template" data-domain="${escapeHtml(r.domain)}" title="Buat teks laporan abuse siap kirim">Template</button>
        </td>
      </tr>
    `;
  }).join('');
}

function openAbuseTemplateModal(domain) {
  const rec = _abuseResultsCache.find(r => r.domain === domain);
  if (!rec) return;
  const brandName = (document.getElementById('abuseBrandName')?.value || '').trim() || '[NAMA BRAND ANDA]';
  const brandUrl = (document.getElementById('abuseBrandUrl')?.value || '').trim() || 'https://[domain-asli-anda.com]';
  const brandEmail = (document.getElementById('abuseBrandEmail')?.value || '').trim();
  const brandProof = (document.getElementById('abuseBrandProof')?.value || '').trim();
  const reasonKey = document.getElementById('abuseReasonType')?.value || 'phishing';

  const reasonLabelMap = {
    phishing: 'Phishing & Brand Impersonation',
    trademark: 'Trademark Infringement & Keyword Hijacking',
    scam: 'Fraudulent Clone / Malicious Impersonation',
  };
  const reasonLabel = reasonLabelMap[reasonKey] || 'Phishing & Brand Impersonation';

  const titleEl = document.getElementById('abuseTplModalTitle');
  const linksEl = document.getElementById('abuseTplQuickLinks');
  const subjEl = document.getElementById('abuseTplSubject');
  const bodyEl = document.getElementById('abuseTplBody');

  if (titleEl) titleEl.textContent = `Template Laporan Abuse — ${domain}`;
  if (subjEl) subjEl.value = `URGENT Abuse Report: ${reasonLabel} targeting ${brandName} (${domain})`;

  const proofText = brandProof
    ? brandProof
    : `We are the legitimate owner/authorized representative of "${brandName}" (${brandUrl}). Although public WHOIS records may be redacted for privacy, we can immediately verify ownership via official domain email or a DNS TXT record on ${brandUrl} upon request.`;

  const lines = [
    'Dear Trust & Safety / Abuse Team,',
    '',
    `We are the legitimate owner / authorized brand protection team for "${brandName}" (${brandUrl}). We are formally reporting the following unauthorized domain for ${reasonLabel}:`,
    '',
    '=== REPORTED INFRINGING DOMAIN ===',
    `- Phishing / Infringing URL    : https://${domain}`,
    rec.registered_at ? `- Domain Registration Date     : ${rec.registered_at}` : null,
    rec.registrar?.name ? `- Registrar                    : ${rec.registrar.name}${rec.registrar.iana_id ? ' (IANA #' + rec.registrar.iana_id + ')' : ''}` : null,
    rec.ns_provider?.nameservers?.length ? `- Nameservers                  : ${rec.ns_provider.nameservers.join(', ')}` : null,
    rec.hosting?.ip ? `- Resolved IP / Hosting        : ${rec.hosting.ip} (${rec.hosting.provider_name || 'Unknown'})` : null,
    '',
    '=== LEGITIMATE BRAND & OWNERSHIP VERIFICATION ===',
    `- Official Brand Name          : ${brandName}`,
    `- Official Website / Domain    : ${brandUrl}`,
    brandEmail ? `- Official Verification Email  : ${brandEmail}` : null,
    `- Ownership Proof / Note       : ${proofText}`,
    '',
    '=== DESCRIPTION OF ABUSE ===',
    `The reported domain (${domain}) has no affiliation with "${brandName}". It is using our brand name and keywords without authorization to impersonate our official site (${brandUrl}), deceive users, and hijack search traffic intended for our legitimate platform.`,
    '',
    '=== ACTION REQUESTED ===',
    'Please investigate and suspend/takedown this domain or disable its DNS/hosting services promptly to protect users from phishing and fraud. Please reply if you require DNS TXT verification or additional evidence of brand ownership.',
    '',
    'Thank you for your prompt assistance.',
    `Brand Protection Team — ${brandName}`,
    brandEmail ? brandEmail : brandUrl,
  ].filter(v => v !== null);

  if (bodyEl) bodyEl.value = lines.join('\n');

  if (linksEl) {
    const btns = [];
    if (rec.registrar?.form_url) btns.push(`<a href="${safeHref(rec.registrar.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill">Buka Form Registrar (${escapeHtml(rec.registrar.name)})</a>`);
    if (rec.ns_provider?.form_url) btns.push(`<a href="${safeHref(rec.ns_provider.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill ${rec.ns_provider.is_cloudflare ? 'cf-pill' : ''}">Buka Form NS (${escapeHtml(rec.ns_provider.name)})</a>`);
    if (rec.hosting?.form_url && rec.hosting.form_url !== rec.ns_provider?.form_url) btns.push(`<a href="${safeHref(rec.hosting.form_url)}" target="_blank" rel="noopener noreferrer" class="abuse-link-pill ${rec.hosting.is_cloudflare_proxy ? 'cf-pill' : ''}">Buka Form Hosting (${escapeHtml(rec.hosting.provider_name)})</a>`);
    btns.push(`<a href="https://safebrowsing.google.com/safebrowsing/report_phish/" target="_blank" rel="noopener noreferrer" class="abuse-link-pill">Google Safe Browsing</a>`);
    linksEl.innerHTML = btns.join('');
  }

  openModal('modalAbuseTemplate');
}

// ==========================================
// PORTFOLIO: CEK EXPIRED LIST DOMAIN (BULK)
// ==========================================
let _pfExpCheckResults = [];
let _pfExpCheckFilter = 'all';
let _pfExpCheckTimer = null;

function initPortfolioExpiryCheckListeners() {
  document.getElementById('btnOpenPortfolioExpiryCheck')?.addEventListener('click', () => {
    openModal('modalPortfolioExpiryCheck');
    pollPortfolioExpiryCheckStatus();
  });

  document.getElementById('btnPfExpCheckStart')?.addEventListener('click', startPortfolioExpiryCheck);
  document.getElementById('btnPfExpCheckCancel')?.addEventListener('click', async () => {
    try {
      await fetch('/api/portfolio/expiry-check/cancel', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      showToast('Pengecekan expired dibatalkan.', 'info');
      pollPortfolioExpiryCheckStatus();
    } catch (e) {}
  });
  document.getElementById('btnPfExpCheckReset')?.addEventListener('click', async () => {
    if (_pfExpCheckTimer) { clearTimeout(_pfExpCheckTimer); _pfExpCheckTimer = null; }
    try {
      await fetch('/api/portfolio/expiry-check/reset', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    } catch (e) {}
    const ta = document.getElementById('pfExpCheckInput');
    if (ta) ta.value = '';
    _pfExpCheckResults = [];
    updatePortfolioExpiryCheckUI({
      status: 'idle', total: 0, completed: 0,
      expired_count: 0, exp7_count: 0, exp30_count: 0, exp60_count: 0, safe_count: 0, unknown_count: 0, results: []
    });
  });

  document.getElementById('btnPfExpCheckExport')?.addEventListener('click', () => {
    if (_pfExpCheckResults.length === 0) return;
    window.location.href = '/api/portfolio/expiry-check/export';
  });

  document.getElementById('btnPfExpCheckCopy')?.addEventListener('click', () => {
    const rows = _getFilteredPortfolioExpiryRows();
    if (rows.length === 0) {
      showToast('Tidak ada data untuk disalin.', 'info');
      return;
    }
    const lines = rows.map(r => {
      const exp = r.expiry_date || '-';
      const dl = (r.days_left === null || r.days_left === undefined) ? 'N/A' : (r.days_left < 0 ? `Lewat ${Math.abs(r.days_left)} hr` : `${r.days_left} hr`);
      return `${r.domain}\t${exp}\t${dl}\t${r.registrar || '-'}`;
    });
    copyTextToClipboard(lines.join('\n')).then(() => {
      showToast(`${rows.length} baris hasil expired disalin ke clipboard.`, 'success');
    });
  });

  document.getElementById('pfExpCheckFilterBar')?.addEventListener('click', (e) => {
    const btn = e.target.closest('.pf-exp-filter-btn');
    if (!btn) return;
    _pfExpCheckFilter = btn.getAttribute('data-filter') || 'all';
    document.querySelectorAll('.pf-exp-filter-btn').forEach(b => {
      const act = b.getAttribute('data-filter') === _pfExpCheckFilter;
      b.classList.toggle('btn-primary', act);
      b.classList.toggle('btn-ghost', !act);
    });
    renderPortfolioExpiryCheckTable();
  });

  document.getElementById('pfExpCheckSearch')?.addEventListener('input', () => {
    renderPortfolioExpiryCheckTable();
  });
}

async function startPortfolioExpiryCheck() {
  const ta = document.getElementById('pfExpCheckInput');
  const domains = (ta?.value || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  if (domains.length === 0) {
    showToast('Masukkan minimal 1 domain terlebih dahulu.', 'error');
    return;
  }
  const forceLive = Boolean(document.getElementById('pfExpCheckForceLive')?.checked);
  try {
    const res = await fetch('/api/portfolio/expiry-check/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domains, force_live: forceLive, threads: 4, timeout: 8 }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Gagal memulai cek expired.');
    showToast(`Memeriksa expired ${data.total} domain...`, 'info');
    pollPortfolioExpiryCheckStatus();
  } catch (err) {
    showToast(err.message || 'Gagal memulai cek expired.', 'error');
  }
}

async function pollPortfolioExpiryCheckStatus() {
  if (_pfExpCheckTimer) { clearTimeout(_pfExpCheckTimer); _pfExpCheckTimer = null; }
  try {
    const res = await fetch('/api/portfolio/expiry-check/status');
    if (!res.ok) return;
    const data = await res.json();
    _pfExpCheckResults = data.results || [];
    updatePortfolioExpiryCheckUI(data);
    if (data.status === 'running') {
      _pfExpCheckTimer = setTimeout(pollPortfolioExpiryCheckStatus, 800);
    }
  } catch (e) {}
}

function updatePortfolioExpiryCheckUI(data) {
  const setTxt = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = String(v); };
  setTxt('pfExpCntAll', data.completed || 0);
  setTxt('pfExpCntExpired', data.expired_count || 0);
  setTxt('pfExpCnt7', data.exp7_count || 0);
  setTxt('pfExpCnt30', data.exp30_count || 0);
  setTxt('pfExpCnt60', data.exp60_count || 0);
  setTxt('pfExpCntSafe', data.safe_count || 0);
  setTxt('pfExpCntUnknown', data.unknown_count || 0);

  const isRunning = data.status === 'running';
  const hasRows = (data.results || []).length > 0;
  const btnStart = document.getElementById('btnPfExpCheckStart');
  const btnCancel = document.getElementById('btnPfExpCheckCancel');
  const btnCopy = document.getElementById('btnPfExpCheckCopy');
  const btnExport = document.getElementById('btnPfExpCheckExport');
  if (btnStart) btnStart.disabled = isRunning;
  if (btnCancel) btnCancel.disabled = !isRunning;
  if (btnCopy) btnCopy.disabled = !hasRows;
  if (btnExport) btnExport.disabled = !hasRows;

  const box = document.getElementById('pfExpCheckProgressBox');
  const bar = document.getElementById('pfExpCheckProgressBar');
  const cnt = document.getElementById('pfExpCheckProgressCount');
  const lbl = document.getElementById('pfExpCheckProgressLabel');
  if (box) {
    if (data.total > 0) {
      box.style.display = 'block';
      const pct = Math.min(100, Math.round(((data.completed || 0) / data.total) * 100));
      if (bar) bar.style.width = `${pct}%`;
      if (cnt) cnt.textContent = `${data.completed || 0} / ${data.total} (${pct}%)`;
      if (lbl) lbl.textContent = isRunning ? 'Memeriksa DB Portfolio & RDAP Live...' : (data.status === 'completed' ? 'Pengecekan expired selesai.' : 'Pengecekan dihentikan.');
    } else {
      box.style.display = 'none';
    }
  }

  renderPortfolioExpiryCheckTable();
}

function _getFilteredPortfolioExpiryRows() {
  const q = (document.getElementById('pfExpCheckSearch')?.value || '').trim().toLowerCase();
  return _pfExpCheckResults.filter(r => {
    const b = r.bucket || 'unknown';
    if (_pfExpCheckFilter === 'expired' && b !== 'expired') return false;
    if (_pfExpCheckFilter === 'exp7' && b !== 'today' && b !== 'exp7') return false;
    if (_pfExpCheckFilter === 'exp30' && b !== 'exp30') return false;
    if (_pfExpCheckFilter === 'exp60' && b !== 'exp60') return false;
    if (_pfExpCheckFilter === 'safe' && b !== 'safe') return false;
    if (_pfExpCheckFilter === 'unknown' && b !== 'unknown') return false;
    if (q) {
      const hay = [r.domain, r.registrar, r.account_label, r.expiry_date, ...(r.nameservers || []), r.ns_label].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function renderPortfolioExpiryCheckTable() {
  const tbody = document.getElementById('pfExpCheckTableBody');
  if (!tbody) return;
  const rows = _getFilteredPortfolioExpiryRows();
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 32px;">${_pfExpCheckResults.length === 0 ? 'Tempel daftar domain di atas lalu klik <strong>Mulai Cek Expired</strong>.' : 'Tidak ada domain yang cocok dengan filter.'}</td></tr>`;
    return;
  }

  tbody.innerHTML = rows.map((r, idx) => {
    const dl = r.days_left;
    let daysBadge = `<span class="badge badge-neutral">${escapeHtml(r.detail || 'N/A')}</span>`;
    if (dl !== null && dl !== undefined) {
      if (dl < 0) daysBadge = `<span class="badge badge-danger">Lewat ${Math.abs(dl)} hari</span>`;
      else if (dl === 0) daysBadge = `<span class="badge badge-danger">Hari Ini</span>`;
      else if (dl <= 7) daysBadge = `<span class="badge badge-danger">${dl} hari lagi</span>`;
      else if (dl <= 30) daysBadge = `<span class="badge badge-warning">${dl} hari lagi</span>`;
      else if (dl <= 60) daysBadge = `<span class="badge badge-neutral" style="color:#fbbf24;">${dl} hari lagi</span>`;
      else daysBadge = `<span class="badge badge-success">${dl} hari lagi</span>`;
    }

    const regText = r.account_label ? `${r.registrar || '-'} • ${r.account_label}` : (r.registrar || '-');
    const nsText = r.ns_label || ((r.nameservers && r.nameservers.length) ? r.nameservers[0] : '-');
    const srcBadge = r.source === 'portfolio'
      ? '<span class="badge badge-success" style="font-size: 10px;">Portfolio</span>'
      : (r.source === 'rdap' ? '<span class="badge badge-neutral" style="font-size: 10px;">RDAP Live</span>'
        : (r.source === 'whois' ? '<span class="badge badge-neutral" style="font-size: 10px; color:#7dd3fc;">WHOIS Live</span>'
          : '<span class="badge badge-danger" style="font-size: 10px;">Error</span>'));

    return `
      <tr>
        <td style="text-align: center; color: var(--text-muted); font-size: 12px;">${idx + 1}</td>
        <td><span class="domain-text domain-copyable" data-copy-domain="${escapeHtml(r.domain)}" title="Klik untuk copy ${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</span></td>
        <td style="font-size: 12px; color: var(--text-secondary);">${escapeHtml(regText)}</td>
        <td style="font-family: var(--font-mono); font-size: 12px; color: #fff; white-space: nowrap;">${escapeHtml(r.expiry_date || '-')}</td>
        <td style="white-space: nowrap;">${daysBadge}</td>
        <td style="font-family: var(--font-mono); font-size: 12px; color: var(--text-muted); white-space: nowrap;">${escapeHtml(r.registered_date || '-')}</td>
        <td style="font-size: 11.5px; color: var(--text-secondary);">
          <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
            ${srcBadge}
            <span style="font-family: var(--font-mono);">${escapeHtml(nsText)}</span>
          </div>
        </td>
      </tr>
    `;
  }).join('');
}
