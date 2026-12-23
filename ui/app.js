(() => {
  "use strict";

  const BRAND_SVGS = {
    aether_dark: '<svg viewBox="0 0 24 24" fill="none"><path d="M12 2.8L19.2 5.9V11.3C19.2 15.8 16.1 19.6 12 21.2C7.9 19.6 4.8 15.8 4.8 11.3V5.9L12 2.8Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><ellipse cx="12" cy="11.5" rx="9" ry="3.6" transform="rotate(-24 12 11.5)" stroke="currentColor" stroke-opacity="0.65" stroke-width="1.3"/><circle cx="12" cy="11.5" r="2.1" fill="currentColor"/></svg>',
    new_year: '<svg viewBox="0 0 24 24" fill="none"><path d="M12 2.5V21.5M3.8 7.2L20.2 16.8M20.2 7.2L3.8 16.8" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="12" cy="12" r="2.3" fill="currentColor"/></svg>',
    flat_nord: '<svg viewBox="0 0 24 24" fill="none"><path d="M12 3L20.5 12L12 21L3.5 12L12 3Z" stroke="currentColor" stroke-width="1.6"/><circle cx="12" cy="12" r="2.6" fill="currentColor"/></svg>',
  };

  const PROGRESS_PALETTES = {
    cosmic: { dl: ["#a855f7", "#3b82f6", "#22d3ee"], seed: ["#10b981", "#34d399"] },
    sunset: { dl: ["#f97316", "#ec4899", "#fbbf24"], seed: ["#fb7185", "#c084fc"] },
    emerald: { dl: ["#059669", "#10b981", "#5eead4"], seed: ["#34d399", "#2dd4bf"] },
    gold: { dl: ["#f59e0b", "#fbbf24", "#fef08a"], seed: ["#fbbf24", "#fb923c"] },
    neon: { dl: ["#d946ef", "#8b5cf6", "#06b6d4"], seed: ["#22d3ee", "#818cf8"] },
  };

  const I18N = {
    ru: {
      add_link_qr: "+ Ссылка / QR",
      paste_btn: "Буфер",
      import_file_btn: "+ Файл",
      search_placeholder: "Поиск серверов, доменов, процессов...",
      elevate_btn: "Админ (TUN)",
      sec_vpn: "ТУННЕЛЬ",
      nav_tunnel: "Подключение",
      nav_servers: "Серверы",
      nav_subs: "Подписки",
      nav_routing: "Маршрутизация",
      nav_connections: "Соединения",
      nav_traffic: "Трафик",
      sec_core: "СИСТЕМА",
      install_core: "Установить sing-box",
      kill_switch: "Kill Switch",
      ad_block: "Блокировка рекламы",
      nav_settings: "Настройки",
      nav_about: "О программе",
      connect_btn: "Подключить",
      disconnect_btn: "Отключить",
      fastest_btn: "Самый быстрый",
      active_node_lbl: "Активный узел",
      exit_ip_lbl: "Внешний IP / Локация",
      session_lbl: "Сессия и трафик",
      protection_lbl: "Режим и защита",
      quick_nodes_title: "Быстрый выбор сервера",
      ping_all_btn: "Проверить HTTPS",
      all_servers_btn: "Все серверы →",
      add_sub_title: "Добавить подписку по URL",
      add_sub_btn: "Добавить и обновить",
      routing_profile_title: "Профиль маршрутизации",
      split_apps_title: "Раздельное туннелирование по приложениям (.exe) и доменам",
      save_routing_btn: "Сохранить правила",
      st_disconnected: "Туннель отключён",
      st_disconnected_sub: "Нажмите на сферу, чтобы защитить соединение",
      st_connecting: "Установка зашифрованного туннеля...",
      st_connected: "Соединение защищено",
      st_error: "Ошибка подключения",
    },
    en: {
      add_link_qr: "+ Link / QR",
      paste_btn: "Clipboard",
      import_file_btn: "+ File",
      search_placeholder: "Search servers, domains, processes...",
      elevate_btn: "Admin (TUN)",
      sec_vpn: "TUNNEL",
      nav_tunnel: "Dashboard",
      nav_servers: "Servers",
      nav_subs: "Subscriptions",
      nav_routing: "Split Tunneling",
      nav_connections: "Connections",
      nav_traffic: "Bandwidth",
      sec_core: "SYSTEM",
      install_core: "Install sing-box",
      kill_switch: "Kill Switch",
      ad_block: "Ad Blocker",
      nav_settings: "Settings",
      nav_about: "About",
      connect_btn: "Connect",
      disconnect_btn: "Disconnect",
      fastest_btn: "Fastest Server",
      active_node_lbl: "Active Node",
      exit_ip_lbl: "Exit IP / Location",
      session_lbl: "Session & Traffic",
      protection_lbl: "Mode & Protection",
      quick_nodes_title: "Quick Server Switch",
      ping_all_btn: "Test HTTPS",
      all_servers_btn: "All Servers →",
      add_sub_title: "Add Subscription URL",
      add_sub_btn: "Add & Sync",
      routing_profile_title: "Routing Profile",
      split_apps_title: "Per-App (.exe) & Domain Split Tunneling",
      save_routing_btn: "Save Rules",
      st_disconnected: "Tunnel Disconnected",
      st_disconnected_sub: "Press the orb to encrypt your traffic",
      st_connecting: "Establishing encrypted tunnel...",
      st_connected: "Connection Protected",
      st_error: "Connection Error",
    },
    fr: {
      add_link_qr: "+ Lien / QR",
      paste_btn: "Presse-papiers",
      import_file_btn: "+ Fichier",
      search_placeholder: "Rechercher serveurs, domaines...",
      elevate_btn: "Admin (TUN)",
      sec_vpn: "TUNNEL",
      nav_tunnel: "Connexion",
      nav_servers: "Serveurs",
      nav_subs: "Abonnements",
      nav_routing: "Routage",
      nav_connections: "Connexions",
      nav_traffic: "Trafic",
      sec_core: "SYSTÈME",
      install_core: "Installer sing-box",
      kill_switch: "Kill Switch",
      ad_block: "Bloqueur de pub",
      nav_settings: "Paramètres",
      nav_about: "À propos",
      connect_btn: "Connecter",
      disconnect_btn: "Déconnecter",
      fastest_btn: "Plus rapide",
      active_node_lbl: "Serveur actif",
      exit_ip_lbl: "IP de sortie / Lieu",
      session_lbl: "Session & Trafic",
      protection_lbl: "Mode & Protection",
      quick_nodes_title: "Sélection rapide",
      ping_all_btn: "Tester HTTPS",
      all_servers_btn: "Tous les serveurs →",
      add_sub_title: "Ajouter un abonnement",
      add_sub_btn: "Ajouter",
      routing_profile_title: "Profil de routage",
      split_apps_title: "Split Tunneling par application (.exe) et domaines",
      save_routing_btn: "Enregistrer",
      st_disconnected: "Tunnel déconnecté",
      st_disconnected_sub: "Cliquez sur l'orbe pour chiffrer la connexion",
      st_connecting: "Connexion sécurisée en cours...",
      st_connected: "Connexion protégée",
      st_error: "Erreur de tunnel",
    },
  };

  let appState = null;
  let currentView = "tunnel";
  let manualChoice = null;
  let selectedGroup = "all";
  let searchQuery = "";
  let showCurveDown = true;
  let showCurveUp = true;
  let shownToasts = new Set();
  let routingInitialized = false;
  let localBypassApps = [];
  let localProxyApps = [];

  const $ = (id) => document.getElementById(id);

  function ipc(msg) {
    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(msg);
    }
  }

  function escHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(url, method = "GET", body = null) {
    const opts = { method, headers: {} };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(url, opts);
    const txt = await resp.text();
    try {
      return JSON.parse(txt);
    } catch {
      return { ok: resp.ok, raw: txt };
    }
  }

  function t(key) {
    const lang = appState?.config?.language || "ru";
    return (I18N[lang] && I18N[lang][key]) || I18N.ru[key] || key;
  }

  function applyI18n() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k) el.textContent = t(k);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      const k = el.getAttribute("data-i18n-placeholder");
      if (k) el.placeholder = t(k);
    });
  }

  function fmtBytes(n, speed = false) {
    const v0 = Number(n) || 0;
    const lang = appState?.config?.language || "ru";
    const units =
      lang === "ru"
        ? speed
          ? ["Б/с", "КБ/с", "МБ/с", "ГБ/с"]
          : ["Б", "КБ", "МБ", "ГБ", "ТБ"]
        : speed
        ? ["B/s", "KB/s", "MB/s", "GB/s"]
        : ["B", "KB", "MB", "GB", "TB"];
    if (v0 <= 0) return `0 ${units[0]}`;
    let v = v0;
    let i = 0;
    while (v >= 1024 && i + 1 < units.length) {
      v /= 1024;
      i++;
    }
    return `${i === 0 ? v.toFixed(0) : v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
  }

  function fmtDuration(startUnix) {
    if (!startUnix) return "00:00:00";
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - startUnix);
    const h = String(Math.floor(diff / 3600)).padStart(2, "0");
    const m = String(Math.floor((diff % 3600) / 60)).padStart(2, "0");
    const s = String(diff % 60).padStart(2, "0");
    return `${h}:${m}:${s}`;
  }

  function buildThemeOptions() {
    const sel = $("themeSelect");
    if (!sel || sel.options.length > 0) return;

    const std = [
      ["aether_dark", "Космическая мгла (Aether)"],
      ["new_year", "Новый Год"],
      ["flat_nord", "Nord"],
      ["flat_mocha", "Catppuccin Mocha"],
      ["flat_solaris", "Solaris Amber"],
      ["flat_light", "Светлый классик"],
    ];

    const g1 = document.createElement("optgroup");
    g1.label = "Стандартные";
    std.forEach(([id, label]) => g1.appendChild(new Option(label, id)));
    sel.appendChild(g1);

    if (typeof AetherThemes !== "undefined") {
      const g2 = document.createElement("optgroup");
      g2.label = "Авторские Cosmic Glass (14)";
      Object.entries(AetherThemes).forEach(([id, meta]) => {
        g2.appendChild(new Option(meta.name, id));
      });
      sel.appendChild(g2);
    }
  }

  function applyThemeVisuals(cfg) {
    if (!cfg) return;
    document.documentElement.setAttribute("data-theme", cfg.theme || "aether_dark");
    const alpha = cfg.glass_effect ? Number(cfg.glass_opacity ?? 0.82) : 1.0;
    document.documentElement.style.setProperty("--glass-alpha", String(alpha));
    document.documentElement.style.setProperty("--glass-side", String(Math.max(0.35, alpha - 0.04)));

    const emb = $("brandEmblem");
    if (emb) {
      emb.innerHTML = BRAND_SVGS[cfg.theme] || BRAND_SVGS.aether_dark;
    }

    const customTheme = typeof AetherThemes !== "undefined" ? AetherThemes[cfg.theme] : null;
    const pal = customTheme
      ? { dl: customTheme.dl, seed: customTheme.seed }
      : PROGRESS_PALETTES[cfg.progress_palette] || PROGRESS_PALETTES.cosmic;

    document.documentElement.style.setProperty("--curve-download", pal.dl[1] || pal.dl[0]);
    document.documentElement.style.setProperty("--curve-upload", pal.seed[1] || pal.seed[0]);

    syncAmbientParticles(cfg.theme);
  }

  /* Ambient Canvas Particles */
  let ambientReq = null;
  let ambientParticles = [];
  let ambientTheme = "";

  function syncAmbientParticles(theme) {
    const canvas = $("ambientCanvas");
    if (!canvas) return;
    let spec = null;
    if (theme === "new_year") {
      spec = { shape: "snow", color: "#fff8eb", count: 26, speed: 0.04, drift: 0.015 };
    } else if (typeof AetherThemes !== "undefined" && AetherThemes[theme]?.particles) {
      spec = AetherThemes[theme].particles;
    }

    if (!spec) {
      canvas.classList.add("hidden");
      if (ambientReq) {
        cancelAnimationFrame(ambientReq);
        ambientReq = null;
      }
      ambientTheme = "";
      return;
    }

    canvas.classList.remove("hidden");
    if (ambientTheme !== theme) {
      ambientTheme = theme;
      ambientParticles = Array.from({ length: spec.count }, () => ({
        x: Math.random(),
        y: Math.random(),
        r: 1.3 + Math.random() * 2.4,
        phase: Math.random() * Math.PI * 2,
      }));
    }

    if (!ambientReq) {
      let last = performance.now();
      const step = (now) => {
        const dt = Math.min(0.05, (now - last) / 1000);
        last = now;
        const themeNow = document.documentElement.getAttribute("data-theme") || "aether_dark";
        const s =
          themeNow === "new_year"
            ? { shape: "snow", color: "#fff8eb", speed: 0.04, drift: 0.015 }
            : typeof AetherThemes !== "undefined"
            ? AetherThemes[themeNow]?.particles
            : null;
        if (!s) {
          ambientReq = null;
          return;
        }
        const ctx = fitCanvas(canvas);
        const w = canvas.clientWidth;
        const h = canvas.clientHeight;
        ctx.clearRect(0, 0, w, h);
        ctx.fillStyle = s.color;
        for (const p of ambientParticles) {
          p.y += s.speed * dt;
          p.x += Math.sin(now * 0.001 + p.phase) * s.drift * dt;
          if (p.y > 1.04) p.y = -0.04;
          if (p.y < -0.04) p.y = 1.04;
          if (p.x > 1.04) p.x = -0.04;
          if (p.x < -0.04) p.x = 1.04;
          ctx.globalAlpha = s.shape === "glow" ? 0.35 + 0.3 * Math.sin(now * 0.003 + p.phase) : 0.48;
          ctx.beginPath();
          if (s.shape === "pixel") {
            ctx.fillRect(p.x * w, p.y * h, p.r * 1.4, p.r * 1.4);
          } else if (s.shape === "petal") {
            ctx.ellipse(p.x * w, p.y * h, p.r * 1.6, p.r * 0.85, p.phase + now * 0.0008, 0, Math.PI * 2);
            ctx.fill();
          } else {
            ctx.arc(p.x * w, p.y * h, p.r, 0, Math.PI * 2);
            ctx.fill();
          }
        }
        ambientReq = requestAnimationFrame(step);
      };
      ambientReq = requestAnimationFrame(step);
    }
  }

  function fitCanvas(canvas) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(10, Math.floor(canvas.clientWidth * dpr));
    const h = Math.max(10, Math.floor(canvas.clientHeight * dpr));
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return ctx;
  }

  /* 60 FPS Speed Canvas Visualizers */
  function startSpeedLoop() {
    const render = (now) => {
      const canvas = $("speedCanvas");
      if (canvas && !$("inspectorDeck")?.classList.contains("collapsed") && !$("tabSpeed")?.classList.contains("hidden")) {
        drawSpeedViz(canvas, now);
      }
      requestAnimationFrame(render);
    };
    requestAnimationFrame(render);
  }

  function drawSpeedViz(canvas, now) {
    const ctx = fitCanvas(canvas);
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    ctx.clearRect(0, 0, w, h);

    const pts = appState?.speed_history || [];
    const n = Math.max(pts.length, 2);
    let maxVal = 128 * 1024;
    for (const p of pts) {
      if (showCurveDown && p.down_bps > maxVal) maxVal = p.down_bps;
      if (showCurveUp && p.up_bps > maxVal) maxVal = p.up_bps;
    }

    const cs = getComputedStyle(document.documentElement);
    const dlCol = cs.getPropertyValue("--curve-download").trim() || "#38bdf8";
    const upCol = cs.getPropertyValue("--curve-upload").trim() || "#a78bfa";
    const style = appState?.config?.chart_style || "strings";

    // Subtle horizontal grid
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const gy = (h / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    const toCoords = (selector) =>
      pts.map((p, idx) => ({
        x: (idx / Math.max(1, n - 1)) * w,
        y: h - 10 - (Math.min(1, selector(p) / maxVal) * (h - 28)),
      }));

    if (style === "bars") {
      const bw = Math.max(2, w / Math.max(1, n) - 2);
      pts.forEach((p, i) => {
        const x = (i / n) * w;
        if (showCurveDown) {
          const bh = Math.max(2, (p.down_bps / maxVal) * (h - 24));
          ctx.fillStyle = dlCol;
          ctx.globalAlpha = 0.72;
          ctx.fillRect(x, h - bh - 4, bw * 0.55, bh);
        }
        if (showCurveUp) {
          const bh = Math.max(2, (p.up_bps / maxVal) * (h - 24));
          ctx.fillStyle = upCol;
          ctx.globalAlpha = 0.65;
          ctx.fillRect(x + bw * 0.52, h - bh - 4, bw * 0.45, bh);
        }
      });
      ctx.globalAlpha = 1;
      return;
    }

    const drawSeries = (coords, color, phaseOffset) => {
      if (coords.length < 2) return;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = style === "harmonic" ? 2.2 : 2;
      if (style === "strings" || style === "harmonic") {
        // Organic cosmic shimmer wave
        const layers = style === "strings" ? 3 : 2;
        for (let l = 0; l < layers; l++) {
          ctx.globalAlpha = l === 0 ? 0.95 : 0.25;
          ctx.beginPath();
          coords.forEach((pt, idx) => {
            const amp = (l + 1) * (style === "harmonic" ? 4.5 : 2.5);
            const ripple = Math.sin(now * 0.004 + idx * 0.35 + phaseOffset + l) * amp;
            const py = Math.min(h - 4, Math.max(6, pt.y + (l === 0 ? 0 : ripple)));
            if (idx === 0) ctx.moveTo(pt.x, py);
            else {
              const prev = coords[idx - 1];
              const cx = (prev.x + pt.x) / 2;
              ctx.quadraticCurveTo(prev.x, prev.y, cx, (prev.y + py) / 2);
            }
          });
          ctx.stroke();
        }
      } else {
        ctx.beginPath();
        coords.forEach((pt, idx) => {
          if (idx === 0) ctx.moveTo(pt.x, pt.y);
          else {
            const prev = coords[idx - 1];
            const cx = (prev.x + pt.x) / 2;
            ctx.quadraticCurveTo(prev.x, prev.y, cx, (prev.y + pt.y) / 2);
          }
        });
        ctx.stroke();
        if (style === "aurora") {
          ctx.lineTo(w, h);
          ctx.lineTo(0, h);
          ctx.closePath();
          const grad = ctx.createLinearGradient(0, 0, 0, h);
          grad.addColorStop(0, color);
          grad.addColorStop(1, "transparent");
          ctx.globalAlpha = 0.24;
          ctx.fillStyle = grad;
          ctx.fill();
        }
      }
      ctx.restore();
    };

    if (showCurveDown) drawSeries(toCoords((p) => p.down_bps), dlCol, 0);
    if (showCurveUp) drawSeries(toCoords((p) => p.up_bps), upCol, 2.1);
  }

  /* State Rendering */
  function renderState() {
    if (!appState) return;
    const cfg = appState.config;
    const st = appState.vpn_status;

    applyThemeVisuals(cfg);
    if ($("themeSelect")) $("themeSelect").value = cfg.theme;
    if ($("langSelect")) $("langSelect").value = cfg.language;
    if ($("chartStyleSelect")) $("chartStyleSelect").value = cfg.chart_style;
    if ($("chkKillSwitchSide")) $("chkKillSwitchSide").checked = !!cfg.kill_switch;
    if ($("chkAdBlockSide")) $("chkAdBlockSide").checked = !!cfg.block_ads;
    if ($("chkAutoFailoverHero")) $("chkAutoFailoverHero").checked = !!cfg.auto_failover;
    if ($("serverSortSelect")) $("serverSortSelect").value = cfg.sort_mode || "default";

    // Update banner
    $("installGithub")?.classList.toggle("hidden", !appState.update_available);
    if (appState.update_available) $("installGithub").textContent = "Обновить до " + appState.update_available.latest_version;
    const updBtn = $("btnUpdateBanner");
    if (updBtn) {
      if (appState.update_available) {
        updBtn.textContent = `Обновление v${appState.update_available.latest_version}`;
        updBtn.classList.remove("hidden");
      } else {
        updBtn.classList.add("hidden");
      }
    }

    // Rules status text
    const rulesEl = $("rulesStatusText");
    if (rulesEl && appState.rules) {
      const r = appState.rules;
      rulesEl.textContent = r.updating
        ? "Загрузка .srs баз..."
        : r.installed
        ? "Активны: geosite-ru, geoip-ru, geosite-ads"
        : "Не все базы скачаны (используется базовый список)";
    }

    // Header badges
    const speedTxt = `↓ ${fmtBytes(appState.download_bps, true)} · ↑ ${fmtBytes(appState.upload_bps, true)}`;
    if ($("headerSpeedBadge")) $("headerSpeedBadge").textContent = speedTxt;
    if ($("vizSpeedDown")) $("vizSpeedDown").textContent = `↓ ${fmtBytes(appState.download_bps, true)}`;
    if ($("vizSpeedUp")) $("vizSpeedUp").textContent = `↑ ${fmtBytes(appState.upload_bps, true)}`;

    const modePill = $("btnModePill");
    if (modePill) {
      modePill.classList.toggle("tun", cfg.vpn_mode === "tun");
      modePill.classList.toggle("connected", st === "connected");
    }
    if ($("modePillText")) $("modePillText").textContent = cfg.vpn_mode === "tun" ? "TUN" : "Proxy";

    const tun = cfg.vpn_mode === "tun";
    const admin = !!appState.core.is_admin;
    const busy = st === "connecting";
    const active = st === "connected";
    $("btnModeSwitch").textContent = tun && admin ? "Выключить TUN" : "Включить TUN";
    const zapret=appState.core.zapret || "off";
    const hasZapret=zapret!=="off";
    const publicNode=appState.active_server?.id?.startsWith("free-");
    const zbtn=$("btnZapret");
    zbtn.textContent=({active:"Выключить Zapret",starting:"Отменить запуск Zapret",stopping:"Остановка Zapret…"})[zapret] || "Включить Zapret";
    zbtn.setAttribute("aria-pressed",String(zapret==="active"));
    zbtn.disabled=zapret==="stopping" || (!hasZapret && (tun||busy||publicNode||!appState.active_server));
    zbtn.title=tun?"Сначала выключите TUN":publicNode?"Выберите личный VPN":"Только TCP 443 к IPv4 личного сервера. Не меняет внешний IP.";
    $("btnModeSwitch").disabled = busy||hasZapret;
    $("btnModePill").disabled = busy||hasZapret;
    $("btnUserMode").classList.toggle("hidden", !admin && !tun);
    $("btnUserMode").textContent = admin ? "Без прав администратора" : "Вернуться к прокси";
    $("btnUserMode").disabled = busy||hasZapret;
    $("btnReconnect").classList.toggle("hidden", !active && st !== "error");
    $("modeStatus").textContent = (active && tun ? "TUN включён" : "TUN выключен") + " · " + (admin ? "Права администратора" : "Обычные права");
    $("modeDescription").textContent = tun ? (admin ? (active ? "Маршрутизация через виртуальный адаптер" : "Выбран TUN. Адаптер запустится при подключении.") : "Для запуска TUN подтвердите запрос Windows.") : "Системный прокси для приложений, которые его поддерживают.";

    if(hasZapret) {
      $("modeStatus").textContent+=" · Zapret "+(zapret==="active"?"включён":zapret==="starting"?"запускается":"выключается");
      $("modeDescription").textContent="TCP 443 к серверу, выбранному при запуске. Для TUN и публичных узлов выключите Zapret.";
    }

    // Sidebar status & counts
    if ($("navVpnBadge")) {
      $("navVpnBadge").textContent = st === "connected" ? "ON" : st === "connecting" ? "..." : "OFF";
    }
    if ($("navServersCount")) $("navServersCount").textContent = String(appState.servers.length);
    if ($("navSubsCount")) $("navSubsCount").textContent = String(appState.subscriptions.length);
    if ($("navConnsCount")) $("navConnsCount").textContent = String(appState.active_connections_count);

    const coreDot = $("coreStatusDot");
    const coreTxt = $("coreStatusText");
    const coreAct = $("coreActionRow");
    if (appState.core.installed) {
      coreDot?.classList.add("ready");
      coreDot?.classList.remove("error");
      if (coreTxt) {
        coreTxt.textContent = `sing-box ${appState.core.version || "ready"} · ${appState.core.is_admin ? "Admin" : "User"}`;
      }
      coreAct?.classList.add("hidden");
    } else {
      coreDot?.classList.remove("ready");
      coreDot?.classList.add("error");
      if (coreTxt) coreTxt.textContent = appState.core.installing ? "Установка sing-box..." : "Ядро sing-box не найдено";
      coreAct?.classList.remove("hidden");
    }

    const isFree = !!appState.active_server?.id?.startsWith("free-");
    $("freeBanner").classList.toggle("hidden",!isFree);
    if(isFree)$("btnReconnect").classList.add("hidden");
    $("openFreeReserve").classList.toggle("hidden",isFree || !(st==="error" || (st==="connected" && !appState.exit_ip && appState.route_status?.some(line=>line.includes("нет ответа HTTPS")))));
    $("returnPersonal").disabled=!appState.servers.length || st==="connecting";
    $("freeExit").classList.toggle("hidden",st==="disconnected"||st==="connecting");
    // Hero orb
    const orb = $("powerOrbBtn");
    if (orb) orb.setAttribute("data-state", st);
    const titleEl = $("heroStatusTitle");
    const subEl = $("heroStatusSub");
    const btnConn = $("btnHeroConnect");
    if (st === "connected") {
      if (titleEl) titleEl.textContent = appState.exit_ip ? (appState.exit_ip.isp === "Cloudflare WARP" ? "Выход через WARP" : "Выход проверен") :
        appState.route_status?.[0] === "Проверяю подключение…" ? "Проверка подключения" : "Выход не подтверждён";
      if (subEl) {
        subEl.textContent = appState.active_server
          ? `${appState.active_server.name} (${appState.active_route || appState.active_server.protocol.toUpperCase()})`
          : "Encrypted";
      }
      if (btnConn) btnConn.textContent = t("disconnect_btn");
    } else if (st === "connecting") {
      if (titleEl) titleEl.textContent = t("st_connecting");
      if (subEl) subEl.textContent = appState.active_server?.host || "...";
      if (btnConn) btnConn.textContent = t("disconnect_btn");
    } else if (st === "error") {
      if (titleEl) titleEl.textContent = t("st_error");
      if (subEl) subEl.textContent = appState.vpn_error || "Check logs";
      if (btnConn) btnConn.textContent = t("connect_btn");
    } else {
      if (titleEl) titleEl.textContent = t("st_disconnected");
      if (subEl) subEl.textContent = t("st_disconnected_sub");
      if (btnConn) btnConn.textContent = t("connect_btn");
    }

    // Telemetry tiles
    if(isFree && titleEl && st==="connected")titleEl.textContent=appState.exit_ip?"Публичный выход":"Публичный · выход не подтверждён";
    const srv = appState.active_server;
    if ($("tileActiveServer")) $("tileActiveServer").textContent = srv ? srv.name : "Не выбран";
    if ($("tileActiveProto")) {
      $("tileActiveProto").textContent = srv
        ? `${srv.protocol.toUpperCase()} · ${srv.host}:${srv.port}${srv.latency_ms ? ` · ${srv.latency_ms} мс` : ""}`
        : "Добавьте сервер или подписку";
    }
    const ex = appState.exit_ip;
    if ($("tileExitIp")) $("tileExitIp").textContent = ex ? ex.ip : st === "connected" ? "Нет данных" : "—";
    if ($("tileExitLocation")) {
      $("tileExitLocation").textContent = ex
        ? `${[ex.country, ex.city].filter(Boolean).join(", ")}${ex.isp ? ` · ${ex.isp}` : ""}`
        : st === "connected"
        ? "Проверьте через «Диагностика и скорость»"
        : "Определяется после подключения";
    }
    if ($("tileSessionTime")) $("tileSessionTime").textContent = fmtDuration(appState.connected_since);
    if ($("tileSessionBytes")) {
      $("tileSessionBytes").textContent = `↓ ${fmtBytes(appState.session_down_bytes)} · ↑ ${fmtBytes(appState.session_up_bytes)}`;
    }
    if ($("tileModeProfile")) {
      $("tileModeProfile").textContent = `${cfg.vpn_mode === "tun" ? "TUN" : "System Proxy"} · ${cfg.routing_profile}`;
    }
    if ($("tileDnsProtection")) {
      $("tileDnsProtection").textContent = `DoH DNS: ${cfg.dns_protect ? "Вкл" : "Выкл"} · AdBlock: ${cfg.block_ads ? "Вкл" : "Выкл"} · Kill: ${cfg.kill_switch ? "Вкл" : "Выкл"}`;
    }

    renderDiagnosticsStrip();
    renderQuickServers();
    renderServerList();
    renderSubscriptions();
    renderConnectionsAndLogs();
    renderTrafficLedger();
    renderDeckSummary();
    syncToasts();

    if (!routingInitialized) {
      routingInitialized = true;
      syncRoutingFormFromConfig(cfg);
    }
  }

  function countryCodeToFlag(cc) {
    if (!cc || cc.length !== 2) return "🌐";
    const u = cc.toUpperCase();
    return String.fromCodePoint(0x1f1e6 + (u.charCodeAt(0) - 65), 0x1f1e6 + (u.charCodeAt(1) - 65));
  }

  function sortServers(list) {
    const mode = appState?.config?.sort_mode || "default";
    return [...list].sort((a, b) => {
      if (!!a.favorite !== !!b.favorite) return a.favorite ? -1 : 1;
      if (mode === "ping") {
        const pa = a.latency_ms ?? 999999;
        const pb = b.latency_ms ?? 999999;
        if (pa !== pb) return pa - pb;
      } else if (mode === "name") {
        return a.name.localeCompare(b.name);
      } else if (mode === "protocol") {
        return a.protocol.localeCompare(b.protocol);
      }
      return 0;
    });
  }

  function transportHint(lines) {
    const tested = lines.filter(x => / · (?:нет ответа HTTPS|HTTPS (?:не прошёл|\d+ мс))/.test(x));
    const udp = tested.filter(x => x.startsWith("Hysteria2 ·"));
    const tcp = tested.filter(x => /^(?:XHTTP|REALITY|Trojan|AnyTLS) ·/.test(x));
    const passed = x => /HTTPS \d+ мс/.test(x) && !x.includes("повтор не прошёл");
    if (!udp.length || !tcp.length) return "";
    if (udp.some(passed) && !tcp.some(passed)) {
      return "HTTPS проходит через Hysteria2 (UDP). Проверенные TCP-маршруты не прошли тест. Для сравнения повторите проверку в другой сети.";
    }
    if (!udp.some(passed) && tcp.some(passed)) {
      return "Hysteria2 не прошёл проверку. Есть рабочий TCP-маршрут. В этой сети возможны ограничения UDP.";
    }
    return "";
  }

  function renderDiagnosticsStrip() {
    const el = $("diagnosticsStrip");
    if (!el || !appState) return;
    $("btnCopyCheck")?.classList.toggle("hidden", !!appState.diagnostics_running ||
      !(appState.diagnostics || (appState.vpn_status === "connected" && appState.route_status?.length)));
    if (appState.diagnostics_running) {
      el.classList.remove("hidden");
      el.innerHTML = `<div class="tile-sub">Проверяем IP, WARP, HTTPS и скорость загрузки…</div>`;
      return;
    }
    const d = appState.diagnostics;
    if (!d && appState.vpn_status === "connected" && appState.route_status?.length) {
      el.classList.remove("hidden");
      const lines = appState.route_status;
      const tcpFailed = lines.some(x => x.includes("TCP —") || x.includes("Ошибка DNS"));
      const tlsFailed = lines.some(x=>x.includes("HTTPS сервера —"));
      const message = transportHint(lines) || (tlsFailed ? "Обычный HTTPS до сервера тоже не прошёл. Сравните результат через другую сеть и проверьте время Windows." : tcpFailed ? "Повторите подключение через точку доступа телефона." :
        lines.some(x => x.includes("TCP OK")) ? "Порт доступен, но HTTPS через VPN не прошёл. Проверьте ключи и время Windows." : "");
      el.innerHTML = lines.map(line => '<div class="diag-metric"><strong>' + escHtml(line) + '</strong></div>').join("") +
        (message ? '<div class="tile-sub">' + escHtml(message) + '</div>' : "");
      return;
    }
    if (!d) {
      el.classList.add("hidden");
      return;
    }
    el.classList.remove("hidden");
    const hint = transportHint(d.paths || []);
    const ipTxt = d.exit_ip
      ? `${d.exit_ip.ip} (${countryCodeToFlag(d.exit_ip.country_code)} ${d.exit_ip.country || ""})`
      : "—";
    el.innerHTML = `
      ${hint ? '<div class="tile-sub">' + escHtml(hint) + '</div>' : ""}
      ${(d.paths || []).map(path => '<div class="diag-metric"><strong>' + escHtml(path) + '</strong></div>').join("")}
      <div class="diag-metric"><span>Скорость загрузки</span><strong>${d.speed_dl_mbps != null ? `${d.speed_dl_mbps} Мбит/с` : "—"}</strong></div>
      <div class="diag-metric"><span>Отклик Cloudflare</span><strong>${d.latency_ms != null ? `${d.latency_ms} мс` : "—"}${d.trace_colo ? ` (${escHtml(d.trace_colo)})` : ""}</strong></div>
      <div class="diag-metric"><span>Внешний IP VPN</span><strong>${escHtml(ipTxt)}</strong></div>
      <div class="diag-metric"><span>${escHtml(d.transport || "VPN")}</span><strong>WARP ${escHtml(d.warp || "—")}</strong></div>
      <div class="diag-metric"><span>HTTPS</span><strong>${escHtml(d.error || "Доступен")}</strong></div>
    `;
  }

  function pingBadgeClass(ms) {
    if (ms == null) return "";
    if (ms < 110) return "good";
    if (ms < 240) return "mid";
    return "bad";
  }

  function renderQuickServers() {
    const grid = $("quickServerGrid");
    if (!grid || !appState) return;
    const activeId = appState.active_server?.id;
    const list = sortServers(appState.servers).slice(0, 8);
    if (list.length === 0) {
      grid.innerHTML = `<div class="tile-sub">Пока нет серверов — нажмите «+ Ссылка / QR», «Буфер» или добавьте подписку.</div>`;
      return;
    }
    grid.innerHTML = list
      .map(
        (s) => `
      <div class="server-mini-card ${s.id === activeId ? "active" : ""}" data-select-srv="${escHtml(s.id)}">
        <div class="server-left" style="justify-content:space-between;margin-bottom:6px">
          <span class="proto-badge">${s.favorite ? "★ " : ""}${countryCodeToFlag(s.country_code)} ${escHtml(s.protocol.toUpperCase())}</span>
          <span class="ping-pill ${pingBadgeClass(s.latency_ms)}">${s.latency_ms ? `${s.latency_ms} мс` : "—"}</span>
        </div>
        <div class="server-name">${escHtml(s.name)}</div>
        <div class="server-sub">${escHtml(s.host)}:${s.port}</div>
      </div>`
      )
      .join("");
  }

  function renderServerList() {
    const chips = $("serverGroupChips");
    const listEl = $("serverList");
    if (!chips || !listEl || !appState) return;

    const groups = ["all", ...new Set(appState.servers.map((s) => s.group || "Manual"))];
    if (!groups.includes(selectedGroup)) selectedGroup = "all";

    chips.innerHTML = groups
      .map(
        (g) => `<button class="chip-btn ${g === selectedGroup ? "active" : ""}" data-group="${escHtml(g)}">${g === "all" ? "Все" : escHtml(g)}</button>`
      )
      .join("");

    const activeId = appState.active_server?.id;
    const q = searchQuery.trim().toLowerCase();
    const filtered = sortServers(
      appState.servers.filter((s) => {
        if (selectedGroup !== "all" && (s.group || "Manual") !== selectedGroup) return false;
        if (!q) return true;
        return (
          s.name.toLowerCase().includes(q) ||
          s.host.toLowerCase().includes(q) ||
          s.protocol.toLowerCase().includes(q)
        );
      })
    );

    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="stat-tile"><div class="tile-sub">Нет серверов, подходящих под фильтр.</div></div>`;
      return;
    }

    listEl.innerHTML = filtered
      .map(
        (s) => `
      <div class="server-row ${s.id === activeId ? "active" : ""}" data-select-srv="${escHtml(s.id)}">
        <div class="server-left">
          <button class="fav-btn ${s.favorite ? "active" : ""}" data-fav-srv="${escHtml(s.id)}" title="Избранное">${s.favorite ? "★" : "☆"}</button>
          <span class="proto-badge">${countryCodeToFlag(s.country_code)} ${escHtml(s.protocol.toUpperCase())}</span>
          <div class="server-meta">
            <div class="server-name">${escHtml(s.name)}</div>
            <div class="server-sub">${escHtml(s.group || "Manual")} · ${escHtml(s.host)}:${s.port}${s.tls?.security === "reality" ? " · Reality" : ""}</div>
          </div>
        </div>
        <div class="server-right">
          <span class="ping-pill ${pingBadgeClass(s.latency_ms)}">${s.latency_ms ? `${s.latency_ms} мс` : "—"}</span>
          <button class="ghost-btn small" data-connect-srv="${escHtml(s.id)}">Подключить</button>
          <button class="ghost-btn small" data-edit-srv="${escHtml(s.id)}" title="Редактировать">✎</button>
          <button class="ghost-btn small" data-qr-srv="${escHtml(s.id)}" title="QR-код">QR</button>
          <button class="ghost-btn small" data-json-srv="${escHtml(s.id)}" title="JSON">JSON</button>
          <button class="ghost-btn small danger-outline" data-del-srv="${escHtml(s.id)}" title="Удалить">✕</button>
        </div>
      </div>`
      )
      .join("");
  }

  function renderSubscriptions() {
    const el = $("subscriptionList");
    if (!el || !appState) return;
    if (appState.subscriptions.length === 0) {
      el.innerHTML = `<div class="stat-tile"><div class="tile-sub">Подписок пока нет. Вставьте URL выше для синхронизации серверов и остатка трафика.</div></div>`;
      return;
    }
    el.innerHTML = appState.subscriptions
      .map((sub) => {
        const used = (sub.upload_bytes || 0) + (sub.download_bytes || 0);
        const total = sub.total_bytes || 0;
        const pct = total > 0 ? Math.min(100, (used / total) * 100) : 0;
        const exp = sub.expire_ts
          ? new Date(sub.expire_ts * 1000).toLocaleDateString()
          : "Бессрочно";
        return `
        <div class="sub-card">
          <div class="sub-top">
            <div>
              <strong>${escHtml(sub.name)}</strong>
              <div class="server-sub">${sub.server_count} профилей · ${escHtml(exp)}</div>
              <div class="server-sub">Обновлено ${escHtml(new Date(sub.updated_at * 1000).toLocaleString())} · каждые ${Number(sub.auto_update_hours)} ч</div>
              ${sub.last_error ? '<div class="server-sub">' + escHtml(sub.last_error) + '</div>' : ''}
            </div>
            <div class="pane-actions">
              <button class="ghost-btn small" data-refresh-sub="${escHtml(sub.id)}">Обновить</button>
              <button class="ghost-btn small danger-outline" data-del-sub="${escHtml(sub.id)}">Удалить</button>
            </div>
          </div>
          ${
            total > 0
              ? `<div>
                  <div class="server-sub" style="margin-bottom:4px">Использовано ${fmtBytes(used)} из ${fmtBytes(total)} (${pct.toFixed(1)}%)</div>
                  <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
                 </div>`
              : ""
          }
        </div>`;
      })
      .join("");
  }

  function syncRoutingFormFromConfig(cfg) {
    document.querySelectorAll(".profile-card").forEach((el) => {
      el.classList.toggle("active", el.getAttribute("data-profile") === cfg.routing_profile);
    });
    if ($("chkDnsProtect")) $("chkDnsProtect").checked = !!cfg.dns_protect;
    if ($("chkBlockAds")) $("chkBlockAds").checked = !!cfg.block_ads;
    if ($("chkKillSwitch")) $("chkKillSwitch").checked = !!cfg.kill_switch;
    if ($("chkAutoFailoverRouting")) $("chkAutoFailoverRouting").checked = !!cfg.auto_failover;
    localBypassApps = [...(cfg.custom_bypass_apps || [])];
    localProxyApps = [...(cfg.custom_proxy_apps || [])];
    renderAppTags();
    if ($("txtBypassDomains")) $("txtBypassDomains").value = (cfg.custom_bypass_domains || []).join(", ");
    if ($("txtProxyDomains")) $("txtProxyDomains").value = (cfg.custom_proxy_domains || []).join(", ");
  }

  function renderAppTags() {
    const draw = (containerId, items, kind) => {
      const box = $(containerId);
      if (!box) return;
      if (items.length === 0) {
        box.innerHTML = `<span class="server-sub">Не добавлены</span>`;
        return;
      }
      box.innerHTML = items
        .map(
          (app, i) => `
        <span class="app-tag">${escHtml(app)}<button data-rm-app="${kind}:${i}">×</button></span>`
        )
        .join("");
    };
    draw("bypassAppsTags", localBypassApps, "bypass");
    draw("proxyAppsTags", localProxyApps, "proxy");
  }

  function renderConnectionsAndLogs() {
    if (!appState) return;
    if ($("connCountTitle")) $("connCountTitle").textContent = String(appState.connections.length);
    const body = $("connTableBody");
    if (body) {
      const q = searchQuery.trim().toLowerCase();
      const rows = appState.connections.filter((c) => {
        if (!q) return true;
        return (
          c.host.toLowerCase().includes(q) ||
          c.process_name.toLowerCase().includes(q) ||
          c.chain.toLowerCase().includes(q)
        );
      });
      body.innerHTML = rows
        .slice(0, 60)
        .map(
          (c) => `
        <tr>
          <td>${escHtml(c.process_name || "system")}</td>
          <td>${escHtml(c.host)}${c.destination_port ? `:${escHtml(c.destination_port)}` : ""}</td>
          <td>${escHtml(c.chain || c.rule || "direct")}</td>
          <td>↓ ${fmtBytes(c.download_bytes)} · ↑ ${fmtBytes(c.upload_bytes)}</td>
        </tr>`
        )
        .join("");
    }
    const pre = $("logsPre");
    if (pre) {
      pre.textContent = (appState.logs || []).join("\n") || "Ожидание сообщений ядра sing-box...";
      pre.scrollTop = pre.scrollHeight;
    }
  }

  function renderTrafficLedger() {
    const bw = appState?.bandwidth;
    if (!bw) return;
    if ($("bwTodayDown")) $("bwTodayDown").textContent = `↓ ${fmtBytes(bw.today_down_bytes)}`;
    if ($("bwTodayUp")) $("bwTodayUp").textContent = `↑ ${fmtBytes(bw.today_up_bytes)}`;
    if ($("bwWeekDown")) $("bwWeekDown").textContent = `↓ ${fmtBytes(bw.week_down_bytes)}`;
    if ($("bwWeekUp")) $("bwWeekUp").textContent = `↑ ${fmtBytes(bw.week_up_bytes)}`;
    if ($("bwMonthDown")) $("bwMonthDown").textContent = `↓ ${fmtBytes(bw.month_down_bytes)}`;
    if ($("bwMonthUp")) $("bwMonthUp").textContent = `↑ ${fmtBytes(bw.month_up_bytes)}`;
    if ($("bwAllDown")) $("bwAllDown").textContent = `↓ ${fmtBytes(bw.all_time_down_bytes)}`;
    if ($("bwAllUp")) $("bwAllUp").textContent = `↑ ${fmtBytes(bw.all_time_up_bytes)}`;
  }

  function renderDeckSummary() {
    const el = $("nodeSummaryGrid");
    if (!el || !appState) return;
    const s = appState.active_server;
    const cfg = appState.config;
    el.innerHTML = `
      <div class="stat-tile"><span class="tile-label">Протокол</span><div class="tile-value">${s ? escHtml(s.protocol.toUpperCase()) : "—"}</div></div>
      <div class="stat-tile"><span class="tile-label">Транспорт / TLS</span><div class="tile-value">${s ? escHtml(`${s.transport?.network || "tcp"} / ${s.tls?.security || "none"}`) : "—"}</div></div>
      <div class="stat-tile"><span class="tile-label">Порт локального прокси</span><div class="tile-value">127.0.0.1:${cfg.mixed_port}</div></div>
      <div class="stat-tile"><span class="tile-label">Clash API</span><div class="tile-value">127.0.0.1:${cfg.clash_api_port}</div></div>
    `;
  }

  function syncToasts() {
    if (!appState) return;
    const stack = $("toastStack");
    if (!stack) return;
    for (const toast of appState.toasts || []) {
      if (shownToasts.has(toast.id)) continue;
      shownToasts.add(toast.id);
      const div = document.createElement("div");
      div.className = `toast ${toast.is_error ? "error" : ""}`;
      div.textContent = toast.message;
      stack.appendChild(div);
      setTimeout(() => div.remove(), 4200);
    }
  }

  function switchView(view) {
    currentView = view;
    document.querySelectorAll("#mainNav .nav-item").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-view") === view);
    });
    const map = {
      tunnel: "viewTunnel",
      servers: "viewServers",
      subscriptions: "viewSubscriptions",
      routing: "viewRouting",
      connections: "viewConnections",
      traffic: "viewTraffic",
      care: "viewCare",
      catalog: "viewCatalog",
    };
    Object.values(map).forEach((id) => $(id)?.classList.add("hidden"));
    $(map[view])?.classList.remove("hidden");
    $("viewContainer").scrollTop=0;
    if(view==="catalog")catalogAction("status");
    if(view==="care")loadCare();
  }

  async function refreshState() {
    try {
      appState = await api("/api/state");
      applyI18n();
      renderState();
    } catch {}
  }

  async function savePatch(patch) {
    const res = await api("/api/settings", "POST", patch);
    if (res?.visuals_changed) {
      ipc("apply_visuals");
    }
    await refreshState();
  }

  /* Offline QR Code Image Decoder using jsQR */
  function decodeQrFromFile(file) {
    if (!file || typeof jsQR === "undefined") return;
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, img.width, img.height);
        const code = jsQR(imageData.data, img.width, img.height);
        if (code && code.data) {
          const ta = $("importTextArea");
          if (ta) {
            ta.value = (ta.value ? ta.value + "\n" : "") + code.data;
          }
          showLocalToast("QR-код успешно распознан!");
        } else {
          showLocalToast("QR-код не обнаружен на изображении", true);
        }
      };
      img.src = reader.result;
    };
    reader.readAsDataURL(file);
  }

  function showLocalToast(msg, isError = false) {
    const stack = $("toastStack");
    if (!stack) return;
    const div = document.createElement("div");
    div.className = `toast ${isError ? "error" : ""}`;
    div.textContent = msg;
    stack.appendChild(div);
    setTimeout(() => div.remove(), 3500);
  }

  /* Event Bindings */
  const care = (action,params={}) => api("/api/care","POST",{action,...params});
  const display = (id,value) => { $(id).textContent=value; };
  let refreshingCare=false;
  async function loadCare(){
    if(refreshingCare || currentView!=="care")return;
    refreshingCare=true;
    try {
      const h=await care("history");
      if(h?.history){
        display("careNetwork", [h.identified ? (h.saved?"Маршрут сети запомнен":"Ожидаем рабочий маршрут"):"Сеть не определена",h.backup?"Копия настроек сохранена":"Копия появится при изменении настроек"].join("\n"));
        $("careHistory").replaceChildren(...h.history.map(([ts,line])=>{
          const row=document.createElement("div"),date=document.createElement("time");
          date.textContent=new Date(ts*1000).toLocaleString();
          row.append(date,document.createTextNode(line));return row;
        }));
      }
      const s=await care("health");
      const fresh=s && Math.abs(Date.now()/1000-s.at)<180;
      display("careCpu",fresh?s.cpu+"%":"—"); display("careRam",fresh?s.ram+"%":"—");
      const label=(name,ok)=>name+" · "+(ok==null?"нет данных":ok?"ОК":"проверьте");
      display("careServer",fresh?[label("Проверка VPN",s.probe),label("Веб-вход",s.web),label("AnyTLS",s.anytls),label("Hysteria2 и Trojan",s.extra),new Date(s.at*1000).toLocaleTimeString()].join("\n"):s?"Данные устарели. Проверьте время Windows.":"Нет сводки. Нужна доступная личная подписка.");
    }catch{display("careServer","Нет ответа клиента");}finally{refreshingCare=false;}
  }
  function bindCare(){
    $("careStartup").onclick=()=>$("btnSettings").click();
    $("careRouting").onclick=()=>switchView("routing");
    $("careRefresh").onclick=loadCare;
    setInterval(loadCare,60000);
    for(const kind of ["Game","Privacy"]){
      const button=$("care"+kind),out=button.id+"Out";
      button.onclick=async()=>{
        if(appState?.vpn_status!=="connected")return display(out,"Сначала подключите VPN");
        if(kind==="Privacy"&&!window.confirm("Запустить системные запросы к Cloudflare и проверку DNS через bash.ws? При обходе VPN возможна передача вашего IP."))return;
        button.disabled=true;display(out,"Проверяем…");
        try {
          const r=await care(kind.toLowerCase());
          if(!r)return display(out,"Нет результата. Проверьте подключение и поддержку UDP.");
          if(kind==="Game"){
            display(out,r.ok?"Средняя задержка "+r.avg+" мс · джиттер "+(r.jitter??"—")+" мс\nБез ответа "+(r.sent-r.ok)+" из "+r.sent+" ("+Math.round(100*(1-r.ok/r.sent))+"%)":"Нет ответов UDP. Возможна фильтрация или отсутствие поддержки UDP.");
          }else{
            const state=v=>v===true?"WARP":v===false?"вне WARP":"нет данных";
            display(out,["Прокси · "+state(r.proxy),"IPv4 Windows · "+state(r.v4),"IPv6 Windows · "+state(r.v6),r.v4===false||r.v6===false?"Есть выход вне WARP. Проверьте TUN и исключения.":"Недоступный маршрут не подтверждает защиту.",r.dns?"DNS · проверьте, нет ли провайдера в списке\n"+r.dns.join("\n"):"Нет данных о DNS-резолверах"].join("\n"));
          }
        }catch{display(out,"Проверка не завершена");}finally{button.disabled=false;}
      };
    }
    for(const remove of [false,true]){
      const btn=$(remove?"careRemove":"careApply");
      btn.onclick=async()=>{
        const app=$("careApp").value.trim(),rate=remove?0:Number($("careRate").value);
        if(!/^[a-z0-9._ -]+\.exe$/i.test(app)||!Number.isInteger(rate)||(!remove&&rate<1)||rate>10000)return display("careQoSOut","Укажите имя .exe и целый лимит от 1 до 10 000 Мбит/с");
        if(!window.confirm((remove?"Снять ограничение для ":"Изменить исходящую скорость для ")+app+" в Windows?"))return;
        btn.disabled=true;
        try{const r=await care("qos",{app,rate});display("careQoSOut",r?.ok?(remove?"Ограничение снято":"Лимит применён"):"Не удалось изменить QoS. Проверьте права администратора и поддержку NetQoS.");}
        catch{display("careQoSOut","Нет ответа Windows");}finally{btn.disabled=false;}
      };
    }
  }

  let catalog=null,catalogBusy=false,lastCatalog="";
  const publicFilters=["countryFilter","protocolFilter","speedFilter","serviceFilter","sortPublic","networkFilter"];
  function renderFree(){
    const c=catalog;
    if(!c)return;
    const active=appState?.active_server?.id?.startsWith("free-");
    $("catalogToggle").disabled=catalogBusy||!!active;
    display("catalogToggle",c.enabled?"Отключить каталог":"Включить каталог");
    $("catalogPanel").classList.toggle("hidden",!c.enabled);
    $("catalogExpand").classList.toggle("hidden",!c.enabled||c.sources===c.available);
    display("catalogExpand", "Включить "+c.available+" подписок и проверку каждые 15 минут");
    $("catalogExpand").disabled=catalogBusy||!!active;
    if(!c.enabled){$("publicResults").replaceChildren();lastCatalog="";return}
    const delay=Math.max(0,(c.started||0)+120-Math.floor(Date.now()/1000));
    $("catalogRefresh").disabled=c.busy||catalogBusy||delay>0;
    display("catalogRefresh",c.busy?"Проверка…":delay?"Повтор через "+delay+" с":"Проверить сейчас");
    const fmt=t=>new Date(t*1000).toLocaleTimeString([],{hour:"2-digit",minute:"2-digit"});
    $("catalogProgress").classList.toggle("hidden",!c.busy);
    if(c.total){$("catalogProgress").max=c.total;$("catalogProgress").value=c.done;}
    else $("catalogProgress").removeAttribute("value");
    display("catalogCount",c.busy?(c.total?"Проверено "+c.done+" из "+c.total:"Получаем списки…"):"Доступно "+c.rows.length+" · проверено "+c.done);
    display("catalogDetail",[c.error,c.reports.length?"Подходящих списков "+c.feeds+"/"+c.sources+" · записей "+c.found+" · подходят "+c.eligible:"",c.expanded?"Авто · 15 мин":"Авто · 3 ч",c.last?"Проверка "+fmt(c.last):"",c.next&&!c.busy?"Далее "+fmt(c.next):""].filter(Boolean).join("  ·  "));
    $("feedDetails").classList.toggle("hidden",!c.reports.length);
    const key=JSON.stringify([c.reports,c.rows,c.busy,appState?.vpn_status,appState?.active_server?.id,publicFilters.map(id=>$(id).value)]);
    if(lastCatalog===key)return;
    lastCatalog=key;
    $("feedList").replaceChildren(...c.reports.map(feed=>{
      const line=document.createElement("div");
      const name=document.createElement("strong");
      const info=document.createElement("span");
      name.textContent=feed.name;
      info.textContent=feed.eligible===null?"Список недоступен":
        feed.eligible===0?"Нет совместимых профилей":"Подходят "+feed.eligible;
      if(feed.ready)info.textContent+=" · доступны "+feed.ready;
      line.append(name,info);
      return line;
    }));
    const country=code=>{try{return new Intl.DisplayNames(["ru"],{type:"region"}).of(code)||code}catch{return code}};
    for(const [id,field,label] of [["countryFilter","country","Все страны"],["protocolFilter","protocol","Все протоколы"]]){
      const el=$(id),old=el.value,values=[...new Set(c.rows.map(r=>r[field]))].sort();
      el.replaceChildren(new Option(label,""),...values.map(v=>new Option(field==="country"?country(v):v,v)));
      if(values.includes(old))el.value=old;
    }
    const [co,proto,speed,service,sort,network]=publicFilters.map(id=>$(id).value);
    const transport=r=>["TUIC","Hysteria2"].includes(r.protocol)?"udp":"tcp";
    const rows=c.rows.filter(r=>(!network||transport(r)===network)&&(!co||r.country===co)&&(!proto||r.protocol===proto)&&(r.kbps||0)>=Number(speed)&&(!service||r[service]));
    rows.sort((a,b)=>sort==="ms"?a.ms-b.ms:(b[sort]||0)-(a[sort]||0)||a.ms-b.ms);
    display("publicSummary","Прошли проверку на этом ПК · "+rows.length+" из "+c.rows.length);
    const list=$("publicResults");list.replaceChildren();
    if(!rows.length){list.textContent=c.busy?"Ждём результатов проверки…":c.rows.length?"Нет совпадений. Измените фильтры.":"Нет проверенных серверов.";return;}
    for(const r of rows){
      const el=document.createElement("section");el.className="free-row";
      const isActive=appState?.active_server?.id===r.id;
      const tags=[["youtube","YouTube"],["discord","Discord"],["google","Google"]].map(([k,v])=>'<span class="'+(r[k]?"passed":"")+'">'+(r[k]?"✓ ":"— ")+v+'</span>').join("");
      el.innerHTML='<div><strong>'+escHtml(country(r.country))+' · '+escHtml(r.protocol)+'</strong><div class="server-sub">'+escHtml(r.source)+" · "+transport(r).toUpperCase()+" · "+fmt(r.checked)+' · '+escHtml(r.id.slice(-5))+'</div></div><div><strong>'+r.ms+' мс</strong><div class="server-sub">'+(r.kbps==null?"Нет замера":(r.kbps/1000).toFixed(1)+" Мбит/с")+'</div></div><div><strong>'+r.rating+'%</strong><div class="server-sub">Замеров '+r.samples+'</div></div><button class="ghost-btn small"></button><div class="free-tags">'+tags+'</div>';
      const button=el.querySelector("button");
      button.textContent=isActive?"Отключить":"Подключить";
      button.disabled=catalogBusy||(!isActive&&appState?.vpn_status!=="disconnected");
      button.title=button.disabled?"Сначала отключите текущее соединение":"";
      button.onclick=async()=>{
        if(isActive){if(!window.confirm("Отключить VPN? Трафик может пойти напрямую."))return;await api("/api/vpn/disconnect","POST");await refreshState();renderFree();return}
        if(!window.confirm("Подключиться через сторонний сервер? Его владелец может журналировать трафик. При включённом авторезерве смена узла возможна только внутри публичной группы до отключения."))return;
        await catalogAction("connect",{id:r.id,confirm:true});
      };
      list.append(el);
    }
  }
  async function catalogAction(action,extra={}){
    if(catalogBusy)return;
    catalogBusy=true;
    try{
      const data=await api("/api/catalog","POST",{action,...extra});
      if(data.failed)return showLocalToast(data.failed,true);
      catalog=data;
      if(action==="connect"){manualChoice=null;await refreshState();switchView("tunnel")}
    }catch{showLocalToast("Не удалось обновить каталог",true)}
    finally{catalogBusy=false;renderFree()}
  }
  function bindFree(){
    $("openFreeReserve").onclick=()=>switchView("catalog");
    const enableExpanded=()=>{
      if(window.confirm("Разрешить загрузку "+catalog.available+" публичных подписок и проверки до 24 адресов каждые 15 минут и при смене сети? Расходуется трафик. Они могут видеть ваш IP. Личные ключи не передаются. Для подключения будет отдельное подтверждение."))catalogAction("enable",{confirm:true});
    };
    $("catalogToggle").onclick=()=>catalog?.enabled?catalogAction("disable"):enableExpanded();
    $("catalogExpand").onclick=enableExpanded;
    $("clearPublic").onclick=()=>{for(const id of publicFilters)$(id).selectedIndex=0;renderFree()};
    $("catalogRefresh").onclick=()=>catalogAction("refresh");
    for(const id of publicFilters)$(id).onchange=renderFree;
    setInterval(()=>{if(currentView==="catalog")catalogAction("status")},2500);
    $("returnPersonal").onclick=async()=>{
      if(!appState?.active_server?.id?.startsWith('free-'))return;
      if(appState?.servers?.length){const r=await api("/api/vpn/connect","POST",{});if(!r.ok)showLocalToast(r.message,true);await refreshState()}
    };
    $("freeExit").onclick=async()=>{if(!window.confirm("Отключить VPN? До следующего подключения трафик может идти напрямую."))return;await api("/api/vpn/disconnect","POST");await refreshState();renderFree()};
  }

  function bindEvents() {
    bindFree();
    bindCare();
    // Window frame & resize
    $("titlebarDrag")?.addEventListener("mousedown", (e) => {
      if (e.target.closest("input, button")) return;
      if (e.detail === 2) ipc("toggle_maximize");
      else if (e.button === 0) ipc("drag");
    });
    document.querySelectorAll("[data-dir]").forEach((el) => {
      el.addEventListener("mousedown", (e) => {
        if (e.button === 0) ipc(`resize:${el.getAttribute("data-dir")}`);
      });
    });
    $("btnWinMin")?.addEventListener("click", () => ipc("minimize"));
    $("btnWinMax")?.addEventListener("click", () => ipc("toggle_maximize"));
    $("btnWinClose")?.addEventListener("click", () => ipc("close"));
    const toggleMode = () => ipc(appState?.config?.vpn_mode === "tun" && appState?.core?.is_admin ? "mode_proxy" : "mode_tun");
    $("btnZapret").addEventListener("click",()=>{
      ipc(["active","starting"].includes(appState?.core?.zapret)?"zapret_off":"zapret_on");
    });
    $("btnModeSwitch").addEventListener("click", toggleMode);
    $("btnModePill").addEventListener("click", toggleMode);
    $("btnUserMode").addEventListener("click", () => ipc("mode_proxy"));
    $("btnReconnect").addEventListener("click", async () => {
      const button = $("btnReconnect");
      button.disabled = true;
      try {
        const result = await api("/api/vpn/connect","POST",{server_id: appState?.active_server?.id || null});
        if (!result.ok) showLocalToast(result.message || "Не удалось подключиться", true);
        await refreshState();
      } finally { button.disabled=false; }
    });
    const installUpdate = () => {
      if (appState?.core?.is_admin) {
        $("githubStatus").textContent = "Запустите клиент без прав администратора или скачайте установщик в разделе «Релизы GitHub».";
        showLocalToast("Для обновления откроется страница GitHub", false);
        $("openGithub")?.click();
        return;
      }
      ipc("install_update");
    };
    $("btnUpdateBanner")?.addEventListener("click", installUpdate);
    $("installGithub")?.addEventListener("click", installUpdate);
    $("openGithub")?.addEventListener("click", () => api("/api/actions/open-url","POST",{url:"https://github.com/Beround-1/RKN-Nice-Try-VPN/releases/latest"}));
    $("checkGithub")?.addEventListener("click", async () => {
      const button = $("checkGithub");
      button.disabled = true;
      $("githubStatus").textContent = "Проверяем GitHub…";
      try {
        const result=await api("/api/update/check","POST");
        $("githubStatus").textContent=result.message || "GitHub не ответил";
        await refreshState();
      } catch {
        $("githubStatus").textContent="Ошибка проверки обновлений";
      } finally { button.disabled=false; }
    });
    $("btnCopyCheck")?.addEventListener("click", async (event) => {
      const button = event.currentTarget;
      const d = appState.diagnostics;
      const rows = (d?.paths || appState.route_status || []).map(line => {
        const protocol = /^(AnyTLS|Hysteria2|Trojan|XHTTP|REALITY|VLESS)\b/i.exec(line)?.[1] || "VPN";
        const core = /\b(sing-box|Xray|h2|HTTP\/1\.1)\b/i.exec(line)?.[1] || "";
        const status = /\b\d{1,6} мс(?: \/ (?:\d{1,6} мс|повтор не прошёл))?/.exec(line)?.[0] || (line.includes("TCP OK") ? "TCP OK" : "нет ответа");
        return [protocol, core, status].filter(Boolean).join(" · ");
      });
      const warp = d ? ["on", "plus"].includes(d.warp) : appState.exit_ip?.isp === "Cloudflare WARP";
      const text = ["WARP " + (warp ? "подтверждён" : "не подтверждён"), ...rows].join("\n");
      try {
        await api("/api/actions/copy-text", "POST", { text });
        button.textContent = "Отчёт скопирован";
      } catch {
        button.textContent = "Не удалось скопировать";
      }
      setTimeout(() => { button.textContent = "Скопировать отчёт без IP и ключей"; }, 2500);
    });
    $("btnDiagnostics")?.addEventListener("click", async () => {
      if ($("diagnosticsStrip")) {
        $("diagnosticsStrip").classList.remove("hidden");
        $("diagnosticsStrip").innerHTML = `<div class="tile-sub">Запуск теста скорости (5 МБ) и проверки IP, WARP и HTTPS...</div>`;
      }
      await api("/api/vpn/diagnostics", "POST");
      await refreshState();
    });
    $("chkAutoFailoverHero")?.addEventListener("change", async (e) => {
      await api("/api/vpn/auto-failover", "POST", { enabled: e.target.checked });
      await refreshState();
    });
    $("serverSortSelect")?.addEventListener("change", (e) => savePatch({ sort_mode: e.target.value }));
    $("btnUpdateRules")?.addEventListener("click", async () => {
      await api("/api/vpn/rules/update", "POST");
      await refreshState();
    });

    // Navigation
    document.querySelectorAll("#mainNav .nav-item").forEach((b) => {
      b.addEventListener("click", () => switchView(b.getAttribute("data-view")));
    });
    $("btnViewAllServers")?.addEventListener("click", () => switchView("servers"));

    // Search
    $("searchInput")?.addEventListener("input", (e) => {
      searchQuery = e.target.value || "";
      renderServerList();
      renderConnectionsAndLogs();
    });

    // Connect / Disconnect / Fastest / Ping
    const toggleConnect = async () => {
      const st = appState?.vpn_status;
      if (st === "connected" || st === "connecting") {
        await api("/api/vpn/disconnect", "POST");
      } else {
        const id=manualChoice && appState?.servers?.some(s=>s.id===manualChoice) ? manualChoice : null;
        const result=await api("/api/vpn/connect", "POST", {server_id:id});
        if(result.ok)manualChoice=null;
      }
      await refreshState();
    };
    $("powerOrbBtn")?.addEventListener("click", toggleConnect);
    $("btnHeroConnect")?.addEventListener("click", toggleConnect);
    const fastestButtons = [$("btnHeroFastest"), $("btnConnectFastest")].filter(Boolean);
    async function chooseRoute() {
      fastestButtons.forEach(b => { b.disabled = true; b.textContent = "Проверка HTTPS…"; });
      try {
        const result = await api("/api/vpn/fastest", "POST");
        if (!result.ok) showLocalToast(result.message || "Нет доступных маршрутов HTTPS", true);
        await refreshState();
      } catch {
        showLocalToast("Не удалось завершить проверку", true);
      } finally {
        fastestButtons.forEach(b => { b.disabled = false; b.textContent = t("fastest_btn"); });
      }
    }
    fastestButtons.forEach(b => {
      b.title = "Во время подключения сравнивает два замера HTTPS. При разнице до 50 мс сохраняет текущий маршрут.";
      b.addEventListener("click", chooseRoute);
    });
    $("btnQuickPing")?.addEventListener("click", async () => {
      await api("/api/vpn/ping-all", "POST");
      setTimeout(refreshState, 400);
    });
    $("btnPingAll")?.addEventListener("click", async () => {
      await api("/api/vpn/ping-all", "POST");
      setTimeout(refreshState, 400);
    });

    // Side quick toggles & selects
    $("chkKillSwitchSide")?.addEventListener("change", (e) => savePatch({ kill_switch: e.target.checked }));
    $("chkAdBlockSide")?.addEventListener("change", (e) => savePatch({ block_ads: e.target.checked }));
    $("themeSelect")?.addEventListener("change", (e) => savePatch({ theme: e.target.value }));
    $("langSelect")?.addEventListener("change", (e) => savePatch({ language: e.target.value }));
    $("chartStyleSelect")?.addEventListener("change", (e) => savePatch({ chart_style: e.target.value }));

    // Core install
    $("btnInstallCore")?.addEventListener("click", async () => {
      await api("/api/vpn/core/install", "POST");
      await refreshState();
    });

    // Click delegation for server cards / rows / subscriptions
    let editingServerId = null;

    function openServerEditor(srv) {
      editingServerId = srv ? srv.id : null;
      $("serverEditTitle").textContent = srv ? `Редактировать: ${srv.name}` : "Создать сервер вручную";
      $("editSrvProtoWrap")?.classList.toggle("hidden", !!srv);
      document.querySelectorAll(".manual-only").forEach((el) => el.classList.toggle("hidden", !!srv));
      $("editSrvName").value = srv ? srv.name : "";
      $("editSrvGroup").value = srv ? (srv.group || "Manual") : "Manual";
      $("editSrvProto").value = srv ? srv.protocol : "vless";
      $("editSrvHost").value = srv ? srv.host : "";
      $("editSrvPort").value = String(srv ? srv.port : 443);
      $("editSrvCred").value = srv ? srv.credential : "";
      $("editSrvSni").value = srv?.tls?.server_name || "";
      $("editSrvFp").value = srv?.tls?.fingerprint || "chrome";
      $("editSrvFlow").value = srv?.flow || "";
      $("editSrvPath").value = srv?.transport?.path || "";
      $("editSrvPbk").value = srv?.tls?.reality_public_key || "";
      $("editSrvExtraKey").value = srv?.tls?.reality_short_id || srv?.wireguard?.peer_public_key || "";
      $("serverEditModal").classList.remove("hidden");
    }

    $("btnAddManualServer")?.addEventListener("click", () => openServerEditor(null));
    $("btnSaveServerEdit")?.addEventListener("click", async () => {
      if (editingServerId) {
        await api(`/api/vpn/servers/${encodeURIComponent(editingServerId)}`, "PUT", {
          name: $("editSrvName").value.trim(),
          group: $("editSrvGroup").value.trim(),
          host: $("editSrvHost").value.trim(),
          port: Number($("editSrvPort").value) || 443,
          credential: $("editSrvCred").value.trim(),
          sni: $("editSrvSni").value.trim(),
          fingerprint: $("editSrvFp").value.trim(),
          flow: $("editSrvFlow").value.trim(),
        });
      } else {
        const proto = $("editSrvProto").value;
        const extra = $("editSrvExtraKey").value.trim() || null;
        await api("/api/vpn/servers/manual", "POST", {
          name: $("editSrvName").value.trim(),
          group: $("editSrvGroup").value.trim() || "Manual",
          protocol: proto,
          host: $("editSrvHost").value.trim(),
          port: Number($("editSrvPort").value) || 443,
          credential: $("editSrvCred").value.trim(),
          sni: $("editSrvSni").value.trim() || null,
          fingerprint: $("editSrvFp").value.trim() || null,
          flow: $("editSrvFlow").value.trim() || null,
          network: $("editSrvPath").value.trim() ? "ws" : "tcp",
          path: $("editSrvPath").value.trim() || null,
          pbk: $("editSrvPbk").value.trim() || null,
          sid: proto === "wireguard" ? null : extra,
          wg_public_key: proto === "wireguard" ? extra : null,
        });
      }
      $("serverEditModal").classList.add("hidden");
      await refreshState();
    });

    $("btnCopyQrUri")?.addEventListener("click", async () => {
      await api("/api/actions/copy-text", "POST", { text: $("qrExportUri").value });
      showLocalToast("Ссылка сервера скопирована");
    });

    document.body.addEventListener("click", async (e) => {
      const favBtn = e.target.closest("[data-fav-srv]");
      if (favBtn) {
        e.stopPropagation();
        await api(`/api/vpn/servers/${encodeURIComponent(favBtn.getAttribute("data-fav-srv"))}/favorite`, "POST");
        await refreshState();
        return;
      }
      const editBtn = e.target.closest("[data-edit-srv]");
      if (editBtn) {
        e.stopPropagation();
        const id = editBtn.getAttribute("data-edit-srv");
        const srv = appState?.servers?.find((s) => s.id === id);
        if (srv) openServerEditor(srv);
        return;
      }
      const qrBtn = e.target.closest("[data-qr-srv]");
      if (qrBtn) {
        e.stopPropagation();
        const id = qrBtn.getAttribute("data-qr-srv");
        const srv = appState?.servers?.find((s) => s.id === id);
        const resp = await api(`/api/vpn/servers/${encodeURIComponent(id)}/uri`);
        if (resp?.ok && resp.uri) {
          $("qrExportTitle").textContent = srv ? `QR: ${srv.name}` : "QR-код сервера";
          $("qrExportUri").value = resp.uri;
          const box = $("qrBox");
          if (box && typeof qrcode !== "undefined") {
            const q = qrcode(0, "M");
            q.addData(resp.uri);
            q.make();
            box.innerHTML = q.createSvgTag({ scalable: true, margin: 1 });
          } else if (box) {
            box.textContent = "QR библиотека недоступна";
          }
          $("qrExportModal").classList.remove("hidden");
        }
        return;
      }
      const delSrv = e.target.closest("[data-del-srv]");
      if (delSrv) {
        e.stopPropagation();
        await api(`/api/vpn/servers/${encodeURIComponent(delSrv.getAttribute("data-del-srv"))}`, "DELETE");
        await refreshState();
        return;
      }
      const jsonSrv = e.target.closest("[data-json-srv]");
      if (jsonSrv) {
        e.stopPropagation();
        const id = jsonSrv.getAttribute("data-json-srv");
        const cfgObj = await api(`/api/vpn/servers/${encodeURIComponent(id)}/export-config`);
        $("jsonModalPre").textContent = JSON.stringify(cfgObj, null, 2);
        $("jsonModal").classList.remove("hidden");
        return;
      }
      const connSrv = e.target.closest("[data-connect-srv]");
      if (connSrv) {
        e.stopPropagation();
        const id = connSrv.getAttribute("data-connect-srv");
        manualChoice=null;
        await api("/api/vpn/connect", "POST", { server_id: id });
        await refreshState();
        return;
      }
      const selSrv = e.target.closest("[data-select-srv]");
      if (selSrv) {
        const id = selSrv.getAttribute("data-select-srv");
        manualChoice = appState?.vpn_status==="connected" ? null : id;
        await api(`/api/vpn/servers/${encodeURIComponent(id)}/select`, "POST");
        await refreshState();
        return;
      }
      const grp = e.target.closest("[data-group]");
      if (grp) {
        selectedGroup = grp.getAttribute("data-group");
        renderServerList();
        return;
      }
      const refSub = e.target.closest("[data-refresh-sub]");
      if (refSub) {
        await api(`/api/vpn/subscriptions/${encodeURIComponent(refSub.getAttribute("data-refresh-sub"))}/refresh`, "POST");
        await refreshState();
        return;
      }
      const delSub = e.target.closest("[data-del-sub]");
      if (delSub) {
        await api(`/api/vpn/subscriptions/${encodeURIComponent(delSub.getAttribute("data-del-sub"))}`, "DELETE");
        await refreshState();
        return;
      }
      const rmApp = e.target.closest("[data-rm-app]");
      if (rmApp) {
        const [kind, idxStr] = rmApp.getAttribute("data-rm-app").split(":");
        const idx = Number(idxStr);
        if (kind === "bypass") localBypassApps.splice(idx, 1);
        else localProxyApps.splice(idx, 1);
        renderAppTags();
      }
    });

    // Add Subscription
    $("btnAddSub")?.addEventListener("click", async () => {
      const url = $("subUrlInput").value.trim();
      const name = $("subNameInput").value.trim() || null;
      if (!url) return;
      const res = await api("/api/vpn/subscriptions", "POST", { url, name });
      if (res?.ok) {
        $("subUrlInput").value = "";
        $("subNameInput").value = "";
      }
      await refreshState();
    });

    // Routing profile & save
    document.querySelectorAll(".profile-card").forEach((card) => {
      card.addEventListener("click", () => {
        document.querySelectorAll(".profile-card").forEach((c) => c.classList.remove("active"));
        card.classList.add("active");
      });
    });

    $("btnAddBypassApp")?.addEventListener("click", async () => {
      const res = await api("/api/vpn/pick-app-exe", "POST");
      if (res?.ok && res.name && !localBypassApps.includes(res.name)) {
        localBypassApps.push(res.name);
        renderAppTags();
      }
    });
    $("btnAddProxyApp")?.addEventListener("click", async () => {
      const res = await api("/api/vpn/pick-app-exe", "POST");
      if (res?.ok && res.name && !localProxyApps.includes(res.name)) {
        localProxyApps.push(res.name);
        renderAppTags();
      }
    });

    $("btnSaveRouting")?.addEventListener("click", async () => {
      const activeProf = document.querySelector(".profile-card.active")?.getAttribute("data-profile") || "smart_ru";
      const splitList = (txt) =>
        (txt || "")
          .split(/[\n,;]+/)
          .map((s) => s.trim())
          .filter(Boolean);
      await savePatch({
        routing_profile: activeProf,
        dns_protect: $("chkDnsProtect").checked,
        block_ads: $("chkBlockAds").checked,
        kill_switch: $("chkKillSwitch").checked,
        auto_failover: $("chkAutoFailoverRouting").checked,
        custom_bypass_apps: localBypassApps,
        custom_proxy_apps: localProxyApps,
        custom_bypass_domains: splitList($("txtBypassDomains").value),
        custom_proxy_domains: splitList($("txtProxyDomains").value),
      });
      showLocalToast("Правила маршрутизации сохранены");
    });

    // Import & Clipboard & File
    $("btnOpenImport")?.addEventListener("click", () => $("importModal").classList.remove("hidden"));
    $("btnPasteClipboard")?.addEventListener("click", async () => {
      await api("/api/vpn/import-clipboard", "POST");
      await refreshState();
    });
    $("btnImportFile")?.addEventListener("click", async () => {
      await api("/api/vpn/import-file", "POST");
      await refreshState();
    });
    $("btnSubmitImport")?.addEventListener("click", async () => {
      const text = $("importTextArea").value.trim();
      const group = $("importGroupInput").value.trim() || null;
      if (!text) return;
      const res = await api("/api/vpn/import-uri", "POST", { text, group });
      if (res?.ok) {
        $("importTextArea").value = "";
        $("importModal").classList.add("hidden");
      }
      await refreshState();
    });

    // QR pick / drop / paste
    $("btnDecodeQrPick")?.addEventListener("click", () => $("qrFileInput").click());
    $("qrDropzone")?.addEventListener("click", () => $("qrFileInput").click());
    $("qrFileInput")?.addEventListener("change", (e) => {
      if (e.target.files?.[0]) decodeQrFromFile(e.target.files[0]);
    });
    $("qrDropzone")?.addEventListener("dragover", (e) => e.preventDefault());
    $("qrDropzone")?.addEventListener("drop", (e) => {
      e.preventDefault();
      if (e.dataTransfer?.files?.[0]) decodeQrFromFile(e.dataTransfer.files[0]);
    });
    document.addEventListener("paste", (e) => {
      const items = e.clipboardData?.items || [];
      for (const item of items) {
        if (item.type.startsWith("image/")) {
          const f = item.getAsFile();
          if (f) {
            $("importModal").classList.remove("hidden");
            decodeQrFromFile(f);
            return;
          }
        }
      }
    });

    // Ctrl+V URI import when outside inputs
    document.addEventListener("keydown", async (e) => {
      if (e.ctrlKey && e.key.toLowerCase() === "v" && !e.target.matches("input, textarea")) {
        await api("/api/vpn/import-clipboard", "POST");
        await refreshState();
      }
    });

    // Bottom deck tabs & curves
    document.querySelectorAll(".deck-tab").forEach((tb) => {
      tb.addEventListener("click", () => {
        document.querySelectorAll(".deck-tab").forEach((x) => x.classList.remove("active"));
        tb.classList.add("active");
        const target = tb.getAttribute("data-tab");
        $("tabSpeed").classList.toggle("hidden", target !== "tabSpeed");
        $("tabSummary").classList.toggle("hidden", target !== "tabSummary");
      });
    });
    $("btnToggleDeck")?.addEventListener("click", () => {
      const deck = $("inspectorDeck");
      deck.classList.toggle("collapsed");
      $("btnToggleDeck").textContent = deck.classList.contains("collapsed") ? "▴" : "▾";
    });
    $("btnCurveDown")?.addEventListener("click", () => {
      showCurveDown = !showCurveDown;
      $("btnCurveDown").classList.toggle("active-down", showCurveDown);
    });
    $("btnCurveUp")?.addEventListener("click", () => {
      showCurveUp = !showCurveUp;
      $("btnCurveUp").classList.toggle("active-up", showCurveUp);
    });

    // Logs & Bandwidth actions
    $("btnClearLogs")?.addEventListener("click", async () => {
      await api("/api/vpn/logs/clear", "POST");
      await refreshState();
    });
    $("btnResetBandwidth")?.addEventListener("click", async () => {
      await api("/api/bandwidth/reset", "POST");
      await refreshState();
    });

    // Settings Modal
    $("btnSettings")?.addEventListener("click", () => {
      const cfg = appState?.config;
      if (cfg) {
        $("setGlassEffect").checked = !!cfg.glass_effect;
        const pct = Math.round((cfg.glass_opacity ?? 0.82) * 100);
        $("setGlassOpacity").value = String(pct);
        $("setGlassVal").textContent = `${pct}%`;
        $("setProgressPalette").value = cfg.progress_palette;
        $("setCloseToTray").checked = !!cfg.close_to_tray;
        $("setAutoConnect").checked = !!cfg.auto_connect;
        $("setMixedPort").value = String(cfg.mixed_port);
        $("setDnsRemote").value = cfg.dns_remote;
        $("setTunStack").value = cfg.tun_stack;
        $("setAllowLan").checked = !!cfg.allow_lan;
        $("setAutostartWindows").checked = !!cfg.autostart_windows;
        $("setAutostartElevated").checked = !!cfg.autostart_elevated;
      }
      $("settingsModal").classList.remove("hidden");
    });
    $("setGlassOpacity")?.addEventListener("input", (e) => {
      $("setGlassVal").textContent = `${e.target.value}%`;
    });
    $("btnSaveSettings")?.addEventListener("click", async () => {
      await savePatch({
        glass_effect: $("setGlassEffect").checked,
        glass_opacity: Number($("setGlassOpacity").value) / 100,
        progress_palette: $("setProgressPalette").value,
        close_to_tray: $("setCloseToTray").checked,
        auto_connect: $("setAutoConnect").checked,
        mixed_port: Number($("setMixedPort").value) || 10808,
        dns_remote: $("setDnsRemote").value.trim() || "https://1.1.1.1/dns-query",
        tun_stack: $("setTunStack").value,
        allow_lan: $("setAllowLan").checked,
        autostart_windows: $("setAutostartWindows").checked,
        autostart_elevated: $("setAutostartElevated").checked,
      });
      $("settingsModal").classList.add("hidden");
    });
    $("btnOpenCoreDir")?.addEventListener("click", () => api("/api/actions/open-core-dir", "POST"));

    // About & JSON modal
    $("btnAbout")?.addEventListener("click", () => {
      if ($("aboutVer")) $("aboutVer").textContent = `v${appState?.app_version || "1.0.0"}`;
      $("aboutModal").classList.remove("hidden");
    });
    $("btnCopyJson")?.addEventListener("click", async () => {
      await api("/api/actions/copy-text", "POST", { text: $("jsonModalPre").textContent });
      showLocalToast("Конфигурация скопирована в буфер обмена");
    });

    // Modal close buttons & backdrop click
    document.querySelectorAll("[data-close]").forEach((b) => {
      b.addEventListener("click", () => $(b.getAttribute("data-close"))?.classList.add("hidden"));
    });
    document.querySelectorAll(".modal-backdrop").forEach((m) => {
      m.addEventListener("click", (e) => {
        if (e.target === m) m.classList.add("hidden");
      });
    });

    // Native IPC helpers
    window.__setMaximized = (max) => {
      document.body.classList.toggle("is-maximized", !!max);
      $("appShell")?.classList.toggle("is-maximized", !!max);
    };
    window.__setDropOverlay = (show) => {
      $("dropOverlay")?.classList.toggle("hidden", !show);
    };
  }

  buildThemeOptions();
  bindEvents();
  refreshState();
  setInterval(refreshState, 1000);
  startSpeedLoop();
})();
