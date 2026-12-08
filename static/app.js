(() => {
  const $ = (id) => document.getElementById(id);
  const CLAVE_CHAT_SESION = "doof_lite_chat_id";
  const CLAVE_CHAT_TS = "doof_lite_chat_ts";
  const CLAVE_LLAVE_STORAGE = "doof_lite_llave";
  const CLAVE_TUNEL_STORAGE = "doof_lite_tunel_url";
  const CLAVE_SETUP_STORAGE = "doof_lite_setup_token";
  const URL_TUNEL_JSON = "https://raw.githubusercontent.com/javierigc07-debug/doof-lite/tunel/tunel.json";
  const URL_TUNEL_API = "https://api.github.com/repos/javierigc07-debug/doof-lite/contents/tunel.json?ref=tunel";
  const ES_REMOTO = window.location.hostname.endsWith("github.io");

  let apiBase = "";
  let llaveAcceso = "";
  let setupToken = "";
  let codigoPendienteUrl = "";
  let promesaDescubrir = null;
  let ultimoDescubrimientoTs = 0;

  let archivosCola = [];
  let ultimoConteoMensajes = 0;
  let chatActualId = "";
  let chatRenderizadoId = "";
  let mensajesRenderizados = new Map();
  let chatsLista = [];
  let tareaActivaTs = null;
  let nombreUsuarioActual = "";
  let timerPoll = null;
  let timerReloj = null;
  let enCursoRefresco = false;
  let controladorPoll = null;
  let enVistaChat = false;
  let enviando = false;
  let cursosDisponibles = [];
  let vigiaActual = { activo: false, cursos: [] };

  let ultimoLogClienteTs = 0;

  function _leerParametrosIniciales() {
    const hash = (window.location.hash || "").replace(/^#/, "");
    const hashParams = new URLSearchParams(hash);
    const searchParams = new URLSearchParams(window.location.search || "");
    const k = (hashParams.get("k") || searchParams.get("k") || "").trim();
    const code = (hashParams.get("code") || searchParams.get("code") || "").trim();
    if (k) {
      llaveAcceso = k;
      try { localStorage.setItem(CLAVE_LLAVE_STORAGE, k); } catch (_) {}
    } else {
      try { llaveAcceso = (localStorage.getItem(CLAVE_LLAVE_STORAGE) || "").trim(); } catch (_) {}
    }
    if (code) {
      codigoPendienteUrl = code.toUpperCase();
    }
    try {
      setupToken = (sessionStorage.getItem(CLAVE_SETUP_STORAGE) || "").trim();
      if (ES_REMOTO) {
        apiBase = (localStorage.getItem(CLAVE_TUNEL_STORAGE) || "").trim().replace(/\/+$/, "");
      }
    } catch (_) {}
    if (ES_REMOTO && (hashParams.has("k") || hashParams.has("code") || searchParams.has("k") || searchParams.has("code"))) {
      try { window.history.replaceState({}, "", window.location.pathname); } catch (_) {}
    }
  }

  function _b64ABytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  async function _descifrarSobre(sobre, llave) {
    const enc = new TextEncoder();
    const sal = _b64ABytes(sobre.sal);
    const iv = _b64ABytes(sobre.iv);
    const cifrado = _b64ABytes(sobre.cifrado);
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(llave), "PBKDF2", false, ["deriveKey"]);
    const aesKey = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: sal, iterations: sobre.iteraciones || 200000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const plano = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, cifrado);
    return JSON.parse(new TextDecoder().decode(plano));
  }

  async function _obtenerSobre(usarApi = false) {
    if (!usarApi) {
      const resp = await fetch(`${URL_TUNEL_JSON}?t=${Date.now()}`, { cache: "no-store" });
      if (!resp.ok) return null;
      return await resp.json();
    }
    const resp = await fetch(URL_TUNEL_API, {
      cache: "no-store",
      headers: { Accept: "application/vnd.github.raw+json" },
    });
    if (!resp.ok) return null;
    return await resp.json();
  }

  async function descubrirTunel(forzar = false, urlFallida = "") {
    if (!ES_REMOTO) return { ok: true, url: "" };
    if (!llaveAcceso) return { ok: false, motivo: "sin_llave" };
    const ahora = Date.now();
    if (!forzar && apiBase && (ahora - ultimoDescubrimientoTs) < 10000) {
      return { ok: true, url: apiBase };
    }
    if (promesaDescubrir) return promesaDescubrir;
    promesaDescubrir = (async () => {
      try {
        let sobre = await _obtenerSobre(false);
        let url = "";
        if (sobre && sobre.cifrado) {
          let datos;
          try {
            datos = await _descifrarSobre(sobre, llaveAcceso);
          } catch (_) {
            // Si raw tiene un sobre viejo cifrado con otra llave, probamos api.github.com antes de declarar revocado.
            const sobreApi = await _obtenerSobre(true);
            if (!sobreApi || !sobreApi.cifrado) return { ok: false, motivo: "revocado" };
            try {
              datos = await _descifrarSobre(sobreApi, llaveAcceso);
            } catch (_2) {
              return { ok: false, motivo: "revocado" };
            }
          }
          url = String(datos.url || "").trim().replace(/\/+$/, "");
        }
        // Si raw devolvió en caché de 5 min la misma URL que acaba de fallar (o no trajo nada), consultar api.github.com.
        if (!url || (urlFallida && url === urlFallida)) {
          const sobreApi = await _obtenerSobre(true);
          if (sobreApi && sobreApi.cifrado) {
            try {
              const datosApi = await _descifrarSobre(sobreApi, llaveAcceso);
              const urlApiRes = String(datosApi.url || "").trim().replace(/\/+$/, "");
              if (urlApiRes.startsWith("https://")) url = urlApiRes;
            } catch (_) {
              return { ok: false, motivo: "revocado" };
            }
          }
        }
        if (!url.startsWith("https://")) return { ok: false, motivo: "sin_tunel" };
        apiBase = url;
        ultimoDescubrimientoTs = Date.now();
        try { localStorage.setItem(CLAVE_TUNEL_STORAGE, url); } catch (_) {}
        return { ok: true, url };
      } catch (_) {
        return { ok: false, motivo: "red" };
      } finally {
        promesaDescubrir = null;
      }
    })();
    return promesaDescubrir;
  }

  function urlApi(ruta) {
    if (!ES_REMOTO || !apiBase) return ruta;
    return `${apiBase}${ruta}`;
  }

  function urlArchivo(ruta) {
    if (!ruta) return "";
    if (!ES_REMOTO) return ruta;
    const completa = urlApi(ruta);
    if (!llaveAcceso) return completa;
    const sep = completa.includes("?") ? "&" : "?";
    return `${completa}${sep}k=${encodeURIComponent(llaveAcceso)}`;
  }

  function _headersAuth(extra = {}) {
    const h = { ...extra };
    if (ES_REMOTO && llaveAcceso) h["X-Doof-Key"] = llaveAcceso;
    if (ES_REMOTO && setupToken) h["X-Doof-Setup"] = setupToken;
    return h;
  }

  function reportarErrorCliente(tipo, mensaje, url = "", detalle = "") {
    if (!mensaje || url === "/api/log/cliente") return;
    if (ES_REMOTO && !apiBase) return;
    const ahora = Date.now();
    if (ahora - ultimoLogClienteTs < 800) return;
    ultimoLogClienteTs = ahora;
    try {
      const payload = JSON.stringify({
        tipo,
        mensaje: String(mensaje).slice(0, 400),
        url: String(url || window.location.pathname).slice(0, 200),
        detalle: String(detalle || "").slice(0, 400),
      });
      if (!ES_REMOTO && navigator.sendBeacon) {
        navigator.sendBeacon("/api/log/cliente", new Blob([payload], { type: "application/json" }));
      } else {
        fetch(urlApi("/api/log/cliente"), {
          method: "POST",
          headers: _headersAuth({ "Content-Type": "application/json" }),
          body: payload,
          keepalive: true,
        }).catch(() => {});
      }
    } catch (_) {}
  }

  window.addEventListener("error", (ev) => {
    reportarErrorCliente(
      "js_error",
      ev.message || "Error de script",
      ev.filename || "",
      `${ev.lineno || 0}:${ev.colno || 0}`,
    );
  });

  window.addEventListener("unhandledrejection", (ev) => {
    const r = ev.reason;
    const msg = r && r.message ? r.message : String(r || "Promesa rechazada");
    reportarErrorCliente("promise_rejection", msg, window.location.pathname, r && r.stack ? r.stack : "");
  });

  async function api(url, opts = {}, _reintento = false) {
    if (ES_REMOTO && !apiBase) {
      const d = await descubrirTunel(true);
      if (!d.ok) {
        return { status: 0, data: { ok: false, motivo: d.motivo, error: "Conectando con el laboratorio de Doof..." } };
      }
    }
    const timeoutMs = opts.timeoutMs || ((opts.method || "GET").toUpperCase() === "GET" ? 15000 : 60000);
    const { timeoutMs: _ign, signal: signalExterno, ...restOpts } = opts;
    const ctrl = new AbortController();
    let abortadoExterno = false;
    const onAbortExterno = () => {
      abortadoExterno = true;
      ctrl.abort();
    };
    if (signalExterno) {
      if (signalExterno.aborted) return { status: 0, abortado: true, data: { ok: false } };
      signalExterno.addEventListener("abort", onAbortExterno, { once: true });
    }
    const tid = setTimeout(() => ctrl.abort(), timeoutMs);
    const fetchOpts = { ...restOpts, signal: ctrl.signal, headers: _headersAuth(restOpts.headers || {}) };
    try {
      const resp = await fetch(urlApi(url), fetchOpts);
      clearTimeout(tid);
      if (ES_REMOTO && !_reintento && (resp.status === 502 || resp.status === 503 || resp.status === 530)) {
        const d = await descubrirTunel(true, apiBase);
        if (d.ok) return api(url, opts, true);
      }
      const data = await resp.json().catch(() => ({ ok: false, error: "Respuesta inválida del servidor" }));
      if (!resp.ok && !data.error) data.error = `Error HTTP ${resp.status}`;
      return { status: resp.status, data };
    } catch (err) {
      clearTimeout(tid);
      if (abortadoExterno) {
        return { status: 0, abortado: true, data: { ok: false } };
      }
      if (ES_REMOTO && !_reintento) {
        const d = await descubrirTunel(true, apiBase);
        if (d.ok) return api(url, opts, true);
      }
      if (!document.hidden) {
        reportarErrorCliente("red", err && err.message ? err.message : "Fallo de red", url);
      }
      return { status: 0, data: { ok: false, error: "No pude conectar con el servidor. Reintentando..." } };
    } finally {
      if (signalExterno) signalExterno.removeEventListener("abort", onAbortExterno);
    }
  }

  function mostrarVista(nombre) {
    ["vista-gate", "vista-wizard", "vista-chat"].forEach((v) => $(v).classList.add("oculto"));
    $(nombre).classList.remove("oculto");
  }

  function mostrarError(id, texto) {
    const el = $(id);
    if (!texto) {
      el.classList.add("oculto");
      el.textContent = "";
    } else {
      el.textContent = texto;
      el.classList.remove("oculto");
    }
  }

  function mostrarEstado(el, texto, tipo = "info") {
    el.classList.remove("ok", "err");
    if (!texto) {
      el.classList.add("oculto");
      el.textContent = "";
      return;
    }
    const prefijo = tipo === "ok" ? "✅ " : tipo === "err" ? "❌ " : "";
    el.textContent = prefijo + texto;
    if (tipo === "ok" || tipo === "err") el.classList.add(tipo);
    el.classList.remove("oculto");
  }

  function renderListaCursosMini(listaEl, cursos) {
    listaEl.innerHTML = "";
    if (cursos && cursos.length) {
      cursos.forEach((c) => {
        const li = document.createElement("li");
        li.textContent = "• " + c.nombre;
        listaEl.appendChild(li);
      });
      listaEl.classList.remove("oculto");
    } else {
      listaEl.classList.add("oculto");
    }
  }

  function fijarChatActual(cid) {
    chatActualId = cid || "";
    try {
      if (chatActualId) {
        sessionStorage.setItem(CLAVE_CHAT_SESION, chatActualId);
        localStorage.setItem(CLAVE_CHAT_SESION, chatActualId);
        localStorage.setItem(CLAVE_CHAT_TS, String(Date.now()));
      } else {
        sessionStorage.removeItem(CLAVE_CHAT_SESION);
        localStorage.removeItem(CLAVE_CHAT_SESION);
        localStorage.removeItem(CLAVE_CHAT_TS);
      }
    } catch (_) {}
  }

  function obtenerChatDeSesion() {
    try {
      const enSesion = sessionStorage.getItem(CLAVE_CHAT_SESION) || "";
      if (enSesion) return enSesion;
      // Si el navegador móvil descartó la pestaña al cambiar de app, recuperamos el chat
      // reciente (últimos 25 min) para no perder la conversación ni el progreso activo.
      const guardado = localStorage.getItem(CLAVE_CHAT_SESION) || "";
      const ts = Number(localStorage.getItem(CLAVE_CHAT_TS) || "0");
      if (guardado && ts && (Date.now() - ts) < 25 * 60 * 1000) {
        sessionStorage.setItem(CLAVE_CHAT_SESION, guardado);
        return guardado;
      }
      return "";
    } catch (_) {
      return "";
    }
  }

  // ---------- Inicio / Gate ----------
  function _mostrarGatePrivado(mensaje, esError = false) {
    mostrarVista("vista-gate");
    $("gate-subtitulo").textContent = "Laboratorio privado de Doof Lite";
    $("form-codigo").classList.add("oculto");
    $("gate-privado").textContent = mensaje;
    $("gate-privado").classList.remove("oculto");
    mostrarError("gate-error", esError ? "" : "");
  }

  async function arrancar() {
    _leerParametrosIniciales();
    if (ES_REMOTO) {
      if (!llaveAcceso) {
        _mostrarGatePrivado("Este laboratorio privado requiere tu enlace permanente. Pídele a Javier tu enlace de acceso.");
        return;
      }
      const d = await descubrirTunel(true);
      if (!d.ok) {
        if (d.motivo === "revocado") {
          try {
            localStorage.removeItem(CLAVE_LLAVE_STORAGE);
            localStorage.removeItem(CLAVE_TUNEL_STORAGE);
          } catch (_) {}
          _mostrarGatePrivado("Tu enlace ya no está activo o fue revocado por Javier. Pídele uno nuevo si necesitas acceso.");
          return;
        }
        _mostrarGatePrivado("Conectando con el laboratorio de Doof... (reintentando automáticamente en unos segundos)");
        setTimeout(arrancar, 5000);
        return;
      }
    }

    const { status, data } = await api("/api/auth/estado");
    if (status === 0) {
      _mostrarGatePrivado("El laboratorio de Doof está encendiendo o reiniciándose. Reintentando automáticamente...");
      setTimeout(arrancar, 5000);
      return;
    }
    if (data.autenticado) {
      entrarAlChat(data, false);
      return;
    }
    if (data.en_setup && !data.setup_completo) {
      mostrarVista("vista-wizard");
      irPasoWizard(1);
      return;
    }
    mostrarVista("vista-gate");
    if (data.setup_completo) {
      _mostrarGatePrivado("Este laboratorio privado ya está configurado. Si tu enlace dejó de funcionar, pídele a Javier uno nuevo.");
    } else {
      $("gate-subtitulo").textContent = "Ingresa el código de invitación para armar tu Doof Lite.";
      $("form-codigo").classList.remove("oculto");
      $("gate-privado").classList.add("oculto");
      const params = new URLSearchParams(window.location.search);
      const code = codigoPendienteUrl || params.get("code");
      if (code) {
        const limpio = code.trim().toUpperCase();
        $("input-codigo").value = limpio;
        const { data: verif } = await api("/api/auth/verificar-codigo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ codigo: limpio }),
        });
        if (verif.ok) {
          if (verif.setup_token) {
            setupToken = verif.setup_token;
            try { sessionStorage.setItem(CLAVE_SETUP_STORAGE, setupToken); } catch (_) {}
          }
          window.history.replaceState({}, "", window.location.pathname);
          mostrarVista("vista-wizard");
          irPasoWizard(1);
          return;
        }
        mostrarError("gate-error", verif.error || "Código inválido.");
      }
      $("input-codigo").focus();
    }
  }

  $("form-codigo").addEventListener("submit", async (e) => {
    e.preventDefault();
    mostrarError("gate-error", "");
    const codigo = $("input-codigo").value.trim();
    const { data } = await api("/api/auth/verificar-codigo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ codigo }),
    });
    if (!data.ok) {
      mostrarError("gate-error", data.error || "Código inválido.");
      return;
    }
    if (data.setup_token) {
      setupToken = data.setup_token;
      try { sessionStorage.setItem(CLAVE_SETUP_STORAGE, setupToken); } catch (_) {}
    }
    mostrarVista("vista-wizard");
    irPasoWizard(1);
  });

  // ---------- Setup Wizard (2 pasos) ----------
  function irPasoWizard(n) {
    mostrarError("wiz-error", "");
    [1, 2].forEach((i) => {
      $(`wiz-paso-${i}`).classList.toggle("oculto", i !== n);
      const dot = document.querySelector(`.paso-dot[data-paso="${i}"]`);
      dot.classList.remove("activo", "hecho");
      if (i < n) dot.classList.add("hecho");
      if (i === n) dot.classList.add("activo");
    });
  }

  $("btn-wiz-1-sig").addEventListener("click", () => {
    const nombre = $("wiz-nombre").value.trim();
    if (nombre.length < 2) {
      mostrarError("wiz-error", "Escribe tu nombre (al menos 2 letras).");
      return;
    }
    irPasoWizard(2);
  });

  $("btn-wiz-2-atras").addEventListener("click", () => irPasoWizard(1));

  $("btn-wiz-probar").addEventListener("click", async () => {
    const btn = $("btn-wiz-probar");
    const estado = $("wiz-ac-estado");
    const lista = $("wiz-ac-cursos");
    mostrarError("wiz-error", "");
    mostrarEstado(estado, "Probando conexión con Acrópolis (puede tardar unos segundos)...", "info");
    lista.classList.add("oculto");
    btn.disabled = true;

    const { status, data } = await api("/api/setup/probar-acropolis", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        usuario: $("wiz-ac-user").value.trim(),
        clave: $("wiz-ac-pass").value,
      }),
    });
    btn.disabled = false;
    if (status === 401) {
      mostrarEstado(estado, "Tu sesión de configuración expiró. Vuelve a ingresar el código de invitación.", "err");
      setTimeout(() => arrancar(), 1200);
      return;
    }
    mostrarEstado(estado, data.mensaje || data.error || "", data.ok ? "ok" : "err");
    if (data.ok) {
      renderListaCursosMini(lista, data.cursos || []);
    }
  });

  $("btn-wiz-finalizar").addEventListener("click", async () => {
    mostrarError("wiz-error", "");
    const nombre = $("wiz-nombre").value.trim();
    if (nombre.length < 2) {
      mostrarError("wiz-error", "Escribe tu nombre (al menos 2 letras).");
      irPasoWizard(1);
      return;
    }
    const acUser = $("wiz-ac-user").value.trim();
    const acPass = $("wiz-ac-pass").value;
    if (Boolean(acUser) !== Boolean(acPass)) {
      mostrarError("wiz-error", "Escribe tanto el usuario como la contraseña de Acrópolis, o deja ambos campos vacíos para omitir.");
      return;
    }
    const btn = $("btn-wiz-finalizar");
    const textoOrig = btn.textContent;
    btn.disabled = true;
    if (acUser && acPass) {
      btn.textContent = "Verificando Acrópolis...";
    }
    const { status, data } = await api("/api/setup/completar", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        nombre,
        acropolis_usuario: acUser,
        acropolis_clave: acPass,
      }),
    });
    btn.disabled = false;
    btn.textContent = textoOrig;
    if (status === 401) {
      mostrarError("wiz-error", "Tu sesión de configuración expiró. Vuelve a ingresar el código de invitación.");
      setTimeout(() => arrancar(), 1200);
      return;
    }
    if (!data.ok) {
      mostrarError("wiz-error", data.error || "No se pudo guardar la configuración.");
      return;
    }
    if (data.chat_id) fijarChatActual(data.chat_id);
    const estado = await api("/api/auth/estado");
    entrarAlChat(estado.data, true);
  });

  // ---------- Chat ----------
  function actualizarUiAcropolis(tieneAcropolis, usuarioMask) {
    $("aj-ac-badge").textContent = tieneAcropolis ? `Conectado (${usuarioMask || "Acrópolis"})` : "Sin configurar";
    $("btn-aj-desconectar").classList.toggle("oculto", !tieneAcropolis);
    vigiaActual.tiene_acropolis = !!tieneAcropolis;
  }

  async function entrarAlChat(authData, desdeSetup = false) {
    enVistaChat = true;
    mostrarVista("vista-chat");
    nombreUsuarioActual = authData.nombre || "Secuaz";
    $("topbar-sub").textContent = `Laboratorio de ${nombreUsuarioActual}`;
    $("aj-nombre").value = authData.nombre || "";
    actualizarUiAcropolis(authData.tiene_acropolis, authData.acropolis_usuario);

    const sesionChat = obtenerChatDeSesion();
    if (!desdeSetup && !sesionChat) {
      // Nueva apertura tras mucho rato -> chat nuevo automáticamente,
      // conservando memorias y chats anteriores.
      const { data } = await api("/api/chats/nuevo", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ si_tiene_mensajes: true }),
      });
      if (data.ok) {
        fijarChatActual(data.chat_id);
        ultimoConteoMensajes = -1;
        aplicarEstadoChat(data, true);
        iniciarPolling();
        return;
      }
    } else if (sesionChat) {
      chatActualId = sesionChat;
    }

    await refrescarHistorial(true);
    iniciarPolling();
  }

  function detenerPolling() {
    if (timerPoll) {
      clearTimeout(timerPoll);
      timerPoll = null;
    }
    if (controladorPoll) {
      controladorPoll.abort();
      controladorPoll = null;
    }
    enCursoRefresco = false;
  }

  function programarSiguientePoll() {
    if (timerPoll) clearTimeout(timerPoll);
    if (!enVistaChat || document.hidden) return;
    const intervalo = tareaActivaTs ? 1500 : 3500;
    timerPoll = setTimeout(async () => {
      if (!document.hidden && !enviando && enVistaChat) {
        await refrescarHistorial(false);
      }
      programarSiguientePoll();
    }, intervalo);
  }

  function iniciarPolling() {
    programarSiguientePoll();
    if (timerReloj) clearInterval(timerReloj);
    timerReloj = setInterval(() => {
      if (tareaActivaTs && !document.hidden) {
        const seg = Math.max(0, Math.floor(Date.now() / 1000 - tareaActivaTs));
        const min = Math.floor(seg / 60);
        $("banner-tiempo").textContent = min > 0 ? `${min}m ${seg % 60}s` : `${seg}s`;
      }
    }, 1000);
  }

  async function refrescarHistorial(forzarScroll) {
    if (enCursoRefresco) return;
    enCursoRefresco = true;
    controladorPoll = new AbortController();
    try {
      const q = chatActualId ? `?chat_id=${encodeURIComponent(chatActualId)}` : "";
      const { status, abortado, data } = await api(`/api/chat/historial${q}`, {
        signal: controladorPoll.signal,
        timeoutMs: 12000,
      });
      if (abortado) return;
      if (status === 401) {
        enVistaChat = false;
        detenerPolling();
        arrancar();
        return;
      }
      if (status === 0 || !data.ok) {
        if (enVistaChat) $("topbar-sub").textContent = "Reconectando con el laboratorio...";
        return;
      }
      if (data.nombre) nombreUsuarioActual = data.nombre;
      $("topbar-sub").textContent = `Laboratorio de ${nombreUsuarioActual || "Secuaz"}`;
      if (data.chat_id) fijarChatActual(data.chat_id);
      aplicarEstadoChat(data, forzarScroll);
    } finally {
      controladorPoll = null;
      enCursoRefresco = false;
    }
  }

  function _actualizarBannerTarea(tarea) {
    if (tarea) {
      $("banner-tarea").classList.remove("oculto");
      const pasoCrudo = tarea.paso || "Resolviendo...";
      const mPct = pasoCrudo.match(/\((\d{1,3})%\)/);
      const pasoLimpio = mPct ? pasoCrudo.replace(/\s*\(\d{1,3}%\)/, "").trim() : pasoCrudo;
      $("banner-paso").textContent = pasoLimpio;
      tareaActivaTs = tarea.ts_inicio;
      const seg = Math.max(0, Math.floor(Date.now() / 1000 - (tarea.ts_inicio || Date.now() / 1000)));
      const min = Math.floor(seg / 60);
      $("banner-tiempo").textContent = min > 0 ? `${min}m ${seg % 60}s` : `${seg}s`;
      const barra = $("banner-barra-fill");
      if (barra) {
        let pct;
        if (mPct) {
          pct = Math.max(5, Math.min(98, Number(mPct[1])));
        } else {
          pct = Math.min(85, Math.round(14 + 71 * (1 - Math.exp(-seg / 55))));
        }
        barra.style.width = `${pct}%`;
      }
    } else {
      $("banner-tarea").classList.add("oculto");
      tareaActivaTs = null;
    }
  }

  function aplicarEstadoChat(data, forzarScroll) {
    if (data.chats) {
      chatsLista = data.chats;
    }
    if (data.vigia) {
      vigiaActual = data.vigia;
      $("dot-vigia").classList.toggle("activo", !!data.vigia.activo);
    }

    _actualizarBannerTarea(data.tarea_activa);

    const cont = $("chat-mensajes");
    const estabaAbajo = cont.scrollHeight - cont.scrollTop - cont.clientHeight < 110;
    const mensajes = data.mensajes || [];
    const cambioChat = (data.chat_id || chatActualId) !== chatRenderizadoId;
    if (forzarScroll || cambioChat || mensajes.length !== ultimoConteoMensajes) {
      renderMensajes(mensajes, data.chat_id || chatActualId, cambioChat || ultimoConteoMensajes === -1);
      ultimoConteoMensajes = mensajes.length;
      if (forzarScroll || estabaAbajo) {
        requestAnimationFrame(() => {
          cont.scrollTop = cont.scrollHeight;
        });
      }
    }
  }

  function _escaparHtml(texto) {
    return String(texto || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function _formatearMarkdownSeguro(texto) {
    const crudo = String(texto || "");
    const bloques = [];
    // Extraer bloques ```codigo``` primero para no tocar su contenido
    const conPlaceholders = crudo.replace(/```(?:[a-zA-Z0-9_+-]*)\n?([\s\S]*?)```/g, (_, codigo) => {
      const idx = bloques.length;
      bloques.push(`<pre><code>${_escaparHtml(codigo.replace(/\n$/, ""))}</code></pre>`);
      return `\x00BLOQUE_${idx}\x00`;
    });
    let html = _escaparHtml(conPlaceholders);
    html = html.replace(/`([^`\n]+)`/g, "<code>$1</code>");
    html = html.replace(/\*\*([^\n*](?:[\s\S]*?[^\n*])?)\*\*/g, "<strong>$1</strong>");
    return html.replace(/\x00BLOQUE_(\d+)\x00/g, (_, i) => bloques[Number(i)] || "");
  }

  function _crearNodoMensaje(m, animar) {
    const div = document.createElement("div");
    div.className = `msg ${m.rol === "usuario" ? "usuario" : "doof"}${animar ? " msg-nuevo" : ""}`;
    if (m.id != null) div.dataset.msgId = String(m.id);

    const meta = m.meta || {};
    if (meta.advertencias && meta.advertencias.length) {
      const al = document.createElement("div");
      al.className = "msg-alerta";
      al.textContent = "⚠️ " + meta.advertencias.join("\n");
      div.appendChild(al);
    }

    const cuerpo = document.createElement("div");
    if (m.rol === "usuario") {
      cuerpo.textContent = m.texto;
    } else {
      cuerpo.innerHTML = _formatearMarkdownSeguro(m.texto);
    }
    div.appendChild(cuerpo);

    if (meta.figuras && meta.figuras.length) {
      const grid = document.createElement("div");
      grid.className = "msg-figuras";
      meta.figuras.forEach((fig) => {
        const item = document.createElement("div");
        item.className = "figura-item";
        const img = document.createElement("img");
        const figUrl = urlArchivo(fig.url);
        img.src = figUrl;
        img.alt = fig.pie || "Figura";
        const pie = document.createElement("div");
        pie.className = "figura-pie";
        pie.textContent = "📐 " + (fig.pie || "Figura");
        item.appendChild(img);
        item.appendChild(pie);
        item.addEventListener("click", () => abrirLightbox(figUrl, fig.pie || ""));
        grid.appendChild(item);
      });
      div.appendChild(grid);
    }

    if (meta.descargas && meta.descargas.length) {
      const desc = document.createElement("div");
      desc.className = "msg-descargas";
      meta.descargas.forEach((d) => {
        const a = document.createElement("a");
        a.className = "btn-descarga";
        a.href = urlArchivo(d.url);
        a.download = "";
        a.textContent = (d.tipo === "pdf" ? "📄 " : "📦 ") + d.etiqueta;
        desc.appendChild(a);
      });
      div.appendChild(desc);
    }

    if (meta.botones && meta.botones.length) {
      const fila = document.createElement("div");
      fila.className = "msg-botones";
      meta.botones.forEach((b) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn-accion";
        btn.textContent = b.etiqueta;
        if (meta.botones_usados) btn.disabled = true;
        btn.addEventListener("click", async () => {
          const botonesFila = Array.from(fila.querySelectorAll(".btn-accion"));
          botonesFila.forEach((el) => { el.disabled = true; });
          const ok = await dispararAccion(b.accion, m.id, b.detalle || "");
          if (!ok) {
            botonesFila.forEach((el) => { el.disabled = false; });
          }
        });
        fila.appendChild(btn);
      });
      div.appendChild(fila);
    }

    return div;
  }

  function limpiarTemporalesChat() {
    const cont = $("chat-mensajes");
    cont.querySelectorAll(".msg-temp").forEach((el) => el.remove());
  }

  function mostrarBurbujaEscribiendo() {
    const cont = $("chat-mensajes");
    if (cont.querySelector(".msg-escribiendo")) return;
    const div = document.createElement("div");
    div.className = "msg doof msg-nuevo msg-escribiendo msg-temp";
    div.innerHTML = '<span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span>';
    cont.appendChild(div);
    cont.scrollTop = cont.scrollHeight;
  }

  function mostrarMensajeOptimista(texto, archivos) {
    const cont = $("chat-mensajes");
    const partes = [];
    if (texto) partes.push(texto);
    if (archivos && archivos.length) {
      const nombres = archivos.map((f) => (f.type && f.type.startsWith("image/") ? "🖼️ " : "📄 ") + f.name).join(", ");
      partes.push(nombres);
    }
    const div = document.createElement("div");
    div.className = "msg usuario msg-nuevo msg-enviando msg-temp";
    div.textContent = partes.join("\n");
    cont.appendChild(div);
    mostrarBurbujaEscribiendo();
  }

  function renderMensajes(mensajes, cid, forzarReemplazo = false) {
    const cont = $("chat-mensajes");
    limpiarTemporalesChat();

    const mismoChat = cid && cid === chatRenderizadoId;
    const idsActuales = new Set(mensajes.map((m, idx) => String(m.id != null ? m.id : `idx_${idx}`)));
    const hayBorrados = [...mensajesRenderizados.keys()].some((k) => !idsActuales.has(k));

    if (!mismoChat || hayBorrados || mensajesRenderizados.size === 0) {
      cont.innerHTML = "";
      mensajesRenderizados.clear();
      chatRenderizadoId = cid || "";
      mensajes.forEach((m, idx) => {
        const key = String(m.id != null ? m.id : `idx_${idx}`);
        const nodo = _crearNodoMensaje(m, false);
        cont.appendChild(nodo);
        mensajesRenderizados.set(key, nodo);
      });
      return;
    }

    mensajes.forEach((m, idx) => {
      const key = String(m.id != null ? m.id : `idx_${idx}`);
      const existente = mensajesRenderizados.get(key);
      if (!existente) {
        const nodo = _crearNodoMensaje(m, true);
        cont.appendChild(nodo);
        mensajesRenderizados.set(key, nodo);
      } else if (m.meta && m.meta.botones_usados) {
        existente.querySelectorAll(".btn-accion").forEach((b) => { b.disabled = true; });
      }
    });
  }

  async function dispararAccion(accion, msgId, detalle) {
    if (enviando) return false;
    enviando = true;
    mostrarBurbujaEscribiendo();
    try {
      const { status, data } = await api("/api/chat/accion", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ accion, msg_id: msgId, detalle, chat_id: chatActualId }),
      });
      limpiarTemporalesChat();
      if (status === 401) {
        enVistaChat = false;
        detenerPolling();
        arrancar();
        return false;
      }
      if (data.ok) {
        ultimoConteoMensajes = -1;
        aplicarEstadoChat(data, true);
        programarSiguientePoll();
        return true;
      }
      alert(data.error || "No pude ejecutar esa acción. Intenta de nuevo.");
      return false;
    } finally {
      limpiarTemporalesChat();
      enviando = false;
    }
  }

  // ---------- Subida de archivos y envío ----------
  function cerrarMenuAdjuntar() {
    const menu = $("menu-adjuntar");
    if (menu) menu.classList.add("oculto");
  }

  function agregarArchivosCola(e) {
    for (const f of e.target.files) {
      if (archivosCola.length < 12) archivosCola.push(f);
    }
    e.target.value = "";
    renderPreviewArchivos();
  }

  $("btn-adjuntar").addEventListener("click", (e) => {
    e.stopPropagation();
    const menu = $("menu-adjuntar");
    if (menu) menu.classList.toggle("oculto");
  });

  $("btn-adj-docs").addEventListener("click", (e) => {
    e.stopPropagation();
    cerrarMenuAdjuntar();
    $("input-archivos-docs").click();
  });

  $("btn-adj-fotos").addEventListener("click", (e) => {
    e.stopPropagation();
    cerrarMenuAdjuntar();
    $("input-archivos-fotos").click();
  });

  document.addEventListener("click", (e) => {
    const menu = $("menu-adjuntar");
    if (menu && !menu.classList.contains("oculto") && !menu.contains(e.target) && e.target !== $("btn-adjuntar")) {
      cerrarMenuAdjuntar();
    }
  });

  $("input-archivos-docs").addEventListener("change", agregarArchivosCola);
  $("input-archivos-fotos").addEventListener("change", agregarArchivosCola);

  function renderPreviewArchivos() {
    const wrap = $("preview-archivos");
    wrap.innerHTML = "";
    if (!archivosCola.length) {
      wrap.classList.add("oculto");
      return;
    }
    wrap.classList.remove("oculto");
    archivosCola.forEach((f, idx) => {
      const chip = document.createElement("div");
      chip.className = "chip-archivo";
      const span = document.createElement("span");
      span.textContent = (f.type.startsWith("image/") ? "🖼️ " : "📄 ") + f.name;
      const del = document.createElement("button");
      del.type = "button";
      del.textContent = "✕";
      del.addEventListener("click", () => {
        archivosCola.splice(idx, 1);
        renderPreviewArchivos();
      });
      chip.appendChild(span);
      chip.appendChild(del);
      wrap.appendChild(chip);
    });
  }

  function ajustarAlturaInput() {
    const el = $("input-texto");
    el.style.height = "auto";
    el.style.height = Math.min(el.scrollHeight, 120) + "px";
  }

  $("input-texto").addEventListener("input", ajustarAlturaInput);

  $("form-chat").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (enviando) return;
    const texto = $("input-texto").value.trim();
    if (!texto && !archivosCola.length) return;

    const archivosAEnviar = [...archivosCola];
    $("input-texto").value = "";
    ajustarAlturaInput();
    archivosCola = [];
    renderPreviewArchivos();
    cerrarMenuAdjuntar();

    enviando = true;
    $("btn-enviar").disabled = true;
    mostrarMensajeOptimista(texto, archivosAEnviar);

    let res;
    try {
      if (archivosAEnviar.length) {
        const fd = new FormData();
        fd.append("texto", texto);
        fd.append("chat_id", chatActualId);
        archivosAEnviar.forEach((f) => fd.append("archivos", f));
        res = await api("/api/chat/enviar", { method: "POST", body: fd, timeoutMs: 90000 });
      } else {
        res = await api("/api/chat/enviar", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ texto, chat_id: chatActualId }),
          timeoutMs: 60000,
        });
      }
    } finally {
      limpiarTemporalesChat();
      $("btn-enviar").disabled = false;
      enviando = false;
    }

    if (res.status === 401) {
      enVistaChat = false;
      detenerPolling();
      arrancar();
      return;
    }
    if (res.data.ok) {
      if (res.data.chat_id) fijarChatActual(res.data.chat_id);
      ultimoConteoMensajes = -1;
      aplicarEstadoChat(res.data, true);
      programarSiguientePoll();
    } else {
      // Restaurar el borrador si falló el envío para que el usuario no pierda su texto.
      if (texto && !$("input-texto").value) {
        $("input-texto").value = texto;
        ajustarAlturaInput();
      }
      if (archivosAEnviar.length && !archivosCola.length) {
        archivosCola = archivosAEnviar;
        renderPreviewArchivos();
      }
      alert(res.data.error || "No pude enviar el mensaje. Intenta de nuevo.");
    }
  });

  // ---------- Modal de Chats Separados ----------
  function renderListaChats() {
    const cont = $("lista-chats");
    cont.innerHTML = "";
    if (!chatsLista.length) {
      cont.innerHTML = '<div class="item-vacio">Todavía no tienes otros chats.</div>';
      return;
    }
    chatsLista.forEach((c) => {
      const row = document.createElement("div");
      row.className = `item-fila${c.id === chatActualId ? " activo" : ""}`;

      const btnAbrir = document.createElement("button");
      btnAbrir.type = "button";
      btnAbrir.className = "item-texto-btn";
      btnAbrir.textContent = c.titulo || "Nuevo chat";
      btnAbrir.addEventListener("click", async () => {
        fijarChatActual(c.id);
        $("modal-chats").classList.add("oculto");
        ultimoConteoMensajes = -1;
        await refrescarHistorial(true);
      });

      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "item-del";
      btnDel.title = "Eliminar chat";
      btnDel.textContent = "✕";
      btnDel.addEventListener("click", async () => {
        const { data } = await api(`/api/chats/${encodeURIComponent(c.id)}`, { method: "DELETE" });
        if (data.ok) {
          chatsLista = data.chats || [];
          fijarChatActual(data.chat_id);
          renderListaChats();
          ultimoConteoMensajes = -1;
          aplicarEstadoChat(data, true);
        }
      });

      row.appendChild(btnAbrir);
      row.appendChild(btnDel);
      cont.appendChild(row);
    });
  }

  $("btn-abrir-chats").addEventListener("click", async () => {
    $("modal-chats").classList.remove("oculto");
    const { data } = await api("/api/chats");
    if (data.ok) {
      chatsLista = data.chats || [];
      renderListaChats();
    }
  });

  $("btn-nuevo-chat").addEventListener("click", async () => {
    const { data } = await api("/api/chats/nuevo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ si_tiene_mensajes: false }),
    });
    if (data.ok) {
      fijarChatActual(data.chat_id);
      $("modal-chats").classList.add("oculto");
      ultimoConteoMensajes = -1;
      aplicarEstadoChat(data, true);
    }
  });

  // ---------- Modales: Vigía, Ajustes y Memorias ----------
  document.querySelectorAll("[data-cerrar]").forEach((btn) => {
    btn.addEventListener("click", () => $(btn.dataset.cerrar).classList.add("oculto"));
  });

  document.querySelectorAll(".modal").forEach((modal) => {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.add("oculto");
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal:not(.oculto)").forEach((m) => m.classList.add("oculto"));
      cerrarMenuAdjuntar();
    }
  });

  function abrirLightbox(url, pie) {
    $("lightbox-img").src = url;
    $("lightbox-pie").textContent = pie;
    $("lightbox").classList.remove("oculto");
  }

  $("btn-abrir-vigia").addEventListener("click", async () => {
    $("modal-vigia").classList.remove("oculto");
    renderEstadoVigia();
    if (!cursosDisponibles.length && vigiaActual.tiene_acropolis) {
      await cargarCursosVigia(false);
    }
  });

  function renderEstadoVigia() {
    const box = $("vigia-estado-box");
    if (vigiaActual.activo) {
      const nombres = (vigiaActual.cursos || []).map((c) => c.nombre).join(", ");
      box.textContent = `🟢 Activo (${nombres}). Último escaneo: ${vigiaActual.ultimo_escaneo || "en curso"}.`;
      $("btn-vigia-detener").classList.remove("oculto");
      $("btn-vigia-escanear").classList.remove("oculto");
    } else {
      box.textContent = vigiaActual.tiene_acropolis
        ? "⚪ Apagado. Elige las materias que quieras vigilar."
        : "⚠️ Aún no conectas tu cuenta de Acrópolis. Agrégala en Ajustes (⚙️).";
      $("btn-vigia-detener").classList.add("oculto");
      $("btn-vigia-escanear").classList.add("oculto");
    }
  }

  async function cargarCursosVigia(forzar) {
    const msg = $("vigia-msg");
    msg.classList.remove("oculto");
    msg.textContent = "Cargando materias desde Acrópolis...";
    const { data } = await api(`/api/vigia/cursos${forzar ? "?forzar=1" : ""}`);
    msg.textContent = data.mensaje || data.error || "";
    if (data.ok) {
      cursosDisponibles = data.cursos || [];
      renderListaCursosVigia();
    }
  }

  function renderListaCursosVigia() {
    const cont = $("vigia-lista-cursos");
    cont.innerHTML = "";
    const activas = new Set((vigiaActual.cursos || []).map((c) => c.url));
    cursosDisponibles.forEach((c) => {
      const lbl = document.createElement("label");
      lbl.className = "curso-item";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.value = c.url;
      chk.dataset.nombre = c.nombre;
      chk.checked = activas.has(c.url);
      const txt = document.createElement("span");
      txt.textContent = c.nombre;
      lbl.appendChild(chk);
      lbl.appendChild(txt);
      cont.appendChild(lbl);
    });
  }

  $("btn-cargar-cursos").addEventListener("click", () => cargarCursosVigia(true));

  $("btn-vigia-activar").addEventListener("click", async () => {
    const seleccionados = Array.from($("vigia-lista-cursos").querySelectorAll("input:checked")).map((el) => ({
      nombre: el.dataset.nombre,
      url: el.value,
    }));
    const { data } = await api("/api/vigia/activar", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cursos: seleccionados }),
    });
    const msg = $("vigia-msg");
    msg.classList.remove("oculto");
    msg.textContent = data.mensaje || data.error || "";
    if (data.ok) {
      vigiaActual = data.vigia;
      renderEstadoVigia();
      $("dot-vigia").classList.add("activo");
      await refrescarHistorial(true);
    }
  });

  $("btn-vigia-detener").addEventListener("click", async () => {
    const { data } = await api("/api/vigia/detener", { method: "POST" });
    if (data.ok) {
      vigiaActual = data.vigia;
      renderEstadoVigia();
      $("dot-vigia").classList.remove("activo");
      await refrescarHistorial(true);
    }
  });

  $("btn-vigia-escanear").addEventListener("click", async () => {
    const btn = $("btn-vigia-escanear");
    const msg = $("vigia-msg");
    btn.disabled = true;
    msg.classList.remove("oculto");
    msg.textContent = "Escaneando Acrópolis ahora mismo...";
    const { data } = await api("/api/vigia/escanear", { method: "POST" });
    btn.disabled = false;
    msg.textContent = data.mensaje || data.error || "";
    if (data.ok) {
      vigiaActual = data.vigia;
      renderEstadoVigia();
      await refrescarHistorial(true);
    }
  });

  async function cargarMemorias() {
    const cont = $("lista-memorias");
    cont.innerHTML = '<div class="item-vacio">Cargando...</div>';
    const { data } = await api("/api/memorias");
    if (!data.ok) {
      cont.innerHTML = '<div class="item-vacio">No pude cargar las memorias.</div>';
      return;
    }
    renderMemorias(data.memorias || []);
  }

  function renderMemorias(memorias) {
    const cont = $("lista-memorias");
    cont.innerHTML = "";
    if (!memorias.length) {
      cont.innerHTML =
        '<div class="item-vacio">Todavía nada. Cuéntame sobre tus parciales, materias, mascotas o lo que quieras y lo iré recordando.</div>';
      return;
    }
    memorias.forEach((m) => {
      const row = document.createElement("div");
      row.className = "item-fila";
      const txt = document.createElement("span");
      txt.className = "item-texto";
      txt.textContent = m.texto;
      const btnDel = document.createElement("button");
      btnDel.type = "button";
      btnDel.className = "item-del";
      btnDel.title = "Olvidar este dato";
      btnDel.textContent = "✕";
      btnDel.addEventListener("click", async () => {
        const { data } = await api(`/api/memorias/${m.id}`, { method: "DELETE" });
        if (data.ok) renderMemorias(data.memorias || []);
      });
      row.appendChild(txt);
      row.appendChild(btnDel);
      cont.appendChild(row);
    });
  }

  $("btn-abrir-ajustes").addEventListener("click", async () => {
    mostrarEstado($("aj-msg"), "");
    mostrarEstado($("aj-ac-estado"), "");
    $("aj-ac-cursos").classList.add("oculto");
    $("aj-ac-pass").value = "";
    $("modal-ajustes").classList.remove("oculto");
    await cargarMemorias();
  });

  $("btn-aj-probar").addEventListener("click", async () => {
    const btn = $("btn-aj-probar");
    const estado = $("aj-ac-estado");
    const lista = $("aj-ac-cursos");
    mostrarEstado($("aj-msg"), "");
    mostrarEstado(estado, "Probando conexión con Acrópolis (puede tardar unos segundos)...", "info");
    lista.classList.add("oculto");
    btn.disabled = true;

    const { data } = await api("/api/setup/probar-acropolis", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        usuario: $("aj-ac-user").value.trim(),
        clave: $("aj-ac-pass").value,
      }),
    });
    btn.disabled = false;
    mostrarEstado(estado, data.mensaje || data.error || "", data.ok ? "ok" : "err");
    if (data.ok) {
      cursosDisponibles = data.cursos || [];
      renderListaCursosMini(lista, cursosDisponibles);
    }
  });

  $("btn-aj-desconectar").addEventListener("click", async () => {
    if (!confirm("¿Desconectar tu cuenta de Acrópolis? Esto también detendrá el Vigía si está activo.")) return;
    const { data } = await api("/api/ajustes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ borrar_acropolis: true }),
    });
    if (data.ok) {
      $("aj-ac-user").value = "";
      $("aj-ac-pass").value = "";
      $("aj-ac-cursos").classList.add("oculto");
      cursosDisponibles = [];
      actualizarUiAcropolis(false, "");
      $("dot-vigia").classList.remove("activo");
      mostrarEstado($("aj-ac-estado"), data.mensaje || "Cuenta de Acrópolis desconectada.", "info");
    } else {
      mostrarEstado($("aj-msg"), data.error || "No se pudo desconectar.", "err");
    }
  });

  $("btn-guardar-ajustes").addEventListener("click", async () => {
    const acUser = $("aj-ac-user").value.trim();
    const acPass = $("aj-ac-pass").value;
    if (Boolean(acUser) !== Boolean(acPass)) {
      mostrarEstado($("aj-msg"), "Escribe tanto el usuario como la contraseña de Acrópolis.", "err");
      return;
    }

    const payload = { nombre: $("aj-nombre").value.trim() };
    if (acUser && acPass) {
      payload.acropolis_usuario = acUser;
      payload.acropolis_clave = acPass;
    }

    const btn = $("btn-guardar-ajustes");
    const textoOrig = btn.textContent;
    btn.disabled = true;
    if (acUser && acPass) {
      btn.textContent = "Verificando Acrópolis...";
    }

    const { data } = await api("/api/ajustes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    btn.disabled = false;
    btn.textContent = textoOrig;

    if (data.ok) {
      mostrarEstado($("aj-msg"), data.mensaje || "Ajustes guardados correctamente.", "ok");
      if (data.nombre) nombreUsuarioActual = data.nombre;
      $("topbar-sub").textContent = `Laboratorio de ${data.nombre}`;
      actualizarUiAcropolis(data.tiene_acropolis, data.acropolis_usuario);
      $("aj-ac-pass").value = "";
      if (data.cursos) {
        cursosDisponibles = data.cursos;
        renderListaCursosMini($("aj-ac-cursos"), cursosDisponibles);
      }
    } else {
      mostrarEstado($("aj-msg"), data.error || "Error al guardar.", "err");
    }
  });

  $("btn-limpiar-chat").addEventListener("click", async () => {
    if (!confirm("¿Seguro que quieres limpiar los mensajes de este chat? (Tus memorias y otros chats no se borran)")) return;
    const { data } = await api("/api/chat/limpiar", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: chatActualId }),
    });
    if (data.ok) {
      $("modal-ajustes").classList.add("oculto");
      ultimoConteoMensajes = -1;
      aplicarEstadoChat(data, true);
    }
  });

  // Ciclo de vida móvil: pausar polling al salir de la app y reanudar limpio al volver
  // (evita la avalancha de /api/chat/historial colgados en Chrome móvil).
  function reanudarAlVolver() {
    if (!enVistaChat || document.hidden) return;
    detenerPolling();
    if (!enviando) {
      refrescarHistorial(false).then(() => programarSiguientePoll());
    } else {
      programarSiguientePoll();
    }
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      detenerPolling();
    } else {
      reanudarAlVolver();
    }
  });

  window.addEventListener("pageshow", (ev) => {
    if (ev.persisted) reanudarAlVolver();
  });

  window.addEventListener("online", reanudarAlVolver);

  arrancar();
})();
