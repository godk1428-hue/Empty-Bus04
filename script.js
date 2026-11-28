'use strict';

/**
 * Empty-Bus - autenticação (cadastro, login, sessão)
 *
 * ATENÇÃO: esta é uma implementação 100% no navegador (localStorage), útil para
 * protótipo/demonstração. Não existe segurança real sem um servidor: quando houver
 * backend, troque register()/login() por chamadas fetch() à sua API.
 * As senhas nunca são guardadas em texto puro (PBKDF2 + salt aleatório).
 */
const Auth = (() => {
  const USERS_KEY = 'painel:usuarios';
  const SESSION_KEY = 'painel:sessao';
  const LOGIN_PAGE = '#login';
  const HOME_PAGE = '#inicio';

  // ---------- Armazenamento seguro (try/catch) ----------
  const read = (key, fallback) => {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  };
  const write = (key, value) => {
    try {
      localStorage.setItem(key, JSON.stringify(value));
      return true;
    } catch {
      return false;
    }
  };

  // ---------- Utilitários ----------
  const normalizeEmail = (email) => String(email || '').trim().toLowerCase();
  const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

  const toHex = (buf) =>
    [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const fromHex = (hex) =>
    new Uint8Array(hex.match(/.{2}/g).map((h) => parseInt(h, 16)));

  async function hashPassword(password, saltHex) {
    const salt = saltHex
      ? fromHex(saltHex)
      : crypto.getRandomValues(new Uint8Array(16));
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
      key,
      256
    );
    return { hash: toHex(bits), salt: toHex(salt) };
  }

  // ---------- Validação ----------
  function validateRegistration({ name, email, password, confirm }) {
    const errors = {};
    if (!String(name || '').trim() || String(name).trim().length < 2)
      errors.name = 'Informe seu nome (mínimo 2 letras).';
    if (!EMAIL_RE.test(normalizeEmail(email))) errors.email = 'Informe um e-mail válido.';
    if (!password || password.length < 8)
      errors.password = 'A senha deve ter pelo menos 8 caracteres.';
    else if (!/[A-Za-z]/.test(password) || !/\d/.test(password))
      errors.password = 'Use letras e números na senha.';
    if (password !== confirm) errors.confirm = 'As senhas não coincidem.';
    return errors;
  }

  // ---------- Operações ----------
  async function register({ name, email, password, confirm }) {
    const errors = validateRegistration({ name, email, password, confirm });
    if (Object.keys(errors).length) return { ok: false, errors };

    const users = read(USERS_KEY, []);
    const mail = normalizeEmail(email);
    if (users.some((u) => u.email === mail))
      return { ok: false, errors: { email: 'Este e-mail já está cadastrado.' } };

    const { hash, salt } = await hashPassword(password);
    users.push({
      id: crypto.randomUUID(),
      name: String(name).trim(),
      email: mail,
      hash,
      salt,
      createdAt: Date.now(),
    });
    if (!write(USERS_KEY, users))
      return { ok: false, errors: { form: 'Não foi possível salvar o cadastro neste navegador.' } };

    return { ok: true };
  }

  async function login({ email, password, remember }) {
    const mail = normalizeEmail(email);
    if (!EMAIL_RE.test(mail) || !password)
      return { ok: false, errors: { form: 'Informe e-mail e senha.' } };

    const user = read(USERS_KEY, []).find((u) => u.email === mail);
    // Mesma mensagem para e-mail inexistente ou senha errada (não revela qual existe)
    const invalid = { ok: false, errors: { form: 'E-mail ou senha incorretos.' } };
    if (!user) {
      await hashPassword(password); // equaliza o tempo de resposta
      return invalid;
    }
    const { hash } = await hashPassword(password, user.salt);
    if (hash !== user.hash) return invalid;

    const session = { id: user.id, name: user.name, email: user.email, at: Date.now() };
    // "Lembrar de mim" -> localStorage; caso contrário -> sessionStorage
    try {
      localStorage.removeItem(SESSION_KEY);
      sessionStorage.removeItem(SESSION_KEY);
      (remember ? localStorage : sessionStorage).setItem(SESSION_KEY, JSON.stringify(session));
    } catch {
      return { ok: false, errors: { form: 'Não foi possível iniciar a sessão neste navegador.' } };
    }
    return { ok: true, user: session };
  }

  function currentUser() {
    try {
      const raw = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function logout() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
    } catch {
      /* ignora */
    }
    window.location.replace(LOGIN_PAGE);
  }

  /** Chame nas páginas privadas: redireciona para o login se não houver sessão. */
  function requireLogin() {
    const user = currentUser();
    if (!user) {
      window.location.replace(LOGIN_PAGE);
      return null;
    }
    return user;
  }

  /** Chame na página de login: se já estiver logado, vai para a home. */
  function redirectIfLoggedIn() {
    if (currentUser()) window.location.replace(HOME_PAGE);
  }

  /** Atualiza o nome do usuário logado (cadastro + sessão). */
  function updateName(name) {
    const clean = String(name || '').trim();
    if (clean.length < 2) return { ok: false, error: 'Informe seu nome (mínimo 2 letras).' };
    const user = currentUser();
    if (!user) return { ok: false, error: 'Sessão expirada. Entre novamente.' };

    const users = read(USERS_KEY, []);
    const record = users.find((u) => u.id === user.id);
    if (record) {
      record.name = clean;
      if (!write(USERS_KEY, users)) return { ok: false, error: 'Não foi possível salvar neste navegador.' };
    }
    try {
      const store = sessionStorage.getItem(SESSION_KEY) ? sessionStorage : localStorage;
      store.setItem(SESSION_KEY, JSON.stringify({ ...user, name: clean }));
    } catch {
      return { ok: false, error: 'Não foi possível atualizar a sessão.' };
    }
    return { ok: true };
  }

  return { register, login, logout, currentUser, requireLogin, redirectIfLoggedIn, updateName, HOME_PAGE };
})();

/** Empty-Bus - tela de login/cadastro */
(() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const tabLogin = $('#tab-login');
  const tabRegister = $('#tab-register');
  const formLogin = $('#form-login');
  const formRegister = $('#form-register');
  const message = $('#auth-message');

  // ---------- Abas ----------
  function showTab(which) {
    const isLogin = which === 'login';
    tabLogin.classList.toggle('active', isLogin);
    tabRegister.classList.toggle('active', !isLogin);
    tabLogin.setAttribute('aria-selected', String(isLogin));
    tabRegister.setAttribute('aria-selected', String(!isLogin));
    formLogin.hidden = !isLogin;
    formRegister.hidden = isLogin;
    clearErrors(formLogin);
    clearErrors(formRegister);
    if (isLogin === false) message.hidden = true;
  }
  tabLogin.addEventListener('click', () => showTab('login'));
  tabRegister.addEventListener('click', () => showTab('register'));

  // ---------- Erros ----------
  function clearErrors(form) {
    form.querySelectorAll('[data-error-for]').forEach((n) => (n.textContent = ''));
    form.querySelectorAll('.field').forEach((f) => f.classList.remove('invalid'));
  }

  function showErrors(form, errors = {}) {
    clearErrors(form);
    Object.entries(errors).forEach(([field, text]) => {
      const target = form.querySelector(`[data-error-for="${field}"]`);
      if (target) target.textContent = text;
      const input = form.querySelector(`[name="${field}"]`);
      if (input) input.closest('.field')?.classList.add('invalid');
    });
    const first = form.querySelector('.field.invalid input');
    if (first) first.focus();
  }

  // ---------- Mostrar/ocultar senha ----------
  document.querySelectorAll('.toggle-pass').forEach((btn) => {
    btn.addEventListener('click', () => {
      const input = btn.parentElement.querySelector('input');
      const show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.setAttribute('aria-label', show ? 'Ocultar senha' : 'Mostrar senha');
      btn.firstElementChild.className = show ? 'fa-regular fa-eye-slash' : 'fa-regular fa-eye';
    });
  });

  // ---------- Envio ----------
  async function withLoading(form, fn) {
    const btn = $('.submit-btn', form);
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = 'Aguarde...';
    try {
      await fn();
    } catch (err) {
      console.error(err);
      showErrors(form, { form: 'Ocorreu um erro inesperado. Tente novamente.' });
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  }

  formLogin.addEventListener('submit', (e) => {
    e.preventDefault();
    withLoading(formLogin, async () => {
      const data = new FormData(formLogin);
      const result = await Auth.login({
        email: data.get('email'),
        password: data.get('password'),
        remember: data.get('remember') === 'on',
      });
      if (!result.ok) return showErrors(formLogin, result.errors);
      formLogin.reset();
      window.location.replace(Auth.HOME_PAGE);
    });
  });

  formRegister.addEventListener('submit', (e) => {
    e.preventDefault();
    withLoading(formRegister, async () => {
      const data = new FormData(formRegister);
      const result = await Auth.register({
        name: data.get('name'),
        email: data.get('email'),
        password: data.get('password'),
        confirm: data.get('confirm'),
      });
      if (!result.ok) return showErrors(formRegister, result.errors);

      const email = data.get('email');
      formRegister.reset();
      showTab('login');
      $('#login-email').value = String(email).trim();
      message.textContent = 'Conta criada com sucesso! Entre com seu e-mail e senha.';
      message.hidden = false;
      $('#login-password').focus();
    });
  });

  // Se o navegador não suportar Web Crypto (ex.: página aberta fora de HTTPS/localhost)
  if (!window.crypto || !crypto.subtle || !crypto.randomUUID) {
    message.textContent =
      'Este navegador/contexto não suporta criptografia. Abra a página via localhost ou HTTPS.';
    message.style.background = '#FDECEA';
    message.style.color = '#B3261E';
    message.hidden = false;
  }
})();

/**
 * Empty-Bus - telas "Próximos ônibus" (#) e "Linhas de ônibus" (#linhas)
 *  - Saudação conforme o horário e nome do usuário logado
 *  - Cards com tempo, lotação (Cheio/Moderado/Vazio) e relatos
 *  - Busca com debounce; Enter na tela inicial leva ao mapa
 *  - Filtros Todas / Mais próximos / Favoritos (linhas favoritas ficam no navegador)
 *  - Contagem regressiva simulada
 *
 * Quando houver API real, basta substituir BUSES por um fetch().
 */
(() => {
  // ---------- Dados (mock) ----------
  // counts = relatos de lotação dos últimos 15 min (mock); stop = id da parada no mapa; via = paradas do itinerário (entre início e Centro)
  const BUSES = [
    { line: '201', name: 'Terminal Central', direction: 'Centro', minutes: 3,  stop: 'terminal-central',  counts: { empty: 1,  mid: 4,  full: 22 }, via: ['Av. Brasil', 'Praça da Liberdade', 'Hospital Municipal'] },
    { line: '307', name: 'Joana Bezerra',    direction: 'Centro', minutes: 7,  stop: 'ti-joana-bezerra', counts: { empty: 19, mid: 3,  full: 0 },  via: ['Rua das Acácias', 'Escola Estadual', 'Mercado Público'] },
    { line: '412', name: 'Boa Vista',        direction: 'Centro', minutes: 12, stop: 'boa-vista',        counts: { empty: 3,  mid: 12, full: 4 },  via: ['Rua da Aurora', 'Ponte Princesa Isabel', 'Praça da República'] },
    { line: '518', name: 'Derby',            direction: 'Centro', minutes: 18, stop: 'derby',            counts: { empty: 2,  mid: 9,  full: 3 },  via: ['Av. Conde da Boa Vista', 'Praça Maciel Pinheiro', 'Mercado de São José'], color: '#8e44ad' },
    { line: '623', name: 'Boa Viagem',       direction: 'Centro', minutes: 25, stop: 'boa-viagem',       counts: { empty: 8,  mid: 2,  full: 0 },  via: ['Av. Domingos Ferreira', 'Pina', 'Ponte Paulo Guerra'], color: '#16a085' },
  ];
  const HOME_COUNT = 3;
  const NEAR_MINUTES = 10;
  const TICK_MS = 60_000;
  const FAV_KEY = 'painel:linhas-favoritas';
  const STATUS_CLASS = { Cheio: 'full', Moderado: 'mid', Vazio: 'empty' };

  // ---------- Utilitários ----------
  const $ = (sel, root = document) => root.querySelector(sel);
  const normalize = (s) => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
  const debounce = (fn, delay = 200) => {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), delay); };
  };
  const el = (tag, className, text) => {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const favorites = (() => {
    try { return new Set(JSON.parse(localStorage.getItem(FAV_KEY)) || []); } catch { return new Set(); }
  })();
  const saveFavorites = () => {
    try { localStorage.setItem(FAV_KEY, JSON.stringify([...favorites])); } catch { /* segue sem persistir */ }
  };

  // ---------- Relatos de lotação (o voto do usuário fica no navegador) ----------
  const VOTES_KEY = 'painel:relatos';
  const votes = (() => {
    try { return JSON.parse(localStorage.getItem(VOTES_KEY)) || {}; } catch { return {}; }
  })();
  const saveVotes = () => {
    try { localStorage.setItem(VOTES_KEY, JSON.stringify(votes)); } catch { /* segue sem persistir */ }
  };
  const countsFor = (bus) => {
    const c = { ...bus.counts };
    if (votes[bus.line] in c) c[votes[bus.line]] += 1;
    return c;
  };
  const statusFor = (c) => (c.full >= c.mid && c.full >= c.empty ? 'Cheio' : c.mid >= c.empty ? 'Moderado' : 'Vazio');
  function refreshBus(bus) {
    const c = countsFor(bus);
    bus.status = statusFor(c);
    bus.reports = c.empty + c.mid + c.full;
  }

  // ---------- Estado e elementos ----------
  const state = { buses: BUSES.map((b) => ({ ...b })), qHome: '', qLines: '', filter: 'all' };
  state.buses.forEach(refreshBus);
  const viewHome = $('#view-home');
  const viewLines = $('#view-lines');
  const listHome = $('#list-home');
  const listLines = $('#list-lines');
  const matches = (b, q) => {
    const n = normalize(q);
    return !n || [b.line, b.name, b.direction].some((v) => normalize(v).includes(n));
  };
  const formatTime = (min) => (min <= 0 ? 'Chegando ›' : `${min} min ›`);

  // ---------- Saudação ----------
  function renderGreeting() {
    const h = new Date().getHours();
    const greet = h < 12 ? 'Bom dia' : h < 18 ? 'Boa tarde' : 'Boa noite';
    const user = Auth.currentUser();
    const first = user && user.name ? user.name.split(' ')[0] : 'usuário';
    $('.user-info h1').textContent = `${greet}, ${first}!`;
  }

  // ---------- Cards ----------
  function buildItem(bus, theme) {
    const item = el('div', `bus-item ${theme}`);
    item.tabIndex = 0;
    item.setAttribute('role', 'link');
    item.setAttribute('aria-label', `Linha ${bus.line}, ${bus.name}, ${formatTime(bus.minutes)}, ${bus.status}`);

    const badge = el('div', `bus-number badge-${bus.line}`, bus.line);
    if (bus.color) badge.style.background = bus.color;

    const details = el('div', 'bus-details');
    details.append(el('strong', '', bus.name), el('span', '', `Direção: ${bus.direction}`));
    if (theme === 'dark') details.append(el('span', '', `Relatos: ${bus.reports}`));

    const time = el('div', 'bus-time', formatTime(bus.minutes));
    time.dataset.line = bus.line;

    const pill = el('span', `pill ${STATUS_CLASS[bus.status]}`);
    pill.append(el('i', 'fa-solid fa-bus'), ` ${bus.status}`);

    const top = el('div', 'bus-row');
    if (theme === 'light') top.append(buildFav(bus));
    top.append(time);

    const side = el('div', 'bus-side');
    side.append(top, pill);
    item.append(badge, details, side);

    const go = () => { window.location.href = `#linha?linha=${encodeURIComponent(bus.line)}`; };
    item.addEventListener('click', go);
    item.addEventListener('keydown', (e) => {
      if (e.target === item && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); go(); }
    });
    return item;
  }

  function buildFav(bus) {
    const btn = el('button', 'fav');
    btn.type = 'button';
    const paint = () => {
      const on = favorites.has(bus.line);
      btn.setAttribute('aria-pressed', String(on));
      btn.setAttribute('aria-label', on ? `Remover linha ${bus.line} dos favoritos` : `Favoritar linha ${bus.line}`);
      btn.replaceChildren(el('i', `${on ? 'fa-solid' : 'fa-regular'} fa-star`));
    };
    paint();
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      favorites.has(bus.line) ? favorites.delete(bus.line) : favorites.add(bus.line);
      saveFavorites();
      state.filter === 'fav' ? renderLines() : paint();
    });
    return btn;
  }

  // ---------- Listas ----------
  function fill(list, items, theme, emptyText) {
    list.replaceChildren();
    if (!items.length) return list.append(el('p', 'bus-empty', emptyText));
    items.forEach((b) => list.append(buildItem(b, theme)));
  }

  function renderHome() {
    const searching = state.qHome.trim() !== '';
    const found = state.buses.filter((b) => matches(b, state.qHome));
    fill(listHome, searching ? found : found.slice(0, HOME_COUNT), 'dark',
      'Nenhuma linha encontrada. Pressione Enter para buscar no mapa.');
  }

  function renderLines() {
    let items = state.buses.filter((b) => matches(b, state.qLines));
    if (state.filter === 'near') items = items.filter((b) => b.minutes <= NEAR_MINUTES);
    if (state.filter === 'fav') items = items.filter((b) => favorites.has(b.line));
    fill(listLines, items, 'light',
      state.filter === 'fav' ? 'Você ainda não tem linhas favoritas.' : 'Nenhuma linha encontrada.');
  }

  function tick() {
    state.buses.forEach((b) => {
      b.minutes -= 1;
      if (b.minutes < 0) b.minutes = 15 + Math.floor(Math.random() * 15);
    });
    state.buses.forEach((b) => {
      document.querySelectorAll(`.bus-time[data-line="${b.line}"]`).forEach((t) => (t.textContent = formatTime(b.minutes)));
      document.querySelectorAll(`.bd-eta-time[data-line="${b.line}"]`).forEach((t) => (t.textContent = formatEta(b.minutes)));
    });
  }

  // ---------- Tela da linha (#linha?linha=201) ----------
  const viewBus = $('#screen-bus');
  const NOTES = { full: 'Ainda há espaço para ficar em pé', mid: 'Há assentos e espaço em pé', empty: 'Há muitos assentos disponíveis' };
  const LEVEL = { full: 4, mid: 3, empty: 1 };
  const REPORT_OPTIONS = [['empty', 'Vazio'], ['mid', 'Moderado'], ['full', 'Cheio']];
  const formatEta = (min) => (min <= 0 ? 'Chegando' : `${min} min`);
  const people = (n) => `${n} ${n === 1 ? 'pessoa' : 'pessoas'}`;

  // lembra se o usuário veio de #inicio ou #linhas, para o botão Voltar
  let cameFrom = '#linhas';
  window.addEventListener('hashchange', (e) => {
    const old = e.oldURL.includes('#') ? '#' + e.oldURL.split('#')[1].split('?')[0] : '';
    if (old === '#inicio' || old === '#linhas') cameFrom = old;
  });

  function renderBus(bus, focusSelector) {
    const c = countsFor(bus);
    const total = c.empty + c.mid + c.full;
    const cls = STATUS_CLASS[bus.status];
    const mine = votes[bus.line];
    const isFav = favorites.has(bus.line);
    const stops = [bus.name, ...bus.via, 'Centro'];
    const badgeStyle = bus.color ? ` style="background:${bus.color}"` : '';

    viewBus.innerHTML = `
      <header class="bd-top">
        <div class="bd-top-left">
          <a class="bd-back" href="${cameFrom}" aria-label="Voltar"><i class="fa-solid fa-arrow-left"></i></a>
          <h1>Linha ${bus.line}</h1>
        </div>
        <button type="button" class="bd-fav" id="bd-fav" aria-pressed="${isFav}" aria-label="${isFav ? 'Remover dos favoritos' : 'Favoritar linha'}">
          <i class="${isFav ? 'fa-solid' : 'fa-regular'} fa-star"></i>
        </button>
      </header>

      <section class="bd-card">
        <div class="bd-badge badge-${bus.line}"${badgeStyle}>${bus.line}</div>
        <div class="bd-info">
          <span class="bd-name">${bus.name}</span>
          <span class="bd-dir">Direção: ${bus.direction}</span>
          <span class="bd-chip ${cls}"><i class="fa-solid fa-user-group"></i> ${bus.status}</span>
        </div>
        <div class="bd-eta"><span class="bd-eta-time" data-line="${bus.line}">${formatEta(bus.minutes)}</span><i class="fa-solid fa-chevron-right"></i></div>
      </section>

      <h2 class="bd-title">Ocupação de ônibus</h2>
      <div class="bd-meter ${cls}" role="img" aria-label="Ocupação: ${LEVEL[cls]} de 5 níveis">
        ${[0, 1, 2, 3, 4].map((i) => `<span class="${i < LEVEL[cls] ? '' : 'off'}"></span>`).join('')}
      </div>
      <p class="bd-note"><i class="fa-solid fa-user"></i> ${NOTES[cls]}</p>

      <section class="bd-report" aria-labelledby="bd-rep-title">
        <h2 id="bd-rep-title">Reportar lotação</h2>
        <p>Ajude outros passageiros: como está o ônibus agora?</p>
        <div class="bd-options">
          ${REPORT_OPTIONS.map(([key, label]) => `
            <button type="button" class="bd-rbtn ${key}" data-key="${key}" aria-pressed="${mine === key}">
              <span class="bd-label"><span class="bd-dot"></span>${label}</span>
              <span class="bd-count">${people(c[key])}</span>
            </button>`).join('')}
        </div>
        <div class="bd-total">${total} ${total === 1 ? 'pessoa reportou' : 'pessoas reportaram'} nos últimos 15 min</div>
        ${mine ? '<p class="bd-thanks" role="status">Obrigado por ajudar! Toque de novo no mesmo botão para desfazer.</p>' : ''}
      </section>

      <h2 class="bd-route-title">Itinerário</h2>
      <ol class="bd-route">
        ${stops.map((name, i) => {
          const end = i === 0 || i === stops.length - 1;
          const tag = i === 0 ? '<span class="bd-tag">Início</span>' : i === stops.length - 1 ? '<span class="bd-tag">Fim</span>' : '';
          return `<li class="bd-stop${end ? ' end' : ''}"><span class="bd-pin"></span>${name}${tag}</li>`;
        }).join('')}
      </ol>

      <a class="bd-map" href="#mapa?parada=${encodeURIComponent(bus.stop)}&linha=${encodeURIComponent(bus.line)}">
        <i class="fa-solid fa-map"></i> Ver no mapa
      </a>`;

    $('#bd-fav', viewBus).addEventListener('click', () => {
      favorites.has(bus.line) ? favorites.delete(bus.line) : favorites.add(bus.line);
      saveFavorites();
      renderLines();
      renderBus(bus, '#bd-fav');
    });

    viewBus.querySelectorAll('.bd-rbtn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.key;
        if (votes[bus.line] === key) delete votes[bus.line];
        else votes[bus.line] = key;
        saveVotes();
        refreshBus(bus);
        renderHome();
        renderLines();
        renderBus(bus, `.bd-rbtn[data-key="${key}"]`);
      });
    });

    if (focusSelector) viewBus.querySelector(focusSelector)?.focus();
  }

  window.addEventListener('painel:route', (e) => {
    if (e.detail.name !== 'linha') return;
    const line = new URLSearchParams(e.detail.query).get('linha');
    const bus = state.buses.find((b) => b.line === line);
    if (!bus) { location.replace('#linhas'); return; }
    renderBus(bus);
  });

  // ---------- Navegação entre as duas telas ----------
  function setFilter(f) {
    state.filter = f;
    document.querySelectorAll('.chip').forEach((c) => c.setAttribute('aria-pressed', String(c.dataset.f === f)));
    renderLines();
  }

  function route() {
    const [name, query = ''] = location.hash.slice(1).split('?');
    const lines = name === 'linhas';
    viewHome.hidden = lines;
    viewLines.hidden = !lines;
    if (lines && new URLSearchParams(query).get('filtro') === 'fav') setFilter('fav');
    window.scrollTo(0, 0);
  }
  window.addEventListener('hashchange', route);

  // ---------- Eventos ----------
  const onHomeSearch = debounce((v) => { state.qHome = v; renderHome(); });
  const onLinesSearch = debounce((v) => { state.qLines = v; renderLines(); });
  $('#q-home').addEventListener('input', (e) => onHomeSearch(e.target.value));
  $('#q-lines').addEventListener('input', (e) => onLinesSearch(e.target.value));
  $('#q-home').addEventListener('keydown', (e) => {
    const q = e.target.value.trim();
    if (e.key === 'Enter' && q) window.location.href = `#mapa?q=${encodeURIComponent(q)}`;
  });

  $('#chips').addEventListener('click', (e) => {
    const chip = e.target.closest('.chip');
    if (!chip) return;
    setFilter(chip.dataset.f);
  });

  $('#logout-btn').addEventListener('click', () => Auth.logout());

  // ---------- Init ----------
  window.addEventListener('painel:route', renderGreeting);
  renderGreeting();
  renderHome();
  renderLines();
  route();
  setInterval(tick, TICK_MS);
})();

/**
 * Empty-Bus - tela do mapa
 * Usa Leaflet + OpenStreetMap.
 *  - Mapa interativo centrado no Recife
 *  - Paradas (mock) com popup e botão de favoritar
 *  - Favoritos persistidos em localStorage
 *  - Geolocalização do usuário
 *  - Alternância de camada (ruas / satélite)
 *  - Busca por parada ou linha (também via ?q= e ?linha=)
 *  - Bottom sheet com listas
 *
 * As coordenadas são aproximadas e servem de exemplo: troque STOPS por dados da sua API.
 */
(() => {
  // ---------- Dados (mock) ----------
  const STOPS = [
    { id: 'ti-joana-bezerra', name: 'Terminal Integrado Joana Bezerra', lat: -8.0716, lng: -34.8894, lines: ['307'] },
    { id: 'terminal-central', name: 'Terminal Central', lat: -8.0631, lng: -34.8808, lines: ['201'] },
    { id: 'boa-vista', name: 'Boa Vista', lat: -8.0589, lng: -34.8896, lines: ['412'] },
    { id: 'derby', name: 'Praça do Derby', lat: -8.0536, lng: -34.8995, lines: ['518', '201'] },
    { id: 'marco-zero', name: 'Marco Zero', lat: -8.0630, lng: -34.8711, lines: ['201', '307'] },
    { id: 'boa-viagem', name: 'Boa Viagem', lat: -8.1190, lng: -34.9000, lines: ['623'] },
  ];
  const RECIFE = [-8.0476, -34.877];
  const FAV_KEY = 'painel:favoritos';

  // ---------- Utilitários ----------
  const $ = (sel, root = document) => root.querySelector(sel);
  const normalize = (s) =>
    String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();

  const el = (tag, className, text) => {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const storage = {
    read() {
      try {
        return new Set(JSON.parse(localStorage.getItem(FAV_KEY)) || []);
      } catch {
        return new Set();
      }
    },
    write(set) {
      try {
        localStorage.setItem(FAV_KEY, JSON.stringify([...set]));
      } catch {
        /* storage indisponível: segue sem persistir */
      }
    },
  };

  const favorites = storage.read();

  // ---------- Toast ----------
  let toastTimer;
  function toast(message) {
    let t = $('#toast');
    if (!t) {
      t = el('div');
      t.id = 'toast';
      t.setAttribute('role', 'status');
      t.style.cssText =
        'position:fixed;left:50%;bottom:110px;transform:translateX(-50%);background:#222;color:#fff;' +
        'padding:10px 16px;border-radius:20px;font-size:14px;z-index:2000;max-width:90%;text-align:center;';
      document.body.appendChild(t);
    }
    t.textContent = message;
    t.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (t.style.display = 'none'), 3000);
  }

  // ---------- Elementos ----------
  const mapEl = $('.map-placeholder');
  const searchInput = $('.floating-search-bar input');
  const clearBtn = $('.clear-btn');
  const [locateBtn, layerBtn] = document.querySelectorAll('.control-btn');
  const [favBtn, stopsBtn] = document.querySelectorAll('.sheet-button');
  const sheet = $('.bottom-sheet');
  const handle = $('.drag-handle');

  if (typeof L === 'undefined') {
    toast('Não foi possível carregar o mapa. Verifique sua conexão.');
    return;
  }

  // Garante que o mapa tenha dimensão e que a UI flutue acima das camadas do Leaflet
  mapEl.id = 'map';
  mapEl.style.position = 'absolute';
  mapEl.style.inset = '0';
  [$('.floating-search-bar'), $('.floating-controls'), sheet].forEach((n) => {
    if (n) n.style.zIndex = 1000;
  });

  // ---------- Mapa ----------
  const map = L.map(mapEl, { zoomControl: false }).setView(RECIFE, 13);

  const baseLayers = {
    ruas: L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
      maxZoom: 19,
      attribution: '&copy; OpenStreetMap',
    }),
    satelite: L.tileLayer(
      'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
      { maxZoom: 19, attribution: 'Tiles &copy; Esri' }
    ),
  };
  let currentBase = 'ruas';
  baseLayers[currentBase].addTo(map);

  const stopsLayer = L.layerGroup().addTo(map);
  const markers = new Map(); // id -> marker

  const stopIcon = (isFav) =>
    L.divIcon({
      className: 'stop-marker',
      html: `<div style="width:30px;height:30px;border-radius:50%;background:${isFav ? '#f1c40f' : '#1e6fff'};
        color:#fff;display:flex;align-items:center;justify-content:center;border:2px solid #fff;
        box-shadow:0 2px 6px rgba(0,0,0,.35);font-size:14px;"><i class="fa-solid fa-bus"></i></div>`,
      iconSize: [30, 30],
      iconAnchor: [15, 15],
      popupAnchor: [0, -14],
    });

  function buildPopup(stop) {
    const box = el('div');
    box.append(el('strong', '', stop.name), el('br'));
    box.append(el('span', '', `Linhas: ${stop.lines.join(', ')}`), el('br'));

    const btn = el('button', '', favorites.has(stop.id) ? '★ Remover dos favoritos' : '☆ Favoritar');
    btn.style.cssText = 'margin-top:8px;padding:6px 10px;border:0;border-radius:8px;background:#1e6fff;color:#fff;cursor:pointer;';
    btn.addEventListener('click', () => {
      toggleFavorite(stop.id);
      btn.textContent = favorites.has(stop.id) ? '★ Remover dos favoritos' : '☆ Favoritar';
    });
    box.appendChild(btn);
    return box;
  }

  STOPS.forEach((stop) => {
    const m = L.marker([stop.lat, stop.lng], {
      icon: stopIcon(favorites.has(stop.id)),
      title: stop.name,
      keyboard: true,
    }).bindPopup(() => buildPopup(stop));
    markers.set(stop.id, m);
    m.addTo(stopsLayer);
  });

  // ---------- Favoritos ----------
  function toggleFavorite(id) {
    const wasFav = favorites.has(id);
    wasFav ? favorites.delete(id) : favorites.add(id);
    storage.write(favorites);
    markers.get(id)?.setIcon(stopIcon(!wasFav));
    toast(wasFav ? 'Removido dos favoritos' : 'Adicionado aos favoritos');
    if (panelMode) renderPanel();
  }

  // ---------- Painel inferior ----------
  const panel = el('div', 'sheet-list');
  panel.hidden = true;
  panel.style.cssText = 'max-height:40vh;overflow-y:auto;margin-top:12px;';
  sheet.appendChild(panel);
  let panelMode = null; // 'favoritos' | 'paradas' | null

  function focusStop(stop) {
    map.flyTo([stop.lat, stop.lng], 16, { duration: 0.8 });
    markers.get(stop.id)?.openPopup();
  }

  function renderPanel() {
    const items =
      panelMode === 'favoritos' ? STOPS.filter((s) => favorites.has(s.id)) : STOPS;

    panel.replaceChildren();

    if (!items.length) {
      const p = el('p', '', 'Você ainda não tem favoritos. Toque em uma parada no mapa para favoritar.');
      p.style.cssText = 'text-align:center;color:#fff;opacity:.85;padding:12px;';
      panel.appendChild(p);
      return;
    }

    items.forEach((stop) => {
      const row = el('button', 'sheet-row');
      row.type = 'button';
      row.style.cssText =
        'display:flex;justify-content:space-between;align-items:center;width:100%;padding:12px;' +
        'background:none;border:0;border-bottom:1px solid rgba(255,255,255,.25);text-align:left;cursor:pointer;font:inherit;color:#fff;';
      const info = el('span');
      info.append(el('strong', '', stop.name), el('br'), el('small', '', `Linhas: ${stop.lines.join(', ')}`));
      row.append(info, el('span', '', favorites.has(stop.id) ? '★' : ''));
      row.addEventListener('click', () => focusStop(stop));
      panel.appendChild(row);
    });
  }

  function setPanel(mode) {
    panelMode = panelMode === mode ? null : mode;
    panel.hidden = panelMode === null;
    favBtn.classList.toggle('active', panelMode === 'favoritos');
    stopsBtn.classList.toggle('active', panelMode === 'paradas');
    if (panelMode) renderPanel();
  }

  favBtn.addEventListener('click', () => setPanel('favoritos'));
  stopsBtn.addEventListener('click', () => setPanel('paradas'));
  handle.style.cursor = 'pointer';
  handle.addEventListener('click', () => {
    panelMode = null;
    panel.hidden = true;
    favBtn.classList.remove('active');
    stopsBtn.classList.remove('active');
  });

  // ---------- Controles flutuantes ----------
  let userMarker;
  locateBtn.addEventListener('click', () => {
    let locationOff = false;
    try { locationOff = localStorage.getItem('painel:localizacao') === '0'; } catch { /* segue */ }
    if (locationOff) return toast('Localização desativada em Configurações.');
    if (!navigator.geolocation) return toast('Geolocalização não suportada neste navegador.');
    toast('Buscando sua localização...');
    navigator.geolocation.getCurrentPosition(
      ({ coords }) => {
        const pos = [coords.latitude, coords.longitude];
        userMarker?.remove();
        userMarker = L.circleMarker(pos, {
          radius: 8, color: '#fff', weight: 3, fillColor: '#1e6fff', fillOpacity: 1,
        }).addTo(map);
        map.flyTo(pos, 16);
      },
      (err) =>
        toast(err.code === err.PERMISSION_DENIED
          ? 'Permissão de localização negada.'
          : 'Não foi possível obter sua localização.'),
      { enableHighAccuracy: true, timeout: 10_000 }
    );
  });

  layerBtn.addEventListener('click', () => {
    map.removeLayer(baseLayers[currentBase]);
    currentBase = currentBase === 'ruas' ? 'satelite' : 'ruas';
    baseLayers[currentBase].addTo(map).bringToBack();
    toast(currentBase === 'ruas' ? 'Camada: ruas' : 'Camada: satélite');
  });

  // ---------- Busca ----------
  function search(query) {
    const q = normalize(query);
    if (!q) return resetView();

    const found = STOPS.filter(
      (s) => normalize(s.name).includes(q) || s.lines.some((l) => normalize(l).includes(q))
    );

    if (!found.length) return toast('Nenhuma parada ou linha encontrada.');

    stopsLayer.clearLayers();
    found.forEach((s) => markers.get(s.id).addTo(stopsLayer));

    if (found.length === 1) focusStop(found[0]);
    else map.flyToBounds(L.latLngBounds(found.map((s) => [s.lat, s.lng])), { padding: [60, 60] });
  }

  function resetView() {
    stopsLayer.clearLayers();
    markers.forEach((m) => m.addTo(stopsLayer));
  }

  searchInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') search(searchInput.value);
  });

  clearBtn.addEventListener('click', () => {
    searchInput.value = '';
    resetView();
    searchInput.focus();
  });

  // ---------- Entrada na tela (#mapa?q= / #mapa?linha=) ----------
  window.addEventListener('painel:route', (e) => {
    if (e.detail.name !== 'mapa') return;
    setTimeout(() => map.invalidateSize(), 0); // o mapa nasce escondido: recalcula o tamanho
    const params = new URLSearchParams(e.detail.query);

    // Vindo da tela da linha: o botão voltar retorna a ela e o mapa centraliza na parada
    const backBtn = $('.back-btn');
    const fromLine = params.get('linha');
    const stop = STOPS.find((s) => s.id === params.get('parada'));
    backBtn.setAttribute('href', stop && fromLine ? `#linha?linha=${encodeURIComponent(fromLine)}` : '#inicio');
    if (stop) {
      resetView();
      searchInput.value = stop.name;
      setTimeout(() => {
        map.invalidateSize();
        map.setView([stop.lat, stop.lng], 17, { animate: false });
        markers.get(stop.id)?.openPopup();
      }, 30);
      return;
    }

    const initial = params.get('linha') || params.get('q') || '';
    searchInput.value = initial;
    initial ? search(initial) : resetView();
  });
})();

/** Empty-Bus - telas Configurações (#config) e Perfil (#perfil) */
(() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const THEME_KEY = 'painel:tema';
  const LOC_KEY = 'painel:localizacao';

  const store = {
    get(k) { try { return localStorage.getItem(k); } catch { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); return true; } catch { return false; } },
  };

  // ---------- Toast ----------
  let toastTimer;
  function toast(message) {
    let t = $('#cf-toast');
    if (!t) {
      t = document.createElement('div');
      t.id = 'cf-toast';
      t.setAttribute('role', 'status');
      t.style.cssText =
        'position:fixed;left:50%;bottom:40px;transform:translateX(-50%);background:#222;color:#fff;' +
        'padding:10px 16px;border-radius:20px;font-size:14px;z-index:3000;max-width:90%;text-align:center;';
      document.body.appendChild(t);
    }
    t.textContent = message;
    t.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (t.style.display = 'none'), 2800);
  }

  document.querySelectorAll('[data-toast]').forEach((btn) =>
    btn.addEventListener('click', () => toast(btn.dataset.toast)));

  // ---------- Modo escuro e Localização ----------
  const dark = $('#cf-dark');
  const loc = $('#cf-loc');
  const applyTheme = (on) => { document.documentElement.dataset.tema = on ? 'escuro' : 'claro'; };

  const syncSwitches = () => {
    dark.checked = store.get(THEME_KEY) === 'escuro';
    loc.checked = store.get(LOC_KEY) !== '0';
  };
  syncSwitches();
  applyTheme(dark.checked);

  dark.addEventListener('change', () => {
    applyTheme(dark.checked);
    store.set(THEME_KEY, dark.checked ? 'escuro' : 'claro');
  });
  loc.addEventListener('change', () => {
    store.set(LOC_KEY, loc.checked ? '1' : '0');
    toast(loc.checked ? 'Localização ativada' : 'Localização desativada');
  });

  // ---------- Perfil ----------
  const profileKey = (u) => `painel:perfil:${u.id}`;
  const readProfile = (u) => {
    try { return JSON.parse(localStorage.getItem(profileKey(u))) || {}; } catch { return {}; }
  };
  const writeProfile = (u, p) => store.set(profileKey(u), JSON.stringify(p));

  const form = $('#perfil-form');
  const view = $('#perfil-view');
  const errBox = $('#pf-err');

  function renderProfile() {
    const user = Auth.currentUser();
    if (!user) return;
    const p = readProfile(user);
    $('#perfil-nome').textContent = user.name;
    $('#perfil-email').textContent = user.email;
    $('#pv-name').textContent = user.name;
    $('#pv-email').textContent = user.email;
    $('#pv-phone').textContent = p.phone || 'Adicionar telefone';
    $('#pv-address').textContent = p.address || 'Defina um endereço padrão';

    const img = $('#perfil-img');
    if (p.photo) img.src = p.photo;
    img.toggleAttribute('hidden', !p.photo);
    $('#perfil-icon').toggleAttribute('hidden', !!p.photo);
  }

  function setEditing(on, focusSel = '#pf-name') {
    view.hidden = on;
    form.hidden = !on;
    errBox.textContent = '';
    if (!on) return;
    const user = Auth.currentUser();
    if (!user) return;
    const p = readProfile(user);
    $('#pf-name').value = user.name;
    $('#pf-email').value = user.email;
    $('#pf-phone').value = p.phone || '';
    $('#pf-address').value = p.address || '';
    $(focusSel).focus();
  }

  view.querySelectorAll('[data-edit]').forEach((btn) =>
    btn.addEventListener('click', () => setEditing(true, `#pf-${btn.dataset.edit}`)));
  $('#perfil-edit').addEventListener('click', () => setEditing(true));
  $('#pf-cancel').addEventListener('click', () => setEditing(false));
  $('#perfil-bell').addEventListener('click', () => toast('Você não tem novas notificações'));

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const user = Auth.currentUser();
    if (!user) return;
    const fail = (msg, sel) => { errBox.textContent = msg; if (sel) $(sel).focus(); };

    const name = $('#pf-name').value.trim();
    const phone = $('#pf-phone').value.trim();
    const address = $('#pf-address').value.trim();
    const digits = phone.replace(/\D/g, '');

    if (name.length < 2) return fail('Informe seu nome (mínimo 2 letras).', '#pf-name');
    if (phone && (digits.length < 10 || digits.length > 11)) return fail('Telefone inválido. Use DDD + número.', '#pf-phone');

    const result = Auth.updateName(name);
    if (!result.ok) return fail(result.error, '#pf-name');
    if (!writeProfile(user, { ...readProfile(user), phone, address }))
      return fail('Não foi possível salvar neste navegador.');

    renderProfile();
    setEditing(false);
    toast('Perfil atualizado');
  });

  // ---------- Foto (reduzida para 256x256 e guardada no navegador) ----------
  $('#perfil-foto').addEventListener('click', () => $('#perfil-file').click());
  $('#perfil-file').addEventListener('change', (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file || !file.type.startsWith('image/')) return;

    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(url);
      const SIZE = 256;
      const canvas = document.createElement('canvas');
      canvas.width = canvas.height = SIZE;
      const side = Math.min(img.width, img.height);
      canvas.getContext('2d').drawImage(img, (img.width - side) / 2, (img.height - side) / 2, side, side, 0, 0, SIZE, SIZE);

      const user = Auth.currentUser();
      if (!user) return;
      const p = readProfile(user);
      p.photo = canvas.toDataURL('image/jpeg', 0.85);
      if (writeProfile(user, p)) { renderProfile(); toast('Foto atualizada'); }
      else toast('Não foi possível salvar a foto.');
    };
    img.onerror = () => { URL.revokeObjectURL(url); toast('Não foi possível ler a imagem.'); };
    img.src = url;
  });

  // ---------- Entrada nas telas ----------
  let prev = '';
  const routeName = (url) => (url.includes('#') ? url.split('#')[1].split('?')[0] : '');
  window.addEventListener('hashchange', (e) => { prev = routeName(e.oldURL); });

  window.addEventListener('painel:route', (e) => {
    if (e.detail.name === 'config') syncSwitches();
    if (e.detail.name === 'perfil') {
      $('#perfil-back').setAttribute('href', prev === 'config' ? '#config' : '#inicio');
      renderProfile();
      setEditing(false);
    }
  });
})();

/** Empty-Bus - navegação entre as telas (#login, #inicio, #linhas, #linha, #mapa, #config, #perfil) */
(() => {
  const screens = {
    login: document.getElementById('screen-login'),
    app: document.getElementById('screen-app'),
    map: document.getElementById('screen-map'),
    bus: document.getElementById('screen-bus'),
    config: document.getElementById('screen-config'),
    perfil: document.getElementById('screen-perfil'),
  };

  function route() {
    const [name, query = ''] = location.hash.slice(1).split('?');
    const user = Auth.currentUser();

    if (!user && name !== 'login') return location.replace('#login');
    if (user && !['inicio', 'linhas', 'linha', 'mapa', 'config', 'perfil'].includes(name)) return location.replace('#inicio');

    const current = { login: 'login', mapa: 'map', linha: 'bus', config: 'config', perfil: 'perfil' }[name] || 'app';
    Object.entries(screens).forEach(([key, node]) => (node.hidden = key !== current));
    document.title = { login: 'Entrar - Empty-Bus', mapa: 'Mapa de Linhas', linha: 'Linha - Empty-Bus', config: 'Configurações - Empty-Bus', perfil: 'Perfil - Empty-Bus' }[name] || 'Empty-Bus';
    window.dispatchEvent(new CustomEvent('painel:route', { detail: { name, query } }));
  }

  window.addEventListener('hashchange', route);
  route();
})();
