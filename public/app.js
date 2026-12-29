const $ = selector => document.querySelector(selector);
const dialog = $('#dialog');
const form = $('#form');
const fields = $('#fields');
const list = $('#list');
const actions = $('#actions');
const message = $('#message');
const formMessage = $('#form-message');
let state;
let page = 'users';
let search = '';
let refreshVersion = 0;
let routeCatalog;
const date = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
const pages = {
  users: ['Пользователи', 'Доступ к узлам Xray и ссылки для клиентов.', 'Добавить пользователя'],
  nodes: ['Серверы', 'Узлы Xray, транспорты и состояние агентов.', 'Добавить сервер'],
  routes: ['Маршруты', 'Выбранные адреса идут напрямую, остальной трафик — через VPS.', 'Добавить набор'],
  audit: ['Журнал', 'Последние изменения пользователей, ссылок и серверов.', ''],
};
const errors = {
  stale_version: 'Запись уже изменилась. Закрой форму и открой её снова.',
  invalid_template: 'Проверь JSON-шаблоны и маркер {{UUID}}. Нужен один клиентский выход VLESS.',
  invalid_transport: 'Параметры JSON не соответствуют выбранному транспорту.',
  mismatched_flow: 'Значение flow должно совпадать в обоих шаблонах.',
  node_exists: 'Сервер с таким именем уже есть.',
  node_missing: 'Сервер не найден.',
  node_agent_config_locked: 'Тег inbound и flow должны совпадать с действующими настройками агента. Для их изменения настрой новый сервер.',
  service_unavailable: 'Сервис временно недоступен.',
  invalid_nodes: 'Выбранный набор серверов недоступен.',
  invalid_input: 'Проверь обязательные поля.',
  invalid_expiry: 'Проверь срок действия.',
  login_required: 'Для продолжения войди в панель.',
  admin_forbidden: 'Этому аккаунту доступ к панели закрыт.',
  body_too_large: 'Размер запроса слишком большой.',
  invalid_route_domain: 'В списке доменов есть неверный адрес. Вводи домены без протокола и пути.',
  invalid_route_ip: 'Проверь IPv4, IPv6 и длину маски CIDR.',
  invalid_route_list: 'Проверь размер и формат списка маршрутов.',
  unknown_geodata_category: 'Такой категории нет в выбранных базах GeoData.',
  invalid_route_set: 'Выбери набор маршрутов из списка.',
  empty_route_set: 'Добавь хотя бы один домен, сеть или категорию.',
  route_set_missing: 'Набор маршрутов больше недоступен. Обнови список.',
  route_set_name_exists: 'Набор с таким названием уже есть.',
  route_set_in_use: 'Сначала сними этот набор у всех пользователей.',
  routing_conflict: 'Один из шаблонов Xray уже содержит собственную маршрутизацию. Проверь шаблоны выбранных серверов.',
  happ_native_use_json: 'В этом шаблоне есть параметры, для которых нужна ссылка Happ JSON.',
};

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function button(label, fn, className) {
  const element = node('button', label, className);
  element.type = 'button';
  element.addEventListener('click', fn);
  return element;
}

function inform(target, text) {
  target.hidden = !text;
  target.textContent = text;
}

async function api(path, method = 'GET', body) {
  const options = { method, cache: 'no-store' };
  if (body !== undefined) {
    options.headers = { 'Content-Type': 'application/json' };
    options.body = JSON.stringify(body);
  }
  const response = await fetch('/api/v1/admin/' + path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] ?? 'Не удалось выполнить запрос.');
  return data;
}

async function refresh(quiet = false) {
  const version = ++refreshVersion;
  try {
    const next = await api('state');
    if (version !== refreshVersion) return;
    state = next;
    inform(message, '');
    if (!quiet || (!dialog.open && !list.contains(document.activeElement))) render();
  } catch (error) {
    if (version === refreshVersion) inform(message, error.message);
  }
}

function time(value) { return value === null ? '—' : date.format(value); }

function active(user) { return user.enabled && (user.expires_at === null || user.expires_at > Date.now()); }

function metric(label, count) {
  const box = node('div', undefined, 'metric');
  box.append(node('span', label), node('strong', count));
  return box;
}

function table(columns, rows, empty) {
  if (rows.length === 0) return node('p', empty, 'empty');
  const element = node('table');
  const head = element.createTHead().insertRow();
  for (const column of columns) {
    const cell = node('th', column);
    cell.scope = 'col';
    head.append(cell);
  }
  const body = element.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) {
      const cell = row.insertCell();
      if (value instanceof HTMLElement) cell.append(value);
      else cell.textContent = value;
    }
  }
  return element;
}

function status(assignment, user) {
  const wanted = assignment.selected && active(user);
  const current = assignment.reported_version === assignment.desired_version && assignment.reported;
  if (current === 'error') return ['Ошибка', 'error'];
  if (wanted && current === 'ready') return ['Доступ выдан', 'ready'];
  if (!wanted && current === 'removed') return ['Отключён', ''];
  return wanted ? ['Ожидает', 'pending'] : ['Отключение ожидается', 'pending'];
}

function userTable() {
  const rows = state.users.filter(user => user.name.toLowerCase().includes(search.toLowerCase())).map(user => {
    const accesses = node('div');
    for (const server of state.nodes) {
      const assignment = state.assignments.find(item => item.user_id === user.id && item.node_id === server.id);
      if (!assignment) continue;
      const [label, color] = status(assignment, user);
      if (assignment.selected || label !== 'Отключён') {
        accesses.append(node('span', server.label + ' · ' + label, 'badge ' + color));
      }
    }
    const buttons = node('div', undefined, 'row-actions');
    buttons.append(button('Изменить', () => userDialog(user)), button('Подписка', () => linkDialog(user)));
    const description = node('div');
    const flag = active(user) ? 'Активен' : user.enabled ? 'Срок истёк' : 'Заблокирован';
    description.append(node('strong', user.name), node('span', flag, 'badge ' + (active(user) ? 'ready' : '')));
    const routes = state.routeSets.find(set => set.id === user.route_set_id)?.name ?? 'Без маршрутов';
    return [description, accesses, routes, time(user.expires_at), buttons];
  });
  return table(['Пользователь', 'Доступ к узлам', 'Маршруты', 'Действует до', 'Действия'], rows, search ? 'Совпадений нет.' : 'Пользователей пока нет.');
}

function render() {
  const [title, note, create] = pages[page];
  $('#page-title').textContent = title;
  $('#page-note').textContent = note;
  $('#create').hidden = !create || !state;
  $('#create').textContent = create;
  for (const nav of document.querySelectorAll('.nav')) {
    if (nav.dataset.page === page) nav.setAttribute('aria-current', 'page');
    else nav.removeAttribute('aria-current');
  }
  const summary = $('#metrics');
  summary.replaceChildren();
  list.replaceChildren();
  if (!state) return;
  if (page === 'users') {
    summary.append(metric('Пользователи', state.users.length), metric('Активные', state.users.filter(active).length),
      metric('Узлы', state.nodes.length));
    const toolbar = node('div', undefined, 'toolbar');
    const input = node('input');
    input.type = 'search';
    input.placeholder = 'Поиск по имени';
    input.setAttribute('aria-label', input.placeholder);
    input.value = search;
    input.addEventListener('input', () => {
      search = input.value;
      list.lastElementChild.replaceWith(userTable());
    });
    toolbar.append(input);
    list.append(toolbar, userTable());
  } else if (page === 'nodes') {
    const rows = state.nodes.map(server => {
      const controls = node('div', undefined, 'row-actions');
      controls.append(
        button('Изменить конфигурацию', () => nodeConfigDialog(server)),
        button('Переименовать', () => nodeRenameDialog(server)),
        button('Сменить ключ', () => nodeKeyDialog(server)),
      );
      return [server.label, server.inbound, server.transport === 'reality' ? 'RAW / REALITY' : 'XHTTP / TLS',
        time(server.last_seen), controls];
    });
    list.append(table(['Сервер', 'Inbound', 'Транспорт', 'Последний контакт', 'Действия'], rows, 'Добавь первый узел Xray.'));
  } else if (page === 'routes') {
    const rows = state.routeSets.map(set => {
      const controls = node('div', undefined, 'row-actions');
      controls.append(button('Изменить', () => routeSetDialog(set)));
      const remove = button('Удалить', () => removeRouteSet(set));
      if (set.user_count > 0) {
        remove.disabled = true;
        remove.title = 'Набор назначен пользователям';
      }
      controls.append(remove);
      return [set.name, Object.values(set.rules).reduce((total, entries) => total + entries.length, 0), set.user_count, controls];
    });
    list.append(table(['Набор', 'Записей', 'Пользователей', 'Действия'], rows, 'Наборов маршрутов пока нет.'));
  } else {
    const actionLabels = {
      'node.created': 'Добавлен сервер',
      'node.renamed': 'Переименован сервер',
      'node.config_updated': 'Изменена конфигурация сервера',
      'node.key_rotated': 'Сменён ключ агента',
      'user.created': 'Создан пользователь',
      'user.updated': 'Изменён пользователь',
      'user.disabled': 'Пользователь заблокирован',
      'user.enabled': 'Пользователь разблокирован',
      'user.link_rotated': 'Сменена ссылка',
      'route_set.created': 'Добавлен набор маршрутов',
      'route_set.updated': 'Изменён набор маршрутов',
      'route_set.deleted': 'Удалён набор маршрутов',
    };
    const rows = state.audit.map(event => [time(event.at), event.actor, actionLabels[event.action] ?? event.action,
      state.users.find(user => user.id === event.target)?.name ?? event.target]);
    list.append(table(['Время', 'Администратор', 'Действие', 'Запись'], rows, 'Действий пока нет.'));
  }
}

function field(label, kind, value = '', parent = fields) {
  const wrapper = node('label', label);
  const input = node(kind === 'textarea' || kind === 'select' ? kind : 'input');
  if (input.tagName === 'INPUT') input.type = kind;
  input.value = value;
  wrapper.append(input);
  parent.append(wrapper);
  return input;
}

function open(title) {
  $('#dialog-title').textContent = title;
  fields.replaceChildren();
  fields.oninput = null;
  actions.replaceChildren();
  form.onsubmit = event => event.preventDefault();
  inform(formMessage, '');
  if (!dialog.open) dialog.showModal();
}

function submit(label, action) {
  const save = node('button', label, 'primary');
  save.type = 'submit';
  actions.append(save);
  form.onsubmit = async event => {
    event.preventDefault();
    save.disabled = true;
    inform(formMessage, '');
    try {
      await action();
    } catch (error) {
      inform(formMessage, error.message);
    } finally {
      save.disabled = false;
    }
  };
}

function expiryInput(ms) {
  if (!ms) return '';
  const datetime = new Date(ms);
  return new Date(ms - datetime.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}

function userDialog(user) {
  open(user ? 'Изменить пользователя' : 'Добавить пользователя');
  const name = field('Имя', 'text', user?.name);
  name.required = true;
  name.maxLength = 100;
  const expiry = field('Действует до (местное время)', 'datetime-local', expiryInput(user?.expires_at));
  const enabled = field(' Доступ включён ', 'checkbox');
  enabled.checked = user ? Boolean(user.enabled) : true;
  const routeSet = field('Набор маршрутов', 'select');
  routeSet.add(new Option('Без маршрутов', ''));
  for (const set of state.routeSets) routeSet.add(new Option(set.name, set.id));
  routeSet.value = user?.route_set_id ?? '';
  const box = node('fieldset');
  box.append(node('legend', 'Серверы'));
  const selected = new Set(state.assignments.filter(item => item.user_id === user?.id && item.selected).map(item => item.node_id));
  const choices = state.nodes.map(server => {
    const label = node('label');
    const input = node('input');
    input.type = 'checkbox';
    input.value = server.id;
    input.checked = selected.has(server.id);
    label.append(input, ' ', server.label);
    box.append(label);
    return input;
  });
  if (!choices.length) box.append(node('p', 'Серверы можно назначить после их добавления.'));
  fields.append(box);
  submit('Сохранить', async () => {
    const response = await api(user ? 'users/' + user.id : 'users', user ? 'PATCH' : 'POST', {
      name: name.value, enabled: enabled.checked, expires_at: expiry.value ? new Date(expiry.value).getTime() : null,
      nodes: choices.filter(choice => choice.checked).map(choice => choice.value), version: user?.version,
      route_set_id: routeSet.value || null,
    });
    await refresh();
    if (response.token) await linkDialog({ id: response.id, name: name.value });
    else dialog.close();
  });
}

function categoryPicker(label, kind, codes, selectedCodes, change) {
  const group = node('fieldset', undefined, 'route-category');
  const picker = node('div', undefined, 'route-picker');
  const input = node('input');
  input.placeholder = 'Найти категорию';
  input.setAttribute('aria-label', label);
  input.setAttribute('list', 'route-catalog-' + kind);
  const options = node('datalist');
  options.id = 'route-catalog-' + kind;
  options.append(...codes.map(code => new Option(code, code)));
  const allowed = new Set(codes);
  const selected = new Set(selectedCodes);
  const selection = node('div', undefined, 'route-selection');
  function draw() {
    selection.replaceChildren(...[...selected].map(code => {
      const item = button(code + ' ×', () => {
        selected.delete(code);
        draw();
        change();
      });
      item.setAttribute('aria-label', 'Удалить ' + label + ' ' + code);
      return item;
    }));
  }
  function add() {
    const code = input.value.trim().toLowerCase();
    if (!allowed.has(code)) {
      inform(formMessage, errors.unknown_geodata_category);
      return;
    }
    selected.add(code);
    input.value = '';
    inform(formMessage, '');
    draw();
    change();
  }
  input.addEventListener('keydown', event => {
    if (event.key === 'Enter' && input.value.trim()) {
      event.preventDefault();
      add();
    }
  });
  picker.append(input, button('Добавить', add));
  group.append(node('legend', label), picker, options, selection);
  fields.append(group);
  draw();
  return selected;
}

async function routeSetDialog(set) {
  open(set ? 'Изменить набор' : 'Добавить набор');
  const loading = node('p', 'Загрузка каталога GeoData…');
  fields.append(loading);
  try {
    routeCatalog ??= await api('routes/catalog');
  } catch (error) {
    if (loading.isConnected) inform(formMessage, error.message);
    return;
  }
  if (!loading.isConnected || !dialog.open) return;
  loading.remove();
  const name = field('Название', 'text', set?.name);
  name.required = true;
  name.maxLength = 80;
  fields.append(node('p', 'Назначено пользователям — ' + (set?.user_count ?? 0)
    + '. Изменения появятся при обновлении подписки.', 'route-note'));
  const domains = field('Домены (по одному на строку)', 'textarea', set?.rules.domains.join('\n'));
  const ips = field('IPv4, IPv6 и CIDR (по одному на строку)', 'textarea', set?.rules.ips.join('\n'));
  for (const input of [domains, ips]) {
    input.spellcheck = false;
    input.className = 'route-lines';
  }
  const output = node('pre', undefined, 'route-preview');
  output.hidden = true;
  output.setAttribute('aria-live', 'polite');
  let previewRevision = 0;
  const clearPreview = () => {
    previewRevision += 1;
    output.hidden = true;
  };
  fields.oninput = clearPreview;
  const geosite = categoryPicker('GeoSite', 'geosite', routeCatalog.geosite, set?.rules.geosite, clearPreview);
  const geoip = categoryPicker('GeoIP', 'geoip', routeCatalog.geoip, set?.rules.geoip, clearPreview);
  fields.append(node('p', 'Базы GeoData ' + routeCatalog.version, 'route-note'));
  const payload = () => ({
    name: name.value, domains: domains.value.split(/\r?\n/), ips: ips.value.split(/\r?\n/),
    geosite: [...geosite], geoip: [...geoip], version: set?.version,
  });
  if (state.nodes.length) {
    const server = field('Сервер для просмотра', 'select');
    for (const item of state.nodes) server.add(new Option(item.label, item.id));
    const client = field('Клиент для просмотра', 'select');
    client.add(new Option('OneXray', 'onexray'));
    client.add(new Option('Happ', 'happ-native'));
    client.add(new Option('Happ JSON', 'happ'));
    const preview = button('Показать правила', async () => {
      preview.disabled = true;
      inform(formMessage, '');
      clearPreview();
      const currentPreview = previewRevision;
      try {
        const request = { ...payload(), node_id: server.value, format: client.value };
        const result = await api('routes/preview', 'POST', request);
        if (currentPreview !== previewRevision || !output.isConnected) return;
        output.textContent = JSON.stringify(result, null, 2);
        output.hidden = false;
      } catch (error) {
        if (output.isConnected && currentPreview === previewRevision) inform(formMessage, error.message);
      } finally {
        preview.disabled = false;
      }
    });
    fields.append(preview, output);
  }
  submit('Сохранить', async () => {
    await api(set ? 'routes/' + set.id : 'routes', set ? 'PATCH' : 'POST', payload());
    await refresh();
    dialog.close();
  });
}

function removeRouteSet(set) {
  open('Удалить набор «' + set.name + '»?');
  submit('Удалить', async () => {
    await api('routes/' + set.id, 'DELETE', { version: set.version });
    await refresh();
    dialog.close();
  });
}

function copyButton(input, label, parent = actions) {
  const copy = button(label, async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      inform(formMessage, 'Скопировано.');
    } catch {
      input.select();
      inform(formMessage, 'Ссылка выделена. Её можно скопировать вручную.');
    }
  });
  parent.append(copy);
}

function showLinks(user, { token, vless }) {
  open('Подписка · ' + user.name);
  const links = [
    ['OneXray', 'format=onexray'],
    ['Happ', 'format=happ-native'],
    ['Happ JSON', 'format=happ&happ_inbound=socks'],
  ];
  for (const [label, query] of links) {
    const input = field(label, 'text', state.publicOrigin + '/sub/' + token + '?' + query);
    input.readOnly = true;
    copyButton(input, 'Копировать ' + label);
  }
  const direct = node('fieldset');
  direct.append(node('legend', 'Прямые ссылки VLESS'));
  if (!vless.length) direct.append(node('p', 'Ссылки VLESS появятся после выдачи доступа на сервере.'));
  for (const { label, url } of vless) {
    const name = 'VLESS · ' + label;
    const row = node('div');
    const input = field(name, 'text', url, row);
    input.readOnly = true;
    copyButton(input, 'Копировать ' + name, row);
    direct.append(row);
  }
  fields.append(direct);
  actions.append(button('Сменить ссылку', () => {
    open('Сменить ссылку?');
    fields.append(node('p', 'Прежний URL перестанет выдавать подписку. После смены новый URL нужно импортировать в клиент.'));
    submit('Сменить ссылку', async () => {
      await api('users/' + user.id + '/link', 'POST');
      await linkDialog(user);
      await refresh();
    });
  }));
}

async function linkDialog(user) {
  open('Подписка · ' + user.name);
  const loading = node('p', 'Загрузка ссылок…');
  fields.append(loading);
  try {
    const response = await api('users/' + user.id + '/link');
    if (dialog.open && loading.isConnected) showLinks(user, response);
  } catch (error) {
    if (dialog.open && loading.isConnected) {
      loading.remove();
      inform(formMessage, error.message);
    }
  }
}

async function nodeConfigDialog(server) {
  open('Изменить конфигурацию · ' + server.label);
  const loading = node('p', 'Загрузка конфигурации…');
  fields.append(loading);
  try {
    const config = await api('nodes/' + server.id + '/config');
    if (dialog.open && loading.isConnected) nodeDialog(config);
  } catch (error) {
    if (dialog.open && loading.isConnected) {
      loading.remove();
      inform(formMessage, error.message);
    }
  }
}

function nodeDialog(config) {
  open(config ? 'Изменить конфигурацию · ' + config.label : 'Добавить сервер');
  const label = field('Имя сервера', 'text', config?.label ?? '');
  const inbound = field('Тег inbound', 'text', config?.inbound ?? '');
  const transport = field('Транспорт', 'select');
  transport.add(new Option('RAW / REALITY', 'reality'));
  transport.add(new Option('XHTTP / TLS', 'xhttp'));
  if (config) transport.value = config.transport;
  const one = field('Полный JSON OneXray', 'textarea', config ? JSON.stringify(config.onexray, null, 2) : '');
  const happ = field('Полный JSON Happ', 'textarea', config ? JSON.stringify(config.happ, null, 2) : '');
  for (const input of [label, inbound, one, happ]) input.required = true;
  label.maxLength = 60;
  inbound.maxLength = 100;
  for (const input of [one, happ]) input.spellcheck = false;
  fields.append(node('p', 'Используй {{UUID}} вместо UUID в единственном выходе VLESS.'));
  if (config) {
    inbound.readOnly = true;
    fields.append(node('p', 'Тег inbound и flow закреплены за агентом (flow: ' + (config.flow || 'пустой') + '). '
      + 'Шаблоны должны соответствовать конфигурации Xray на VPS. Изменения вступят в силу при обновлении подписки; UUID, ссылки и ключ агента не меняются.', 'route-note'));
  }
  submit(config ? 'Сохранить' : 'Добавить сервер', async () => {
    let onexray, happTemplate;
    try {
      onexray = JSON.parse(one.value);
      happTemplate = JSON.parse(happ.value);
    } catch { throw new Error('В одном из шаблонов некорректный JSON.'); }
    const payload = { label: label.value, inbound: inbound.value, transport: transport.value, onexray, happ: happTemplate };
    if (config) {
      await api('nodes/' + config.id + '/config', 'PATCH', { ...payload, revision: config.revision });
      dialog.close();
      await refresh();
    } else {
      const result = await api('nodes', 'POST', payload);
      await refresh();
      showKey(result);
    }
  });
}

function showKey(result) {
  open('Ключ агента');
  const id = field('XRPANEL_NODE_ID', 'text', result.id);
  const key = field('XRPANEL_AGENT_KEY', 'text', result.key);
  id.readOnly = key.readOnly = true;
  fields.append(node('p', 'Ключ показывается один раз. Сохрани его в окружении агента.'));
  copyButton(id, 'Копировать ID');
  copyButton(key, 'Копировать ключ');
}

function nodeRenameDialog(server) {
  open('Переименовать сервер');
  const label = field('Имя сервера', 'text', server.label);
  label.required = true;
  label.maxLength = 60;
  label.focus();
  submit('Сохранить', async () => {
    await api('nodes/' + server.id, 'PATCH', { label: label.value });
    dialog.close();
    await refresh();
  });
}

function nodeKeyDialog(server) {
  open('Сменить ключ · ' + server.label);
  fields.append(node('p', 'Агент возобновит синхронизацию после установки нового ключа.'));
  submit('Сменить ключ', async () => {
    showKey(await api('nodes/' + server.id + '/key', 'POST'));
    await refresh();
  });
}

for (const nav of document.querySelectorAll('.nav')) {
  nav.addEventListener('click', () => { page = nav.dataset.page; render(); });
}
const createActions = { users: userDialog, nodes: nodeDialog, routes: routeSetDialog };
$('#create').addEventListener('click', () => createActions[page]?.());
$('.close').addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => {
  fields.replaceChildren();
  actions.replaceChildren();
  form.onsubmit = null;
  render();
});
render();
inform(message, 'Загрузка…');
await refresh();
setInterval(() => { if (!document.hidden) void refresh(true); }, 10000);
