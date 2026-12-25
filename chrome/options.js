// Shared file: identical copies live at the repo root (Firefox, MV2) and in chrome/ (Chrome, MV3). Edit both.

const $ = (id) => document.getElementById(id);

const TYPE_LABEL = { ip: "IPs", domain: "domains", hash: "hashes" };

const TYPE_NAME = { ip: "IP", domain: "Domain", hash: "Hash" };

const STATUS = {
  unset: ["Not set", ""],
  saved: ["Saved, not tested yet", ""],
  testing: ["Testing…", "testing"],
  ok: ["Key OK", "ok"],
  rejected: ["Key rejected", "bad"],
  limited: ["Rate limited (key accepted)", "warnc"],
  permission: ["Site access not granted", "bad"],
  error: ["Couldn't reach the vendor", "warnc"]
};

function setStatus(id, status) {
  const [text, cls] = STATUS[status] || STATUS.unset;
  $(`status-${id}`).textContent = text;
  $(`status-${id}`).className = `status ${cls}`;
}

function keyCard(id, src) {
  const label = document.createElement("label");
  label.htmlFor = `key-${id}`;
  label.textContent = `${src.name} API key `;
  const covers = document.createElement("span");
  covers.className = "muted";
  covers.textContent = `· ${src.types.map((t) => TYPE_LABEL[t]).join(", ")}`;
  label.append(covers);

  const input = document.createElement("input");
  input.id = `key-${id}`;
  input.type = "password";
  input.autocomplete = "off";
  input.spellcheck = false;
  input.placeholder = "Optional";

  const reveal = document.createElement("button");
  reveal.className = "icon-btn";
  reveal.title = "Show or hide";
  reveal.append(icon("Show"));
  reveal.onclick = () => {
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    reveal.replaceChildren(icon(hidden ? "Hide" : "Show"));
  };

  const row = document.createElement("div");
  row.className = "key-row";
  row.append(input, reveal);

  const status = document.createElement("span");
  status.id = `status-${id}`;
  const get = document.createElement("a");
  get.href = src.keyPage;
  get.target = "_blank";
  get.rel = "noreferrer";
  get.textContent = "Get a free key";
  const foot = document.createElement("div");
  foot.className = "card-foot";
  foot.append(status, get);

  const card = document.createElement("div");
  card.className = "card";
  card.append(label, row, foot);
  return card;
}

function pickGroup(type) {
  const title = document.createElement("div");
  title.id = `picks-${type}`;
  title.textContent = `${TYPE_NAME[type]} `;
  const note = document.createElement("span");
  note.className = "muted";
  note.textContent = "· one has to stay on";
  title.append(note);

  const list = document.createElement("div");
  list.className = "sources";
  for (const { name } of SEARCH_TARGETS[type]) {
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = name;
    input.onchange = savePicks;
    const label = document.createElement("label");
    label.className = "check";
    label.append(input, name);
    list.append(label);
  }

  const group = document.createElement("div");
  group.dataset.type = type;
  group.setAttribute("role", "group");
  group.setAttribute("aria-labelledby", title.id);
  group.append(title, list);
  return group;
}

function showPicks(off) {
  for (const group of $("picks").children) {
    const on = pickedSources(group.dataset.type, off).map((t) => t.name);
    for (const input of group.querySelectorAll("input")) {
      input.checked = on.includes(input.value);
      input.disabled = input.checked && on.length === 1;
    }
    group.querySelector(".muted").hidden = on.length > 1;
  }
}

function savePicks() {
  const sourcesOff = {};
  for (const group of $("picks").children) {
    const off = [...group.querySelectorAll("input:not(:checked)")].map((input) => input.value);
    if (off.length) sourcesOff[group.dataset.type] = off;
  }
  showPicks(sourcesOff);
  api.storage.local.set({ sourcesOff });
}

async function save(keys, granted) {
  const unused = Object.keys(API_SOURCES).filter((id) => !keys[id]).map((id) => API_SOURCES[id].origin);
  if (unused.length) await api.permissions.remove({ origins: unused, ...(unused.length === Object.keys(API_SOURCES).length && DATA_COLLECTION) });
  await api.storage.local.set({ keys, keyStatus: {} });
  $("saved").textContent = "Saved.";

  const keyStatus = {};
  await Promise.all(Object.keys(API_SOURCES).map(async (id) => {
    if (!keys[id]) return setStatus(id, "unset");
    if (!granted) return setStatus(id, "permission");
    setStatus(id, "testing");
    try {
      await testKey(id, keys[id]);
      keyStatus[id] = "ok";
    } catch (e) {
      keyStatus[id] = e instanceof LookupError ? e.status : "error";
    }
    setStatus(id, keyStatus[id]);
  }));
  await api.storage.local.set({ keyStatus });
}

$("save").onclick = () => {
  const keys = {};
  for (const id in API_SOURCES) {
    const value = $(`key-${id}`).value.trim();
    if (value) keys[id] = value;
  }
  const origins = Object.keys(keys).map((id) => API_SOURCES[id].origin);
  // Firefox only honours permissions.request() when it is called directly from the click.
  const granted = origins.length ? api.permissions.request({ origins, ...DATA_COLLECTION }) : Promise.resolve(true);
  granted.then((ok) => save(keys, ok), () => save(keys, false));
};

$("scoring").onchange = () => api.storage.local.set({ scoring: $("scoring").checked });

$("clear-cache").onclick = async () => {
  await api.storage.local.remove("cache");
  $("saved").textContent = "Cached scores cleared.";
};

$("reset-sources").onclick = () => {
  showPicks();
  api.storage.local.remove("sourcesOff");
};

api.storage.local.onChanged.addListener((changes) => {
  if (changes.sourcesOff) showPicks(changes.sourcesOff.newValue);
});

for (const type of TYPES) $("picks").append(pickGroup(type));
for (const [id, src] of Object.entries(API_SOURCES)) $("keys").append(keyCard(id, src));

api.storage.local.get(["keys", "scoring", "keyStatus", "sourcesOff"]).then(({ keys = {}, scoring = true, keyStatus = {}, sourcesOff }) => {
  showPicks(sourcesOff);
  $("scoring").checked = scoring;
  for (const id in API_SOURCES) {
    $(`key-${id}`).value = keys[id] || "";
    setStatus(id, keys[id] ? keyStatus[id] || "saved" : "unset");
  }
});
