// DropHunter: дрібна інтерактивність без збірки (HTMX робить решту)

function toast(text) {
  let el = document.getElementById("toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.setAttribute("role", "status");
    document.body.appendChild(el);
  }
  el.textContent = text;
  el.classList.add("show");
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.remove("show"), 1800);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand("copy"); ta.remove();
  }
}

document.addEventListener("click", async ev => {
  const one = ev.target.closest("[data-copy]");
  if (one) {
    ev.preventDefault();
    await copyText(one.dataset.copy);
    toast("Скопійовано: " + one.dataset.copy);
    return;
  }
  const list = ev.target.closest("[data-copy-list]");
  if (list) {
    const names = [...document.querySelectorAll("[data-domain]")].map(a => a.dataset.domain);
    await copyText(names.join("\n"));
    toast(`Скопійовано доменів: ${names.length}`);
  }
});

// Фільтри застосовуються одразу після вибору у списку (пошук — по Enter)
document.addEventListener("change", ev => {
  const form = ev.target.closest("form[data-autosubmit]");
  if (form && ev.target.matches("select")) form.requestSubmit();
});

// Захист від подвійного натискання: звичайні (не-HTMX) форми блокують кнопку після відправки
document.addEventListener("submit", ev => {
  const form = ev.target;
  if (ev.defaultPrevented) return;  // напр. користувач натиснув «Скасувати» в confirm()
  if (form.hasAttribute("hx-post") || form.hasAttribute("hx-get") || form.method.toLowerCase() === "get") return;
  setTimeout(() => form.querySelectorAll("button[type=submit], button:not([type])").forEach(b => b.setAttribute("aria-busy", "true")), 0);
});

// «Назад» у браузері повертає сторінку з кешу — розблокувати кнопки
window.addEventListener("pageshow", () => document.querySelectorAll("button[aria-busy]").forEach(b => b.removeAttribute("aria-busy")));

// Drag&drop для сторінки завантажень + прогрес
document.addEventListener("DOMContentLoaded", () => {
  const zone = document.getElementById("dropzone");
  const input = document.getElementById("files");
  const form = document.getElementById("upload-form");
  const progress = document.getElementById("upload-progress");
  if (!zone || !input || !form) return;
  const geo = document.getElementById("batch-geo");
  const other = document.getElementById("batch-geo-other");
  const geoOk = () => !geo || (geo.value && (geo.value !== "__other" || other.value.trim()));
  const lock = () => zone.toggleAttribute("data-locked", !geoOk());
  if (geo) {
    geo.addEventListener("change", () => { other.hidden = geo.value !== "__other"; if (!other.hidden) other.focus(); lock(); });
    other.addEventListener("input", lock);
    lock();
  }
  const submit = () => {
    if (!input.files.length) return;
    if (!geoOk()) { toast("Спершу оберіть країну пачки"); geo.focus(); input.value = ""; return; }
    htmx.trigger(form, "submit");
  };
  input.addEventListener("change", submit);
  ["dragenter", "dragover"].forEach(e => zone.addEventListener(e, ev => { ev.preventDefault(); zone.classList.add("over"); }));
  ["dragleave", "drop"].forEach(e => zone.addEventListener(e, ev => { ev.preventDefault(); zone.classList.remove("over"); }));
  zone.addEventListener("drop", ev => { input.files = ev.dataTransfer.files; submit(); });
  form.addEventListener("htmx:xhr:progress", ev => {
    if (!ev.detail.lengthComputable) return;
    progress.hidden = false;
    progress.value = ev.detail.loaded / ev.detail.total * 100;
  });
  form.addEventListener("htmx:afterRequest", () => { progress.hidden = true; input.value = ""; });
});

// ---------- Результати: вибір рядків і масові дії ----------
(function () {
  const form = document.getElementById("bulk");
  if (!form) return;
  const bar = form.querySelector("[data-bulkbar]");
  const all = form.querySelector("[data-check-all]");
  const boxes = () => Array.from(form.querySelectorAll("input[name=ids]"));
  const update = () => {
    const n = boxes().filter((b) => b.checked).length;
    bar.classList.toggle("on", n > 0);
    bar.querySelector("[data-bulk-n]").textContent = n;
    if (all) all.checked = n > 0 && n === boxes().length;
  };
  form.addEventListener("change", (e) => {
    if (e.target === all) boxes().forEach((b) => (b.checked = all.checked));
    update();
  });
  form.querySelector("[data-copy-selected]")?.addEventListener("click", () => {
    const names = boxes().filter((b) => b.checked).map((b) => b.dataset.domainCb);
    copyText(names.join("\n")).then(() => toast("Скопійовано доменів: " + names.length));
  });
  update();
})();

// Згорнуті блоки налаштувань: відкрити той, на який веде посилання (#ahrefs, #skip…)
(function () {
  const open = () => { const el = location.hash && document.querySelector("details" + location.hash); if (el) el.open = true; };
  window.addEventListener("hashchange", open);
  document.addEventListener("DOMContentLoaded", open);
})();
