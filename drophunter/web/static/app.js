// Drag&drop для сторінки завантажень + прогрес
document.addEventListener("DOMContentLoaded", () => {
  const zone = document.getElementById("dropzone");
  const input = document.getElementById("files");
  const form = document.getElementById("upload-form");
  const progress = document.getElementById("upload-progress");
  if (!zone || !input || !form) return;
  const submit = () => { if (input.files.length) htmx.trigger(form, "submit"); };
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
