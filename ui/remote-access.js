(() => {
  "use strict";
  const form = document.querySelector("#remote-access");
  const list = form.querySelector("#remote-list");
  const add = form.querySelector("#remote-add");
  const state = form.querySelector("#remote-state");
  const update = document.querySelector("#remote-update");
  const enabled = form.elements.enabled;
  const revision = form.elements.revision.value;
  let dirty = false;

  function refresh() {
    add.disabled = list.children.length >= Number(form.dataset.limit);
    form.querySelector("#remote-empty").hidden = list.children.length > 0;
    form.classList.toggle("remote-off", !enabled.checked);
    state.textContent = dirty ? "有未保存的更改" : "";
  }
  function edit() {
    dirty = true;
    enabled.setCustomValidity("");
    for (const input of list.querySelectorAll("input")) input.setCustomValidity("");
    refresh();
  }
  add.addEventListener("click", () => {
    list.append(form.querySelector("#remote-template").content.cloneNode(true));
    edit();
    list.lastElementChild.querySelector('[name="domain"]').focus();
  });
  form.addEventListener("input", event => {
    const link = event.target.closest(".remote-row")?.querySelector(".remote-link");
    if (link && event.target.name !== "name") link.hidden = true;
    edit();
  });
  list.addEventListener("click", async event => {
    const btn = event.target;
    if (btn.matches(".remote-delete")) {
      btn.closest(".remote-row").remove();
      edit();
      add.focus();
    }
    if (btn.matches(".remote-copy")) {
      const code = btn.previousElementSibling;
      try {
        await navigator.clipboard.writeText(code.textContent);
        btn.textContent = "已复制";
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        btn.textContent = "已选中，请手动复制";
      }
      setTimeout(() => { btn.textContent = "复制地址"; }, 2500);
    }
  });
  form.addEventListener("submit", event => {
    const seen = new Set();
    let active = false;
    for (const row of list.children) {
      const domain = row.querySelector('[name="domain"]');
      const port = row.querySelector('[name="port"]');
      if (!domain.value && !port.value && !row.querySelector('[name="name"]').value) continue;
      const host = domain.value.trim().toLowerCase();
      const key = host + ":" + Number(port.value);
      if (host.length > 253 || !host.includes(".") || host.split(".").some(label =>
        !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) || /\.\d+$/.test(host)) {
        domain.setCustomValidity("请输入完整域名，不含协议、端口、路径或通配符。");
      } else if (seen.has(key)) {
        domain.setCustomValidity("域名和端口已存在。");
      } else if (!/^\d+$/.test(port.value)) {
        port.setCustomValidity("请填写公网端口。");
      }
      seen.add(key);
      if (row.querySelector("select").value === "1") active = true;
    }
    if (enabled.checked && !active) enabled.setCustomValidity("请先填写并启用至少一个地址，或关闭远程管理。");
    if (!form.reportValidity()) event.preventDefault();
  });

  async function checkFile() {
    try {
      if (document.hidden) return;
      const res = await fetch("?tab=remote&revision=1", {cache: "no-store"});
      if (res.redirected || !res.ok) {
        update.textContent = "无法同步配置，请检查访问权限并刷新页面。";
        update.hidden = false;
        return;
      }
      if (await res.text() !== revision) {
        if (!dirty) {
          location.replace("?tab=remote");
          return;
        }
        update.textContent = "配置文件已更新。请先保留你的更改，再刷新并核对最新配置。";
        update.hidden = false;
      } else {
        update.hidden = true;
      }
    } catch {
      update.textContent = "暂时无法检查文件更新，正在重试。";
      update.hidden = false;
    } finally {
      setTimeout(checkFile, 5000);
    }
  }
  refresh();
  setTimeout(checkFile, 5000);
})();
