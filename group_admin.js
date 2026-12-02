const bindingList = document.querySelector("[data-bindings]");
if (bindingList) {
    const form = bindingList.closest("form");
    const rows = () => Array.from(bindingList.querySelectorAll("[data-binding]"));
    const refresh = () => {
        const selected = new Set(Array.from(form.querySelectorAll('[name="node"]:checked'), input => input.value));
        const bindings = rows();
        const ports = new Set();
        const primaryRoute = bindings[0].querySelector('select[name="route"]');
        const region = primaryRoute?.selectedOptions[0]?.closest("optgroup")?.dataset.groupId;
        for (const row of bindings) {
            const port = row.querySelector('[name="port"]');
            port.setCustomValidity(port.value && ports.has(port.valueAsNumber) ? "监听端口不能重复。" : "");
            ports.add(port.valueAsNumber);
            row.querySelector("[data-remove-port]").disabled = bindings.length === 1;
            const policy = row.querySelector('select[name="policy"]');
            if (!policy) {
                const route = row.querySelector("select");
                for (const group of route.querySelectorAll("optgroup")) {
                    group.disabled = Boolean(region) && route !== primaryRoute && group.dataset.groupId !== region;
                }
                if (route.selectedOptions[0]?.closest("optgroup")?.disabled) route.value = "";
                continue;
            }
            for (const option of policy.options) {
                if (option.value.startsWith("fixed:")) {
                    option.disabled = !selected.has(option.value.slice(6));
                }
            }
            if (policy.selectedOptions[0]?.disabled) policy.value = "";
        }
    };
    bindingList.querySelector("[data-add-port]").addEventListener("click", () => {
        const previous = rows().at(-1);
        const row = previous.cloneNode(true);
        const port = row.querySelector('[name="port"]');
        port.removeAttribute("id");
        port.value = "";
        const select = row.querySelector("select");
        select.removeAttribute("id");
        select.value = previous.querySelector("select").value;
        previous.after(row);
        refresh();
        port.focus();
    });
    bindingList.addEventListener("click", event => {
        const button = event.target.closest("[data-remove-port]");
        if (!button || rows().length === 1) return;
        button.closest("[data-binding]").remove();
        refresh();
    });
    form.addEventListener("change", refresh);
    bindingList.addEventListener("input", event => {
        if (event.target.name === "port") refresh();
    });
    refresh();
}
