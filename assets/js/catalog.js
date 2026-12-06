(() => {
  let tools = [];
  let selectedCategory = "all";
  let loaded = false;

  const searchValue = () => document.getElementById("toolSearch").value.trim().toLowerCase();

  function render() {
    const grid = document.getElementById("catalogGrid");
    const query = searchValue();
    const matches = tools.filter(tool => {
      const categoryMatches = selectedCategory === "all" || tool.category === selectedCategory;
      const searchMatches = !query || `${tool.name} ${tool.category} ${tool.summary}`.toLowerCase().includes(query);
      return categoryMatches && searchMatches;
    });

    grid.replaceChildren();
    document.getElementById("toolCount").textContent = `${matches.length} of ${tools.length} tools`;
    if (!matches.length) {
      const empty = document.createElement("div");
      empty.className = "catalog-empty";
      empty.textContent = "No tools match that search. Try another term or category.";
      grid.append(empty);
      return;
    }

    matches.forEach(tool => {
      const card = document.createElement("article");
      card.className = "catalog-card";
      const cover = document.createElement("div");
      cover.className = "catalog-cover";
      const coverPositions = {
        "Links & Web": "0%",
        "Identity & Accounts": "20%",
        "Device & Privacy": "40%",
        "Forensics & Response": "60%",
        "Network & Access": "80%",
        "Business & Data": "100%",
      };
      cover.style.setProperty("--cover-position", coverPositions[tool.category] || "0%");
      const top = document.createElement("div");
      top.className = "catalog-card-top";
      const title = document.createElement("h3");
      title.textContent = tool.name;
      const tag = document.createElement("span");
      tag.className = "catalog-tag";
      tag.textContent = tool.kind === "utility" ? "LOCAL TOOL" : "GUIDE";
      top.append(title, tag);

      const summary = document.createElement("p");
      summary.textContent = tool.summary;
      const category = document.createElement("span");
      category.className = "catalog-category";
      category.textContent = tool.category;
      const button = document.createElement("button");
      button.className = "catalog-open";
      button.type = "button";
      button.textContent = tool.action ? "Open tool →" : "Open guide →";
      button.addEventListener("click", () => openTool(tool));
      card.append(cover, top, summary, category, button);
      grid.append(card);
    });
  }

  function openTool(tool) {
    const route = {
      link: "link",
      password: "password",
      scam: "scam",
      privacy: "privacy",
      hash: "hash",
      vault: "vault",
      "header-audit": "header-audit",
      "password-hash": "password-hash",
      connection: "connection",
    };

    if (tool.action === "checklist") {
      document.getElementById("checklistModal").classList.add("open");
      document.getElementById("checklistModal").setAttribute("aria-hidden", "false");
      return;
    }
    if (tool.action && route[tool.action]) {
      window.GrindersApp.openView(route[tool.action]);
      return;
    }

    document.getElementById("toolModalCategory").textContent = `${tool.category} · DEFENSIVE GUIDE`;
    document.getElementById("toolModalTitle").textContent = tool.name;
    document.getElementById("toolModalSummary").textContent = tool.summary;
    document.getElementById("toolModalBody").textContent = tool.details;
    const modal = document.getElementById("toolModal");
    modal.classList.add("open");
    modal.setAttribute("aria-hidden", "false");
  }

  async function load() {
    try {
      const response = await fetch("/api/tools", { credentials: "same-origin" });
      if (!response.ok) throw new Error(`Catalog request failed (${response.status})`);
      const config = await response.json();
      tools = config.tools;
      const categories = [...new Set(tools.map(tool => tool.category))];
      const filter = document.getElementById("categoryFilter");
      categories.forEach(category => {
        const option = document.createElement("option");
        option.value = category;
        option.textContent = category;
        filter.append(option);
      });
      render();
      loaded = true;
    } catch (error) {
      if (error.message.includes("(401)") || error.message.includes("(403)")) return;
      document.getElementById("toolCount").textContent = "Catalog unavailable";
      document.getElementById("catalogGrid").textContent = "Could not load the tool catalog. Refresh to try again.";
      console.error("Could not load defensive tool catalog:", error);
    }
  }

  document.getElementById("categoryFilter").addEventListener("change", event => {
    selectedCategory = event.target.value;
    render();
  });
  document.getElementById("toolSearch").addEventListener("input", render);
  document.getElementById("closeToolModal").addEventListener("click", () => {
    const modal = document.getElementById("toolModal");
    modal.classList.remove("open");
    modal.setAttribute("aria-hidden", "true");
  });
  document.getElementById("toolModalAction").addEventListener("click", () => {
    document.getElementById("closeToolModal").click();
  });
  document.getElementById("toolModal").addEventListener("click", event => {
    if (event.target.id === "toolModal") document.getElementById("closeToolModal").click();
  });

  window.GrindersCatalog = {
    load: () => {
      if (!loaded) load();
    },
    render,
  };
  window.addEventListener("grinders:authenticated", () => window.GrindersCatalog.load());
})();
