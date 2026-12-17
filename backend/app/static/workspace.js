(() => {
  const links = [...document.querySelectorAll("aside nav a")];
  const initial = links.find(link => link.classList.contains("active"));
  function highlight() {
    const selected = links.find(link => link.hash && link.hash === location.hash && link.pathname === location.pathname) || initial;
    for (const link of links) {
      link.classList.toggle("active", link === selected);
      if (link === selected) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
  }
  highlight();
  window.addEventListener("hashchange", highlight);
  document.querySelectorAll('form[method="post"]').forEach(form => {
    form.addEventListener("submit", () => {
      form.setAttribute("aria-busy", "true");
      const button = form.querySelector("button");
      if (button) button.disabled = true;
    });
  });
  window.addEventListener("pageshow", () => {
    document.querySelectorAll('form[aria-busy]').forEach(form => {
      form.removeAttribute("aria-busy");
      const button = form.querySelector("button");
      if (button) button.disabled = false;
    });
  });
})();
