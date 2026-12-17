(() => {
  const panel = document.querySelector("#replay");
  const get = id => panel.querySelector("#" + id);
  const scene = get("scene"), play = get("play"), advance = get("advance");
  let queue = [], next, timer, running = false, step = 0, previous = "";
  function append(doc) {
    queue.push(...doc.querySelectorAll(".sequence li"));
    next = doc.querySelector('a[rel="next"]')?.getAttribute("href");
  }
  function pause() {
    clearTimeout(timer);
    running = false;
    play.textContent = "Play";
  }
  async function show() {
    advance.disabled = play.disabled = get("restart").disabled = true;
    try {
      const time = item => item.querySelector("h2").textContent;
      // Look ahead across page boundaries before assigning a step.
      while (next && time(queue[0]) === time(queue.at(-1))) {
        const response = await fetch(next);
        if (!response.ok) throw Error();
        const doc = new DOMParser().parseFromString(await response.text(), "text/html");
        if (!doc.querySelector(".sequence li")) throw Error();
        append(doc);
      }
      const current = time(queue[0]);
      scene.replaceChildren();
      while (queue.length && time(queue[0]) === current) {
        const cards = queue.shift().querySelector(".event-cards");
        while (cards.firstChild) scene.append(cards.firstChild);
      }
      get("position").textContent = [
        previous && "Previous · " + previous, "Step " + (++step) + " · " + current,
        queue.length ? "Next · " + time(queue[0]) : "End of timeline"
      ].filter(Boolean).join("   |   ");
      previous = current;
      if (!matchMedia("(prefers-reduced-motion: reduce)").matches)
        scene.animate([{opacity:0, transform:"translateX(24px)"}, {opacity:1, transform:"translateX(0)"}], 400);
      if (!queue.length) pause();
    } catch {
      pause();
      get("position").textContent = "Could not load the next records. Retry with Next step.";
    }
    get("restart").disabled = false;
    advance.disabled = play.disabled = !queue.length;
    if (running) timer = setTimeout(show, Number(get("pace").value));
  }
  play.onclick = () => {
    if (running) return pause();
    running = true;
    play.textContent = "Pause";
    timer = setTimeout(show, Number(get("pace").value));
  };
  advance.onclick = () => { pause(); show(); };
  get("restart").onclick = () => location.reload();
  append(document);
  queue = queue.map(item => item.cloneNode(true));
  panel.hidden = false;
  show();
})();
