(() => {
  const panel = document.querySelector("#replay");
  const get = id => panel.querySelector("#" + id);
  const scene = get("scene"), play = get("play"), advance = get("advance");
  const history = [], back = get("backstep");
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
    back.disabled = advance.disabled = play.disabled = get("restart").disabled = true;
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
      history.push({previous, items:[]});
      scene.replaceChildren();
      while (queue.length && time(queue[0]) === current) {
        const group = queue.shift();
        history.at(-1).items.push(group);
        const cards = group.cloneNode(true).querySelector(".event-cards");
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
    back.disabled = history.length < 2;
    get("restart").disabled = false;
    advance.disabled = play.disabled = !queue.length;
    if (running) timer = setTimeout(show, Number(get("pace").value));
  }
  back.onclick = () => {
    pause();
    const [prior, current] = history.splice(-2);
    queue = prior.items.concat(current.items, queue);
    previous = prior.previous;
    step -= 2;
    show();
  };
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
