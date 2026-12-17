document.querySelectorAll('[data-review]').forEach(button => {
  button.onclick = async () => {
    const status = button.nextElementSibling, links = status.nextElementSibling;
    button.disabled = true;
    status.textContent = 'Reviewing case metadata locally…';
    links.replaceChildren();
    try {
      const response = await fetch(button.dataset.review, {method:'POST'});
      const data = await response.json();
      if (!response.ok) throw Error();
      status.textContent = data.review;
      for (const id of data.ids) {
        const link = document.createElement('a');
        link.href = button.dataset.review.replace('/ntfs-review', '/ntfs/' + id);
        link.textContent = 'Record #' + id;
        links.append(link);
      }
    } catch {
      status.textContent = 'Review unavailable. Check that Ollama is running with qwen3:4b installed and retry. Isolation Forest scores are unchanged.';
    } finally { button.disabled = false; }
  };
});