(() => {
  const progress = document.createElement("div");
  progress.className = "ck-navigation-progress";
  progress.setAttribute("aria-hidden", "true");
  const progressBar = document.createElement("div");
  progressBar.className = "ck-navigation-progress__bar";
  progress.append(progressBar);
  document.documentElement.append(progress);

  const buttonTimers = new WeakMap();

  function clearButtonState(button) {
    const timer = buttonTimers.get(button);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      buttonTimers.delete(button);
    }

    button.removeAttribute("data-ck-processing");
    button.removeAttribute("aria-busy");
    button.querySelector(".ck-loading-spinner")?.remove();
  }

  function scheduleButtonState(button) {
    if (!(button instanceof HTMLButtonElement) || buttonTimers.has(button)) return;

    const timer = window.setTimeout(() => {
      buttonTimers.delete(button);
      if (!button.isConnected || !button.disabled) return;

      button.dataset.ckProcessing = "true";
      button.setAttribute("aria-busy", "true");
      if (!button.querySelector(".ck-loading-spinner")) {
        const spinner = document.createElement("span");
        spinner.className = "ck-loading-spinner";
        spinner.setAttribute("aria-hidden", "true");
        button.append(spinner);
      }
    }, 180);

    buttonTimers.set(button, timer);
  }

  document.addEventListener("click", (event) => {
    if (!(event.target instanceof Element)) return;

    const anchor = event.target.closest("a[href]");
    if (anchor && event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
      const target = anchor.getAttribute("target");
      const destination = new URL(anchor.href, window.location.href);
      const samePage = destination.pathname === window.location.pathname
        && destination.search === window.location.search;

      if (
        destination.origin === window.location.origin
        && !samePage
        && (!target || target.toLowerCase() === "_self")
        && !anchor.hasAttribute("download")
      ) {
        progress.dataset.active = "true";
      }
    }

    const button = event.target.closest("button");
    if (button) scheduleButtonState(button);
  });

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;

    const button = event.submitter || form.querySelector("button[type=submit], input[type=submit]");
    if (button instanceof HTMLButtonElement) scheduleButtonState(button);
  });

  const observer = new MutationObserver((records) => {
    for (const record of records) {
      if (record.attributeName === "disabled" && record.target instanceof HTMLButtonElement && !record.target.disabled) {
        clearButtonState(record.target);
      }
    }
  });

  observer.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["disabled"],
    subtree: true
  });
})();
