// Run before first paint. Match the BNDSpace theme order and storage key.
(() => {
  const key = "bnd_theme"
  const themes = ["light", "dark", "auto"]
  const system = matchMedia("(prefers-color-scheme: dark)")
  const root = document.documentElement
  let button

  function apply(value) {
    const theme = themes.includes(value) ? value : "auto"
    root.dataset.theme = theme
    root.classList.toggle("dark", theme === "dark" || (theme === "auto" && system.matches))
    if (button) {
      button.title = button.dataset[theme]
      button.setAttribute("aria-label", button.title)
    }
  }

  function read() {
    try {
      return localStorage.getItem(key)
    } catch {
      return "auto"
    }
  }

  apply(read())
  system.addEventListener("change", () => apply(root.dataset.theme))
  window.addEventListener("storage", event => {
    if (event.key === key || event.key === null) apply(read())
  })
  document.addEventListener("DOMContentLoaded", () => {
    button = document.querySelector("[data-theme-toggle]")
    apply(root.dataset.theme)
    button.hidden = false
    button.addEventListener("click", () => {
      const next = themes[(themes.indexOf(root.dataset.theme) + 1) % themes.length]
      apply(next)
      try {
        localStorage.setItem(key, next)
      } catch {
        // Storage may be unavailable in a private browsing session.
      }
    })
  })
})()
