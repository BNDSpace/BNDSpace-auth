const messages = document.body.dataset

function solve() {
  return new Promise((resolve, reject) => {
    const worker = new Worker("/static/proof.js")
    worker.onmessage = ({ data }) => {
      worker.terminate()
      if (data) resolve(data)
      else reject(new Error(messages.failed))
    }
    worker.onerror = () => {
      worker.terminate()
      reject(new Error(messages.unsupported))
    }
  })
}

for (const form of document.querySelectorAll("form[data-proof]")) {
  form.addEventListener("submit", async event => {
    event.preventDefault()
    if (form.dataset.busy) return
    form.dataset.busy = "1"
    const output = form.querySelector("output:not([data-mail-status])")
    const submit = form.querySelector('[type="submit"]')
    submit.disabled = true
    output.textContent = messages.busy
    try {
      const proof = document.createElement("input")
      proof.type = "hidden"
      proof.name = "proof"
      proof.value = await solve()
      form.append(proof)
      HTMLFormElement.prototype.submit.call(form)
    } catch (error) {
      output.textContent = error.message
      submit.disabled = false
      delete form.dataset.busy
    }
  })
}

for (const button of document.querySelectorAll("[data-send]")) {
  button.addEventListener("click", async () => {
    const form = button.form
    const email = form.elements.email || form.elements.value
    if (!email.reportValidity()) return
    if (form.dataset.purpose === "register") {
      for (const name of ["student_id", "name", "age", "privacy", "terms"]) {
        if (!form.elements.namedItem(name).reportValidity()) return
      }
    }
    const output = form.querySelector("[data-mail-status]")
    button.disabled = true
    output.textContent = messages.busy
    try {
      const body = new URLSearchParams({
        csrf: form.elements.csrf.value, email: email.value,
        purpose: form.dataset.purpose, proof: await solve()
      })
      if (form.dataset.purpose === "register") {
        const fields = new FormData(form)
        for (const key of ["student_id", "name", "age", "privacy", "terms"]) {
          body.set(key, fields.get(key) || "")
        }
      }
      const response = await fetch("/code", { method: "POST", body })
      output.textContent = (await response.json()).message
      if (response.ok) setTimeout(() => button.disabled = false, 60000)
      else button.disabled = false
    } catch {
      output.textContent = messages.mail
      button.disabled = false
    }
  })
}
