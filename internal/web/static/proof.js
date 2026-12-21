// Solve the self-hosted ALTCHA challenge away from the UI thread.
async function solve() {
  const response = await fetch("/challenge")
  if (!response.ok) return null
  const { salt, challenge, algorithm, signature, maxNumber } = await response.json()
  const target = challenge.match(/../g).map(x => parseInt(x, 16))
  const encoder = new TextEncoder()
  for (let number = 0; number <= maxNumber; number++) {
    const hash = new Uint8Array(await crypto.subtle.digest(algorithm, encoder.encode(salt + number)))
    if (target.every((b, i) => hash[i] === b)) {
      return JSON.stringify({ salt, challenge, algorithm, signature, number })
    }
  }
  return null
}
solve().then(result => postMessage(result), () => postMessage(null))
