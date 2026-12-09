const form = document.getElementById("scan-form");
const input = document.getElementById("url");
const button = document.getElementById("submit");
const result = document.getElementById("result");
const errorBox = document.getElementById("error");

const LABELS = {
  aman: "Tidak ada indikator bahaya yang kuat",
  waspada: "Ada pola yang perlu diwaspadai",
  bahaya: "Pola khas tautan phishing",
};

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function clearError() {
  errorBox.hidden = true;
  errorBox.textContent = "";
}

function setBusy(busy) {
  button.disabled = busy;
  button.textContent = busy ? "Memeriksa" : "Periksa";
}

function render(data) {
  const verdict = document.getElementById("result-verdict");
  verdict.textContent = data.verdict;

  document.getElementById("result-host").textContent = data.host;
  document.getElementById("result-score").textContent = String(data.score);
  document.getElementById("result-label").textContent =
    `${LABELS[data.verdict] || "Hasil pemeriksaan"} · ${data.reasons.length} temuan`;

  const list = document.getElementById("result-reasons");
  list.replaceChildren(
    ...data.reasons.map((reason) => {
      const item = document.createElement("li");

      const message = document.createElement("span");
      message.className = "reason-msg";
      message.textContent = reason.message;

      const weight = document.createElement("span");
      weight.className = "reason-weight";
      weight.textContent = reason.weight > 0 ? `+${reason.weight}` : "—";

      const code = document.createElement("span");
      code.className = "reason-code";
      code.textContent = reason.code;

      item.append(message, weight, code);
      return item;
    })
  );

  result.className = `stele ${data.verdict}`;
  result.hidden = false;

  requestAnimationFrame(() => result.classList.add("is-in"));
  document.getElementById("meter-fill").style.width = `${data.score}%`;

  if (window.innerWidth < 721) {
    result.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }
}

async function scan(url) {
  const response = await fetch("/scan", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url }),
  });

  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(body?.detail || "Tautan tidak bisa dibaca.");
  }

  return response.json();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();

  const url = input.value.trim();
  if (!url) {
    showError("Masukkan tautan dulu.");
    input.focus();
    return;
  }

  clearError();
  result.hidden = true;
  result.classList.remove("is-in");
  setBusy(true);

  try {
    render(await scan(url));
  } catch (error) {
    showError(error.message || "Gagal memeriksa tautan. Coba lagi.");
  } finally {
    setBusy(false);
  }
});