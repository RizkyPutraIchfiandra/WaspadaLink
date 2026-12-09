const API = "http://127.0.0.1:8000/scan";

const out = document.getElementById("out");
const urlLine = document.getElementById("url");

function render(data) {
  const verdict = document.createElement("span");
  verdict.className = "badge";
  verdict.textContent = data.verdict;

  const score = document.createElement("span");
  score.className = "score";
  score.textContent = String(data.score);

  const max = document.createElement("small");
  max.textContent = "/100";
  score.append(max);

  const list = document.createElement("ul");
  for (const reason of data.reasons) {
    const item = document.createElement("li");

    const message = document.createElement("span");
    message.textContent = reason.message;

    const weight = document.createElement("span");
    weight.className = "w";
    weight.textContent = reason.weight > 0 ? `+${reason.weight}` : "—";

    const code = document.createElement("span");
    code.className = "c";
    code.textContent = reason.code;

    item.append(message, weight, code);
    list.append(item);
  }

  out.className = data.verdict;
  out.replaceChildren(verdict, score, list);
}

async function scan() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const url = tab?.url || "";
  urlLine.textContent = url;

  if (!/^https?:/i.test(url)) {
    out.textContent = "Hanya halaman http/https yang bisa diperiksa.";
    return;
  }

  try {
    const response = await fetch(API, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    render(await response.json());
  } catch (error) {
    out.textContent = "API tidak terjangkau. Jalankan server di 127.0.0.1:8000, lalu buka ulang popup.";
  }
}

scan();
