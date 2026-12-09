"""Penilai risiko link scam. Sengaja berbasis aturan supaya alasannya bisa ditampilkan,
bukan cuma angka skor.

shortcut: v1 memakai heuristik tanpa model, cukup untuk link scam yang polanya jelas;
ganti ke model kalau dataset berlabel sudah terkumpul.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, unquote

# Domain sah: kalau host cocok, langsung dianggap aman.
ALLOWLIST = {
    "github.com", "gitlab.com", "google.com", "youtube.com", "wikipedia.org",
    "microsoft.com", "apple.com", "instagram.com", "facebook.com", "whatsapp.com",
    "tokopedia.com", "shopee.co.id", "lazada.co.id", "blibli.com", "bukalapak.com",
    "gojek.com", "grab.com", "traveloka.com", "tiket.com",
    "bca.co.id", "klikbca.com", "bni.co.id", "bri.co.id", "mandiri.co.id",
    "btn.co.id", "cimbniaga.co.id", "jenius.com", "blu.co.id",
    "jne.co.id", "jnt.co.id", "sicepat.com", "anteraja.id",
    "kominfo.go.id", "kemendikbud.go.id", "pajak.go.id", "bpjs-kesehatan.go.id",
    "binus.ac.id", "binus.edu", "vercel.com",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "rest", "fit", "icu", "buzz",
    "cam", "sbs", "cfd", "quest", "monster", "lol", "autos", "bond", "gq",
    "tk", "ml", "ga", "cf", "work", "kim", "loan", "vip", "online", "site",
    "info", "biz", "fun", "space", "store", "shop", "live", "pro", "cc", "ws",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "s.id", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "shorturl.at", "bit.do", "rebrand.ly", "linktr.ee", "surl.li",
}

# key = nama brand yang sering ditiru, value = domain resminya.
BRANDS = {
    "bca": "bca.co.id", "bni": "bni.co.id", "bri": "bri.co.id",
    "mandiri": "mandiri.co.id", "bjb": "bjb.co.id", "permata": "permatabank.com",
    "ovo": "ovo.id", "gopay": "gojek.com", "dana": "dana.id", "linkaja": "linkaja.id",
    "shopee": "shopee.co.id", "tokopedia": "tokopedia.com", "lazada": "lazada.co.id",
    "bukalapak": "bukalapak.com", "jne": "jne.co.id", "jnt": "jnt.co.id",
    "sicepat": "sicepat.com", "anteraja": "anteraja.id", "pos": "posindonesia.co.id",
    "telkomsel": "telkomsel.com", "indosat": "indosat.com", "xl": "xl.co.id",
    "whatsapp": "whatsapp.com", "telegram": "telegram.org", "instagram": "instagram.com",
    "netflix": "netflix.com", "steam": "steampowered.com", "danaa": "dana.id",
}

SCAM_KEYWORDS = {
    "login", "signin", "verifikasi", "verif", "konfirmasi", "akun", "password",
    "hadiah", "bonus", "klaim", "undian", "pulsa", "gratis", "transfer", "resi",
    "paket", "kurir", "undangan", "bantuan", "layanan", "pajak", "vaksin",
    "kemenkes", "pemenang", "cashback", "refund", "blokir", "pemulihan",
}

FREE_HOSTS = (
    "vercel.app", "netlify.app", "github.io", "blogspot.com", "weebly.com",
    "wixsite.com", "000webhostapp.com", "herokuapp.com", "pages.dev",
)

MULTI_LEVEL_SUFFIXES = (
    "co.id", "ac.id", "go.id", "or.id", "web.id", "my.id", "sch.id", "net.id",
    "biz.id", "co.uk", "com.au", "co.jp",
)

DANGEROUS_FILE = re.compile(
    r"\.(apk|exe|scr|msi|bat|cmd|vbs|jar|hta|iso)(\?|#|$)", re.IGNORECASE
)

VERDICT_THRESHOLDS = ((60, "bahaya"), (20, "waspada"))


def registrable_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_allowed(host: str) -> bool:
    return any(host == d or host.endswith("." + d) for d in ALLOWLIST)


def find_terms(terms, haystack: str) -> list[str]:
    """Cocokkan kata utuh, supaya 'pos' tidak menangkap 'postingan'."""
    return [t for t in terms if re.search(rf"(?<![a-z]){re.escape(t)}(?![a-z])", haystack)]


def analyze(url: str) -> dict:
    """Ubah satu URL menjadi skor 0-100, verdict, dan daftar alasan."""
    raw = url.strip()
    if not raw:
        raise ValueError("URL kosong")

    parsed = urlsplit(raw if "://" in raw else "http://" + raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Hanya URL http/https yang bisa diperiksa")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("URL tidak punya host yang bisa dibaca")

    https = parsed.scheme.lower() == "https"
    path_query = unquote((parsed.path or "") + "?" + (parsed.query or "")).lower()
    reasons: list[dict] = []

    def add(weight: int, code: str, message: str) -> None:
        reasons.append({"code": code, "message": message, "weight": weight})

    if is_allowed(host):
        return _result(url, host, https, 0, [{"code": "allowlist",
                       "message": f"{host} ada di daftar domain tepercaya", "weight": 0}], )

    try:
        ipaddress.ip_address(host)
        is_ip = True
        add(30, "ip_host", "Host berupa alamat IP, bukan nama domain")
    except ValueError:
        is_ip = False

    if not host.isascii() or "xn--" in host:
        add(20, "punycode", "Domain memakai karakter non-ASCII (indikasi homoglyph)")

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        add(15, "tld_berisiko", f"TLD .{tld} sering dipakai kampanye phishing")

    try:
        port = parsed.port
    except ValueError:
        port = None
        add(10, "port_tidak_valid", "Bagian port tidak valid")

    if port and port not in (80, 443):
        add(10, "port_tidak_biasa", f"Memakai port {port}, bukan 80/443")

    if parsed.username or "@" in raw.split("://", 1)[-1].split("/")[0]:
        add(20, "userinfo_trick", "Ada karakter @ di bagian host, trik menyamarkan domain asli")

    if not https:
        add(5, "tanpa_https", "Tidak memakai HTTPS")

    if len(raw) > 90:
        add(8, "url_panjang", f"URL panjang ({len(raw)} karakter)")

    labels = [] if is_ip else host.split(".")
    if len(labels) >= 4:
        add(10, "subdomain_berlebih", f"Subdomain berlapis ({len(labels)} label) untuk menutupi domain")

    core = "" if is_ip else registrable_domain(host)
    if core.count("-") >= 3:
        add(8, "banyak_hyphen", "Domain penuh tanda hubung")

    if sum(ch.isdigit() for ch in core) >= 4:
        add(10, "angka_domain", "Domain berisi banyak angka")

    if host in SHORTENERS:
        add(12, "shortener", "Link pendek menyembunyikan tujuan sebenarnya")

    if DANGEROUS_FILE.search(raw):
        add(30, "file_berbahaya", "Mengarah ke file yang bisa dijalankan (.apk/.exe dan sejenisnya)")

    if any(host == free or host.endswith("." + free) for free in FREE_HOSTS):
        add(6, "host_gratis", "Hosting gratis, tempat umum untuk halaman tiruan")

    # Tiruan nama brand: beda satu huruf, atau brand + angka.
    for brand, official in BRANDS.items():
        if host == official or host.endswith("." + official) or len(brand) < 3:
            continue
        for label in labels[:-1]:
            if label == brand:
                continue
            if levenshtein(label, brand) == 1:
                add(30, "tiruan_brand", f"Domain mirip '{brand}' (resminya {official})")
                break
            if label.startswith(brand) and label[len(brand):].isdigit():
                add(20, "brand_plus_angka", f"'{brand}' ditambah angka, pola umum phishing")
                break

    keyword_hits = sorted(set(find_terms(SCAM_KEYWORDS, host)) |
                          set(find_terms(SCAM_KEYWORDS, path_query)))
    if keyword_hits:
        shown = keyword_hits[:3]
        add(8 * len(shown), "kata_kunci",
            "Mengandung kata pemicu: " + ", ".join(f"'{k}'" for k in shown))

    # Nama brand resmi dipakai di domain yang bukan miliknya.
    in_host = sorted(b for b in find_terms(BRANDS, host) if len(b) >= 3)
    if in_host:
        add(25, "brand_di_host", f"Nama brand '{in_host[0]}' dipakai di domain lain")

    leaked = sorted(b for b in find_terms(BRANDS, path_query) if len(b) >= 3)
    if leaked:
        add(20, "brand_di_path", f"Nama brand '{leaked[0]}' muncul di URL domain lain")

    score = min(100, sum(r["weight"] for r in reasons))
    if not reasons:
        reasons.append({"code": "bersih", "message": "Tidak ada indikator berbahaya",
                        "weight": 0})

    return _result(url, host, https, score, reasons)


def _result(url: str, host: str, https: bool, score: int, reasons: list[dict]) -> dict:
    verdict = next((name for limit, name in VERDICT_THRESHOLDS if score >= limit), "aman")
    reasons.sort(key=lambda r: r["weight"], reverse=True)
    return {
        "url": url,
        "host": host,
        "https": https,
        "score": score,
        "verdict": verdict,
        "reasons": reasons,
    }
