# WaspadaLink

Penilai risiko link scam untuk konteks Indonesia: kurir palsu, undangan pernikahan berisi APK, klaim hadiah, dan link verifikasi akun bank.

Demo langsung: <https://waspadalink.vercel.app>

Bedanya dengan situs cek link biasa: setiap skor selalu disertai alasannya. Kamu tidak cuma dapat angka 74, tapi tahu bahwa domainnya meniru `bca`, memakai TLD `.click`, dan menyuruh login.

```
score 74/100  bahaya  bca.co.id.verifikasi-akun.click
  - brand_di_host    Nama brand 'bca' dipakai di domain lain
  - tld_berisiko     TLD .click sering dipakai kampanye phishing
  - subdomain_berlebih  Subdomain berlapis (5 label) untuk menutupi domain
  - kata_kunci       Mengandung kata pemicu 'verifikasi'
```

## Isi repo

| Path | Fungsi |
| :--- | :--- |
| `app/scanner.py` | Mesin penilai: ekstraksi fitur URL + skor + alasan |
| `app/main.py` | API FastAPI, endpoint `/scan` dan `/health`, penyaji halaman demo |
| `app/static/` | Halaman demo (HTML, CSS, JS) tanpa framework |
| `extension/` | Ekstensi Chrome (Manifest V3) untuk cek tab aktif |
| `tests/` | 20 test untuk mesin penilai dan API |
| `scripts/make_og.py` | Pembuat gambar pratinjau sosial `og.png` (jalankan manual) |
| `.github/workflows/ci.yml` | Jalankan test di setiap push dan PR |

## Jalankan

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

Buka <http://127.0.0.1:8000> untuk halaman demo, atau <http://127.0.0.1:8000/docs> untuk dokumentasi API.

![Pratinjau halaman demo](docs/preview.png)

Docker:

```bash
docker build -t waspadalink .
docker run -p 8000:8000 waspadalink
```

## API

```bash
curl -X POST http://127.0.0.1:8000/scan \
  -H "content-type: application/json" \
  -d '{"url":"http://bca-verifikasi-akun.xyz/login?hadiah=1"}'
```

```json
{
  "url": "http://bca-verifikasi-akun.xyz/login?hadiah=1",
  "host": "bca-verifikasi-akun.xyz",
  "https": false,
  "score": 69,
  "verdict": "bahaya",
  "reasons": [
    { "code": "brand_di_host", "message": "Nama brand 'bca' dipakai di domain lain", "weight": 25 },
    { "code": "tld_berisiko", "message": "TLD .xyz sering dipakai kampanye phishing", "weight": 15 }
  ]
}
```

Skor 0–100, dibatasi di 100. Verdict: `< 20` aman, `20–59` waspada, `>= 60` bahaya.

## Sinyal yang dinilai

| Bobot | Sinyal |
| :--- | :--- |
| 30 | Host berupa IP, file `.apk/.exe/.scr` dan sejenisnya, domain tiruan brand (beda satu huruf) |
| 25 | Nama brand resmi muncul di domain yang bukan miliknya |
| 20 | `@` di bagian host, karakter non-ASCII/punycode, brand + angka (`dana2024`) |
| 15 | TLD yang sering dipakai phishing (`.xyz`, `.click`, `.top`, `.info`, dan sejenisnya) |
| 12 | Link shortener |
| 10 | Port tidak biasa, subdomain berlapis, domain penuh angka |
| 8 | Kata pemicu (`verifikasi`, `klaim`, `hadiah`, `resi`, `undangan`, ...) |
| 6 | Hosting gratis (`vercel.app`, `netlify.app`, `blogspot.com`) |
| 5 | Tidak memakai HTTPS |

Domain yang ada di `ALLOWLIST` langsung dianggap aman, misalnya `bca.co.id`, `tokopedia.com`, `jne.co.id`, dan `binus.ac.id`. Daftar itu ada di `app/scanner.py` dan sengaja mudah diedit.

## Ekstensi Chrome

1. Buka `chrome://extensions`, aktifkan **Developer mode**, klik **Load unpacked**, pilih folder `extension/`.
2. Buka tab sembarang, klik ikon WaspadaLink.

Ekstensi memanggil API publik `https://waspadalink.vercel.app/scan`. Untuk memakai server lokal, ubah `API` di `extension/popup.js` menjadi `http://127.0.0.1:8000/scan` dan sesuaikan `host_permissions` di `extension/manifest.json`. Izin yang diminta hanya `activeTab`, `tabs`, dan host API di atas, tanpa content script dan tanpa kode remote.

## Test

```bash
python -m pytest -q
```

CI menjalankannya otomatis di Python 3.12.

## Keamanan dan batasan

- Penilai ini **tidak pernah** membuka URL yang dikirim. Semua keputusan diambil dari bentuk string URL, jadi tidak ada risiko SSRF dan tidak ada permintaan keluar dari server.
- Input dibatasi 2048 karakter dan divalidasi; skema selain `http/https` ditolak dengan 422.
- Halaman demo dan popup ekstensi merender data API dengan `textContent`/`createElement`, bukan `innerHTML`, supaya teks dari URL tidak bisa menjadi HTML atau script.
- `CORSMiddleware` dibuka `*` supaya ekstensi bisa memanggil API saat pengembangan lokal. Kalau dipublikasikan, batasi origin dan tambahkan rate limit di reverse proxy, karena crate ini belum punya rate limit sendiri.
- Ini heuristik, bukan jaminan. False positive mungkin terjadi (contohnya homepage pribadi di `vercel.app` mendapat 6 poin), dan link scam yang sangat rapi bisa lolos. Jangan jadikan satu-satunya pertahanan.
- Daftar brand dan TLD perlu diperbarui manual. Perubahan pola scam tidak otomatis terikuti.

## Rencana lanjutan

- Dataset berlabel (PhishTank, URLhaus, laporan komunitas) lalu ganti heuristik dengan model, simpan heuristik sebagai fitur.
- Cache hasil dan rate limit per IP.
- Pemeriksaan domain: umur domain, riwayat DNS, sertifikat TLS.
- Endpoint batch untuk memeriksa banyak link sekaligus.
