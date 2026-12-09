<div align="center">

<img src="docs/media/banner.svg" alt="WaspadaLink — periksa tautan sebelum kau percaya" width="100%" />

<br />

<img src="docs/media/logo.svg" alt="Ikon WaspadaLink" width="96" />

# WaspadaLink

**Skor selalu disertai alasan.**

Tempel link yang mencurigakan, lalu lihat skor risiko 0–100 beserta butir yang membuatnya berisiko. Dibuat untuk pola scam yang beredar di Indonesia: kurir palsu, undangan pernikahan berisi APK, klaim hadiah, dan link verifikasi akun bank.

![FastAPI](https://img.shields.io/badge/FastAPI-0.136-009688?logo=fastapi&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Chrome](https://img.shields.io/badge/Chrome-MV3-4285F4?logo=googlechrome&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-20%20passing-2f6f57?logo=pytest&logoColor=white)
![Vercel](https://img.shields.io/badge/Vercel-deployed-000000?logo=vercel&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-FFD600)

<br />

### [▶ Coba di browser](https://waspadalink.vercel.app)

Tanpa akun, tanpa instalasi. Ekstensi Chrome opsional.

</div>

---

## Yang bisa kamu lakukan

- **Periksa satu tautan:** tempel URL, dapatkan skor 0–100 dengan verdict `aman`, `waspada`, atau `bahaya`.
- **Lihat alasan di balik skor:** setiap poin berasal dari sinyal yang bisa dibaca, misalnya `brand_di_host +25` atau `tld_berisiko +15`.
- **Kenali pola khas Indonesia:** nama bank dan ekspedisi yang ditiru, kata pemicu seperti `verifikasi` dan `resi`, serta file `.apk` yang dikirim lewat link.
- **Cek dari tab yang sedang dibuka:** ekstensi Chrome mengirim URL tab aktif ke API, tanpa membaca isi halaman.
- **Pakai dari skrip:** endpoint JSON yang sama bisa dipanggil dengan `curl` atau klien apa pun.
- **Jalankan sendiri:** Dockerfile dan `vercel.json` sudah ada, jadi deploy tidak perlu menulis konfigurasi ulang.

## Tampilan

<table>
  <tr>
    <td width="50%"><img src="docs/media/home.png" alt="Halaman utama WaspadaLink dengan kolom pemeriksaan tautan" /></td>
    <td width="50%"><img src="docs/media/result.png" alt="Hasil pemeriksaan: skor 74, verdict bahaya, dan empat alasan" /></td>
  </tr>
  <tr>
    <td><b>Halaman utama</b><br />Tempel tautan, lalu periksa. Penilaian hanya dari bentuk URL.</td>
    <td><b>Hasil pemeriksaan</b><br />Skor, verdict, dan setiap sinyal yang menyumbang poin.</td>
  </tr>
</table>

## Cara kerja skor

Aturannya sengaja berbasis aturan (rule-based), bukan model, supaya setiap poin punya alasan yang bisa ditampilkan dan diuji.

```text
score 74/100  bahaya  bca.co.id.verifikasi-akun.click
  +25  brand_di_host        Nama brand 'bca' dipakai di domain lain
  +24  kata_kunci          Mengandung kata pemicu: 'akun', 'hadiah', 'login'
  +15  tld_berisiko        TLD .click sering dipakai kampanye phishing
  +10  subdomain_berlebih  Subdomain berlapis (5 label) untuk menutupi domain
```

| Bobot | Sinyal |
| ---: | :--- |
| 30 | Host berupa IP, file `.apk/.exe/.scr` dan sejenisnya, domain tiruan brand (beda satu huruf) |
| 25 | Nama brand resmi muncul di domain yang bukan miliknya |
| 20 | `@` di bagian host, karakter non-ASCII/punycode, brand + angka (`dana2024`) |
| 15 | TLD yang sering dipakai phishing (`.xyz`, `.click`, `.top`, `.info`, dan sejenisnya) |
| 12 | Link shortener |
| 10 | Port tidak biasa, subdomain berlapis, domain penuh angka |
| 8 | Kata pemicu (`verifikasi`, `klaim`, `hadiah`, `resi`, `undangan`, ...) |
| 6 | Hosting gratis (`vercel.app`, `netlify.app`, `blogspot.com`) |
| 5 | Tidak memakai HTTPS |

| Skor | Verdict |
| ---: | :--- |
| `< 20` | `aman` |
| `20–59` | `waspada` |
| `>= 60` | `bahaya` |

Domain di `ALLOWLIST` langsung dianggap aman, misalnya `bca.co.id`, `tokopedia.com`, `jne.co.id`, dan `binus.ac.id`. Daftarnya ada di `app/scanner.py` dan sengaja mudah diedit.

## API

| Endpoint | Fungsi |
| :--- | :--- |
| `POST /scan` | Menilai satu URL, mengembalikan skor, verdict, dan daftar alasan |
| `GET /health` | Health check untuk Docker dan uptime monitor |
| `GET /docs` | Dokumentasi interaktif dari FastAPI |

```bash
curl -X POST https://waspadalink.vercel.app/scan \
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

Input dibatasi 3–2048 karakter. Skema selain `http/https` ditolak dengan `422`.

## Ekstensi Chrome

1. Buka `chrome://extensions`, aktifkan **Developer mode**, klik **Load unpacked**, pilih folder `extension/`.
2. Buka tab sembarang, klik ikon WaspadaLink.

Ekstensi memanggil API publik `https://waspadalink.vercel.app/scan`. Untuk server lokal, ubah `API` di `extension/popup.js` menjadi `http://127.0.0.1:8000/scan` dan sesuaikan `host_permissions` di `extension/manifest.json`. Izin yang diminta hanya `activeTab`, `tabs`, dan host API di atas — tanpa content script dan tanpa kode remote.

## Jalankan lokal

Butuh **Python 3.12+** untuk menjalankan langsung, atau **Docker** kalau tidak ingin memasang Python.

### 1. Pasang dependensi

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
```

### 2. Jalankan server

```bash
uvicorn app.main:app --reload
```

Halaman demo ada di <http://127.0.0.1:8000>, dokumentasi API di <http://127.0.0.1:8000/docs>.

### 3. Atau pakai Docker

```bash
docker build -t waspadalink .
docker run -p 8000:8000 waspadalink
```

## Struktur repo

```text
.
├── app/
│   ├── scanner.py               mesin penilai: ekstraksi fitur URL, skor, dan alasan
│   ├── main.py                  API FastAPI, endpoint /scan dan /health
│   └── static/                  halaman demo (HTML, CSS, JS) tanpa framework
├── extension/                   ekstensi Chrome Manifest V3
├── tests/                       20 test untuk mesin penilai dan API
├── scripts/make_og.py           pembuat gambar pratinjau sosial
├── docs/media/                  banner, logo, dan tangkapan layar untuk README
├── Dockerfile                   image python:3.12-slim, jalan sebagai user non-root
├── vercel.json                  preset FastAPI, region sin1
└── .github/workflows/ci.yml     pytest di setiap push dan PR
```

## Test

```bash
python -m pytest -q
```

CI menjalankannya otomatis di Python 3.12 pada setiap push ke `main` dan setiap pull request.

## Keamanan dan batasan

- Penilai ini **tidak pernah** membuka URL yang dikirim. Semua keputusan diambil dari bentuk string URL, jadi tidak ada risiko SSRF dan tidak ada permintaan keluar dari server.
- Halaman demo dan popup ekstensi merender data API dengan `textContent`/`createElement`, bukan `innerHTML`, supaya teks dari URL tidak bisa menjadi HTML atau script.
- `CORSMiddleware` dibuka `*` agar ekstensi bisa memanggil API saat pengembangan lokal. Kalau dipublikasikan lebih luas, batasi origin dan tambahkan rate limit di reverse proxy — aplikasi ini belum punya rate limit sendiri.
- Ini heuristik, bukan jaminan. False positive bisa terjadi (misalnya homepage pribadi di `vercel.app` mendapat 6 poin), dan link scam yang sangat rapi bisa lolos. Jangan jadikan satu-satunya pertahanan.
- Daftar brand dan TLD perlu diperbarui manual; perubahan pola scam tidak otomatis terikuti.

## Rencana lanjutan

- [ ] Dataset berlabel (PhishTank, URLhaus, laporan komunitas), lalu jadikan heuristik sebagai fitur model
- [ ] Cache hasil dan rate limit per IP
- [ ] Pemeriksaan domain: umur domain, riwayat DNS, sertifikat TLS
- [ ] Endpoint batch untuk memeriksa banyak link sekaligus

## Lisensi

[MIT](LICENSE)
