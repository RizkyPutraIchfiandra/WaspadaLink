from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_scan_phishing():
    response = client.post("/scan", json={"url": "http://bca-verifikasi.xyz/login"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] in {"waspada", "bahaya"}
    assert body["reasons"]


def test_scan_url_kosong_ditolak():
    assert client.post("/scan", json={"url": " "}).status_code == 422


def test_demo_page():
    response = client.get("/")
    assert response.status_code == 200
    assert "WaspadaLink" in response.text


def test_aset_statis_tersedia():
    assert client.get("/static/style.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200
