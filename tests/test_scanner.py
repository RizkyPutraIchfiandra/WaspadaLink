import pytest

from app.scanner import analyze, levenshtein, registrable_domain


def codes(result):
    return {r["code"] for r in result["reasons"]}


def test_domain_resmi_dianggap_aman():
    result = analyze("https://www.bca.co.id/id/individu/layanan")
    assert result["verdict"] == "aman"
    assert result["score"] == 0
    assert "allowlist" in codes(result)


def test_link_phishing_lengkap_dianggap_bahaya():
    result = analyze("http://bca-verifikasi-akun.xyz/login?hadiah=1")
    assert result["verdict"] == "bahaya"
    assert result["score"] >= 60
    assert {"tld_berisiko", "kata_kunci", "tanpa_https"} <= codes(result)


def test_host_ip_terdeteksi():
    result = analyze("http://192.168.1.10/paket")
    assert "ip_host" in codes(result)


def test_file_apk_ditandai():
    result = analyze("https://drive-paket.top/undangan.apk")
    assert "file_berbahaya" in codes(result)
    assert result["verdict"] in {"waspada", "bahaya"}


def test_trik_userinfo():
    result = analyze("https://bca.co.id@jaminan-paket.click/resi")
    assert "userinfo_trick" in codes(result)


def test_tiruan_brand_satu_huruf():
    result = analyze("https://shoppe.co.id/promo")
    assert "tiruan_brand" in codes(result)


def test_brand_plus_angka():
    result = analyze("https://dana2024.vercel.app/klaim")
    assert "brand_plus_angka" in codes(result)


def test_punycode():
    result = analyze("https://xn--bca-8qa.com/login")
    assert "punycode" in codes(result)


def test_url_bersih_tanpa_temuan():
    result = analyze("https://catatan-harian.dev/tulisan/2026")
    assert result["verdict"] == "aman"
    assert result["score"] == 0
    assert result["reasons"][0]["code"] == "bersih"


def test_skema_selain_http_ditolak():
    with pytest.raises(ValueError):
        analyze("ftp://example.com/download")
    with pytest.raises(ValueError):
        analyze("file:///C:/Users/rizky/undangan.apk")


def test_input_ngawur_tidak_bikin_server_error():
    result = analyze("javascript:alert(1)//")
    assert result["verdict"] == "aman"


def test_kata_kunci_tidak_menangkap_kata_lain():
    # 'pos' dan 'akun' tidak boleh cocok di dalam 'postingan' / 'akuntansi'.
    result = analyze("https://contohblog.randomnotes.dev/postingan/akuntansi")
    assert "kata_kunci" not in codes(result)
    assert "brand_di_path" not in codes(result)
    assert result["verdict"] == "aman"


def test_brand_di_domain_lain():
    result = analyze("https://bca-login-secure.info/")
    assert "brand_di_host" in codes(result)
    assert result["verdict"] == "waspada"
    assert result["score"] >= 40


def test_registrable_domain_multi_level():
    assert registrable_domain("login.bca.co.id") == "bca.co.id"
    assert registrable_domain("a.b.verifikasi.com") == "verifikasi.com"


def test_levenshtein():
    assert levenshtein("bca", "bcaa") == 1
    assert levenshtein("bca", "bca") == 0
    assert levenshtein("shopee", "shoppe") == 1
