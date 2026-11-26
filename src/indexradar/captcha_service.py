import requests
import time
import re

def check_2captcha_key(api_key: str, timeout: float = 10.0) -> dict:
    """Comprehensive check of 2Captcha API key.
    Returns:
        {
            "valid": bool,
            "balance": Optional[float],
            "message": str,
            "error": Optional[str],
            "code": str
        }
    """
    key = (api_key or "").strip()
    if not key:
        return {
            "valid": False,
            "balance": None,
            "message": "API Key 2Captcha belum diisi",
            "error": "API Key 2Captcha belum diisi",
            "code": "EMPTY_KEY",
        }

    for base_url in ["https://2captcha.com", "https://api.2captcha.com"]:
        try:
            url = f"{base_url}/res.php?key={key}&action=getbalance&json=1"
            resp = requests.get(url, timeout=timeout)
            if resp.status_code != 200:
                continue
            data = resp.json()
            if data.get("status") == 1:
                bal = float(data.get("request", 0.0))
                return {
                    "valid": True,
                    "balance": bal,
                    "message": f"${bal:.2f}",
                    "error": None,
                    "code": "OK",
                }
            else:
                err_code = str(data.get("request", ""))
                err_text = str(data.get("error_text", ""))
                if err_code == "ERROR_KEY_DOES_NOT_EXIST":
                    return {
                        "valid": False,
                        "balance": None,
                        "message": "Key Tidak Ditemukan",
                        "error": "API Key tidak terdaftar di 2Captcha (ERROR_KEY_DOES_NOT_EXIST). Periksa kembali key Anda.",
                        "code": err_code,
                    }
                elif err_code == "ERROR_WRONG_USER_KEY":
                    return {
                        "valid": False,
                        "balance": None,
                        "message": "Format Key Salah",
                        "error": "Format API Key salah. 2Captcha key harus berupa 32 karakter hexadecimal.",
                        "code": err_code,
                    }
                elif err_code == "ERROR_ZERO_BALANCE":
                    return {
                        "valid": True,
                        "balance": 0.0,
                        "message": "$0.00 (Habis)",
                        "error": "Saldo 2Captcha Anda habis ($0.00). Silakan top up akun 2Captcha.",
                        "code": err_code,
                    }
                elif "IP_NOT_ALLOWED" in err_code:
                    return {
                        "valid": False,
                        "balance": None,
                        "message": "IP Dibatasi",
                        "error": "IP komputer Anda tidak diizinkan di pengaturan whitelist 2Captcha.",
                        "code": err_code,
                    }
                return {
                    "valid": False,
                    "balance": None,
                    "message": f"Error: {err_code}",
                    "error": err_text or f"2Captcha mengembalikan status: {err_code}",
                    "code": err_code,
                }
        except Exception:
            continue

    return {
        "valid": False,
        "balance": None,
        "message": "Koneksi Gagal",
        "error": "Gagal terhubung ke server 2Captcha. Periksa koneksi internet atau DNS Anda.",
        "code": "NETWORK_ERROR",
    }


def get_2captcha_balance(api_key, timeout=10):
    """Mengambil saldo akun 2Captcha."""
    res = check_2captcha_key(api_key, timeout=timeout)
    return res.get("balance") if res.get("valid") else None

def solve_google_recaptcha(driver, api_key, domain, status_callback=None, stop_check_callback=None):
    """
    Mendeteksi dan memecahkan reCAPTCHA v2 Google menggunakan API 2Captcha.
    """
    if not api_key:
        return False, "API Key 2Captcha belum diisi"

    def log(msg):
        if status_callback:
            status_callback(msg)

    try:
        log(f"[2Captcha] Mendeteksi parameter CAPTCHA untuk {domain}...")
        sitekey = None
        data_s = None

        # 1. Cek di elemen div.g-recaptcha
        try:
            from selenium.webdriver.common.by import By
            recaptcha_els = driver.find_elements(By.CSS_SELECTOR, "div.g-recaptcha")
            if recaptcha_els:
                sitekey = recaptcha_els[0].get_attribute("data-sitekey")
                data_s = recaptcha_els[0].get_attribute("data-s")

            # 2. Cek di iframe reCAPTCHA
            if not sitekey:
                iframes = driver.find_elements(By.CSS_SELECTOR, "iframe[src*='recaptcha']")
                for ifr in iframes:
                    src = ifr.get_attribute("src") or ""
                    k_m = re.search(r'[?&]k=([^&]+)', src)
                    if k_m:
                        sitekey = k_m.group(1)
                    s_m = re.search(r'[?&]s=([^&]+)', src)
                    if s_m:
                        data_s = s_m.group(1)
                    if sitekey:
                        break
        except Exception:
            pass

        # 3. Fallback Regex di page_source
        if not sitekey:
            ps = driver.page_source
            k_m = re.search(r'data-sitekey=["\']([^"\']+)["\']', ps)
            if k_m:
                sitekey = k_m.group(1)
            s_m = re.search(r'data-s=["\']([^"\']+)["\']', ps)
            if s_m:
                data_s = s_m.group(1)

        if not sitekey:
            return False, "Gagal mendeteksi data-sitekey reCAPTCHA Google"

        # Kirim task ke 2Captcha in.php
        in_payload = {
            "key": api_key.strip(),
            "method": "userrecaptcha",
            "googlekey": sitekey,
            "pageurl": driver.current_url,
            "json": 1
        }
        if data_s:
            in_payload["data-s"] = data_s

        log(f"[2Captcha] Mengirim request pemecahan CAPTCHA ({domain})...")
        in_resp = requests.post("https://2captcha.com/in.php", data=in_payload, timeout=20).json()

        if in_resp.get("status") != 1:
            return False, f"2Captcha Error: {in_resp.get('request')}"

        req_id = in_resp.get("request")
        log(f"[2Captcha] Task #{req_id}: Menunggu pemrosesan token...")

        # Polling hasil (maks 120 detik)
        start_poll = time.time()
        for _ in range(25):
            if stop_check_callback and stop_check_callback():
                return False, "Dibatalkan oleh pengguna"

            time.sleep(5)
            elapsed = int(time.time() - start_poll)
            log(f"[2Captcha] Memecahkan CAPTCHA ({elapsed}d)...")

            res_url = f"https://2captcha.com/res.php?key={api_key.strip()}&action=get&id={req_id}&json=1"
            res_resp = requests.get(res_url, timeout=15).json()

            if res_resp.get("status") == 1:
                token = res_resp.get("request")
                log(f"[2Captcha] Solusi didapat! Menyuntikkan token...")

                # Inject token ke response form Google
                driver.execute_script("""
                    var token = arguments[0];
                    var el = document.getElementById('g-recaptcha-response');
                    if (!el) {
                        el = document.createElement('textarea');
                        el.id = 'g-recaptcha-response';
                        el.name = 'g-recaptcha-response';
                        document.body.appendChild(el);
                    }
                    el.innerHTML = token;
                    el.value = token;
                    el.style.display = 'block';

                    var form = document.getElementById('captcha-form') || 
                               document.querySelector('form[action*="sorry"]') || 
                               document.querySelector('form[action*="index"]') || 
                               document.querySelector('form');
                    if (form) {
                        form.submit();
                    }
                """, token)

                time.sleep(4)
                return True, "CAPTCHA berhasil diselesaikan"

            if res_resp.get("request") != "CAPCHA_NOT_READY":
                return False, f"2Captcha gagal: {res_resp.get('request')}"

        return False, "2Captcha Timeout (120 detik)"

    except Exception as e:
        return False, f"Kesalahan 2Captcha: {str(e)[:40]}"
