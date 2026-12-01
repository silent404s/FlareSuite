"""IndexRadar Google SERP Index Checker Engine.
High-speed, multi-threaded Google indexation verification (site:domain.com)
using headless anti-detect Chromium and optional 2Captcha auto-resolver.
Designed for localhost web server integration with non-blocking supervisor.
"""

import os
import sys
import re
import random
import time
import queue
import threading
import tempfile
import shutil
import subprocess
import traceback
from typing import List, Dict, Any, Optional, Tuple
from urllib.parse import urlparse, quote_plus
import csv
import io

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    SELENIUM_AVAILABLE = True
except ImportError:
    SELENIUM_AVAILABLE = False

from .captcha_service import solve_google_recaptcha


def clean_domain(text: str) -> str:
    """Cleans URLs or text into a clean domain name without protocol, www, path, or query."""
    text = (text or "").strip()
    if not text:
        return ""

    if not text.startswith(("http://", "https://")):
        candidate = "http://" + text
    else:
        candidate = text

    try:
        parsed = urlparse(candidate)
        netloc = parsed.netloc or parsed.path
        if ":" in netloc:
            netloc = netloc.split(":")[0]
        netloc = netloc.strip().strip("/")
        netloc = re.sub(r"[^\w\.-]", "", netloc).lower()
        while netloc.startswith("www."):
            netloc = netloc[4:]
        return netloc
    except Exception:
        clean = text.split("/")[0].strip().lower()
        while clean.startswith("www."):
            clean = clean[4:]
        return clean


def create_headless_driver(proxy: Optional[str] = None) -> Tuple[Any, str]:
    """Creates an anti-detection headless Chromium instance.
    Returns (driver, temp_profile_dir).
    """
    if not SELENIUM_AVAILABLE:
        raise RuntimeError("Selenium tidak terpasang di sistem.")

    chrome_options = Options()
    chrome_options.add_argument("--headless=new")
    chrome_options.add_argument("--disable-gpu")
    chrome_options.add_argument("--no-sandbox")
    chrome_options.add_argument("--disable-dev-shm-usage")
    chrome_options.add_argument("--window-size=1920,1080")
    chrome_options.add_argument("--lang=en-US")
    chrome_options.add_argument("--disable-blink-features=AutomationControlled")
    chrome_options.add_argument("--no-first-run")
    chrome_options.add_argument("--no-default-browser-check")
    chrome_options.add_argument("--disable-extensions")
    chrome_options.add_argument("--disable-background-networking")
    chrome_options.add_argument("--disable-sync")
    chrome_options.add_argument("--disable-default-apps")
    chrome_options.page_load_strategy = "eager"

    temp_profile_dir = tempfile.mkdtemp(prefix="flaresuite_radar_")
    chrome_options.add_argument(f"--user-data-dir={temp_profile_dir}")

    chrome_paths = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for cp in chrome_paths:
        if os.path.isfile(cp):
            chrome_options.binary_location = cp
            break

    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    ]
    chrome_options.add_argument(f"user-agent={random.choice(user_agents)}")
    chrome_options.add_experimental_option("excludeSwitches", ["enable-logging", "enable-automation"])
    chrome_options.add_experimental_option("useAutomationExtension", False)

    if proxy:
        proxy_clean = proxy.strip()
        if not proxy_clean.startswith(("http://", "https://")):
            proxy_clean = "http://" + proxy_clean
        chrome_options.add_argument(f"--proxy-server={proxy_clean}")

    service = Service()
    if os.name == "nt":
        service.creation_flags = subprocess.CREATE_NO_WINDOW

    driver = webdriver.Chrome(service=service, options=chrome_options)
    driver.set_page_load_timeout(15)
    driver.set_script_timeout(10)

    try:
        driver.execute_cdp_cmd(
            "Page.addScriptToEvaluateOnNewDocument",
            {
                "source": """
                    Object.defineProperty(navigator, 'webdriver', {
                        get: () => undefined
                    });
                """
            },
        )
    except Exception:
        pass

    return driver, temp_profile_dir


def parse_google_result(driver: Any, domain: str) -> Tuple[str, str, str]:
    """Analyzes Google SERP for query site:domain.
    Prioritizes actual visible organic links belonging to `domain` inside #rso/#search
    before checking visible body text for un-indexed messages (never matching raw JS/script templates).
    Returns: (status, pages_str, detail_msg)
    """
    try:
        page_source = driver.page_source.lower()
        current_url = driver.current_url.lower()
        clean_dom = clean_domain(domain)

        # 1. Check CAPTCHA / Unusual traffic
        if "unusual traffic" in page_source or "sorry/index" in current_url or "g-recaptcha" in page_source:
            return ("CAPTCHA", "0", "Terdeteksi CAPTCHA Google")

        # 2. Handle Google Consent Form
        if "consent.google.com" in current_url or "before you continue to google" in page_source:
            try:
                consent_btns = driver.find_elements(
                    By.CSS_SELECTOR, "button#L2AGLb, button#W0wltc, form[action*='consent'] button"
                )
                for b in consent_btns:
                    if b.is_displayed():
                        b.click()
                        time.sleep(1.5)
                        break
            except Exception:
                pass

        # 3. Extract visible organic result links belonging to the target domain FIRST
        matched_urls = set()
        try:
            anchor_els = driver.find_elements(By.CSS_SELECTOR, "#rso a[href], #search a[href], div.g a[href]")
            for a in anchor_els:
                href = (a.get_attribute("href") or "").strip()
                if not href or not href.startswith(("http://", "https://")):
                    continue
                host = (urlparse(href).hostname or "").lower()
                if not host or host.endswith("google.com") or host.endswith("googleusercontent.com") or host.endswith("gstatic.com"):
                    continue
                if clean_dom and (host == clean_dom or host.endswith("." + clean_dom)):
                    matched_urls.add(href)
        except Exception:
            pass

        # 4. Read #result-stats if present
        stats_pages = None
        stats_zero = False
        try:
            stats_elements = driver.find_elements(By.ID, "result-stats")
            if stats_elements:
                raw_text = (stats_elements[0].get_attribute("textContent") or "").strip()
                if re.search(r"\b0\s+(results|hasil)\b", raw_text, re.IGNORECASE):
                    stats_zero = True
                else:
                    before_paren = raw_text.split("(")[0]
                    num_match = re.search(r"([\d\.,\s]+)\s*(?:results|hasil)", before_paren, re.IGNORECASE)
                    if num_match:
                        p_str = re.sub(r"\s+", "", num_match.group(1).strip())
                        if p_str and p_str != "0":
                            stats_pages = p_str
        except Exception:
            pass

        # If real organic links for this domain exist on the page, it is definitely INDEXED
        if len(matched_urls) > 0:
            if stats_pages:
                return ("INDEX", stats_pages, f"{stats_pages} hasil ditemukan")
            return ("INDEX", f"{len(matched_urls)}+", f"Ditemukan {len(matched_urls)}+ halaman terindeks")

        if stats_pages and not stats_zero:
            return ("INDEX", stats_pages, f"{stats_pages} hasil ditemukan")

        # 5. Only check VISIBLE body text (not raw page_source JS templates) for un-indexed messages
        visible_text = ""
        try:
            visible_text = (driver.find_element(By.TAG_NAME, "body").text or "").lower()
        except Exception:
            visible_text = ""

        unindex_keywords = [
            "did not match any documents",
            "tidak cocok dengan dokumen",
            "tidak menghasilkan dokumen",
            "no results found for",
            "tidak ada hasil untuk",
            "did not match any search results",
            "penelusuran anda - site:",
            "your search - site:",
        ]
        for kw in unindex_keywords:
            if kw in visible_text:
                return ("NO INDEX", "0", "Tidak ditemukan di indeks Google")

        if stats_zero:
            return ("NO INDEX", "0", "0 Hasil")

        return ("NO INDEX", "0", "Tidak ada hasil organik untuk domain ini")
    except Exception as exc:
        return ("FAILED", "N/A", f"Error analisa: {str(exc)[:50]}")


class IndexRadarSupervisor:
    """Manages background multi-threaded Google index checking for FlareSuite."""

    def __init__(self):
        self.lock = threading.Lock()
        self.is_running = False
        self.is_paused = False
        self.stop_requested = False
        self.task_id = ""
        self.supervisor_thread = None
        self.results: List[Dict[str, Any]] = []
        self.stats = {
            "total": 0,
            "checked": 0,
            "indexed": 0,
            "unindexed": 0,
            "captcha": 0,
            "failed": 0,
        }
        self.active_drivers: List[Any] = []
        self.active_temp_dirs: List[str] = []

    def start(
        self,
        domains: List[str],
        use_captcha: bool = True,
        captcha_key: str = "",
        num_threads: int = 2,
        base_delay: float = 2.0,
        proxies: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        with self.lock:
            if self.is_running:
                if self.supervisor_thread and not self.supervisor_thread.is_alive():
                    self.is_running = False
                else:
                    return {"success": False, "error": "Tugas pengecekan lain sedang berjalan. Klik tombol 'Berhenti' atau 'Reset' jika ingin menghentikan."}

            cleaned = []
            for d in domains:
                c = clean_domain(d)
                if c and c not in [x["domain"] for x in cleaned]:
                    cleaned.append({
                        "id": len(cleaned) + 1,
                        "domain": c,
                        "status": "WAITING",
                        "pages": "-",
                        "details": "Menunggu giliran...",
                        "timestamp": "-",
                    })

            if not cleaned:
                return {"success": False, "error": "Tidak ada domain valid untuk diperiksa."}

            import uuid
            self.task_id = str(uuid.uuid4())
            self.results = cleaned
            self.stats = {
                "total": len(cleaned),
                "checked": 0,
                "indexed": 0,
                "unindexed": 0,
                "captcha": 0,
                "failed": 0,
            }
            self.is_running = True
            self.is_paused = False
            self.stop_requested = False
            self.active_drivers = []
            self.active_temp_dirs = []

        t = threading.Thread(
            target=self._run_supervisor,
            args=(cleaned, use_captcha, captcha_key, num_threads, base_delay, proxies or []),
            daemon=True,
        )
        self.supervisor_thread = t
        t.start()

        return {"success": True, "task_id": self.task_id, "total": len(cleaned)}

    def stop(self) -> None:
        with self.lock:
            self.stop_requested = True
            self.is_paused = False

    def reset(self) -> Dict[str, Any]:
        with self.lock:
            self.stop_requested = True
            self.is_running = False
            self.is_paused = False
            for d in self.active_drivers:
                try:
                    d.quit()
                except Exception:
                    pass
            for td in self.active_temp_dirs:
                try:
                    shutil.rmtree(td, ignore_errors=True)
                except Exception:
                    pass
            self.active_drivers = []
            self.active_temp_dirs = []
            self.results = []
            self.stats = {
                "total": 0,
                "checked": 0,
                "indexed": 0,
                "unindexed": 0,
                "captcha": 0,
                "failed": 0,
            }
        return {"success": True, "reset": True}

    def pause(self) -> None:
        with self.lock:
            self.is_paused = True

    def resume(self) -> None:
        with self.lock:
            self.is_paused = False

    def get_status(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "task_id": self.task_id,
                "is_running": self.is_running,
                "is_paused": self.is_paused,
                "stats": dict(self.stats),
                "results": list(self.results),
            }

    def _run_supervisor(
        self,
        items: List[Dict[str, Any]],
        use_captcha: bool,
        captcha_key: str,
        num_threads: int,
        base_delay: float,
        proxies: List[str],
    ) -> None:
        try:
            work_queue: queue.Queue = queue.Queue()
            for idx, itm in enumerate(items):
                work_queue.put((idx, itm["domain"]))

            num_workers = max(1, min(num_threads, len(items), 6))
            threads = []

            for worker_id in range(num_workers):
                proxy = proxies[worker_id % len(proxies)] if proxies else None
                t = threading.Thread(
                    target=self._worker_loop,
                    args=(worker_id, work_queue, proxy, use_captcha, captcha_key, base_delay, self.task_id),
                    daemon=True,
                )
                threads.append(t)
                t.start()

            for t in threads:
                t.join()
        finally:
            # Cleanup drivers and temp directories
            with self.lock:
                for d in self.active_drivers:
                    try:
                        d.quit()
                    except Exception:
                        pass
                for td in self.active_temp_dirs:
                    try:
                        shutil.rmtree(td, ignore_errors=True)
                    except Exception:
                        pass
                self.active_drivers = []
                self.active_temp_dirs = []
                self.is_running = False
                self.is_paused = False

    def _worker_loop(
        self,
        worker_id: int,
        work_queue: queue.Queue,
        proxy: Optional[str],
        use_captcha: bool,
        captcha_key: str,
        base_delay: float,
        worker_task_id: str = "",
    ) -> None:
        driver = None
        temp_dir = None
        try:
            driver, temp_dir = create_headless_driver(proxy=proxy)
            with self.lock:
                self.active_drivers.append(driver)
                self.active_temp_dirs.append(temp_dir)

            # WARM UP SESSION: Google requires homepage session/cookies to prevent automated direct-search 0-results block
            try:
                driver.get("https://www.google.com")
                time.sleep(random.uniform(1.0, 1.8))
                curr_u = driver.current_url.lower()
                src_u = driver.page_source.lower()
                if "consent.google.com" in curr_u or "before you continue to google" in src_u:
                    consent_btns = driver.find_elements(
                        By.CSS_SELECTOR, "button#L2AGLb, button#W0wltc, form[action*='consent'] button"
                    )
                    for b in consent_btns:
                        if b.is_displayed():
                            b.click()
                            time.sleep(1.0)
                            break
            except Exception:
                pass
        except Exception as exc:
            # Do NOT drain work_queue if other workers may still be alive; just log and exit this worker.
            print(f"[IndexRadar] Worker #{worker_id} gagal inisialisasi browser: {str(exc)[:100]}", file=sys.stderr)
            return

        while not work_queue.empty() and not self.stop_requested:
            while self.is_paused and not self.stop_requested:
                time.sleep(0.5)

            if self.stop_requested or (worker_task_id and self.task_id != worker_task_id):
                break

            try:
                item_idx, domain = work_queue.get_nowait()
            except queue.Empty:
                break

            with self.lock:
                if (worker_task_id and self.task_id != worker_task_id) or item_idx >= len(self.results):
                    work_queue.task_done()
                    break
                self.results[item_idx]["status"] = "CHECKING"
                self.results[item_idx]["details"] = "Membuka pencarian Google..."

            query_str = f"site:{domain}"
            search_url = f"https://www.google.com/search?q={quote_plus(query_str)}&hl=en"
            status, pages, detail = "FAILED", "0", "Unknown"

            try:
                # Prioritize typing into existing search box to avoid Google direct-search bot detection
                typed = False
                try:
                    q_boxes = driver.find_elements(By.NAME, "q")
                    if q_boxes and q_boxes[0].is_displayed():
                        box = q_boxes[0]
                        box.clear()
                        time.sleep(0.2)
                        box.send_keys(query_str)
                        box.send_keys(Keys.ENTER)
                        typed = True
                except Exception:
                    typed = False

                if not typed:
                    driver.get(search_url)
                else:
                    # Wait briefly until URL reflects the new domain query; fallback to direct get if Enter didn't navigate
                    nav_ok = False
                    for _ in range(8):
                        time.sleep(0.35)
                        if domain.lower() in (driver.current_url or "").lower():
                            nav_ok = True
                            break
                    if not nav_ok:
                        driver.get(search_url)

                time.sleep(random.uniform(2.0, 3.0))
                status, pages, detail = parse_google_result(driver, domain)

                # Handle CAPTCHA if detected and 2captcha enabled
                if status == "CAPTCHA" and use_captcha and captcha_key:
                    with self.lock:
                        if (not worker_task_id or self.task_id == worker_task_id) and item_idx < len(self.results):
                            self.results[item_idx]["status"] = "CAPTCHA"
                            self.results[item_idx]["details"] = "Menyelesaikan CAPTCHA..."

                    solved, cap_msg = solve_google_recaptcha(
                        driver=driver,
                        api_key=captcha_key,
                        domain=domain,
                        stop_check_callback=lambda: self.stop_requested,
                    )
                    if solved:
                        time.sleep(2.0)
                        status, pages, detail = parse_google_result(driver, domain)
                    else:
                        status = "CAPTCHA"
                        detail = f"CAPTCHA gagal: {cap_msg}"
            except Exception as exc:
                status = "FAILED"
                pages = "N/A"
                detail = f"Koneksi timeout/error: {str(exc)[:40]}"

            with self.lock:
                if (not worker_task_id or self.task_id == worker_task_id) and item_idx < len(self.results):
                    self.results[item_idx]["status"] = status
                    self.results[item_idx]["pages"] = pages
                    self.results[item_idx]["details"] = detail
                    self.results[item_idx]["timestamp"] = time.strftime("%H:%M:%S")

                    self.stats["checked"] += 1
                    if status == "INDEX":
                        self.stats["indexed"] += 1
                    elif status == "NO INDEX":
                        self.stats["unindexed"] += 1
                    elif status == "CAPTCHA":
                        self.stats["captcha"] += 1
                    else:
                        self.stats["failed"] += 1

            work_queue.task_done()

            # Delay between requests only if more tasks remain
            if not work_queue.empty() and not self.stop_requested:
                delay = base_delay + random.uniform(0.5, 1.5)
                t_end = time.time() + delay
                while time.time() < t_end and not self.stop_requested:
                    time.sleep(0.2)

        try:
            driver.quit()
        except Exception:
            pass


# Singleton supervisor instance
index_radar_supervisor = IndexRadarSupervisor()
