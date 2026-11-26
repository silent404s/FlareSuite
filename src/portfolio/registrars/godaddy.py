"""
GoDaddy Registrar Adapter
"""
from typing import Dict, Any, List
from .base import BaseRegistrar

class GoDaddyRegistrar(BaseRegistrar):
    BASE_URL = "https://api.godaddy.com"

    def name(self) -> str:
        return "GoDaddy"

    def _auth_headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"sso-key {self.api_key}:{self.api_secret}",
            "Accept": "application/json"
        }

    def test_connection(self) -> Dict[str, Any]:
        res = self.http("GET", f"{self.BASE_URL}/v1/domains", query={"limit": 1}, headers=self._auth_headers())
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}
        if res["status"] == 200:
            return {"ok": True, "message": "Terhubung ke GoDaddy."}
        msg = res.get("data", {}).get("message") if isinstance(res.get("data"), dict) else res["body"]
        return {"ok": False, "message": f"GoDaddy HTTP {res['status']}: {msg}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        domains = []
        marker = None

        while True:
            query = {"limit": 1000, "includes": "nameServers"}
            if marker:
                query["marker"] = marker

            res = self.http("GET", f"{self.BASE_URL}/v1/domains", query=query, headers=self._auth_headers())
            if res["status"] != 200:
                if res["status"] != 0 and domains:
                    break
                if res["error"]:
                    raise RuntimeError(f"GoDaddy error: {res['error']} - {res['body']}")
                break

            items = res.get("data")
            if not isinstance(items, list) or not items:
                break

            for d in items:
                domain_name = d.get("domain", "")
                if not domain_name:
                    continue
                domains.append({
                    "domain": domain_name,
                    "status": d.get("status"),
                    "created_date": self.normalize_date(d.get("createdAt")),
                    "expiry_date": self.normalize_date(d.get("expires")),
                    "nameservers": self.clean_nameservers(d.get("nameServers")),
                    "auto_renew": bool(d.get("renewAuto")) if "renewAuto" in d else None
                })

            if len(items) < 1000:
                break
            marker = items[-1].get("domain")
            if not marker:
                break

        return domains
