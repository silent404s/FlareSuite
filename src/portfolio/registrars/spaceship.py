"""
Spaceship Registrar Adapter
"""
from typing import Dict, Any, List
from .base import BaseRegistrar

class SpaceshipRegistrar(BaseRegistrar):
    BASE_URL = "https://spaceship.dev/api/v1"

    def name(self) -> str:
        return "Spaceship"

    def _headers(self) -> Dict[str, str]:
        return {
            "X-Api-Key": self.api_key,
            "X-Api-Secret": self.api_secret,
            "Accept": "application/json"
        }

    def test_connection(self) -> Dict[str, Any]:
        res = self.http("GET", f"{self.BASE_URL}/domains", query={"take": 1, "skip": 0}, headers=self._headers())
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}
        if res["status"] == 200:
            return {"ok": True, "message": "Terhubung ke Spaceship."}
        msg = res.get("data", {}).get("message") if isinstance(res.get("data"), dict) else res["body"]
        return {"ok": False, "message": f"Spaceship HTTP {res['status']}: {msg}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        domains = []
        skip = 0
        take = 100

        while True:
            res = self.http("GET", f"{self.BASE_URL}/domains", query={"take": take, "skip": skip}, headers=self._headers())
            if res["status"] != 200:
                if res["error"]:
                    raise RuntimeError(f"Spaceship error: {res['error']} - {res['body']}")
                break

            data = res.get("data") or {}
            items = data.get("items", [])
            if not items:
                break

            for d in items:
                name = d.get("name")
                if not name:
                    continue
                ns = d.get("nameservers", {})
                ns_hosts = ns.get("hosts") if isinstance(ns, dict) else ns
                domains.append({
                    "domain": name,
                    "status": d.get("lifecycleStatus") or d.get("status"),
                    "created_date": self.normalize_date(d.get("registrationDate")),
                    "expiry_date": self.normalize_date(d.get("expirationDate")),
                    "nameservers": self.clean_nameservers(ns_hosts),
                    "auto_renew": bool(d.get("autoRenew")) if "autoRenew" in d else None
                })

            total = int(data.get("total", 0))
            skip += take
            if skip >= total or len(items) < take:
                break

        return domains
