"""
Domainesia Registrar Adapter
"""
from typing import Dict, Any, List
from .base import BaseRegistrar

class DomainesiaRegistrar(BaseRegistrar):
    def name(self) -> str:
        return "Domainesia"

    def _base_url(self) -> str:
        from urllib.parse import urlparse
        raw = str(self.extra.get("base") or "https://api.domainesia.com").strip()
        if not raw.startswith(("http://", "https://")):
            raw = f"https://{raw}"
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower()
        if parsed.scheme != "https" or not (host == "domainesia.com" or host.endswith(".domainesia.com")):
            return "https://api.domainesia.com"
        return f"https://{host}"

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json"
        }

    def test_connection(self) -> Dict[str, Any]:
        res = self.http("GET", f"{self._base_url()}/v1/domains", query={"limit": 1}, headers=self._headers())
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}
        if 200 <= res["status"] < 300:
            return {"ok": True, "message": "Terhubung ke Domainesia."}
        return {"ok": False, "message": f"Domainesia HTTP {res['status']}: {res['body']}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        res = self.http("GET", f"{self._base_url()}/v1/domains", query={"limit": 1000}, headers=self._headers())
        if res["status"] < 200 or res["status"] >= 300:
            if res["error"]:
                raise RuntimeError(f"Domainesia: {res['error']}")
            return []

        data = res.get("data") or {}
        items = data.get("data") or data.get("domains") or (data if isinstance(data, list) else [])
        domains = []
        for d in items:
            if not isinstance(d, dict):
                continue
            name = d.get("domain") or d.get("name") or ""
            if not name:
                continue
            domains.append({
                "domain": name,
                "status": d.get("status"),
                "created_date": self.normalize_date(d.get("registration_date") or d.get("created_at")),
                "expiry_date": self.normalize_date(d.get("expiry_date") or d.get("expires_at")),
                "nameservers": self.clean_nameservers(d.get("nameservers")),
                "auto_renew": bool(d.get("auto_renew")) if "auto_renew" in d else None
            })
        return domains
