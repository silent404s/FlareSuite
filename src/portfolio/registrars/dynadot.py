"""
Dynadot Registrar Adapter (RESTful v1)
"""
from typing import Dict, Any, List
from .base import BaseRegistrar

class DynadotRegistrar(BaseRegistrar):
    BASE_URL = "https://api.dynadot.com/restful/v1"

    def name(self) -> str:
        return "Dynadot"

    def _headers(self) -> Dict[str, str]:
        return {
            "Authorization": f"Bearer {self.api_key}",
            "Accept": "application/json"
        }

    def test_connection(self) -> Dict[str, Any]:
        res = self.http("GET", f"{self.BASE_URL}/domains", headers=self._headers())
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}
        data = res.get("data") or {}
        code = data.get("code")
        if code == 200 or res["status"] == 200:
            return {"ok": True, "message": "Terhubung ke Dynadot."}
        msg = data.get("error", {}).get("description") or data.get("message") or res["body"]
        return {"ok": False, "message": f"Dynadot: {msg}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        domains = []
        page = 1
        limit = 100

        while True:
            res = self.http("GET", f"{self.BASE_URL}/domains", query={"page": page, "limit": limit}, headers=self._headers())
            data = res.get("data") or {}
            if int(data.get("code") or 0) != 200 and res["status"] != 200:
                msg = data.get("error", {}).get("description") or data.get("message") or res["body"]
                raise RuntimeError(f"Dynadot: {msg}")

            payload = data.get("data") or data
            items = []
            if isinstance(payload, dict):
                items = (
                    payload.get("domain_info_list") or
                    payload.get("domainInfo") or
                    payload.get("domains") or
                    payload.get("list") or []
                )
            elif isinstance(payload, list):
                items = payload

            if not items:
                break

            count_page = 0
            for item in items:
                d = item.get("domain") if isinstance(item, dict) and "domain" in item and isinstance(item["domain"], dict) else item
                if not isinstance(d, dict):
                    continue
                name = d.get("name") or d.get("domain_name") or d.get("domainName") or ""
                if not name:
                    continue

                ns_node = d.get("name_servers") or d.get("nameServerSettings") or d.get("ns")
                domains.append({
                    "domain": name,
                    "status": d.get("status") or d.get("domain_status"),
                    "created_date": self.normalize_date(d.get("registration") or d.get("registration_date")),
                    "expiry_date": self.normalize_date(d.get("expiration") or d.get("expiration_date")),
                    "nameservers": self.clean_nameservers(ns_node),
                    "auto_renew": ("auto" in str(d.get("renew_option")).lower()) if d.get("renew_option") else None
                })
                count_page += 1

            if count_page < limit or len(items) < limit:
                break
            page += 1

        return domains
