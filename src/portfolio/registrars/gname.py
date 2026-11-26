"""
Gname Registrar Adapter (MD5 Signed Request)
"""
import time
import hashlib
from typing import Dict, Any, List
from .base import BaseRegistrar

class GnameRegistrar(BaseRegistrar):
    def name(self) -> str:
        return "Gname"

    def _base_url(self) -> str:
        url = str(self.extra.get("base") or "https://api.gname.com").strip()
        if not url.startswith("http"):
            url = f"https://{url}"
        return url.rstrip('/')

    def _signed_params(self, params: Dict[str, Any]) -> Dict[str, Any]:
        p = dict(params)
        p["appid"] = self.api_key
        p["timestamp"] = str(int(time.time()))

        # Sort keys
        sorted_keys = sorted(p.keys())
        concat = "".join(f"{k}{p[k]}" for k in sorted_keys)
        sign_str = concat + self.api_secret
        p["sign"] = hashlib.md5(sign_str.encode("utf-8")).hexdigest().upper()
        return p

    def test_connection(self) -> Dict[str, Any]:
        body = self._signed_params({"page": 1, "pagesize": 1})
        res = self.http("POST", f"{self._base_url()}/api/v1/domain/list", body=body)
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}

        data = res.get("data") or {}
        code = data.get("code")
        if code in (1, "1", 200, "200"):
            return {"ok": True, "message": "Terhubung ke Gname."}
        msg = data.get("msg") or data.get("message") or res["body"]
        return {"ok": False, "message": f"Gname: {msg}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        domains = []
        page = 1

        while True:
            body = self._signed_params({"page": page, "pagesize": 100})
            res = self.http("POST", f"{self._base_url()}/api/v1/domain/list", body=body)
            data = res.get("data") or {}
            list_node = data.get("data", {}).get("list") if isinstance(data.get("data"), dict) else data.get("data")
            if not list_node or not isinstance(list_node, list):
                break

            for d in list_node:
                if not isinstance(d, dict):
                    continue
                name = d.get("domain") or d.get("domainName") or ""
                if not name:
                    continue
                domains.append({
                    "domain": name,
                    "status": d.get("status"),
                    "created_date": self.normalize_date(d.get("regDate") or d.get("createTime")),
                    "expiry_date": self.normalize_date(d.get("expDate") or d.get("expireTime")),
                    "nameservers": self.clean_nameservers(d.get("dns") or d.get("nameservers")),
                    "auto_renew": None
                })

            total = int(data.get("data", {}).get("total", 0)) if isinstance(data.get("data"), dict) else 0
            if (page * 100) >= total or len(list_node) < 100 or page >= 100:
                break
            page += 1

        return domains
