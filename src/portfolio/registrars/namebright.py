"""
NameBright Registrar Adapter (OAuth2)
"""
import base64
import urllib.parse
from typing import Dict, Any, List, Tuple, Optional
from .base import BaseRegistrar

class NameBrightRegistrar(BaseRegistrar):
    BASE_URL = "https://api.namebright.com"

    def name(self) -> str:
        return "NameBright"

    def _get_token(self) -> Tuple[Optional[str], Optional[str]]:
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json"
        }
        # Attempt A: client_credentials in form-urlencoded body
        if self.api_secret:
            form_body = urllib.parse.urlencode({
                "grant_type": "client_credentials",
                "client_id": self.api_key,
                "client_secret": self.api_secret
            })
            res = self.http("POST", f"{self.BASE_URL}/auth/token", headers=headers, body=form_body)
            data = res.get("data") or {}
            token = data.get("access_token") or data.get("accessToken") or data.get("token")
            if token:
                return token, None

        # Attempt B: client_credentials with Basic Auth header
        if self.api_secret:
            basic_auth = base64.b64encode(f"{self.api_key}:{self.api_secret}".encode()).decode()
            h_basic = dict(headers)
            h_basic["Authorization"] = f"Basic {basic_auth}"
            res = self.http("POST", f"{self.BASE_URL}/auth/token", headers=h_basic, body=urllib.parse.urlencode({"grant_type": "client_credentials"}))
            data = res.get("data") or {}
            token = data.get("access_token") or data.get("accessToken") or data.get("token")
            if token:
                return token, None

        # Attempt C: password grant
        if self.api_username:
            form_pw = urllib.parse.urlencode({
                "grant_type": "password",
                "username": self.api_username,
                "password": self.api_key
            })
            res = self.http("POST", f"{self.BASE_URL}/auth/token", headers=headers, body=form_pw)
            data = res.get("data") or {}
            token = data.get("access_token") or data.get("accessToken") or data.get("token")
            if token:
                return token, None

        return None, "Gagal mendapatkan token NameBright. Periksa API Client Name & Secret Key."

    def test_connection(self) -> Dict[str, Any]:
        token, err = self._get_token()
        if token:
            return {"ok": True, "message": "Terhubung ke NameBright."}
        return {"ok": False, "message": f"NameBright: {err}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        token, err = self._get_token()
        if not token:
            raise RuntimeError(f"NameBright: {err}")

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json"
        }

        domains = []
        page = 1
        per_page = 100

        while True:
            res = self.http("GET", f"{self.BASE_URL}/rest/account/domains", query={"page": page, "domainsPerPage": per_page}, headers=headers)
            if res["status"] != 200:
                raise RuntimeError(f"NameBright HTTP {res['status']}: {res['body']}")

            data = res.get("data") or {}
            items = data.get("Domains") or data.get("domains") or []
            if not items:
                break

            for d in items:
                name = d.get("DomainName") or d.get("domain") or ""
                if not name:
                    continue
                domains.append({
                    "domain": name,
                    "status": d.get("Status") or d.get("status"),
                    "created_date": self.normalize_date(d.get("CreateDate") or d.get("created")),
                    "expiry_date": self.normalize_date(d.get("ExpirationDate") or d.get("expires")),
                    "nameservers": self.clean_nameservers(d.get("NameServers") or d.get("nameservers")),
                    "auto_renew": bool(d.get("AutoRenew")) if "AutoRenew" in d else None
                })

            total = int(data.get("ResultsTotal") or data.get("total") or 0)
            if (page * per_page) >= total or len(items) < per_page:
                break
            page += 1

        return domains
