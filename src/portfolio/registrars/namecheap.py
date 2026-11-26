"""
Namecheap Registrar Adapter (XML API)
"""
import xml.etree.ElementTree as ET
import re
from typing import Dict, Any, List
from .base import BaseRegistrar

class NamecheapRegistrar(BaseRegistrar):
    BASE_URL = "https://api.namecheap.com/xml.response"

    def name(self) -> str:
        return "Namecheap"

    def _client_ip(self) -> str:
        return str(self.extra.get("client_ip") or "127.0.0.1")

    def _base_params(self) -> Dict[str, str]:
        return {
            "ApiUser": self.api_username or self.api_key,
            "ApiKey": self.api_key,
            "UserName": self.api_username or self.api_key,
            "ClientIp": self._client_ip()
        }

    def _parse_xml(self, body: str) -> ET.Element:
        clean = re.sub(r'\sxmlns="[^"]*"', '', body, count=1)
        return ET.fromstring(clean)

    def test_connection(self) -> Dict[str, Any]:
        params = self._base_params()
        params.update({
            "Command": "namecheap.domains.getList",
            "PageSize": "10",
            "Page": "1"
        })
        res = self.http("GET", self.BASE_URL, query=params)
        if res["error"] and res["status"] == 0:
            return {"ok": False, "message": f"Koneksi gagal: {res['error']}"}

        try:
            root = self._parse_xml(res["body"])
            if root.attrib.get("Status") == "OK":
                return {"ok": True, "message": "Terhubung ke Namecheap."}
            err_elem = root.find(".//Errors/Error")
            err_text = err_elem.text if err_elem is not None else "Unknown error"
            return {"ok": False, "message": f"Namecheap: {err_text}"}
        except Exception as e:
            return {"ok": False, "message": f"Namecheap XML Parse Error: {str(e)}"}

    def fetch_domains(self) -> List[Dict[str, Any]]:
        domains = []
        page = 1

        while True:
            params = self._base_params()
            params.update({
                "Command": "namecheap.domains.getList",
                "PageSize": "100",
                "Page": str(page),
                "ListType": "ALL"
            })
            res = self.http("GET", self.BASE_URL, query=params)
            if res["status"] != 200:
                raise RuntimeError(f"Namecheap HTTP {res['status']}: {res['body']}")

            try:
                root = self._parse_xml(res["body"])
            except Exception as e:
                raise RuntimeError(f"Namecheap XML Error: {str(e)}")

            if root.attrib.get("Status") != "OK":
                err_elem = root.find(".//Errors/Error")
                err_text = err_elem.text if err_elem is not None else "Status not OK"
                raise RuntimeError(f"Namecheap API: {err_text}")

            result_elem = root.find(".//CommandResponse/DomainGetListResult")
            if result_elem is None:
                break

            domain_nodes = result_elem.findall("Domain")
            if not domain_nodes:
                break

            for d in domain_nodes:
                name = d.attrib.get("Name")
                if not name:
                    continue
                is_expired = d.attrib.get("IsExpired", "").lower() == "true"
                auto_renew = d.attrib.get("AutoRenew", "").lower() == "true"
                domains.append({
                    "domain": name,
                    "status": "EXPIRED" if is_expired else "ACTIVE",
                    "created_date": self.normalize_date(d.attrib.get("Created")),
                    "expiry_date": self.normalize_date(d.attrib.get("Expires")),
                    "nameservers": [],
                    "auto_renew": auto_renew
                })

            paging_elem = root.find(".//CommandResponse/Paging")
            total_items = 0
            if paging_elem is not None:
                total_elem = paging_elem.find("TotalItems")
                if total_elem is not None and total_elem.text:
                    try:
                        total_items = int(total_elem.text)
                    except Exception:
                        pass

            if (page * 100) >= total_items or len(domain_nodes) < 100:
                break
            page += 1

        return domains
