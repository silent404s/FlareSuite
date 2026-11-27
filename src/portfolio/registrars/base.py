"""
Base Registrar Adapter for FlareSuite Portfolio
"""
import json
import urllib.request
import urllib.parse
import urllib.error
import ssl
import re
from datetime import datetime
from typing import Dict, Any, List, Optional

class BaseRegistrar:
    def __init__(self, credentials: Dict[str, Any]):
        self.api_key = str(credentials.get('api_key') or '').strip()
        self.api_secret = str(credentials.get('api_secret') or '').strip()
        self.api_username = str(credentials.get('api_username') or '').strip()
        self.extra = credentials.get('extra') or {}
        if isinstance(self.extra, str):
            try:
                self.extra = json.loads(self.extra)
            except Exception:
                self.extra = {}

    def name(self) -> str:
        return self.__class__.__name__

    def _create_ssl_context(self) -> ssl.SSLContext:
        try:
            ctx = ssl.create_default_context()
            return ctx
        except Exception:
            ctx = ssl._create_unverified_context()
            return ctx

    def http(self, method: str, url: str, query: Optional[Dict[str, Any]] = None,
             headers: Optional[Dict[str, str]] = None, body: Any = None,
             is_json: bool = False, timeout: int = 30) -> Dict[str, Any]:
        """
        Self-contained HTTP client using standard urllib.
        Returns: {'status': int, 'body': str, 'error': Optional[str], 'data': Any}
        """
        full_url = url
        if query:
            clean_query = {k: v for k, v in query.items() if v is not None}
            qs = urllib.parse.urlencode(clean_query)
            full_url += ('&' if '?' in full_url else '?') + qs

        req_headers = {
            'User-Agent': 'FlareSuite/2.0 DomainPortfolio'
        }
        if headers:
            for k, v in headers.items():
                req_headers[k] = v

        data_bytes = None
        if body is not None:
            if is_json or isinstance(body, (dict, list)):
                data_bytes = json.dumps(body).encode('utf-8')
                if 'Content-Type' not in req_headers:
                    req_headers['Content-Type'] = 'application/json'
            elif isinstance(body, str):
                data_bytes = body.encode('utf-8')
            elif isinstance(body, bytes):
                data_bytes = body

        req = urllib.request.Request(full_url, data=data_bytes, headers=req_headers, method=method.upper())
        ctx = self._create_ssl_context()

        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                status = resp.status
                resp_bytes = resp.read()
                resp_text = resp_bytes.decode('utf-8', errors='replace')
                data = None
                try:
                    data = json.loads(resp_text)
                except Exception:
                    data = None
                return {
                    'status': status,
                    'body': resp_text,
                    'data': data,
                    'error': None
                }
        except urllib.error.HTTPError as e:
            err_text = ''
            try:
                err_text = e.read().decode('utf-8', errors='replace')
            except Exception:
                err_text = self._redact_secrets(str(e))
            data = None
            try:
                data = json.loads(err_text)
            except Exception:
                data = None
            return {
                'status': e.code,
                'body': err_text,
                'data': data,
                'error': self._redact_secrets(f"HTTP {e.code}: {e.reason}")
            }
        except Exception as e:
            return {
                'status': 0,
                'body': '',
                'data': None,
                'error': self._redact_secrets(str(e))
            }

    @staticmethod
    def _redact_secrets(text: str) -> str:
        """Redacts sensitive query parameters (e.g. Namecheap ApiKey) from error strings."""
        import re
        return re.sub(
            r'(?i)(ApiKey|api_key|api_secret|client_secret|token|password)=[^&\s"\']+',
            r'\1=***REDACTED***',
            str(text or ''),
        )

    def normalize_date(self, value: Any) -> Optional[str]:
        """Convert various date formats or timestamps into YYYY-MM-DD"""
        if not value:
            return None
        s = str(value).strip()
        if not s or s.lower() in ('none', 'null', '0000-00-00', '0000-00-00 00:00:00'):
            return None

        # If integer timestamp (seconds or milliseconds)
        if s.isdigit():
            ts = int(s)
            if ts > 100000000000:  # ms
                ts = ts / 1000
            try:
                return datetime.utcfromtimestamp(ts).strftime('%Y-%m-%d')
            except Exception:
                pass

        # Try standard ISO and common date formats
        formats = [
            '%Y-%m-%d',
            '%Y-%m-%dT%H:%M:%S',
            '%Y-%m-%dT%H:%M:%SZ',
            '%Y-%m-%d %H:%M:%S',
            '%m/%d/%Y',
            '%d/%m/%Y',
            '%m/%d/%Y %H:%M:%S',
            '%Y/%m/%d',
        ]
        # Clean fractional seconds or trailing Z
        s_clean = re.sub(r'\.\d+', '', s)
        for fmt in formats:
            try:
                dt = datetime.strptime(s_clean, fmt)
                return dt.strftime('%Y-%m-%d')
            except Exception:
                continue

        # Fallback regex search for YYYY-MM-DD
        m = re.search(r'(\d{4})-(\d{2})-(\d{2})', s)
        if m:
            return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"

        # Fallback regex search for MM/DD/YYYY
        m2 = re.search(r'(\d{1,2})/(\d{1,2})/(\d{4})', s)
        if m2:
            return f"{m2.group(3)}-{int(m2.group(1)):02d}-{int(m2.group(2)):02d}"

        return None

    def clean_nameservers(self, ns: Any) -> List[str]:
        """Normalizes nameservers to a list of clean domain strings"""
        if not ns:
            return []
        items = []
        if isinstance(ns, str):
            items = re.split(r'[\s,]+', ns)
        elif isinstance(ns, list):
            for item in ns:
                if isinstance(item, str):
                    items.append(item)
                elif isinstance(item, dict):
                    name = item.get('server_name') or item.get('host') or item.get('name') or item.get('hostname') or ''
                    if name:
                        items.append(str(name))
        cleaned = []
        for x in items:
            v = str(x).strip().rstrip('.').lower()
            if v and '.' in v and v not in cleaned:
                cleaned.append(v)
        return cleaned

    def test_connection(self) -> Dict[str, Any]:
        """Override in subclasses. Returns {'ok': bool, 'message': str}"""
        raise NotImplementedError

    def fetch_domains(self) -> List[Dict[str, Any]]:
        """
        Override in subclasses.
        Returns list of dicts:
        {
            'domain': str,
            'status': str,
            'created_date': 'YYYY-MM-DD',
            'expiry_date': 'YYYY-MM-DD',
            'nameservers': List[str],
            'auto_renew': bool
        }
        """
        raise NotImplementedError
