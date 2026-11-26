"""
Registrar Factory & Registration
"""
from typing import Dict, Any, Type
from .base import BaseRegistrar
from .godaddy import GoDaddyRegistrar
from .spaceship import SpaceshipRegistrar
from .namecheap import NamecheapRegistrar
from .dynadot import DynadotRegistrar
from .domainesia import DomainesiaRegistrar
from .namebright import NameBrightRegistrar
from .gname import GnameRegistrar

REGISTRAR_MAP: Dict[str, Type[BaseRegistrar]] = {
    "godaddy": GoDaddyRegistrar,
    "spaceship": SpaceshipRegistrar,
    "namecheap": NamecheapRegistrar,
    "dynadot": DynadotRegistrar,
    "domainesia": DomainesiaRegistrar,
    "namebright": NameBrightRegistrar,
    "gname": GnameRegistrar,
}

def get_registrar_adapter(code: str, credentials: Dict[str, Any]) -> BaseRegistrar:
    key = str(code).lower().strip()
    cls = REGISTRAR_MAP.get(key)
    if not cls:
        raise ValueError(f"Registrar '{code}' tidak didukung atau berupa input manual.")
    return cls(credentials)
