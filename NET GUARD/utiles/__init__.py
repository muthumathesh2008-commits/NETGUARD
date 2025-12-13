"""Network utilities package for NETGUARD application."""

from .ping_tool import get_network_info, measure_connection
from .network_cache import cache

__all__ = ["get_network_info", "measure_connection", "cache"]
__version__ = "0.1"
