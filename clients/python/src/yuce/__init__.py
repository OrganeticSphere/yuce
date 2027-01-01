"""YuCe verifiable audit server (`yuce`) and thin Python client. Standard library only."""
from .wire import wire_quote
from ._cli import binary_path
from .client import FORBIDDEN, UNAUTHORIZED, Client, ConnectionClosed, RpcError, YuceError, claim, observe

__version__ = "0.3.6"
__all__ = ["Client", "ConnectionClosed", "FORBIDDEN", "RpcError", "UNAUTHORIZED", "YuceError", "binary_path", "claim", "observe", "wire_quote"]
