class RPCError(Exception):
    """Base RPC error"""
    pass

class ConnectionError(RPCError):
    """Network connection error"""
    pass

class AuthenticationError(RPCError):
    """Authentication failed (HTTP 403 / JSON-RPC code -18): wrong token, user or password, or access refused"""
    pass

class IPNotAllowedError(AuthenticationError):
    """The node refuses this client's IP address (``rpc_allow_ip`` on the node)"""
    pass

class RateLimitError(AuthenticationError):
    """The node's per-IP request limit was exceeded (``rpc_rate_limit`` on the node); retry later"""
    pass

class TimeoutError(RPCError):
    """Request timeout"""
    pass

class ResponseError(RPCError):
    """
    The node answered with an error, or the answer is not usable.

    ``code`` is the JSON-RPC error code when the node sent one (-32602 invalid params / a refused
    request such as "Transaction not found", -32603 internal error, -32700 parse error), else None.
    ``message`` is the node's text.
    """
    def __init__(self, message: str = "", code=None):
        super().__init__(message)
        self.message = message
        self.code = code

class InvalidParamsError(ResponseError):
    """JSON-RPC -32602: the node refused the request (bad parameter, not found, rejected transaction ...)"""
    pass

class InternalNodeError(ResponseError):
    """JSON-RPC -32603: the node failed while handling the request"""
    pass

class InvalidMethodError(RPCError):
    """Invalid RPC method (JSON-RPC -32601: the node does not know the command)"""
    pass


class PublicKeyNotFoundError(RPCError, LookupError):
    """The address has never been used as a spending input, so its public key is not on-chain."""
    def __init__(self, address: str = "", message: str = ""):
        self.address = address
        super().__init__(
            message or "No public key found for this address "
                       "(it has never been used as a spending input)."
        )

class PublicKeyVerificationError(RPCError):
    """The node returned a public key that does not match the requested address."""
    pass
