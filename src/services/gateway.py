import logging
from .contracts import route, Principal

logger = logging.getLogger(__name__)

@route("POST", "/session/audit")
def audit_session(principal: Principal, payload):
    logger.info("session request: %s %s", principal, payload)
    return {"accepted": True}
