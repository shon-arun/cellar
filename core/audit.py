import ipaddress

from .models import AuditLog


def get_client_ip(request) -> str | None:
    if request is None:
        return None
    raw = (request.META.get('REMOTE_ADDR') or '').strip()
    if not raw:
        return None
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def log_event(
    action: str,
    *,
    request=None,
    actor=None,
    actor_username: str = '',
    target_type: str = '',
    target_id='',
    target_name: str = '',
    details: dict | None = None,
) -> AuditLog:
    if actor is None and request is not None:
        req_user = getattr(request, 'user', None)
        if req_user is not None and getattr(req_user, 'is_authenticated', False):
            actor = req_user

    if not actor_username and actor is not None:
        actor_username = actor.get_username()

    return AuditLog.objects.create(
        actor=actor,
        actor_username=str(actor_username)[:150],
        action=action,
        target_type=str(target_type)[:40],
        target_id=str(target_id)[:64] if target_id else '',
        target_name=str(target_name)[:255],
        ip_address=get_client_ip(request),
        details=details or {},
    )