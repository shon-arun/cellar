from django.conf import settings
from django.contrib.auth.signals import (
    user_logged_in,
    user_logged_out,
    user_login_failed,
)
from django.db.models.signals import post_save
from django.dispatch import receiver

from .audit import log_event
from .models import AuditAction, Profile


@receiver(post_save, sender=settings.AUTH_USER_MODEL)
def create_user_profile(sender, instance, created, **kwargs):
    if created:
        Profile.objects.create(user=instance)


@receiver(user_logged_in)
def log_user_login(sender, request, user, **kwargs):
    log_event(
        AuditAction.AUTH_LOGIN,
        request=request,
        actor=user,
    )


@receiver(user_logged_out)
def log_user_logout(sender, request, user, **kwargs):
    if user is None:
        return
    log_event(
        AuditAction.AUTH_LOGOUT,
        request=request,
        actor=user,
    )


@receiver(user_login_failed)
def log_user_login_failed(sender, credentials, request, **kwargs):
    attempted = str((credentials or {}).get('username', '')).strip()
    log_event(
        AuditAction.AUTH_LOGIN_FAILED,
        request=request,
        actor_username=attempted,
        details={'attempted_username': attempted} if attempted else {},
    )