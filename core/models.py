import uuid
from pathlib import Path

from django.conf import settings
from django.db import models

from .images import process_avatar

# Create your models here.
def avatar_upload_path(instance, filename):
    ext = Path(filename).suffix.lower()
    return f'avatars/{uuid.uuid4().hex}{ext}'


class Profile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='profile',
    )
    avatar = models.ImageField(upload_to=avatar_upload_path, blank=True)

    def save(self, *args, **kwargs):
        if self.avatar and not self.avatar._committed:
            self.avatar = process_avatar(self.avatar)
        super().save(*args, **kwargs)

    def __str__(self):
        return f'{self.user.username} profile'

class AuditAction(models.TextChoices):
    AUTH_LOGIN = 'auth.login', 'Signed in'
    AUTH_LOGIN_FAILED = 'auth.login_failed', 'Failed sign-in'
    AUTH_LOGOUT = 'auth.logout', 'Signed out'
    AUTH_PASSWORD_CHANGED = 'auth.password_changed', 'Changed password'
    AUTH_ACCESS_DENIED = 'auth.access_denied', 'Admin access denied (403)'
    VAULT_FILE_UPLOAD = 'vault.file_upload', 'Uploaded file'
    VAULT_FILE_DOWNLOAD = 'vault.file_download', 'Downloaded file'
    VAULT_FILE_PREVIEW = 'vault.file_preview', 'Previewed file'
    VAULT_FILE_EDIT = 'vault.file_edit', 'Edited file'
    VAULT_FILE_TRASH = 'vault.file_trash', 'Moved file to trash'
    VAULT_FILE_RESTORE = 'vault.file_restore', 'Restored file from trash'
    VAULT_FILE_DELETE = 'vault.file_delete', 'Deleted file'
    VAULT_FILE_UNLOCK_FAILED = 'vault.file_unlock_failed', 'Failed file unlock'
    VAULT_FILE_LOCK_CHANGED = 'vault.file_lock_changed', 'Changed file passphrase'
    VAULT_BULK_MOVE_REJECTED = 'vault.bulk_move_rejected', 'Rejected bulk move'
    VAULT_FOLDER_CREATE = 'vault.folder_create', 'Created folder'
    VAULT_FOLDER_EDIT = 'vault.folder_edit', 'Edited folder'
    VAULT_FOLDER_DELETE = 'vault.folder_delete', 'Deleted folder'
    VAULT_ACCESS_DENIED = 'vault.access_denied', 'Access denied (403)'


class AuditLog(models.Model):
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='audit_logs',
    )
    actor_username = models.CharField(max_length=150, blank=True, db_index=True)
    action = models.CharField(
        max_length=40,
        choices=AuditAction.choices,
        db_index=True,
    )
    target_type = models.CharField(max_length=40, blank=True, db_index=True)
    target_id = models.CharField(max_length=64, blank=True)
    target_name = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['action', '-created_at']),
            models.Index(fields=['actor_username', '-created_at']),
        ]

    def __str__(self):
        who = self.actor_username or 'anonymous'
        if self.target_name:
            return f'{who} — {self.get_action_display()}: {self.target_name}'
        return f'{who} — {self.get_action_display()}'
