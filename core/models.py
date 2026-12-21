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
