from django.db import transaction
from django.db.models.signals import post_delete
from django.dispatch import receiver

from .crypto import delete_vault_file
from .models import VaultFile


@receiver(post_delete, sender=VaultFile)
def delete_encrypted_blob_on_file_delete(sender, instance, **kwargs):
    file_uuid = instance.id
    transaction.on_commit(lambda: delete_vault_file(file_uuid))