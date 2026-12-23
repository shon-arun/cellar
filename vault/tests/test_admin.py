from django.urls import reverse
from django.utils import timezone

from core.models import AuditAction, AuditLog
from vault.models import Folder, Tag, Visibility

from .base import VaultTestCase


class VaultAndAuditAdminTests(VaultTestCase):
    def test_non_superuser_staff_has_read_only_vault_admin_and_no_audit_access(self):
        folder = Folder.objects.create(
            name='Docs',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        tag = Tag.objects.create(name='finance', slug='finance')
        vault_file = self.create_vault_file(
            self.alice,
            name='ledger.csv',
            visibility=Visibility.PRIVATE,
            folder=folder,
        )
        audit_entry = AuditLog.objects.create(
            actor=self.alice,
            actor_username=self.alice.username,
            action=AuditAction.VAULT_FILE_UPLOAD,
            target_type='file',
            target_id=str(vault_file.id),
            target_name=vault_file.original_name,
        )

        self.client.force_login(self.staff_user)

        for model_name, obj_id in (
            ('vaultfile', vault_file.id),
            ('folder', folder.id),
            ('tag', tag.id),
        ):
            with self.subTest(model=model_name):
                changelist = self.client.get(reverse(f'admin:vault_{model_name}_changelist'))
                self.assertEqual(changelist.status_code, 200)

                change_url = reverse(f'admin:vault_{model_name}_change', args=[obj_id])
                self.assertEqual(self.client.get(change_url).status_code, 200)
                self.assertEqual(self.client.post(change_url, {}).status_code, 403)

                self.assertEqual(
                    self.client.get(reverse(f'admin:vault_{model_name}_add')).status_code,
                    403,
                )
                self.assertEqual(
                    self.client.get(
                        reverse(f'admin:vault_{model_name}_delete', args=[obj_id])
                    ).status_code,
                    403,
                )

        # Staff view of VaultFileAdmin never exposes decrypt/vault links or key material.
        vf_resp = self.client.get(
            reverse('admin:vault_vaultfile_change', args=[vault_file.id])
        )
        self.assertNotContains(vf_resp, 'Open in Vault')
        self.assertNotContains(vf_resp, 'Download decrypted')
        self.assertNotContains(vf_resp, 'wrapped_dek')
        self.assertNotContains(vf_resp, 'dek_nonce')

        # Non-superuser staff cannot view AuditLogAdmin at all.
        self.assertEqual(
            self.client.get(reverse('admin:core_auditlog_changelist')).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(
                reverse('admin:core_auditlog_change', args=[audit_entry.id])
            ).status_code,
            403,
        )

    def test_superuser_vault_admin_permissions_and_vault_actions_display(self):
        active_file = self.create_vault_file(
            self.alice,
            name='active.txt',
            visibility=Visibility.PRIVATE,
        )
        trashed_file = self.create_vault_file(
            self.alice,
            name='trashed.txt',
            visibility=Visibility.PRIVATE,
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )

        self.client.force_login(self.admin_user)

        # Adding VaultFile directly in Admin is disabled even for superusers.
        self.assertEqual(
            self.client.get(reverse('admin:vault_vaultfile_add')).status_code,
            403,
        )

        active_resp = self.client.get(
            reverse('admin:vault_vaultfile_change', args=[active_file.id])
        )
        self.assertEqual(active_resp.status_code, 200)
        self.assertContains(active_resp, 'Open in Vault')
        self.assertContains(active_resp, 'Download decrypted')
        self.assertNotContains(active_resp, 'wrapped_dek')
        self.assertNotContains(active_resp, 'dek_nonce')

        trashed_resp = self.client.get(
            reverse('admin:vault_vaultfile_change', args=[trashed_file.id])
        )
        self.assertEqual(trashed_resp.status_code, 200)
        self.assertContains(trashed_resp, 'In trash (unavailable for download until restored)')
        self.assertNotContains(trashed_resp, 'Download decrypted')

    def test_superuser_audit_log_admin_is_strictly_read_only(self):
        entry = AuditLog.objects.create(
            actor=self.alice,
            actor_username=self.alice.username,
            action=AuditAction.AUTH_LOGIN,
        )

        self.client.force_login(self.admin_user)

        self.assertEqual(
            self.client.get(reverse('admin:core_auditlog_changelist')).status_code,
            200,
        )
        change_url = reverse('admin:core_auditlog_change', args=[entry.id])
        self.assertEqual(self.client.get(change_url).status_code, 200)
        self.assertEqual(self.client.post(change_url, {}).status_code, 403)
        self.assertEqual(
            self.client.get(reverse('admin:core_auditlog_add')).status_code,
            403,
        )
        self.assertEqual(
            self.client.get(
                reverse('admin:core_auditlog_delete', args=[entry.id])
            ).status_code,
            403,
        )