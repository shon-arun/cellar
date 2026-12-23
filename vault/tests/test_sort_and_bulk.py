from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from core.models import AuditAction, AuditLog
from vault.models import Folder, VaultFile, Visibility

from .base import VaultTestCase


class VaultSortAndBulkTests(VaultTestCase):
    def test_vault_list_sorting_all_modes_and_invalid_fallback(self):
        now = timezone.now()
        f_beta = self.create_vault_file(
            self.alice,
            name='beta.txt',
            content=b'x' * 500,
            visibility=Visibility.PRIVATE,
        )
        f_alpha = self.create_vault_file(
            self.alice,
            name='Alpha.txt',
            content=b'x' * 10,
            visibility=Visibility.PRIVATE,
        )
        f_gamma = self.create_vault_file(
            self.alice,
            name='gamma.txt',
            content=b'x' * 100,
            visibility=Visibility.PRIVATE,
        )

        # Assign distinct timestamps so newest/oldest order is deterministic.
        VaultFile.objects.filter(pk=f_beta.id).update(created_at=now - timedelta(hours=3))
        VaultFile.objects.filter(pk=f_alpha.id).update(created_at=now - timedelta(hours=2))
        VaultFile.objects.filter(pk=f_gamma.id).update(created_at=now - timedelta(hours=1))

        folder_zeta = Folder.objects.create(
            name='zeta',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        folder_alpha = Folder.objects.create(
            name='Alpha',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )

        self.client.force_login(self.alice)
        base_url = reverse('vault:file_list')

        expected_cases = (
            ('newest', [f_gamma, f_alpha, f_beta], [folder_alpha, folder_zeta], 'newest'),
            ('oldest', [f_beta, f_alpha, f_gamma], [folder_alpha, folder_zeta], 'oldest'),
            ('name_asc', [f_alpha, f_beta, f_gamma], [folder_alpha, folder_zeta], 'name_asc'),
            ('name_desc', [f_gamma, f_beta, f_alpha], [folder_zeta, folder_alpha], 'name_desc'),
            ('size_desc', [f_beta, f_gamma, f_alpha], [folder_alpha, folder_zeta], 'size_desc'),
            ('size_asc', [f_alpha, f_gamma, f_beta], [folder_alpha, folder_zeta], 'size_asc'),
            ('bogus', [f_gamma, f_alpha, f_beta], [folder_alpha, folder_zeta], 'newest'),
        )

        for sort_param, expected_files, expected_folders, expected_active in expected_cases:
            with self.subTest(sort=sort_param):
                resp = self.client.get(f'{base_url}?sort={sort_param}')
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.context['sort'], expected_active)
                self.assertEqual(list(resp.context['page_obj']), expected_files)
                self.assertEqual(list(resp.context['subfolders']), expected_folders)

    def test_bulk_manageable_count_excludes_non_owned_shared_files(self):
        alice_private = self.create_vault_file(
            self.alice,
            name='alice_private.txt',
            visibility=Visibility.PRIVATE,
        )
        alice_shared = self.create_vault_file(
            self.alice,
            name='alice_shared.txt',
            visibility=Visibility.SHARED,
        )
        bob_shared = self.create_vault_file(
            self.bob,
            name='bob_shared.txt',
            visibility=Visibility.SHARED,
        )

        # Bob sees alice_shared + bob_shared, but only bob_shared is manageable.
        self.client.force_login(self.bob)
        bob_resp = self.client.get(reverse('vault:file_list'))
        self.assertEqual(bob_resp.context['manageable_count'], 1)
        by_id = {f.id: f.can_manage for f in bob_resp.context['page_obj']}
        self.assertTrue(by_id[bob_shared.id])
        self.assertFalse(by_id[alice_shared.id])
        self.assertNotIn(alice_private.id, by_id)

        # Superuser with ?scope=all can manage every visible file.
        self.client.force_login(self.admin_user)
        admin_resp = self.client.get(f"{reverse('vault:file_list')}?scope=all")
        self.assertEqual(admin_resp.context['manageable_count'], 3)
        self.assertTrue(all(f.can_manage for f in admin_resp.context['page_obj']))

    def test_bulk_trash_moves_selected_files_keeps_blobs_and_logs(self):
        f1 = self.create_vault_file(self.alice, name='one.txt', visibility=Visibility.PRIVATE)
        f2 = self.create_vault_file(self.alice, name='two.txt', visibility=Visibility.SHARED)
        f3 = self.create_vault_file(self.alice, name='keep.txt', visibility=Visibility.PRIVATE)

        self.client.force_login(self.alice)
        return_url = f"{reverse('vault:file_list')}?sort=size_desc"
        resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'trash',
                'file_ids': [str(f1.id), str(f2.id)],
                'next': return_url,
            },
        )
        self.assertRedirects(resp, return_url)

        f1.refresh_from_db()
        f2.refresh_from_db()
        f3.refresh_from_db()
        self.assertIsNotNone(f1.trashed_at)
        self.assertEqual(f1.trashed_by, self.alice)
        self.assertIsNotNone(f2.trashed_at)
        self.assertEqual(f2.trashed_by, self.alice)
        self.assertIsNone(f3.trashed_at)

        # Encrypted blobs stay on disk until permanently deleted/purged.
        self.assertTrue(self.blob_path(f1.id).exists())
        self.assertTrue(self.blob_path(f2.id).exists())

        for trashed in (f1, f2):
            log = AuditLog.objects.get(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_TRASH,
                target_id=str(trashed.id),
            )
            self.assertEqual(log.details['source'], 'bulk_trash')

    def test_bulk_move_to_matching_folder_and_back_to_vault_root(self):
        priv_folder = Folder.objects.create(
            name='Taxes',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        shared_folder = Folder.objects.create(
            name='Team Docs',
            owner=self.alice,
            visibility=Visibility.SHARED,
        )
        f1 = self.create_vault_file(self.alice, name='w2.pdf', visibility=Visibility.PRIVATE)
        f2 = self.create_vault_file(self.alice, name='1099.pdf', visibility=Visibility.PRIVATE)
        f_shared = self.create_vault_file(
            self.alice,
            name='notes.txt',
            visibility=Visibility.SHARED,
            folder=shared_folder,
        )

        self.client.force_login(self.alice)
        move_resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': str(priv_folder.id),
                'file_ids': [str(f1.id), str(f2.id)],
                'next': reverse('vault:file_list'),
            },
        )
        self.assertRedirects(move_resp, reverse('vault:file_list'))

        f1.refresh_from_db()
        f2.refresh_from_db()
        self.assertEqual(f1.folder_id, priv_folder.id)
        self.assertEqual(f2.folder_id, priv_folder.id)

        for moved in (f1, f2):
            log = AuditLog.objects.get(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_EDIT,
                target_id=str(moved.id),
            )
            self.assertEqual(log.details['source'], 'bulk_move')
            self.assertEqual(log.details['folder'], 'Taxes')

        # Re-moving to the same folder is a no-op with no duplicate edit logs.
        edit_count_before = AuditLog.objects.filter(action=AuditAction.VAULT_FILE_EDIT).count()
        self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': str(priv_folder.id),
                'file_ids': [str(f1.id), str(f2.id)],
            },
        )
        self.assertEqual(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_EDIT).count(),
            edit_count_before,
        )

        # Mixed Private + Shared files can all move to Vault root together.
        root_resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': '',
                'file_ids': [str(f1.id), str(f_shared.id)],
            },
        )
        self.assertRedirects(root_resp, reverse('vault:file_list'))
        f1.refresh_from_db()
        f_shared.refresh_from_db()
        self.assertIsNone(f1.folder_id)
        self.assertIsNone(f_shared.folder_id)

        shared_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_EDIT,
            target_id=str(f_shared.id),
        )
        self.assertEqual(shared_log.details['folder'], 'Vault root')

    def test_bulk_move_mixed_visibility_rejects_entire_batch_and_logs_audit(self):
        priv_folder = Folder.objects.create(
            name='Private Vault',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        f_private = self.create_vault_file(
            self.alice,
            name='secret.txt',
            visibility=Visibility.PRIVATE,
        )
        f_shared = self.create_vault_file(
            self.alice,
            name='handbook.txt',
            visibility=Visibility.SHARED,
        )

        self.client.force_login(self.alice)
        resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': str(priv_folder.id),
                'file_ids': [str(f_private.id), str(f_shared.id)],
                'next': reverse('vault:file_list'),
            },
        )
        self.assertRedirects(resp, reverse('vault:file_list'))

        # Neither file moved (all-or-nothing rejection).
        f_private.refresh_from_db()
        f_shared.refresh_from_db()
        self.assertIsNone(f_private.folder_id)
        self.assertIsNone(f_shared.folder_id)
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_EDIT).exists()
        )

        rejected_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_BULK_MOVE_REJECTED,
            target_type='folder',
            target_id=str(priv_folder.id),
        )
        self.assertEqual(rejected_log.details['selected_count'], 2)
        self.assertEqual(rejected_log.details['incompatible_count'], 1)
        self.assertEqual(rejected_log.details['reasons'], ['visibility_mismatch'])
        self.assertEqual(rejected_log.details['visibilities'], ['private', 'shared'])

        # Appears under /audit/ Vault tab, not security Alerts.
        self.client.force_login(self.admin_user)
        vault_tab = self.client.get(f"{reverse('audit_log')}?category=vault")
        self.assertIn(rejected_log, vault_tab.context['page_obj'])
        alerts_tab = self.client.get(f"{reverse('audit_log')}?category=alerts")
        self.assertNotIn(rejected_log, alerts_tab.context['page_obj'])

    def test_superuser_bulk_move_private_owner_mismatch_rejects_batch_and_logs(self):
        alice_folder = Folder.objects.create(
            name='Alice Private',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        alice_file = self.create_vault_file(
            self.alice,
            name='alice.txt',
            visibility=Visibility.PRIVATE,
        )
        bob_file = self.create_vault_file(
            self.bob,
            name='bob.txt',
            visibility=Visibility.PRIVATE,
        )

        self.client.force_login(self.admin_user)
        resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': str(alice_folder.id),
                'file_ids': [str(alice_file.id), str(bob_file.id)],
            },
        )
        self.assertRedirects(resp, reverse('vault:file_list'))

        alice_file.refresh_from_db()
        bob_file.refresh_from_db()
        self.assertIsNone(alice_file.folder_id)
        self.assertIsNone(bob_file.folder_id)

        rejected_log = AuditLog.objects.get(
            actor=self.admin_user,
            action=AuditAction.VAULT_BULK_MOVE_REJECTED,
            target_id=str(alice_folder.id),
        )
        self.assertEqual(rejected_log.details['reasons'], ['private_owner_mismatch'])
        self.assertEqual(rejected_log.details['incompatible_count'], 1)
        self.assertEqual(rejected_log.details['target_owner'], 'alice')

    def test_bulk_action_rejects_tampered_ids_with_403_and_404_atomically(self):
        alice_folder = Folder.objects.create(
            name='Alice Only',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        alice_private = self.create_vault_file(
            self.alice,
            name='alice_private.txt',
            visibility=Visibility.PRIVATE,
        )
        alice_shared = self.create_vault_file(
            self.alice,
            name='alice_shared.txt',
            visibility=Visibility.SHARED,
        )
        bob_own = self.create_vault_file(
            self.bob,
            name='bob_own.txt',
            visibility=Visibility.PRIVATE,
        )
        bob_trashed = self.create_vault_file(
            self.bob,
            name='bob_trashed.txt',
            visibility=Visibility.PRIVATE,
            trashed_at=timezone.now(),
            trashed_by=self.bob,
        )

        self.client.force_login(self.bob)

        # Including a non-owned Shared file returns 403, logs alert, and leaves bob_own active.
        resp_403 = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'trash',
                'file_ids': [str(bob_own.id), str(alice_shared.id)],
            },
        )
        self.assertEqual(resp_403.status_code, 403)
        bob_own.refresh_from_db()
        alice_shared.refresh_from_db()
        self.assertIsNone(bob_own.trashed_at)
        self.assertIsNone(alice_shared.trashed_at)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.bob,
                action=AuditAction.VAULT_ACCESS_DENIED,
                target_type='file',
                target_id=str(alice_shared.id),
            ).exists()
        )

        # Including another user's Private file returns 404 and leaves bob_own active.
        resp_priv = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'trash',
                'file_ids': [str(bob_own.id), str(alice_private.id)],
            },
        )
        self.assertEqual(resp_priv.status_code, 404)
        bob_own.refresh_from_db()
        self.assertIsNone(bob_own.trashed_at)

        # Including an already-trashed file or malformed UUID returns 404.
        self.assertEqual(
            self.client.post(
                reverse('vault:file_bulk_action'),
                {'action': 'trash', 'file_ids': [str(bob_own.id), str(bob_trashed.id)]},
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.post(
                reverse('vault:file_bulk_action'),
                {'action': 'trash', 'file_ids': ['not-a-uuid']},
            ).status_code,
            404,
        )

        # Moving into another user's private folder returns 404 and leaves bob_own in root.
        resp_folder = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'move',
                'target_folder': str(alice_folder.id),
                'file_ids': [str(bob_own.id)],
            },
        )
        self.assertEqual(resp_folder.status_code, 404)
        bob_own.refresh_from_db()
        self.assertIsNone(bob_own.folder_id)

    def test_bulk_action_rejects_invalid_action_empty_selection_and_unsafe_next_url(self):
        f1 = self.create_vault_file(self.alice, name='item.txt', visibility=Visibility.PRIVATE)
        self.client.force_login(self.alice)

        # Empty selection does nothing.
        empty_resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {'action': 'trash', 'next': reverse('vault:file_list')},
        )
        self.assertRedirects(empty_resp, reverse('vault:file_list'))

        # Unknown action does nothing.
        bad_action_resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {'action': 'nuke', 'file_ids': [str(f1.id)]},
        )
        self.assertRedirects(bad_action_resp, reverse('vault:file_list'))
        f1.refresh_from_db()
        self.assertIsNone(f1.trashed_at)

        # Open-redirect attempt in `next` falls back to /vault/.
        unsafe_resp = self.client.post(
            reverse('vault:file_bulk_action'),
            {
                'action': 'trash',
                'file_ids': [str(f1.id)],
                'next': 'https://evil.example/phish',
            },
        )
        self.assertRedirects(unsafe_resp, reverse('vault:file_list'))