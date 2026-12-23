from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from core.models import AuditAction, AuditLog
from vault.models import Folder, VaultFile, Visibility

from .base import VaultTestCase


class VaultTrashAndPurgeTests(VaultTestCase):
    def test_soft_delete_quarantines_file_and_keeps_blob_on_disk(self):
        shared_file = self.create_vault_file(
            self.alice,
            name='shared_plan.txt',
            content=b'important plan',
            visibility=Visibility.SHARED,
            tags=['roadmap'],
        )
        self.client.force_login(self.alice)

        resp = self.client.post(
            reverse('vault:file_trash', kwargs={'file_id': shared_file.id})
        )
        self.assertRedirects(resp, reverse('vault:file_list'))

        shared_file.refresh_from_db()
        self.assertIsNotNone(shared_file.trashed_at)
        self.assertEqual(shared_file.trashed_by, self.alice)
        self.assertTrue(self.blob_path(shared_file.id).exists())

        trash_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_TRASH,
            target_id=str(shared_file.id),
        )
        self.assertEqual(trash_log.details['retention_days'], 30)

        # Quarantined from active views, home stats, search, tags, and downloads for everyone.
        for viewer in (self.alice, self.bob, self.admin_user):
            with self.subTest(viewer=viewer.username):
                self.client.force_login(viewer)

                home_resp = self.client.get(reverse('home'))
                self.assertEqual(home_resp.context['total_files'], 0)
                self.assertNotIn(shared_file, home_resp.context['recent_files'])

                list_resp = self.client.get(f"{reverse('vault:file_list')}?scope=all")
                self.assertNotIn(shared_file, list_resp.context['page_obj'])
                self.assertEqual(list_resp.context['available_tags'], [])

                search_resp = self.client.get(
                    f"{reverse('vault:file_list')}?q=shared_plan&scope=all"
                )
                self.assertEqual(search_resp.context['page_obj'].paginator.count, 0)

                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_detail', kwargs={'file_id': shared_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_download', kwargs={'file_id': shared_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_edit', kwargs={'file_id': shared_file.id})
                    ).status_code,
                    404,
                )

    def test_trash_restore_recovers_file_and_handles_deleted_folder(self):
        folder = Folder.objects.create(
            name='Temp Folder',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        payload = b'recoverable encrypted content'
        vault_file = self.create_vault_file(
            self.alice,
            name='draft.txt',
            content=payload,
            visibility=Visibility.PRIVATE,
            folder=folder,
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )

        # Delete the parent folder while the file sits in trash.
        folder.delete_and_reparent()
        vault_file.refresh_from_db()
        self.assertIsNone(vault_file.folder_id)

        self.client.force_login(self.alice)
        restore_resp = self.client.post(
            reverse('vault:trash_restore', kwargs={'file_id': vault_file.id})
        )
        self.assertRedirects(restore_resp, reverse('vault:trash_list'))

        vault_file.refresh_from_db()
        self.assertIsNone(vault_file.trashed_at)
        self.assertIsNone(vault_file.trashed_by)
        self.assertIsNone(vault_file.folder_id)

        dl_resp = self.client.get(
            reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        )
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(self.read_file_response(dl_resp), payload)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_RESTORE,
                target_id=str(vault_file.id),
            ).exists()
        )

    def test_personal_trash_isolated_between_users(self):
        alice_trashed = self.create_vault_file(
            self.alice,
            name='alice_deleted.txt',
            visibility=Visibility.SHARED,
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )

        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)

                list_resp = self.client.get(f"{reverse('vault:trash_list')}?scope=all")
                self.assertEqual(list_resp.status_code, 200)
                self.assertFalse(list_resp.context['show_all_users'])
                self.assertNotIn(alice_trashed, list_resp.context['page_obj'])

                self.assertEqual(
                    self.client.post(
                        reverse('vault:trash_restore', kwargs={'file_id': alice_trashed.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.post(
                        reverse('vault:trash_delete', kwargs={'file_id': alice_trashed.id})
                    ).status_code,
                    404,
                )

        self.assertTrue(VaultFile.objects.filter(pk=alice_trashed.id).exists())
        self.assertTrue(self.blob_path(alice_trashed.id).exists())

    def test_owner_early_individual_delete_and_empty_trash_remove_blobs(self):
        file_one = self.create_vault_file(
            self.alice,
            name='early_one.txt',
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )
        file_two = self.create_vault_file(
            self.alice,
            name='early_two.txt',
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )
        file_three = self.create_vault_file(
            self.alice,
            name='expired_three.txt',
            trashed_at=timezone.now() - timedelta(days=35),
            trashed_by=self.alice,
        )
        self.client.force_login(self.alice)

        # Individual early delete removes row + blob on commit.
        with self.captureOnCommitCallbacks(execute=True):
            del_resp = self.client.post(
                reverse('vault:trash_delete', kwargs={'file_id': file_one.id})
            )
        self.assertRedirects(del_resp, reverse('vault:trash_list'))
        self.assertFalse(VaultFile.objects.filter(pk=file_one.id).exists())
        self.assertFalse(self.blob_path(file_one.id).exists())

        single_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(file_one.id),
        )
        self.assertEqual(single_log.details['source'], 'owner_trash')
        self.assertTrue(single_log.details['early_delete'])

        # Empty my trash removes remaining trashed files + blobs on commit.
        with self.captureOnCommitCallbacks(execute=True):
            empty_resp = self.client.post(reverse('vault:trash_empty'))
        self.assertRedirects(empty_resp, reverse('vault:trash_list'))
        self.assertFalse(VaultFile.objects.filter(pk__in=[file_two.id, file_three.id]).exists())
        self.assertFalse(self.blob_path(file_two.id).exists())
        self.assertFalse(self.blob_path(file_three.id).exists())

        log_two = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(file_two.id),
        )
        log_three = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(file_three.id),
        )
        self.assertEqual(log_two.details['source'], 'empty_trash')
        self.assertTrue(log_two.details['early_delete'])
        self.assertEqual(log_three.details['source'], 'empty_trash')
        self.assertFalse(log_three.details['early_delete'])

    def test_superuser_trash_scope_all_and_empty_trash_only_deletes_own_files(self):
        alice_trashed = self.create_vault_file(
            self.alice,
            name='alice_trash.txt',
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )
        admin_trashed = self.create_vault_file(
            self.admin_user,
            name='admin_trash.txt',
            trashed_at=timezone.now(),
            trashed_by=self.admin_user,
        )
        self.client.force_login(self.admin_user)

        # Default trash shows only superuser's own files; ?scope=all reveals all.
        default_resp = self.client.get(reverse('vault:trash_list'))
        self.assertIn(admin_trashed, default_resp.context['page_obj'])
        self.assertNotIn(alice_trashed, default_resp.context['page_obj'])

        all_resp = self.client.get(f"{reverse('vault:trash_list')}?scope=all")
        self.assertTrue(all_resp.context['show_all_users'])
        self.assertIn(admin_trashed, all_resp.context['page_obj'])
        self.assertIn(alice_trashed, all_resp.context['page_obj'])

        # Emptying trash even with scope=all only deletes admin_user's own trashed files.
        with self.captureOnCommitCallbacks(execute=True):
            empty_resp = self.client.post(
                reverse('vault:trash_empty'),
                {'scope': 'all'},
            )
        self.assertRedirects(empty_resp, f"{reverse('vault:trash_list')}?scope=all")
        self.assertFalse(VaultFile.objects.filter(pk=admin_trashed.id).exists())
        self.assertFalse(self.blob_path(admin_trashed.id).exists())
        self.assertTrue(VaultFile.objects.filter(pk=alice_trashed.id).exists())
        self.assertTrue(self.blob_path(alice_trashed.id).exists())

        # Superuser can still explicitly delete another user's trashed file individually.
        with self.captureOnCommitCallbacks(execute=True):
            del_resp = self.client.post(
                reverse('vault:trash_delete', kwargs={'file_id': alice_trashed.id}),
                {'scope': 'all'},
            )
        self.assertRedirects(del_resp, f"{reverse('vault:trash_list')}?scope=all")
        self.assertFalse(VaultFile.objects.filter(pk=alice_trashed.id).exists())
        self.assertFalse(self.blob_path(alice_trashed.id).exists())

        log = AuditLog.objects.get(
            actor=self.admin_user,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(alice_trashed.id),
        )
        self.assertEqual(log.details['source'], 'superuser_trash')

    def test_purge_queue_denies_standard_users_and_logs_alerts(self):
        trashed = self.create_vault_file(
            self.alice,
            name='overdue.txt',
            trashed_at=timezone.now() - timedelta(days=40),
            trashed_by=self.alice,
        )
        self.client.force_login(self.alice)

        self.assertEqual(
            self.client.get(reverse('vault:purge_queue')).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse('vault:purge_file', kwargs={'file_id': trashed.id})
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(reverse('vault:purge_expired')).status_code,
            403,
        )

        self.assertTrue(VaultFile.objects.filter(pk=trashed.id).exists())
        self.assertTrue(self.blob_path(trashed.id).exists())
        self.assertEqual(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_ACCESS_DENIED,
                target_type='purge_queue',
            ).count(),
            3,
        )

        # Standard user does not get purge badge context on /vault/ or /vault/trash/.
        list_resp = self.client.get(reverse('vault:file_list'))
        self.assertFalse(list_resp.context['can_access_purge'])
        self.assertEqual(list_resp.context['purge_due_count'], 0)

    def test_staff_purge_queue_stats_tabs_search_and_header_badges(self):
        due_file = self.create_vault_file(
            self.alice,
            name='old_archive.zip',
            content=b'a' * 500,
            trashed_at=timezone.now() - timedelta(days=31),
            trashed_by=self.alice,
        )
        pending_file = self.create_vault_file(
            self.bob,
            name='recent_doc.pdf',
            content=b'b' * 200,
            trashed_at=timezone.now() - timedelta(days=5),
            trashed_by=self.bob,
        )
        # Active file should never appear in the purge queue.
        active_file = self.create_vault_file(self.alice, name='active.txt')

        for actor in (self.staff_user, self.admin_user):
            with self.subTest(user=actor.username):
                self.client.force_login(actor)

                vault_resp = self.client.get(reverse('vault:file_list'))
                self.assertTrue(vault_resp.context['can_access_purge'])
                self.assertEqual(vault_resp.context['purge_due_count'], 1)

                trash_resp = self.client.get(reverse('vault:trash_list'))
                self.assertTrue(trash_resp.context['can_access_purge'])
                self.assertEqual(trash_resp.context['purge_due_count'], 1)

                all_resp = self.client.get(reverse('vault:purge_queue'))
                self.assertEqual(all_resp.status_code, 200)
                self.assertEqual(all_resp.context['due_count'], 1)
                self.assertEqual(all_resp.context['due_size'], 500)
                self.assertEqual(all_resp.context['pending_count'], 1)
                self.assertEqual(all_resp.context['pending_size'], 200)
                self.assertIn(due_file, all_resp.context['page_obj'])
                self.assertIn(pending_file, all_resp.context['page_obj'])
                self.assertNotIn(active_file, all_resp.context['page_obj'])

                due_resp = self.client.get(f"{reverse('vault:purge_queue')}?status=due")
                self.assertEqual(list(due_resp.context['page_obj']), [due_file])

                pending_resp = self.client.get(
                    f"{reverse('vault:purge_queue')}?status=pending"
                )
                self.assertEqual(list(pending_resp.context['page_obj']), [pending_file])

                search_resp = self.client.get(f"{reverse('vault:purge_queue')}?q=bob")
                self.assertEqual(list(search_resp.context['page_obj']), [pending_file])

    def test_staff_can_purge_individual_files_early_or_expired_but_not_active_files(self):
        early_file = self.create_vault_file(
            self.alice,
            name='in_retention.txt',
            trashed_at=timezone.now() - timedelta(days=2),
            trashed_by=self.alice,
        )
        expired_file = self.create_vault_file(
            self.bob,
            name='expired.txt',
            trashed_at=timezone.now() - timedelta(days=45),
            trashed_by=self.bob,
        )
        active_file = self.create_vault_file(self.alice, name='still_active.txt')
        self.client.force_login(self.staff_user)

        # Staff cannot purge active (non-trashed) files.
        active_resp = self.client.post(
            reverse('vault:purge_file', kwargs={'file_id': active_file.id})
        )
        self.assertEqual(active_resp.status_code, 404)
        self.assertTrue(VaultFile.objects.filter(pk=active_file.id).exists())
        self.assertTrue(self.blob_path(active_file.id).exists())

        # Staff can purge an in-retention file early (logged with early_delete=True).
        with self.captureOnCommitCallbacks(execute=True):
            early_resp = self.client.post(
                reverse('vault:purge_file', kwargs={'file_id': early_file.id}),
                {'status': 'pending'},
            )
        self.assertRedirects(early_resp, f"{reverse('vault:purge_queue')}?status=pending")
        self.assertFalse(VaultFile.objects.filter(pk=early_file.id).exists())
        self.assertFalse(self.blob_path(early_file.id).exists())

        early_log = AuditLog.objects.get(
            actor=self.staff_user,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(early_file.id),
        )
        self.assertEqual(early_log.details['source'], 'staff_purge')
        self.assertTrue(early_log.details['early_delete'])

        # Staff can purge an expired file (logged with early_delete=False).
        with self.captureOnCommitCallbacks(execute=True):
            exp_resp = self.client.post(
                reverse('vault:purge_file', kwargs={'file_id': expired_file.id}),
                {'status': 'due'},
            )
        self.assertRedirects(exp_resp, f"{reverse('vault:purge_queue')}?status=due")
        self.assertFalse(VaultFile.objects.filter(pk=expired_file.id).exists())
        self.assertFalse(self.blob_path(expired_file.id).exists())

        exp_log = AuditLog.objects.get(
            actor=self.staff_user,
            action=AuditAction.VAULT_FILE_DELETE,
            target_id=str(expired_file.id),
        )
        self.assertEqual(exp_log.details['source'], 'staff_purge')
        self.assertFalse(exp_log.details['early_delete'])

    def test_staff_purge_expired_only_deletes_past_retention_files(self):
        expired_alice = self.create_vault_file(
            self.alice,
            name='expired_alice.txt',
            trashed_at=timezone.now() - timedelta(days=31),
            trashed_by=self.alice,
        )
        expired_bob = self.create_vault_file(
            self.bob,
            name='expired_bob.txt',
            trashed_at=timezone.now() - timedelta(days=60),
            trashed_by=self.bob,
        )
        in_retention = self.create_vault_file(
            self.alice,
            name='keep_me.txt',
            trashed_at=timezone.now() - timedelta(days=10),
            trashed_by=self.alice,
        )
        self.client.force_login(self.staff_user)

        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post(
                reverse('vault:purge_expired'),
                {'status': 'due'},
            )
        self.assertRedirects(resp, f"{reverse('vault:purge_queue')}?status=due")

        self.assertFalse(
            VaultFile.objects.filter(pk__in=[expired_alice.id, expired_bob.id]).exists()
        )
        self.assertFalse(self.blob_path(expired_alice.id).exists())
        self.assertFalse(self.blob_path(expired_bob.id).exists())

        # In-retention file and its encrypted blob remain untouched.
        self.assertTrue(VaultFile.objects.filter(pk=in_retention.id).exists())
        self.assertTrue(self.blob_path(in_retention.id).exists())

        for file_id in (expired_alice.id, expired_bob.id):
            log = AuditLog.objects.get(
                actor=self.staff_user,
                action=AuditAction.VAULT_FILE_DELETE,
                target_id=str(file_id),
            )
            self.assertEqual(log.details['source'], 'staff_purge_expired')
            self.assertFalse(log.details['early_delete'])