from django.urls import reverse

from core.models import AuditAction, AuditLog
from vault.models import Folder, VaultFile, Visibility

from .base import VaultTestCase


class VaultPassphraseTests(VaultTestCase):
    def test_locked_upload_standard_and_batch_xhr_and_validation_errors(self):
        self.client.force_login(self.alice)
        upload_url = reverse('vault:file_upload')
        xhr_headers = {'X-Requested-With': 'XMLHttpRequest'}

        # Invalid passphrase inputs on standard POST are rejected without writing DB rows or blobs.
        invalid_cases = (
            ('short', 'short'),
            ('        ', '        '),
            ('valid-pass-1', 'valid-pass-2'),
            ('', 'only-confirm-123'),
            ('only-pass-123', ''),
        )
        for passphrase, confirm in invalid_cases:
            with self.subTest(passphrase=passphrase, confirm=confirm):
                resp = self.client.post(
                    upload_url,
                    {
                        'file': self.make_uploaded_file('bad.txt', b'nope'),
                        'visibility': Visibility.PRIVATE,
                        'passphrase': passphrase,
                        'passphrase_confirm': confirm,
                    },
                )
                self.assertEqual(resp.status_code, 200)
                self.assertTrue(resp.context['form'].errors)
                self.assertEqual(VaultFile.objects.count(), 0)
                self.assertEqual(list(self.vault_root.iterdir()), [])

        # Invalid passphrase on XHR returns HTTP 400 with error list.
        bad_xhr = self.client.post(
            upload_url,
            {
                'file': self.make_uploaded_file('bad_xhr.txt', b'nope'),
                'visibility': Visibility.PRIVATE,
                'passphrase': 'mismatch-one',
                'passphrase_confirm': 'mismatch-two',
            },
            headers=xhr_headers,
        )
        self.assertEqual(bad_xhr.status_code, 400)
        self.assertTrue(bad_xhr.json()['errors'])
        self.assertEqual(VaultFile.objects.count(), 0)

        # Standard locked upload preserves intentional leading/trailing spaces in passphrases.
        payload = b'classified-binary-' * 128
        exact_passphrase = '  spaced secret 42  '
        ok_resp = self.client.post(
            upload_url,
            {
                'file': self.make_uploaded_file('vault.bin', payload),
                'visibility': Visibility.PRIVATE,
                'passphrase': exact_passphrase,
                'passphrase_confirm': exact_passphrase,
            },
            follow=True,
        )
        vault_file = VaultFile.objects.get(original_name='vault.bin')
        detail_url = reverse('vault:file_detail', kwargs={'file_id': vault_file.id})
        self.assertRedirects(ok_resp, detail_url)
        self.assertTrue(vault_file.is_passphrase_locked)
        self.assertTrue(self.blob_path(vault_file.id).exists())
        self.assertEqual(
            [str(m) for m in ok_resp.context['messages']],
            ['Uploaded "vault.bin" (passphrase-locked).'],
        )
        upload_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_UPLOAD,
            target_id=str(vault_file.id),
        )
        self.assertTrue(upload_log.details['passphrase_locked'])

        # Stripped passphrase fails; exact spaced passphrase unlocks and streams payload.
        download_url = reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        stripped_resp = self.client.post(
            download_url,
            {'passphrase': exact_passphrase.strip()},
        )
        self.assertEqual(stripped_resp.status_code, 200)
        self.assertIn('Incorrect passphrase.', stripped_resp.context['form'].errors['passphrase'])

        exact_resp = self.client.post(download_url, {'passphrase': exact_passphrase})
        self.assertEqual(exact_resp.status_code, 200)
        self.assertEqual(self.read_file_response(exact_resp), payload)

        # Batch XHR upload locks every file and suppresses session flash messages.
        folder = Folder.objects.create(
            name='Locked Batch',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        batch_pass = 'batch-secret-99'
        for name, data in (('one.txt', b'alpha'), ('two.txt', b'beta-beta')):
            batch_resp = self.client.post(
                upload_url,
                {
                    'file': self.make_uploaded_file(name, data),
                    'visibility': Visibility.PRIVATE,
                    'folder': str(folder.id),
                    'passphrase': batch_pass,
                    'passphrase_confirm': batch_pass,
                    'batch': '1',
                },
                headers=xhr_headers,
            )
            self.assertEqual(batch_resp.status_code, 200)
            created = VaultFile.objects.get(original_name=name)
            self.assertTrue(created.is_passphrase_locked)
            self.assertEqual(batch_resp.json()['file_id'], str(created.id))

            dl = self.client.post(
                reverse('vault:file_download', kwargs={'file_id': created.id}),
                {'passphrase': batch_pass},
            )
            self.assertEqual(dl.status_code, 200)
            self.assertEqual(self.read_file_response(dl), data)

        list_resp = self.client.get(reverse('vault:file_list'))
        self.assertEqual(list(list_resp.context['messages']), [])

    def test_locked_file_download_prompt_wrong_passphrase_alert_and_successful_unlock(self):
        payload = b'top-secret-document-bytes'
        vault_file = self.create_vault_file(
            self.alice,
            name='contract.pdf',
            content=payload,
            visibility=Visibility.PRIVATE,
            passphrase='correct-horse-99',
        )
        download_url = reverse('vault:file_download', kwargs={'file_id': vault_file.id})

        self.client.force_login(self.alice)

        # GET renders the unlock prompt and never leaks decrypted bytes.
        get_resp = self.client.get(download_url)
        self.assertEqual(get_resp.status_code, 200)
        self.assertTemplateUsed(get_resp, 'vault/file_unlock.html')
        self.assertEqual(get_resp['Cache-Control'], 'private, no-store')
        self.assertNotContains(get_resp, payload.decode())

        # Empty submission fails form validation without logging a failed unlock alert.
        empty_resp = self.client.post(download_url, {'passphrase': ''})
        self.assertEqual(empty_resp.status_code, 200)
        self.assertTrue(empty_resp.context['form'].errors['passphrase'])
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_UNLOCK_FAILED).exists()
        )

        # Wrong passphrase re-renders with error and logs an alert entry.
        wrong_resp = self.client.post(download_url, {'passphrase': 'wrong-guess-123'})
        self.assertEqual(wrong_resp.status_code, 200)
        self.assertTemplateUsed(wrong_resp, 'vault/file_unlock.html')
        self.assertIn('Incorrect passphrase.', wrong_resp.context['form'].errors['passphrase'])
        failed_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_UNLOCK_FAILED,
            target_id=str(vault_file.id),
        )
        self.assertEqual(failed_log.details['context'], 'download')

        # Correct passphrase streams the decrypted payload and logs a locked download.
        ok_resp = self.client.post(download_url, {'passphrase': 'correct-horse-99'})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp['Content-Type'], 'application/octet-stream')
        self.assertEqual(ok_resp['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(ok_resp['Cache-Control'], 'private, no-store')
        self.assertEqual(ok_resp['Content-Length'], str(len(payload)))
        self.assertEqual(self.read_file_response(ok_resp), payload)

        dl_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_DOWNLOAD,
            target_id=str(vault_file.id),
        )
        self.assertTrue(dl_log.details['passphrase_locked'])

        # Failed unlock appears under /audit/ Alerts and Vault tabs.
        self.client.force_login(self.admin_user)
        alerts_resp = self.client.get(f"{reverse('audit_log')}?category=alerts")
        self.assertIn(failed_log, alerts_resp.context['page_obj'])
        self.assertTrue(all(e.is_alert for e in alerts_resp.context['page_obj']))

        # If the disk blob is missing, wrong passphrase still fails key unwrap while valid returns 404.
        self.client.force_login(self.alice)
        self.blob_path(vault_file.id).unlink()
        self.assertEqual(
            self.client.post(download_url, {'passphrase': 'still-wrong'}).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(download_url, {'passphrase': 'correct-horse-99'}).status_code,
            404,
        )

    def test_shared_locked_file_unlockable_by_others_but_manage_returns_403(self):
        payload = b'shared-secret-handbook'
        shared_locked = self.create_vault_file(
            self.alice,
            name='team_keys.txt',
            content=payload,
            visibility=Visibility.SHARED,
            passphrase='shared-team-pass',
        )
        detail_url = reverse('vault:file_detail', kwargs={'file_id': shared_locked.id})
        download_url = reverse('vault:file_download', kwargs={'file_id': shared_locked.id})
        manage_url = reverse('vault:file_passphrase', kwargs={'file_id': shared_locked.id})

        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)

                detail_resp = self.client.get(detail_url)
                self.assertEqual(detail_resp.status_code, 200)
                self.assertFalse(detail_resp.context['can_manage'])
                self.assertIsNotNone(detail_resp.context['unlock_form'])
                self.assertNotContains(detail_resp, manage_url)

                self.assertEqual(self.client.get(download_url).status_code, 200)
                dl_resp = self.client.post(
                    download_url,
                    {'passphrase': 'shared-team-pass'},
                )
                self.assertEqual(dl_resp.status_code, 200)
                self.assertEqual(self.read_file_response(dl_resp), payload)

                # Non-owners cannot view or modify passphrase settings (403 + alert).
                self.assertEqual(self.client.get(manage_url).status_code, 403)
                self.assertEqual(
                    self.client.post(
                        manage_url,
                        {'action': 'remove', 'current_passphrase': 'shared-team-pass'},
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    AuditLog.objects.filter(
                        actor=other,
                        action=AuditAction.VAULT_ACCESS_DENIED,
                        target_type='file',
                        target_id=str(shared_locked.id),
                    ).count(),
                    2,
                )

    def test_private_locked_file_returns_404_to_other_users_and_staff(self):
        private_locked = self.create_vault_file(
            self.alice,
            name='diary_locked.txt',
            content=b'my eyes only',
            visibility=Visibility.PRIVATE,
            passphrase='alice-private-pass',
        )
        download_url = reverse('vault:file_download', kwargs={'file_id': private_locked.id})
        manage_url = reverse('vault:file_passphrase', kwargs={'file_id': private_locked.id})

        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)
                self.assertEqual(self.client.get(download_url).status_code, 404)
                self.assertEqual(
                    self.client.post(
                        download_url,
                        {'passphrase': 'alice-private-pass'},
                    ).status_code,
                    404,
                )
                self.assertEqual(self.client.get(manage_url).status_code, 404)
                self.assertEqual(
                    self.client.post(
                        manage_url,
                        {'action': 'remove', 'current_passphrase': 'alice-private-pass'},
                    ).status_code,
                    404,
                )

        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_UNLOCK_FAILED).exists()
        )
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_ACCESS_DENIED).exists()
        )

    def test_superuser_cannot_bypass_passphrase_on_download_or_lock_management(self):
        payload = b'zero-admin-bypass-payload'
        alice_locked = self.create_vault_file(
            self.alice,
            name='alice_locked.txt',
            content=payload,
            visibility=Visibility.PRIVATE,
            passphrase='alice-only-pass',
        )
        detail_url = reverse('vault:file_detail', kwargs={'file_id': alice_locked.id})
        download_url = reverse('vault:file_download', kwargs={'file_id': alice_locked.id})
        manage_url = reverse('vault:file_passphrase', kwargs={'file_id': alice_locked.id})

        self.client.force_login(self.admin_user)

        detail_resp = self.client.get(detail_url)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertTrue(detail_resp.context['is_other_users_private'])
        self.assertTrue(detail_resp.context['can_manage'])

        # Superuser GET on download still prompts for passphrase and leaks no plaintext.
        prompt_resp = self.client.get(download_url)
        self.assertEqual(prompt_resp.status_code, 200)
        self.assertTemplateUsed(prompt_resp, 'vault/file_unlock.html')
        self.assertNotContains(prompt_resp, payload.decode())

        # Wrong passphrase on download fails and logs alert.
        bad_dl = self.client.post(download_url, {'passphrase': 'admin-guess-123'})
        self.assertEqual(bad_dl.status_code, 200)
        self.assertIn('Incorrect passphrase.', bad_dl.context['form'].errors['passphrase'])

        # Superuser cannot change or remove the lock without Alice's current passphrase.
        bad_change = self.client.post(
            manage_url,
            {
                'action': 'change',
                'current_passphrase': 'admin-guess-123',
                'new_passphrase': 'admin-override-1',
                'new_passphrase_confirm': 'admin-override-1',
            },
        )
        self.assertEqual(bad_change.status_code, 200)
        self.assertIn(
            'Current passphrase is incorrect.',
            bad_change.context['change_form'].errors['current_passphrase'],
        )

        bad_remove = self.client.post(
            manage_url,
            {
                'action': 'remove',
                'current_passphrase': 'admin-guess-123',
            },
        )
        self.assertEqual(bad_remove.status_code, 200)
        self.assertIn(
            'Current passphrase is incorrect.',
            bad_remove.context['remove_form'].errors['current_passphrase'],
        )

        alice_locked.refresh_from_db()
        self.assertTrue(alice_locked.is_passphrase_locked)

        failed_contexts = list(
            AuditLog.objects.filter(
                actor=self.admin_user,
                action=AuditAction.VAULT_FILE_UNLOCK_FAILED,
                target_id=str(alice_locked.id),
            ).values_list('details__context', flat=True)
        )
        self.assertCountEqual(
            failed_contexts,
            ['download', 'passphrase_change', 'passphrase_remove'],
        )

        # With the actual passphrase, superuser can decrypt and download.
        ok_dl = self.client.post(download_url, {'passphrase': 'alice-only-pass'})
        self.assertEqual(ok_dl.status_code, 200)
        self.assertEqual(self.read_file_response(ok_dl), payload)

    def test_manage_passphrase_lock_change_and_remove_without_modifying_blob(self):
        payload = b'in-place-dek-rewrap-' * 64
        vault_file = self.create_vault_file(
            self.alice,
            name='ledger.bin',
            content=payload,
            visibility=Visibility.PRIVATE,
        )
        blob_bytes_before = self.blob_path(vault_file.id).read_bytes()
        detail_url = reverse('vault:file_detail', kwargs={'file_id': vault_file.id})
        download_url = reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        manage_url = reverse('vault:file_passphrase', kwargs={'file_id': vault_file.id})

        self.client.force_login(self.alice)

        # Unlocked state renders lock_form only.
        get_unlocked = self.client.get(manage_url)
        self.assertEqual(get_unlocked.status_code, 200)
        self.assertEqual(get_unlocked['Cache-Control'], 'private, no-store')
        self.assertIsNotNone(get_unlocked.context['lock_form'])
        self.assertIsNone(get_unlocked.context['change_form'])
        self.assertIsNone(get_unlocked.context['remove_form'])

        # Mismatched passphrase on enable is rejected.
        bad_lock = self.client.post(
            manage_url,
            {
                'new_passphrase': 'first-pass-123',
                'new_passphrase_confirm': 'different-pass-123',
            },
        )
        self.assertEqual(bad_lock.status_code, 200)
        self.assertTrue(bad_lock.context['lock_form'].errors)
        vault_file.refresh_from_db()
        self.assertFalse(vault_file.is_passphrase_locked)

        # Enable passphrase lock.
        lock_resp = self.client.post(
            manage_url,
            {
                'new_passphrase': 'first-pass-123',
                'new_passphrase_confirm': 'first-pass-123',
            },
        )
        self.assertRedirects(lock_resp, detail_url)
        vault_file.refresh_from_db()
        self.assertTrue(vault_file.is_passphrase_locked)
        self.assertEqual(self.blob_path(vault_file.id).read_bytes(), blob_bytes_before)

        # Locked state renders change_form and remove_form.
        get_locked = self.client.get(manage_url)
        self.assertEqual(get_locked.status_code, 200)
        self.assertIsNone(get_locked.context['lock_form'])
        self.assertIsNotNone(get_locked.context['change_form'])
        self.assertIsNotNone(get_locked.context['remove_form'])

        # Unknown POST action redirects safely back to manage page.
        bogus_action = self.client.post(manage_url, {'action': 'invalid'})
        self.assertRedirects(bogus_action, manage_url)

        # Change passphrase requires correct current passphrase.
        bad_change = self.client.post(
            manage_url,
            {
                'action': 'change',
                'current_passphrase': 'wrong-current',
                'new_passphrase': 'second-pass-456',
                'new_passphrase_confirm': 'second-pass-456',
            },
        )
        self.assertEqual(bad_change.status_code, 200)
        self.assertIn(
            'Current passphrase is incorrect.',
            bad_change.context['change_form'].errors['current_passphrase'],
        )

        # Rotate passphrase cleanly.
        change_resp = self.client.post(
            manage_url,
            {
                'action': 'change',
                'current_passphrase': 'first-pass-123',
                'new_passphrase': 'second-pass-456',
                'new_passphrase_confirm': 'second-pass-456',
            },
        )
        self.assertRedirects(change_resp, detail_url)
        self.assertEqual(self.blob_path(vault_file.id).read_bytes(), blob_bytes_before)

        # Old passphrase no longer unlocks; new passphrase succeeds.
        old_dl = self.client.post(download_url, {'passphrase': 'first-pass-123'})
        self.assertEqual(old_dl.status_code, 200)
        self.assertIn('Incorrect passphrase.', old_dl.context['form'].errors['passphrase'])

        new_dl = self.client.post(download_url, {'passphrase': 'second-pass-456'})
        self.assertEqual(new_dl.status_code, 200)
        self.assertEqual(self.read_file_response(new_dl), payload)

        # Remove passphrase requires current passphrase.
        bad_remove = self.client.post(
            manage_url,
            {
                'action': 'remove',
                'current_passphrase': 'first-pass-123',
            },
        )
        self.assertEqual(bad_remove.status_code, 200)
        self.assertIn(
            'Current passphrase is incorrect.',
            bad_remove.context['remove_form'].errors['current_passphrase'],
        )

        remove_resp = self.client.post(
            manage_url,
            {
                'action': 'remove',
                'current_passphrase': 'second-pass-456',
            },
        )
        self.assertRedirects(remove_resp, detail_url)
        vault_file.refresh_from_db()
        self.assertFalse(vault_file.is_passphrase_locked)
        self.assertEqual(self.blob_path(vault_file.id).read_bytes(), blob_bytes_before)

        # Direct GET download works again after lock removal.
        direct_dl = self.client.get(download_url)
        self.assertEqual(direct_dl.status_code, 200)
        self.assertEqual(self.read_file_response(direct_dl), payload)

        # Lock lifecycle audit logs record all three operations under Vault (not Alerts).
        lock_logs = list(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_LOCK_CHANGED,
                target_id=str(vault_file.id),
            )
        )
        self.assertCountEqual(
            [entry.details['operation'] for entry in lock_logs],
            ['lock', 'change', 'remove'],
        )

        self.client.force_login(self.admin_user)
        vault_tab = self.client.get(f"{reverse('audit_log')}?category=vault")
        alerts_tab = self.client.get(f"{reverse('audit_log')}?category=alerts")
        for entry in lock_logs:
            self.assertIn(entry, vault_tab.context['page_obj'])
            self.assertNotIn(entry, alerts_tab.context['page_obj'])

    def test_locked_file_trash_quarantine_restore_and_delete_without_passphrase(self):
        payload = b'locked-trash-lifecycle'
        vault_file = self.create_vault_file(
            self.alice,
            name='archive.zip',
            content=payload,
            visibility=Visibility.PRIVATE,
            passphrase='stay-locked-99',
        )
        download_url = reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        manage_url = reverse('vault:file_passphrase', kwargs={'file_id': vault_file.id})

        self.client.force_login(self.alice)

        # Trashing a locked file works without needing the passphrase.
        trash_resp = self.client.post(
            reverse('vault:file_trash', kwargs={'file_id': vault_file.id})
        )
        self.assertRedirects(trash_resp, reverse('vault:file_list'))

        # Quarantined locked file returns 404 on download and passphrase management for everyone.
        for viewer in (self.alice, self.admin_user):
            with self.subTest(viewer=viewer.username):
                self.client.force_login(viewer)
                self.assertEqual(self.client.get(download_url).status_code, 404)
                self.assertEqual(
                    self.client.post(
                        download_url,
                        {'passphrase': 'stay-locked-99'},
                    ).status_code,
                    404,
                )
                self.assertEqual(self.client.get(manage_url).status_code, 404)

        # Restoring preserves passphrase lock and decryptability.
        self.client.force_login(self.alice)
        restore_resp = self.client.post(
            reverse('vault:trash_restore', kwargs={'file_id': vault_file.id})
        )
        self.assertRedirects(restore_resp, reverse('vault:trash_list'))
        vault_file.refresh_from_db()
        self.assertTrue(vault_file.is_passphrase_locked)

        dl_resp = self.client.post(download_url, {'passphrase': 'stay-locked-99'})
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(self.read_file_response(dl_resp), payload)

        # Even if a passphrase is forgotten, owner can trash and permanently delete the blob.
        self.client.post(reverse('vault:file_trash', kwargs={'file_id': vault_file.id}))
        with self.captureOnCommitCallbacks(execute=True):
            del_resp = self.client.post(
                reverse('vault:trash_delete', kwargs={'file_id': vault_file.id})
            )
        self.assertRedirects(del_resp, reverse('vault:trash_list'))
        self.assertFalse(VaultFile.objects.filter(pk=vault_file.id).exists())
        self.assertFalse(self.blob_path(vault_file.id).exists())

    def test_locked_badges_ui_and_admin_display(self):
        locked_file = self.create_vault_file(
            self.alice,
            name='locked_doc.txt',
            visibility=Visibility.PRIVATE,
            passphrase='ui-check-pass-1',
        )
        self.create_vault_file(
            self.alice,
            name='plain_doc.txt',
            visibility=Visibility.PRIVATE,
        )

        self.client.force_login(self.alice)

        home_resp = self.client.get(reverse('home'))
        self.assertEqual(home_resp.status_code, 200)
        self.assertContains(home_resp, '<span class="role-badge">Locked</span>')
        self.assertContains(home_resp, 'Unlock')

        list_resp = self.client.get(reverse('vault:file_list'))
        self.assertEqual(list_resp.status_code, 200)
        self.assertContains(list_resp, '<span class="role-badge">Locked</span>')
        self.assertContains(list_resp, 'Unlock')

        detail_resp = self.client.get(
            reverse('vault:file_detail', kwargs={'file_id': locked_file.id})
        )
        self.assertEqual(detail_resp.status_code, 200)
        self.assertContains(detail_resp, '<span class="role-badge">Locked</span>')
        self.assertContains(detail_resp, 'Passphrase-locked (Argon2id + AES-256-GCM)')
        self.assertContains(detail_resp, 'Unlock &amp; download')
        self.assertContains(
            detail_resp,
            reverse('vault:file_passphrase', kwargs={'file_id': locked_file.id}),
        )

        # Superuser Admin shows passphrase-required unlock link and never exposes DEK fields.
        self.client.force_login(self.admin_user)
        admin_resp = self.client.get(
            reverse('admin:vault_vaultfile_change', args=[locked_file.id])
        )
        self.assertEqual(admin_resp.status_code, 200)
        self.assertContains(admin_resp, 'Unlock &amp; download (passphrase required)')
        self.assertNotContains(admin_resp, 'Download decrypted')
        self.assertNotContains(admin_resp, 'wrapped_dek')
        self.assertNotContains(admin_resp, 'dek_nonce')

        # Non-superuser staff Admin remains metadata-only with no vault action links.
        self.client.force_login(self.staff_user)
        staff_resp = self.client.get(
            reverse('admin:vault_vaultfile_change', args=[locked_file.id])
        )
        self.assertEqual(staff_resp.status_code, 200)
        self.assertNotContains(staff_resp, 'Unlock &amp; download')
        self.assertNotContains(staff_resp, 'Open in Vault')