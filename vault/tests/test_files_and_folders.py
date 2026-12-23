import hashlib

from django.urls import reverse

from core.models import AuditAction, AuditLog
from vault.models import Folder, VaultFile, Visibility

from .base import VaultTestCase


class VaultFilesAndFoldersTests(VaultTestCase):
    def test_anonymous_requests_redirect_to_login(self):
        for url in (
            reverse('vault:file_list'),
            reverse('vault:file_upload'),
            reverse('vault:folder_create'),
        ):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302)
            self.assertIn('/accounts/login/', response['Location'])

    def test_standard_upload_and_streaming_download_roundtrip(self):
        self.client.force_login(self.alice)
        payload = b'confidential-bytes-' * 200

        upload_resp = self.client.post(
            reverse('vault:file_upload'),
            {
                'file': self.make_uploaded_file('report.bin', payload),
                'visibility': Visibility.PRIVATE,
                'tags_input': 'Taxes, 2026, taxes',
                'description': 'Q4 summary',
            },
        )
        vault_file = VaultFile.objects.get(owner=self.alice)
        self.assertRedirects(
            upload_resp,
            reverse('vault:file_detail', kwargs={'file_id': vault_file.id}),
        )
        self.assertTrue(self.blob_path(vault_file.id).exists())
        self.assertEqual(vault_file.size_bytes, len(payload))
        self.assertEqual(vault_file.sha256, hashlib.sha256(payload).hexdigest())
        self.assertEqual(
            list(vault_file.tags.order_by('name').values_list('name', flat=True)),
            ['2026', 'taxes'],
        )
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_UPLOAD,
                target_id=str(vault_file.id),
            ).exists()
        )

        dl_resp = self.client.get(
            reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        )
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp['Content-Type'], 'application/octet-stream')
        self.assertEqual(dl_resp['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(dl_resp['Cache-Control'], 'private, no-store')
        self.assertEqual(dl_resp['Content-Length'], str(len(payload)))
        self.assertEqual(self.read_file_response(dl_resp), payload)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_DOWNLOAD,
                target_id=str(vault_file.id),
            ).exists()
        )

    def test_xhr_upload_success_and_validation_error(self):
        self.client.force_login(self.alice)
        xhr_headers = {'X-Requested-With': 'XMLHttpRequest'}

        ok_resp = self.client.post(
            reverse('vault:file_upload'),
            {
                'file': self.make_uploaded_file('xhr.txt', b'via-xhr'),
                'visibility': Visibility.PRIVATE,
            },
            headers=xhr_headers,
        )
        self.assertEqual(ok_resp.status_code, 200)
        created = VaultFile.objects.get(original_name='xhr.txt')
        detail_url = reverse('vault:file_detail', kwargs={'file_id': created.id})
        self.assertEqual(
            ok_resp.json(),
            {
                'file_id': str(created.id),
                'original_name': 'xhr.txt',
                'size_bytes': len(b'via-xhr'),
                'redirect_url': detail_url,
            },
        )
        detail_resp = self.client.get(detail_url)
        self.assertEqual(
            [str(m) for m in detail_resp.context['messages']],
            ['Uploaded "xhr.txt".'],
        )

        shared_folder = Folder.objects.create(
            name='Team',
            owner=self.alice,
            visibility=Visibility.SHARED,
        )
        bad_resp = self.client.post(
            reverse('vault:file_upload'),
            {
                'file': self.make_uploaded_file('mismatch.txt', b'nope'),
                'visibility': Visibility.PRIVATE,
                'folder': str(shared_folder.id),
            },
            headers=xhr_headers,
        )
        self.assertEqual(bad_resp.status_code, 400)
        self.assertTrue(bad_resp.json()['errors'])
        self.assertFalse(VaultFile.objects.filter(original_name='mismatch.txt').exists())

    def test_xhr_batch_upload_suppresses_flash_messages(self):
        self.client.force_login(self.alice)
        folder = Folder.objects.create(
            name='Batch',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        xhr_headers = {'X-Requested-With': 'XMLHttpRequest'}

        for name, payload in (('first.txt', b'one'), ('second.txt', b'two-two')):
            resp = self.client.post(
                reverse('vault:file_upload'),
                {
                    'file': self.make_uploaded_file(name, payload),
                    'visibility': Visibility.PRIVATE,
                    'folder': str(folder.id),
                    'tags_input': 'batch, docs',
                    'description': 'Shared batch note',
                    'batch': '1',
                },
                headers=xhr_headers,
            )
            self.assertEqual(resp.status_code, 200)
            created = VaultFile.objects.get(original_name=name)
            self.assertEqual(
                resp.json(),
                {
                    'file_id': str(created.id),
                    'original_name': name,
                    'size_bytes': len(payload),
                    'redirect_url': reverse(
                        'vault:file_detail',
                        kwargs={'file_id': created.id},
                    ),
                },
            )
            self.assertTrue(self.blob_path(created.id).exists())
            self.assertEqual(created.folder_id, folder.id)

        list_resp = self.client.get(reverse('vault:file_list'))
        self.assertEqual(list(list_resp.context['messages']), [])

    def test_file_upload_return_url_context_for_folder_param(self):
        alice_private = Folder.objects.create(
            name='Alice Private',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        shared_folder = Folder.objects.create(
            name='Team Shared',
            owner=self.alice,
            visibility=Visibility.SHARED,
        )

        self.client.force_login(self.alice)

        default_resp = self.client.get(reverse('vault:file_upload'))
        self.assertEqual(default_resp.status_code, 200)
        self.assertEqual(default_resp.context['return_url'], reverse('vault:file_list'))
        self.assertIsNone(default_resp.context['return_folder'])

        priv_resp = self.client.get(
            f"{reverse('vault:file_upload')}?folder={alice_private.id}"
        )
        self.assertEqual(priv_resp.status_code, 200)
        self.assertEqual(
            priv_resp.context['return_url'],
            f"{reverse('vault:file_list')}?folder={alice_private.id}",
        )
        self.assertEqual(priv_resp.context['return_folder'], alice_private)
        self.assertEqual(priv_resp.context['form'].initial['folder'], alice_private.id)
        self.assertEqual(
            priv_resp.context['form'].initial['visibility'],
            Visibility.PRIVATE,
        )

        invalid_post_resp = self.client.post(
            f"{reverse('vault:file_upload')}?folder={alice_private.id}",
            {'visibility': Visibility.PRIVATE},
        )
        self.assertEqual(invalid_post_resp.status_code, 200)
        self.assertEqual(
            invalid_post_resp.context['return_url'],
            f"{reverse('vault:file_list')}?folder={alice_private.id}",
        )
        self.assertEqual(invalid_post_resp.context['return_folder'], alice_private)

        self.client.force_login(self.bob)
        shared_resp = self.client.get(
            f"{reverse('vault:file_upload')}?folder={shared_folder.id}"
        )
        self.assertEqual(shared_resp.status_code, 200)
        self.assertEqual(
            shared_resp.context['return_url'],
            f"{reverse('vault:file_list')}?folder={shared_folder.id}",
        )
        self.assertEqual(shared_resp.context['return_folder'], shared_folder)
        self.assertEqual(
            shared_resp.context['form'].initial['visibility'],
            Visibility.SHARED,
        )

        other_priv_resp = self.client.get(
            f"{reverse('vault:file_upload')}?folder={alice_private.id}"
        )
        self.assertEqual(other_priv_resp.status_code, 200)
        self.assertEqual(
            other_priv_resp.context['return_url'],
            reverse('vault:file_list'),
        )
        self.assertIsNone(other_priv_resp.context['return_folder'])
        self.assertEqual(other_priv_resp.context['form'].initial, {})

        bad_uuid_resp = self.client.get(
            f"{reverse('vault:file_upload')}?folder=not-a-uuid"
        )
        self.assertEqual(bad_uuid_resp.status_code, 404)

    def test_download_missing_blob_returns_404(self):
        vault_file = self.create_vault_file(self.alice, name='missing.txt')
        self.blob_path(vault_file.id).unlink()

        self.client.force_login(self.alice)
        response = self.client.get(
            reverse('vault:file_download', kwargs={'file_id': vault_file.id})
        )
        self.assertEqual(response.status_code, 404)

    def test_private_file_and_folder_return_404_to_other_users_and_staff(self):
        private_folder = Folder.objects.create(
            name='Alice Private',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        private_file = self.create_vault_file(
            self.alice,
            name='diary.txt',
            visibility=Visibility.PRIVATE,
            folder=private_folder,
        )

        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)

                list_resp = self.client.get(reverse('vault:file_list'))
                self.assertEqual(list_resp.status_code, 200)
                self.assertNotIn(private_file, list_resp.context['page_obj'])
                self.assertNotIn(private_folder, list_resp.context['subfolders'])

                self.assertEqual(
                    self.client.get(
                        f"{reverse('vault:file_list')}?folder={private_folder.id}"
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_detail', kwargs={'file_id': private_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_download', kwargs={'file_id': private_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_edit', kwargs={'file_id': private_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.post(
                        reverse('vault:file_trash', kwargs={'file_id': private_file.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.get(
                        reverse('vault:folder_edit', kwargs={'folder_id': private_folder.id})
                    ).status_code,
                    404,
                )
                self.assertEqual(
                    self.client.post(
                        reverse('vault:folder_delete', kwargs={'folder_id': private_folder.id})
                    ).status_code,
                    404,
                )

    def test_shared_file_downloadable_by_others_but_manage_returns_403_and_logs(self):
        payload = b'shared handbook contents'
        shared_file = self.create_vault_file(
            self.alice,
            name='handbook.txt',
            content=payload,
            visibility=Visibility.SHARED,
        )

        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)

                detail_resp = self.client.get(
                    reverse('vault:file_detail', kwargs={'file_id': shared_file.id})
                )
                self.assertEqual(detail_resp.status_code, 200)
                self.assertFalse(detail_resp.context['can_manage'])

                dl_resp = self.client.get(
                    reverse('vault:file_download', kwargs={'file_id': shared_file.id})
                )
                self.assertEqual(dl_resp.status_code, 200)
                self.assertEqual(self.read_file_response(dl_resp), payload)

                edit_resp = self.client.get(
                    reverse('vault:file_edit', kwargs={'file_id': shared_file.id})
                )
                self.assertEqual(edit_resp.status_code, 403)

                trash_resp = self.client.post(
                    reverse('vault:file_trash', kwargs={'file_id': shared_file.id})
                )
                self.assertEqual(trash_resp.status_code, 403)

                denials = AuditLog.objects.filter(
                    actor=other,
                    action=AuditAction.VAULT_ACCESS_DENIED,
                    target_type='file',
                    target_id=str(shared_file.id),
                )
                self.assertEqual(denials.count(), 2)

    def test_shared_folder_manage_returns_403_for_non_owner_and_logs(self):
        shared_folder = Folder.objects.create(
            name='Shared Docs',
            owner=self.alice,
            visibility=Visibility.SHARED,
        )
        self.client.force_login(self.bob)

        browse_resp = self.client.get(
            f"{reverse('vault:file_list')}?folder={shared_folder.id}"
        )
        self.assertEqual(browse_resp.status_code, 200)
        self.assertFalse(browse_resp.context['can_manage_current_folder'])

        self.assertEqual(
            self.client.get(
                reverse('vault:folder_edit', kwargs={'folder_id': shared_folder.id})
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                reverse('vault:folder_delete', kwargs={'folder_id': shared_folder.id})
            ).status_code,
            403,
        )
        self.assertEqual(
            AuditLog.objects.filter(
                actor=self.bob,
                action=AuditAction.VAULT_ACCESS_DENIED,
                target_type='folder',
                target_id=str(shared_folder.id),
            ).count(),
            2,
        )

    def test_superuser_scope_toggle_and_non_superuser_scope_ignored(self):
        alice_folder = Folder.objects.create(
            name='Alice Folder',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        alice_root_file = self.create_vault_file(
            self.alice,
            name='alice_root.txt',
            content=b'alice-secret',
            visibility=Visibility.PRIVATE,
        )
        alice_nested_file = self.create_vault_file(
            self.alice,
            name='alice_nested.txt',
            visibility=Visibility.PRIVATE,
            folder=alice_folder,
        )
        admin_file = self.create_vault_file(
            self.admin_user,
            name='admin_own.txt',
            visibility=Visibility.PRIVATE,
        )

        # Default /vault/ for superuser hides other users' private items.
        self.client.force_login(self.admin_user)
        default_resp = self.client.get(reverse('vault:file_list'))
        self.assertFalse(default_resp.context['show_all_users'])
        self.assertIn(admin_file, default_resp.context['page_obj'])
        self.assertNotIn(alice_root_file, default_resp.context['page_obj'])
        self.assertNotIn(alice_folder, default_resp.context['subfolders'])

        # Explicit ?scope=all reveals them.
        all_resp = self.client.get(f"{reverse('vault:file_list')}?scope=all")
        self.assertTrue(all_resp.context['show_all_users'])
        self.assertIn(alice_root_file, all_resp.context['page_obj'])
        self.assertIn(alice_folder, all_resp.context['subfolders'])

        # Direct folder link auto-enables superuser scope.
        folder_resp = self.client.get(
            f"{reverse('vault:file_list')}?folder={alice_folder.id}"
        )
        self.assertEqual(folder_resp.status_code, 200)
        self.assertTrue(folder_resp.context['show_all_users'])
        self.assertIn(alice_nested_file, folder_resp.context['page_obj'])

        # Direct detail & download work for superuser.
        detail_resp = self.client.get(
            reverse('vault:file_detail', kwargs={'file_id': alice_root_file.id})
        )
        self.assertEqual(detail_resp.status_code, 200)
        self.assertTrue(detail_resp.context['is_other_users_private'])
        dl_resp = self.client.get(
            reverse('vault:file_download', kwargs={'file_id': alice_root_file.id})
        )
        self.assertEqual(self.read_file_response(dl_resp), b'alice-secret')

        # Non-superusers cannot use ?scope=all.
        for non_super in (self.bob, self.staff_user):
            with self.subTest(user=non_super.username):
                self.client.force_login(non_super)
                resp = self.client.get(f"{reverse('vault:file_list')}?scope=all")
                self.assertFalse(resp.context['show_all_users'])
                self.assertNotIn(alice_root_file, resp.context['page_obj'])
                self.assertNotIn(alice_folder, resp.context['subfolders'])

    def test_folder_cycle_prevented_and_delete_reparents_contents(self):
        self.client.force_login(self.alice)
        parent = Folder.objects.create(
            name='Work',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        child = Folder.objects.create(
            name='Reports',
            owner=self.alice,
            parent=parent,
            visibility=Visibility.PRIVATE,
        )
        nested_file = self.create_vault_file(
            self.alice,
            name='q1.pdf',
            visibility=Visibility.PRIVATE,
            folder=child,
        )

        # Breadcrumbs resolve root -> parent -> child.
        browse_resp = self.client.get(f"{reverse('vault:file_list')}?folder={child.id}")
        self.assertEqual(list(browse_resp.context['breadcrumbs']), [parent, child])

        # Attempting to nest parent under its own descendant is rejected.
        cycle_resp = self.client.post(
            reverse('vault:folder_edit', kwargs={'folder_id': parent.id}),
            {'name': 'Work', 'parent': str(child.id)},
        )
        self.assertEqual(cycle_resp.status_code, 200)
        self.assertTrue(cycle_resp.context['form'].errors.get('parent'))
        parent.refresh_from_db()
        self.assertIsNone(parent.parent_id)

        # Deleting parent moves child to root without deleting nested_file.
        del_parent_resp = self.client.post(
            reverse('vault:folder_delete', kwargs={'folder_id': parent.id})
        )
        self.assertRedirects(del_parent_resp, reverse('vault:file_list'))
        self.assertFalse(Folder.objects.filter(pk=parent.id).exists())
        child.refresh_from_db()
        self.assertIsNone(child.parent_id)
        nested_file.refresh_from_db()
        self.assertEqual(nested_file.folder_id, child.id)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FOLDER_DELETE,
                target_id=str(parent.id),
            ).exists()
        )

        # Deleting child moves nested_file to root and preserves the encrypted blob.
        self.client.post(reverse('vault:folder_delete', kwargs={'folder_id': child.id}))
        nested_file.refresh_from_db()
        self.assertIsNone(nested_file.folder_id)
        self.assertTrue(self.blob_path(nested_file.id).exists())

    def test_edit_visibility_change_auto_moves_file_to_root(self):
        self.client.force_login(self.alice)
        private_folder = Folder.objects.create(
            name='Personal',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        vault_file = self.create_vault_file(
            self.alice,
            name='notes.txt',
            visibility=Visibility.PRIVATE,
            folder=private_folder,
        )

        resp = self.client.post(
            reverse('vault:file_edit', kwargs={'file_id': vault_file.id}),
            {
                'original_name': 'notes-shared.txt',
                'visibility': Visibility.SHARED,
                'folder': str(private_folder.id),
                'tags_input': 'team',
                'description': 'Now shared',
            },
        )
        self.assertRedirects(
            resp,
            reverse('vault:file_detail', kwargs={'file_id': vault_file.id}),
        )
        vault_file.refresh_from_db()
        self.assertEqual(vault_file.original_name, 'notes-shared.txt')
        self.assertEqual(vault_file.visibility, Visibility.SHARED)
        self.assertIsNone(vault_file.folder_id)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.VAULT_FILE_EDIT,
                target_id=str(vault_file.id),
            ).exists()
        )

    def test_private_tags_do_not_leak_and_tag_filter_searches_globally(self):
        private_folder = Folder.objects.create(
            name='Deep',
            owner=self.alice,
            visibility=Visibility.PRIVATE,
        )
        private_file = self.create_vault_file(
            self.alice,
            name='hidden.txt',
            visibility=Visibility.PRIVATE,
            folder=private_folder,
            tags=['topsecret'],
        )
        self.create_vault_file(
            self.alice,
            name='public.txt',
            visibility=Visibility.SHARED,
            tags=['publictag'],
        )

        # Owner finds nested file globally by tag.
        self.client.force_login(self.alice)
        tag_resp = self.client.get(f"{reverse('vault:file_list')}?tag=topsecret")
        self.assertTrue(tag_resp.context['is_global_filter'])
        self.assertIn(private_file, tag_resp.context['page_obj'])

        # Other users and non-superuser staff never see private-only tag chips or files.
        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)
                list_resp = self.client.get(reverse('vault:file_list'))
                tag_slugs = [t.slug for t in list_resp.context['available_tags']]
                self.assertIn('publictag', tag_slugs)
                self.assertNotIn('topsecret', tag_slugs)

                probe_resp = self.client.get(f"{reverse('vault:file_list')}?tag=topsecret")
                self.assertEqual(probe_resp.context['page_obj'].paginator.count, 0)