from django.urls import reverse
from django.utils import timezone
from core.models import AuditAction, AuditLog
from vault.models import Visibility
from vault.tests.base import VaultTestCase

# Create your tests here.
class CoreAuditAndDashboardTests(VaultTestCase):
    def test_auth_lifecycle_and_password_change_logged(self):
        # Failed sign-in
        self.client.post(
            reverse('login'),
            {'username': 'alice', 'password': 'wrong-password'},
        )
        failed_log = AuditLog.objects.get(action=AuditAction.AUTH_LOGIN_FAILED)
        self.assertEqual(failed_log.actor_username, 'alice')
        self.assertEqual(failed_log.details.get('attempted_username'), 'alice')

        # Successful sign-in
        login_resp = self.client.post(
            reverse('login'),
            {'username': 'alice', 'password': self.PASSWORD},
        )
        self.assertEqual(login_resp.status_code, 302)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.AUTH_LOGIN,
            ).exists()
        )

        # Password change
        new_password = 'Str0ng-New-Pass-2026!'
        pw_resp = self.client.post(
            reverse('password_change'),
            {
                'old_password': self.PASSWORD,
                'new_password1': new_password,
                'new_password2': new_password,
            },
        )
        self.assertRedirects(pw_resp, reverse('profile'))
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.AUTH_PASSWORD_CHANGED,
            ).exists()
        )

        # Sign-out
        logout_resp = self.client.post(reverse('logout'))
        self.assertEqual(logout_resp.status_code, 302)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.alice,
                action=AuditAction.AUTH_LOGOUT,
            ).exists()
        )

    def test_audit_log_denies_non_superusers_and_records_alert(self):
        # Anonymous users redirect to login without logging a 403 alert.
        anon_resp = self.client.get(reverse('audit_log'))
        self.assertEqual(anon_resp.status_code, 302)
        self.assertIn('/accounts/login/', anon_resp['Location'])
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.AUTH_ACCESS_DENIED).exists()
        )

        # Both regular users and non-superuser staff get 403 + alert entry.
        for user in (self.alice, self.staff_user):
            with self.subTest(user=user.username):
                self.client.force_login(user)
                resp = self.client.get(reverse('audit_log'))
                self.assertEqual(resp.status_code, 403)
                self.assertTrue(
                    AuditLog.objects.filter(
                        actor=user,
                        action=AuditAction.AUTH_ACCESS_DENIED,
                        target_type='audit_log',
                        target_name='/audit/',
                    ).exists()
                )

    def test_audit_log_filtering_by_category_action_and_search(self):
        self.client.force_login(self.admin_user)
        AuditLog.objects.all().delete()

        vault_upload = AuditLog.objects.create(
            actor=self.alice,
            actor_username=self.alice.username,
            action=AuditAction.VAULT_FILE_UPLOAD,
            target_type='file',
            target_name='budget.xlsx',
            ip_address='10.0.0.5',
            details={'size_bytes': 2048, 'visibility': 'private'},
        )
        vault_denied = AuditLog.objects.create(
            actor=self.bob,
            actor_username=self.bob.username,
            action=AuditAction.VAULT_ACCESS_DENIED,
            target_type='purge_queue',
            target_name='/vault/purge/',
            ip_address='10.0.0.9',
        )
        auth_login = AuditLog.objects.create(
            actor=self.alice,
            actor_username=self.alice.username,
            action=AuditAction.AUTH_LOGIN,
            ip_address='10.0.0.5',
        )
        auth_denied = AuditLog.objects.create(
            actor=self.staff_user,
            actor_username=self.staff_user.username,
            action=AuditAction.AUTH_ACCESS_DENIED,
            target_type='audit_log',
            target_name='/audit/',
            ip_address='10.0.0.12',
        )

        all_resp = self.client.get(reverse('audit_log'))
        self.assertEqual(all_resp.status_code, 200)
        self.assertEqual(all_resp.context['page_obj'].paginator.count, 4)

        vault_resp = self.client.get(f"{reverse('audit_log')}?category=vault")
        self.assertCountEqual(
            list(vault_resp.context['page_obj']),
            [vault_upload, vault_denied],
        )

        auth_resp = self.client.get(f"{reverse('audit_log')}?category=auth")
        self.assertCountEqual(
            list(auth_resp.context['page_obj']),
            [auth_login, auth_denied],
        )

        alerts_resp = self.client.get(f"{reverse('audit_log')}?category=alerts")
        self.assertCountEqual(
            list(alerts_resp.context['page_obj']),
            [vault_denied, auth_denied],
        )
        self.assertTrue(all(e.is_alert for e in alerts_resp.context['page_obj']))

        action_resp = self.client.get(
            f"{reverse('audit_log')}?action={AuditAction.VAULT_FILE_UPLOAD}"
        )
        entries = list(action_resp.context['page_obj'])
        self.assertEqual(entries, [vault_upload])
        self.assertIn(('size', '2.0\xa0KB'), entries[0].detail_pairs)

        ip_resp = self.client.get(f"{reverse('audit_log')}?q=10.0.0.12")
        self.assertEqual(list(ip_resp.context['page_obj']), [auth_denied])

        target_resp = self.client.get(f"{reverse('audit_log')}?q=budget")
        self.assertEqual(list(target_resp.context['page_obj']), [vault_upload])

    def test_home_dashboard_excludes_trashed_and_other_users_private_files(self):
        self.create_vault_file(
            self.alice,
            name='alice_private.txt',
            content=b'a' * 100,
            visibility=Visibility.PRIVATE,
        )
        self.create_vault_file(
            self.alice,
            name='alice_shared.txt',
            content=b'b' * 200,
            visibility=Visibility.SHARED,
        )
        self.create_vault_file(
            self.alice,
            name='alice_trashed.txt',
            content=b'c' * 300,
            visibility=Visibility.PRIVATE,
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )
        self.create_vault_file(
            self.bob,
            name='bob_private.txt',
            content=b'd' * 400,
            visibility=Visibility.PRIVATE,
        )
        self.create_vault_file(
            self.bob,
            name='bob_shared.txt',
            content=b'e' * 500,
            visibility=Visibility.SHARED,
        )
        self.create_vault_file(
            self.bob,
            name='bob_trashed_shared.txt',
            content=b'f' * 600,
            visibility=Visibility.SHARED,
            trashed_at=timezone.now(),
            trashed_by=self.bob,
        )

        # Alice sees own active private + all active shared (100 + 200 + 500 = 800).
        self.client.force_login(self.alice)
        alice_resp = self.client.get(reverse('home'))
        self.assertEqual(alice_resp.status_code, 200)
        self.assertEqual(alice_resp.context['total_files'], 3)
        self.assertEqual(alice_resp.context['private_count'], 1)
        self.assertEqual(alice_resp.context['shared_count'], 2)
        self.assertEqual(alice_resp.context['total_size'], 800)

        # Superuser default home stays scoped to own + active shared (200 + 500 = 700).
        self.client.force_login(self.admin_user)
        admin_resp = self.client.get(reverse('home'))
        self.assertEqual(admin_resp.status_code, 200)
        self.assertEqual(admin_resp.context['total_files'], 2)
        self.assertEqual(admin_resp.context['private_count'], 0)
        self.assertEqual(admin_resp.context['shared_count'], 2)
        self.assertEqual(admin_resp.context['total_size'], 700)
