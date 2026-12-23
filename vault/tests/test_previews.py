import io

from django.test import SimpleTestCase
from django.urls import reverse
from django.utils import timezone
from PIL import Image

from core.models import AuditAction, AuditLog
from vault.models import VaultFile, Visibility
from vault.previews import (
    MAX_IMAGE_PREVIEW_BYTES,
    PrefixedReader,
    detect_raster_image_mime,
    has_previewable_image_extension,
)

from .base import VaultTestCase


def _make_image_bytes(fmt: str) -> bytes:
    buf = io.BytesIO()
    img = Image.new('RGB', (4, 4), color=(24, 24, 27))
    img.save(buf, format=fmt)
    return buf.getvalue()


class PreviewHelperUnitTests(SimpleTestCase):
    def test_detect_raster_image_mime_and_extensions(self):
        # Allowlisted extensions vs. disallowed extensions (including SVG).
        for ext in ('.png', '.PNG', '.jpg', '.jpeg', '.webp', '.gif', '.bmp', '.avif'):
            self.assertTrue(has_previewable_image_extension(f'photo{ext}'))

        for ext in ('.svg', '.SVG', '.txt', '.html', '.pdf', '.ico', ''):
            self.assertFalse(has_previewable_image_extension(f'file{ext}'))

        # Genuine raster formats generated via Pillow + ISO BMFF AVIF headers.
        self.assertEqual(detect_raster_image_mime(_make_image_bytes('PNG')), 'image/png')
        self.assertEqual(detect_raster_image_mime(_make_image_bytes('JPEG')), 'image/jpeg')
        self.assertEqual(detect_raster_image_mime(_make_image_bytes('WEBP')), 'image/webp')
        self.assertEqual(detect_raster_image_mime(_make_image_bytes('GIF')), 'image/gif')
        self.assertEqual(detect_raster_image_mime(_make_image_bytes('BMP')), 'image/bmp')
        self.assertEqual(detect_raster_image_mime(b'GIF87a' + b'\x00' * 10), 'image/gif')

        avif_major = b'\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif'
        avis_major = b'\x00\x00\x00\x18ftypavis\x00\x00\x00\x00mif1avis'
        avif_compat = b'\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00miafavif'
        self.assertEqual(detect_raster_image_mime(avif_major), 'image/avif')
        self.assertEqual(detect_raster_image_mime(avis_major), 'image/avif')
        self.assertEqual(detect_raster_image_mime(avif_compat), 'image/avif')

        # Disallowed or invalid headers return None.
        rejected_headers = (
            b'',
            b'plain text payload',
            b'<svg xmlns="http://www.w3.org/2000/svg"></svg>',
            b'<!doctype html><html><body>xss</body></html>',
            b'RIFF\x24\x00\x00\x00WAVEfmt ',
            b'\x00\x00\x00\x18ftypisom\x00\x00\x00\x00isommp41',
            b'BM\x00\x01\x02',  # Truncated BMP header (< 14 bytes)
        )
        for header in rejected_headers:
            with self.subTest(header=header[:16]):
                self.assertIsNone(detect_raster_image_mime(header))

    def test_prefixed_reader_replays_prefix_and_closes_stream(self):
        raw_stream = io.BytesIO(b'world-remainder')
        with PrefixedReader(b'hello-', raw_stream) as reader:
            self.assertTrue(reader.readable())
            self.assertFalse(reader.seekable())
            self.assertFalse(reader.writable())
            self.assertEqual(reader.read(0), b'')
            self.assertEqual(reader.read(3), b'hel')
            self.assertEqual(reader.read(5), b'lo-wo')
            self.assertEqual(reader.read(), b'rld-remainder')
            self.assertEqual(reader.read(4), b'')

        self.assertTrue(raw_stream.closed)
        self.assertFalse(reader.readable())
        with self.assertRaises(ValueError):
            reader.read(1)


class VaultImagePreviewTests(VaultTestCase):
    def test_unlocked_image_preview_streams_bytes_headers_and_logs_audit(self):
        self.client.force_login(self.alice)

        formats = (
            ('photo.png', 'PNG', 'image/png'),
            ('photo.jpg', 'JPEG', 'image/jpeg'),
            ('photo.webp', 'WEBP', 'image/webp'),
            ('photo.gif', 'GIF', 'image/gif'),
            ('photo.bmp', 'BMP', 'image/bmp'),
        )

        for filename, pil_fmt, expected_mime in formats:
            with self.subTest(filename=filename):
                payload = _make_image_bytes(pil_fmt)
                vault_file = self.create_vault_file(
                    self.alice,
                    name=filename,
                    content=payload,
                    visibility=Visibility.PRIVATE,
                )
                preview_url = reverse('vault:file_preview', kwargs={'file_id': vault_file.id})

                resp = self.client.get(preview_url)
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp['Content-Type'], expected_mime)
                self.assertTrue(resp['Content-Disposition'].startswith('inline;'))
                self.assertEqual(resp['Content-Length'], str(len(payload)))
                self.assertEqual(resp['X-Content-Type-Options'], 'nosniff')
                self.assertEqual(resp['Cache-Control'], 'private, no-store')
                self.assertEqual(
                    resp['Content-Security-Policy'],
                    "default-src 'none'; sandbox",
                )
                self.assertEqual(self.read_file_response(resp), payload)

                log = AuditLog.objects.get(
                    actor=self.alice,
                    action=AuditAction.VAULT_FILE_PREVIEW,
                    target_id=str(vault_file.id),
                )
                self.assertEqual(log.details['content_type'], expected_mime)
                self.assertEqual(log.details['size_bytes'], len(payload))
                self.assertNotIn('passphrase_locked', log.details)

        # Verify detail context, HEAD support, POST 405, and audit tab routing on a PNG.
        png_file = VaultFile.objects.get(original_name='photo.png')
        detail_url = reverse('vault:file_detail', kwargs={'file_id': png_file.id})
        preview_url = reverse('vault:file_preview', kwargs={'file_id': png_file.id})

        detail_resp = self.client.get(detail_url)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertTrue(detail_resp.context['can_preview_image'])
        self.assertFalse(detail_resp.context['image_too_large_for_preview'])
        self.assertContains(detail_resp, f'src="{preview_url}"')
        self.assertContains(detail_resp, 'id="image-lightbox"')

        head_resp = self.client.head(preview_url)
        try:
            self.assertEqual(head_resp.status_code, 200)
            self.assertEqual(head_resp['Content-Type'], 'image/png')
        finally:
            head_resp.close()

        post_resp = self.client.post(preview_url)
        self.assertEqual(post_resp.status_code, 405)

        self.client.force_login(self.admin_user)
        preview_log = AuditLog.objects.filter(
            action=AuditAction.VAULT_FILE_PREVIEW,
            target_id=str(png_file.id),
        ).first()
        vault_tab = self.client.get(f"{reverse('audit_log')}?category=vault")
        alerts_tab = self.client.get(f"{reverse('audit_log')}?category=alerts")
        self.assertIn(preview_log, vault_tab.context['page_obj'])
        self.assertNotIn(preview_log, alerts_tab.context['page_obj'])

    def test_svg_non_image_empty_and_oversized_files_excluded_from_preview(self):
        self.client.force_login(self.alice)

        svg_file = self.create_vault_file(
            self.alice,
            name='vector.svg',
            content=b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
            visibility=Visibility.PRIVATE,
        )
        txt_file = self.create_vault_file(
            self.alice,
            name='notes.txt',
            content=b'just text',
            visibility=Visibility.PRIVATE,
        )
        empty_png = self.create_vault_file(
            self.alice,
            name='empty.png',
            content=b'',
            visibility=Visibility.PRIVATE,
        )
        oversized_png = self.create_vault_file(
            self.alice,
            name='huge.png',
            content=_make_image_bytes('PNG'),
            visibility=Visibility.PRIVATE,
        )
        VaultFile.objects.filter(pk=oversized_png.id).update(
            size_bytes=MAX_IMAGE_PREVIEW_BYTES + 1
        )

        for non_previewable in (svg_file, txt_file, empty_png):
            with self.subTest(name=non_previewable.original_name):
                detail_resp = self.client.get(
                    reverse('vault:file_detail', kwargs={'file_id': non_previewable.id})
                )
                self.assertEqual(detail_resp.status_code, 200)
                self.assertFalse(detail_resp.context['can_preview_image'])
                self.assertFalse(detail_resp.context['image_too_large_for_preview'])
                self.assertNotContains(detail_resp, 'id="image-lightbox"')

                preview_resp = self.client.get(
                    reverse('vault:file_preview', kwargs={'file_id': non_previewable.id})
                )
                self.assertEqual(preview_resp.status_code, 404)

        huge_detail = self.client.get(
            reverse('vault:file_detail', kwargs={'file_id': oversized_png.id})
        )
        self.assertEqual(huge_detail.status_code, 200)
        self.assertFalse(huge_detail.context['can_preview_image'])
        self.assertTrue(huge_detail.context['image_too_large_for_preview'])
        self.assertContains(huge_detail, 'Inline preview is disabled for images larger than')
        self.assertNotContains(huge_detail, 'id="image-lightbox"')

        huge_preview = self.client.get(
            reverse('vault:file_preview', kwargs={'file_id': oversized_png.id})
        )
        self.assertEqual(huge_preview.status_code, 404)
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_PREVIEW).exists()
        )

    def test_spoofed_image_extension_returns_415_without_logging_preview(self):
        self.client.force_login(self.alice)

        spoofed_unlocked = self.create_vault_file(
            self.alice,
            name='fake.png',
            content=b'<!doctype html><script>alert(1)</script>',
            visibility=Visibility.PRIVATE,
        )
        unlocked_resp = self.client.get(
            reverse('vault:file_preview', kwargs={'file_id': spoofed_unlocked.id})
        )
        self.assertEqual(unlocked_resp.status_code, 415)
        self.assertEqual(unlocked_resp['Cache-Control'], 'private, no-store')

        spoofed_locked = self.create_vault_file(
            self.alice,
            name='fake_locked.jpg',
            content=b'not a jpeg at all',
            visibility=Visibility.PRIVATE,
            passphrase='spoof-pass-123',
        )
        locked_resp = self.client.post(
            reverse('vault:file_preview', kwargs={'file_id': spoofed_locked.id}),
            {'passphrase': 'spoof-pass-123'},
        )
        self.assertEqual(locked_resp.status_code, 415)
        self.assertEqual(locked_resp['Cache-Control'], 'private, no-store')
        self.assertIn('error', locked_resp.json())

        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_PREVIEW).exists()
        )

    def test_preview_enforces_three_tier_access_trash_and_missing_blob(self):
        payload = _make_image_bytes('PNG')
        private_img = self.create_vault_file(
            self.alice,
            name='private.png',
            content=payload,
            visibility=Visibility.PRIVATE,
        )
        shared_img = self.create_vault_file(
            self.alice,
            name='shared.png',
            content=payload,
            visibility=Visibility.SHARED,
        )
        trashed_img = self.create_vault_file(
            self.alice,
            name='trashed.png',
            content=payload,
            visibility=Visibility.SHARED,
            trashed_at=timezone.now(),
            trashed_by=self.alice,
        )
        missing_blob_img = self.create_vault_file(
            self.alice,
            name='missing.png',
            content=payload,
            visibility=Visibility.PRIVATE,
        )
        self.blob_path(missing_blob_img.id).unlink()

        # Anonymous requests redirect to login.
        anon_resp = self.client.get(
            reverse('vault:file_preview', kwargs={'file_id': shared_img.id})
        )
        self.assertEqual(anon_resp.status_code, 302)
        self.assertIn('/accounts/login/', anon_resp['Location'])

        # Standard users and non-superuser staff get 404 on private images, 200 on shared.
        for other in (self.bob, self.staff_user):
            with self.subTest(user=other.username):
                self.client.force_login(other)
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_preview', kwargs={'file_id': private_img.id})
                    ).status_code,
                    404,
                )
                shared_resp = self.client.get(
                    reverse('vault:file_preview', kwargs={'file_id': shared_img.id})
                )
                self.assertEqual(shared_resp.status_code, 200)
                self.assertEqual(self.read_file_response(shared_resp), payload)

        # Superuser can preview another user's unlocked private image (and it is audit-logged).
        self.client.force_login(self.admin_user)
        admin_resp = self.client.get(
            reverse('vault:file_preview', kwargs={'file_id': private_img.id})
        )
        self.assertEqual(admin_resp.status_code, 200)
        self.assertEqual(self.read_file_response(admin_resp), payload)
        self.assertTrue(
            AuditLog.objects.filter(
                actor=self.admin_user,
                action=AuditAction.VAULT_FILE_PREVIEW,
                target_id=str(private_img.id),
            ).exists()
        )

        # Trashed images return 404 to everyone, including owner and superuser.
        for viewer in (self.alice, self.bob, self.admin_user):
            with self.subTest(trashed_viewer=viewer.username):
                self.client.force_login(viewer)
                self.assertEqual(
                    self.client.get(
                        reverse('vault:file_preview', kwargs={'file_id': trashed_img.id})
                    ).status_code,
                    404,
                )

        # Missing blob on disk returns 404.
        self.client.force_login(self.alice)
        self.assertEqual(
            self.client.get(
                reverse('vault:file_preview', kwargs={'file_id': missing_blob_img.id})
            ).status_code,
            404,
        )

    def test_locked_image_preview_requires_post_passphrase_and_logs_alerts(self):
        payload = _make_image_bytes('PNG')
        private_locked = self.create_vault_file(
            self.alice,
            name='secret_scan.png',
            content=payload,
            visibility=Visibility.PRIVATE,
            passphrase='scan-secret-99',
        )
        shared_locked = self.create_vault_file(
            self.alice,
            name='shared_diagram.png',
            content=payload,
            visibility=Visibility.SHARED,
            passphrase='diagram-pass-88',
        )

        detail_url = reverse('vault:file_detail', kwargs={'file_id': private_locked.id})
        preview_url = reverse('vault:file_preview', kwargs={'file_id': private_locked.id})

        self.client.force_login(self.alice)

        # Detail page renders unlock-and-preview controls without auto-loading preview src.
        detail_resp = self.client.get(detail_url)
        self.assertEqual(detail_resp.status_code, 200)
        self.assertTrue(detail_resp.context['can_preview_image'])
        self.assertContains(detail_resp, 'data-preview-unlock-btn')
        self.assertContains(detail_resp, f'data-preview-url="{preview_url}"')
        self.assertContains(detail_resp, 'id="image-lightbox"')
        self.assertNotContains(detail_resp, f'src="{preview_url}"')

        # GET on a locked image preview returns 405 JSON with Allow: POST.
        get_resp = self.client.get(preview_url)
        self.assertEqual(get_resp.status_code, 405)
        self.assertEqual(get_resp['Allow'], 'POST')
        self.assertEqual(get_resp['Cache-Control'], 'private, no-store')
        self.assertIn('error', get_resp.json())

        # Empty passphrase returns 400 JSON without logging a failed-unlock alert.
        empty_resp = self.client.post(preview_url, {'passphrase': ''})
        self.assertEqual(empty_resp.status_code, 400)
        self.assertIn('error', empty_resp.json())
        self.assertFalse(
            AuditLog.objects.filter(action=AuditAction.VAULT_FILE_UNLOCK_FAILED).exists()
        )

        # Wrong passphrase returns 403 JSON and logs an alert with context='preview'.
        wrong_resp = self.client.post(preview_url, {'passphrase': 'wrong-guess-123'})
        self.assertEqual(wrong_resp.status_code, 403)
        self.assertEqual(wrong_resp['Cache-Control'], 'private, no-store')
        self.assertEqual(wrong_resp.json()['error'], 'Incorrect passphrase.')
        failed_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_UNLOCK_FAILED,
            target_id=str(private_locked.id),
        )
        self.assertEqual(failed_log.details['context'], 'preview')

        # Correct passphrase streams exact bytes with inline security headers and audit log.
        ok_resp = self.client.post(preview_url, {'passphrase': 'scan-secret-99'})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertEqual(ok_resp['Content-Type'], 'image/png')
        self.assertTrue(ok_resp['Content-Disposition'].startswith('inline;'))
        self.assertEqual(ok_resp['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(ok_resp['Cache-Control'], 'private, no-store')
        self.assertEqual(
            ok_resp['Content-Security-Policy'],
            "default-src 'none'; sandbox",
        )
        self.assertEqual(self.read_file_response(ok_resp), payload)

        preview_log = AuditLog.objects.get(
            actor=self.alice,
            action=AuditAction.VAULT_FILE_PREVIEW,
            target_id=str(private_locked.id),
        )
        self.assertTrue(preview_log.details['passphrase_locked'])
        self.assertEqual(preview_log.details['content_type'], 'image/png')

        # Other users get 404 on private locked preview, but can POST-unlock shared locked preview.
        self.client.force_login(self.bob)
        self.assertEqual(
            self.client.post(preview_url, {'passphrase': 'scan-secret-99'}).status_code,
            404,
        )
        shared_preview_url = reverse(
            'vault:file_preview',
            kwargs={'file_id': shared_locked.id},
        )
        bob_shared_resp = self.client.post(
            shared_preview_url,
            {'passphrase': 'diagram-pass-88'},
        )
        self.assertEqual(bob_shared_resp.status_code, 200)
        self.assertEqual(self.read_file_response(bob_shared_resp), payload)

        # Superuser cannot bypass passphrase on locked preview and sees failed unlocks in Alerts.
        self.client.force_login(self.admin_user)
        self.assertEqual(self.client.get(preview_url).status_code, 405)
        self.assertEqual(
            self.client.post(preview_url, {'passphrase': 'admin-guess'}).status_code,
            403,
        )
        alerts_resp = self.client.get(f"{reverse('audit_log')}?category=alerts")
        self.assertIn(failed_log, alerts_resp.context['page_obj'])

        admin_ok = self.client.post(preview_url, {'passphrase': 'scan-secret-99'})
        self.assertEqual(admin_ok.status_code, 200)
        self.assertEqual(self.read_file_response(admin_ok), payload)

        # Missing blob on disk returns 404 when unlocked with the valid passphrase.
        self.blob_path(private_locked.id).unlink()
        self.assertEqual(
            self.client.post(preview_url, {'passphrase': 'scan-secret-99'}).status_code,
            404,
        )