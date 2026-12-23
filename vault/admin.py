from django.contrib import admin
from django.urls import reverse
from django.utils.html import format_html

from .models import Folder, Tag, VaultFile


# Register your models here.
class StaffReadOnlyAdminMixin:
    """Give all staff read-only metadata visibility; restrict writes to superusers."""

    def has_module_permission(self, request):
        return request.user.is_staff

    def has_view_permission(self, request, obj=None):
        return request.user.is_staff

    def has_add_permission(self, request):
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser


@admin.register(Folder)
class FolderAdmin(StaffReadOnlyAdminMixin, admin.ModelAdmin):
    list_display = ('name', 'owner', 'visibility', 'parent', 'created_at')
    list_filter = ('visibility',)
    search_fields = ('name', 'owner__username')
    readonly_fields = ('id', 'created_at', 'updated_at')


@admin.register(Tag)
class TagAdmin(StaffReadOnlyAdminMixin, admin.ModelAdmin):
    list_display = ('name', 'slug')
    search_fields = ('name', 'slug')
    prepopulated_fields = {'slug': ('name',)}

    def get_prepopulated_fields(self, request, obj=None):
        if not request.user.is_superuser:
            return {}
        return super().get_prepopulated_fields(request, obj)


@admin.register(VaultFile)
class VaultFileAdmin(StaffReadOnlyAdminMixin, admin.ModelAdmin):
    list_display = (
        'original_name',
        'owner',
        'visibility',
        'is_passphrase_locked',
        'folder',
        'size_bytes',
        'trashed_at',
        'created_at',
    )
    list_filter = (
        'visibility',
        'is_passphrase_locked',
        ('trashed_at', admin.EmptyFieldListFilter),
        'created_at',
    )
    search_fields = ('original_name', 'description', 'owner__username', 'sha256')
    readonly_fields = (
        'id',
        'size_bytes',
        'sha256',
        'key_version',
        'is_passphrase_locked',
        'trashed_at',
        'trashed_by',
        'created_at',
        'updated_at',
    )
    exclude = ('wrapped_dek', 'dek_nonce')
    filter_horizontal = ('tags',)

    def has_add_permission(self, request):
        # Files must be uploaded through the vault so an encrypted blob and wrapped DEK exist.
        return False

    def get_readonly_fields(self, request, obj=None):
        fields = list(super().get_readonly_fields(request, obj))
        if request.user.is_superuser and obj is not None:
            fields.append('vault_actions')
        return tuple(fields)

    @admin.display(description='Vault access')
    def vault_actions(self, obj):
        if not obj or not obj.pk:
            return '—'
        if obj.is_trashed:
            return 'In trash (unavailable for download until restored)'
        detail_url = reverse('vault:file_detail', kwargs={'file_id': obj.pk})
        download_url = reverse('vault:file_download', kwargs={'file_id': obj.pk})
        if obj.is_passphrase_locked:
            return format_html(
                '<a href="{}">Open in Vault</a> &nbsp;&middot;&nbsp; '
                '<a href="{}">Unlock &amp; download (passphrase required)</a>',
                detail_url,
                download_url,
            )
        return format_html(
            '<a href="{}">Open in Vault</a> &nbsp;&middot;&nbsp; <a href="{}">Download decrypted</a>',
            detail_url,
            download_url,
        )
    