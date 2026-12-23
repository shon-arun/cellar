from django.contrib import admin

from .models import Folder, Tag, VaultFile


# Register your models here.
@admin.register(Folder)
class FolderAdmin(admin.ModelAdmin):
    list_display = ('name', 'owner', 'visibility', 'parent', 'created_at')
    list_filter = ('visibility',)
    search_fields = ('name', 'owner__username')
    readonly_fields = ('id', 'created_at', 'updated_at')


@admin.register(Tag)
class TagAdmin(admin.ModelAdmin):
    list_display = ('name', 'slug')
    search_fields = ('name', 'slug')
    prepopulated_fields = {'slug': ('name',)}


@admin.register(VaultFile)
class VaultFileAdmin(admin.ModelAdmin):
    list_display = ('original_name', 'owner', 'visibility', 'folder', 'size_bytes', 'created_at')
    list_filter = ('visibility', 'created_at')
    search_fields = ('original_name', 'description', 'owner__username', 'sha256')
    readonly_fields = ('id', 'size_bytes', 'sha256', 'key_version', 'created_at', 'updated_at')
    exclude = ('wrapped_dek', 'dek_nonce')
    filter_horizontal = ('tags',)

    def has_add_permission(self, request):
        # Files must be uploaded through the vault so an encrypted blob and wrapped DEK exist.
        return False
