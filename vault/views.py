import uuid
from pathlib import Path
from urllib.parse import urlencode

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Count, Q, Sum
from django.db.models.functions import Lower
from django.http import (
    FileResponse,
    Http404,
    HttpResponse,
    HttpResponseNotAllowed,
    JsonResponse,
)
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.urls import reverse
from django.views.decorators.http import require_http_methods, require_POST

from .crypto import (
    VaultPassphraseError,
    change_wrapped_dek_passphrase,
    delete_vault_file,
    encrypt_stream_to_file,
    lock_wrapped_dek,
    open_decrypted_stream,
    unlock_wrapped_dek,
)
from .forms import (
    FileEditForm,
    FilePassphraseChangeForm,
    FilePassphraseLockForm,
    FilePassphraseRemoveForm,
    FileUnlockForm,
    FileUploadForm,
    FolderForm,
    get_assignable_folders_queryset,
    get_or_create_tags,
)
from .models import (
    Folder,
    Tag,
    VaultFile,
    Visibility,
    get_trash_cutoff,
    get_trash_retention_days,
)
from .previews import (
    MAX_IMAGE_PREVIEW_BYTES,
    PREVIEW_HEADER_READ_SIZE,
    PrefixedReader,
    detect_raster_image_mime,
    is_image_too_large_for_preview,
    is_previewable_image,
)

from core.audit import log_event
from core.models import AuditAction

# Create your views here.
FILES_PER_PAGE = 20
DEFAULT_SORT = 'newest'
SORT_CHOICES = (
    ('newest', 'Newest'),
    ('oldest', 'Oldest'),
    ('name_asc', 'Name (A–Z)'),
    ('name_desc', 'Name (Z–A)'),
    ('size_desc', 'Largest'),
    ('size_asc', 'Smallest'),
)
FILE_SORT_ORDERINGS = {
    'newest': ('-created_at',),
    'oldest': ('created_at',),
    'name_asc': (Lower('original_name'), '-created_at'),
    'name_desc': (Lower('original_name').desc(), '-created_at'),
    'size_desc': ('-size_bytes', '-created_at'),
    'size_asc': ('size_bytes', '-created_at'),
}

def get_visible_files_queryset(user, *, include_all: bool = False):
    qs = VaultFile.objects.filter(trashed_at__isnull=True)
    if include_all and user.is_superuser:
        return qs
    return qs.filter(Q(owner=user) | Q(visibility=Visibility.SHARED))


def get_visible_folders_queryset(user, *, include_all: bool = False):
    if include_all and user.is_superuser:
        return Folder.objects.all()
    return Folder.objects.filter(
        Q(owner=user) | Q(visibility=Visibility.SHARED)
    )


def get_accessible_file_or_404(user, file_id):
    return get_object_or_404(
        get_visible_files_queryset(user, include_all=True)
        .select_related('owner', 'folder')
        .prefetch_related('tags'),
        pk=file_id,
    )


def get_accessible_folder_or_404(user, folder_id):
    return get_object_or_404(
        get_visible_folders_queryset(user, include_all=True).select_related('owner', 'parent'),
        pk=folder_id,
    )

def get_trashed_files_queryset(user, *, include_all: bool = False):
    qs = VaultFile.objects.filter(trashed_at__isnull=False)
    if include_all and user.is_superuser:
        return qs
    return qs.filter(owner=user)


def get_accessible_trashed_file_or_404(user, file_id):
    return get_object_or_404(
        get_trashed_files_queryset(user, include_all=True)
        .select_related('owner', 'folder', 'trashed_by'),
        pk=file_id,
    )


def _trash_url(*, scope_all: bool = False) -> str:
    base = reverse('vault:trash_list')
    if scope_all:
        return f'{base}?scope=all'
    return base

def can_access_purge_queue(user) -> bool:
    return user.is_staff or user.is_superuser


def require_purge_queue_permission(request) -> None:
    if not can_access_purge_queue(request.user):
        log_event(
            AuditAction.VAULT_ACCESS_DENIED,
            request=request,
            target_type='purge_queue',
            target_name='/vault/purge/',
            details={'path': request.path, 'method': request.method},
        )
        raise PermissionDenied('Staff access is required to manage the purge queue.')


def get_purge_due_count() -> int:
    return VaultFile.objects.filter(
        trashed_at__isnull=False,
        trashed_at__lte=get_trash_cutoff(),
    ).count()


def _purge_queue_url(status: str = 'all') -> str:
    base = reverse('vault:purge_queue')
    if status in ('due', 'pending'):
        return f'{base}?{urlencode({"status": status})}'
    return base


def _parse_folder_param(raw_value):
    try:
        return uuid.UUID(str(raw_value))
    except (ValueError, TypeError) as exc:
        raise Http404('Invalid folder ID.') from exc


def _vault_folder_url(folder_id=None, *, scope_all: bool = False) -> str:
    base = reverse('vault:file_list')
    params = {}
    if folder_id:
        params['folder'] = str(folder_id)
    if scope_all:
        params['scope'] = 'all'
    if params:
        return f'{base}?{urlencode(params)}'
    return base

def _safe_next_url(request, fallback: str | None = None) -> str:
    candidate = request.POST.get('next', '').strip()
    if candidate and url_has_allowed_host_and_scheme(
        url=candidate,
        allowed_hosts={request.get_host()},
        require_https=request.is_secure(),
    ):
        return candidate
    return fallback or reverse('vault:file_list')


def _build_bulk_folder_options(user, *, include_all: bool = False) -> list[dict]:
    folders = list(
        get_visible_folders_queryset(user, include_all=include_all)
        .select_related('owner')
        .order_by(Lower('name'), 'name')
    )
    by_id = {f.id: f for f in folders}
    options = []
    for folder in folders:
        parts = [folder.name]
        seen = {folder.id}
        parent_id = folder.parent_id
        while parent_id and parent_id not in seen and parent_id in by_id:
            seen.add(parent_id)
            parent = by_id[parent_id]
            parts.append(parent.name)
            parent_id = parent.parent_id
        path_label = ' / '.join(reversed(parts))
        if folder.visibility == Visibility.PRIVATE and folder.owner_id != user.id:
            suffix = f'Private · @{folder.owner.username}'
        else:
            suffix = folder.get_visibility_display()
        options.append({
            'id': folder.id,
            'label': f'{path_label} ({suffix})',
            'sort_key': path_label.lower(),
        })
    options.sort(key=lambda item: item['sort_key'])
    return options


def can_manage_file(user, vault_file) -> bool:
    return user.is_superuser or vault_file.owner_id == user.id


def require_file_manage_permission(request, vault_file) -> None:
    if not can_manage_file(request.user, vault_file):
        log_event(
            AuditAction.VAULT_ACCESS_DENIED,
            request=request,
            target_type='file',
            target_id=vault_file.id,
            target_name=vault_file.original_name,
            details={'path': request.path, 'method': request.method},
        )
        raise PermissionDenied("You don't have permission to modify this file.")


def can_manage_folder(user, folder) -> bool:
    return user.is_superuser or folder.owner_id == user.id


def require_folder_manage_permission(request, folder) -> None:
    if not can_manage_folder(request.user, folder):
        log_event(
            AuditAction.VAULT_ACCESS_DENIED,
            request=request,
            target_type='folder',
            target_id=folder.id,
            target_name=folder.name,
            details={'path': request.path, 'method': request.method},
        )
        raise PermissionDenied("You don't have permission to modify this folder.")


def _sanitize_filename(name: str) -> str:
    cleaned = Path(name or '').name.replace('\x00', '').replace('\r', '').replace('\n', '').strip()
    return (cleaned or 'untitled')[:255]


@login_required
def file_list(request):
    query = request.GET.get('q', '').strip()
    tag_slug = request.GET.get('tag', '').strip().lower()
    folder_param = request.GET.get('folder', '').strip()
    visibility = request.GET.get('visibility', 'all').strip().lower()
    if visibility not in ('all', Visibility.PRIVATE, Visibility.SHARED):
        visibility = 'all'
    sort = request.GET.get('sort', DEFAULT_SORT).strip().lower()
    if sort not in FILE_SORT_ORDERINGS:
        sort = DEFAULT_SORT

    scope = request.GET.get('scope', '').strip().lower()
    show_all_users = request.user.is_superuser and scope == 'all'

    current_folder = None
    if folder_param:
        folder_uuid = _parse_folder_param(folder_param)
        current_folder = get_accessible_folder_or_404(request.user, folder_uuid)
        if (
            request.user.is_superuser
            and current_folder.visibility == Visibility.PRIVATE
            and current_folder.owner_id != request.user.id
        ):
            show_all_users = True

    visible_files = get_visible_files_queryset(request.user, include_all=show_all_users)
    visible_folders = get_visible_folders_queryset(request.user, include_all=show_all_users)

    is_global_filter = bool(query or tag_slug)

    files = (
        visible_files
        .select_related('owner', 'folder')
        .prefetch_related('tags')
        .order_by(*FILE_SORT_ORDERINGS[sort])
    )

    if visibility in (Visibility.PRIVATE, Visibility.SHARED):
        files = files.filter(visibility=visibility)

    if query:
        files = files.filter(
            Q(original_name__icontains=query) | Q(description__icontains=query)
        )

    if tag_slug:
        files = files.filter(tags__slug=tag_slug)

    if is_global_filter:
        subfolders = []
        breadcrumbs = []
    else:
        files = files.filter(folder=current_folder)
        folder_order = (
            (Lower('name').desc(), '-name')
            if sort == 'name_desc'
            else (Lower('name'), 'name')
        )
        subfolders = (
            visible_folders
            .filter(parent=current_folder)
            .select_related('owner')
            .order_by(*folder_order)
        )
        if visibility in (Visibility.PRIVATE, Visibility.SHARED):
            subfolders = subfolders.filter(visibility=visibility)
        breadcrumbs = current_folder.get_ancestors() if current_folder else []

    tag_source = (
        visible_files.filter(visibility=visibility)
        if visibility in (Visibility.PRIVATE, Visibility.SHARED)
        else visible_files
    )
    available_tags = list(
        Tag.objects.filter(files__in=tag_source).distinct().order_by('name')
    )
    active_tag = next((t for t in available_tags if t.slug == tag_slug), None)

    paginator = Paginator(files, FILES_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get('page'))
    page_range = list(
        paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)
    )
    manageable_count = 0
    for entry in page_obj.object_list:
        entry.can_manage = can_manage_file(request.user, entry)
        if entry.can_manage:
            manageable_count += 1

    bulk_folder_options = (
        _build_bulk_folder_options(request.user, include_all=show_all_users)
        if manageable_count
        else []
    )

    context = {
        'page_obj': page_obj,
        'page_range': page_range,
        'query': query,
        'visibility': visibility,
        'show_all_users': show_all_users,
        'current_folder': current_folder,
        'can_manage_current_folder': (
            can_manage_folder(request.user, current_folder) if current_folder else False
        ),
        'breadcrumbs': breadcrumbs,
        'subfolders': subfolders,
        'is_global_filter': is_global_filter,
        'available_tags': available_tags,
        'active_tag_slug': tag_slug,
        'active_tag': active_tag,
        'trash_count': get_trashed_files_queryset(request.user).count(),
        'can_access_purge': can_access_purge_queue(request.user),
        'purge_due_count': get_purge_due_count() if can_access_purge_queue(request.user) else 0,
        'sort': sort,
        'sort_choices': SORT_CHOICES,
        'is_custom_sort': sort != DEFAULT_SORT,
        'manageable_count': manageable_count,
        'bulk_folder_options': bulk_folder_options,
    }
    return render(request, 'vault/file_list.html', context)


def _resolve_upload_folder(user, folder_param: str):
    if not folder_param:
        return None
    folder_uuid = _parse_folder_param(folder_param)
    return get_assignable_folders_queryset(user).filter(pk=folder_uuid).first()


@login_required
def file_upload(request):
    if request.method == 'POST':
        is_xhr = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
        is_batch = is_xhr and request.POST.get('batch') == '1'
        form = FileUploadForm(request.POST, request.FILES, user=request.user)
        if form.is_valid():
            uploaded_file = form.cleaned_data['file']
            tag_pairs = form.cleaned_data['tags_input']
            passphrase = form.cleaned_data['passphrase']
            file_uuid = uuid.uuid4()
            blob = encrypt_stream_to_file(
                uploaded_file,
                file_uuid,
                passphrase=passphrase,
            )

            try:
                with transaction.atomic():
                    vault_file = VaultFile.objects.create(
                        id=file_uuid,
                        owner=request.user,
                        folder=form.cleaned_data['folder'],
                        original_name=_sanitize_filename(uploaded_file.name),
                        description=form.cleaned_data['description'].strip(),
                        size_bytes=blob.size_bytes,
                        visibility=form.cleaned_data['visibility'],
                        wrapped_dek=blob.wrapped_dek,
                        dek_nonce=blob.dek_nonce,
                        key_version=blob.key_version,
                        is_passphrase_locked=blob.is_passphrase_locked,
                        sha256=blob.sha256,
                    )
                    if tag_pairs:
                        vault_file.tags.set(get_or_create_tags(tag_pairs))
            except BaseException:
                delete_vault_file(file_uuid)
                raise

            upload_details = {
                'visibility': vault_file.visibility,
                'size_bytes': vault_file.size_bytes,
                'folder': vault_file.folder.name if vault_file.folder else None,
            }
            if vault_file.is_passphrase_locked:
                upload_details['passphrase_locked'] = True

            log_event(
                AuditAction.VAULT_FILE_UPLOAD,
                request=request,
                target_type='file',
                target_id=vault_file.id,
                target_name=vault_file.original_name,
                details=upload_details,
            )
            detail_url = reverse('vault:file_detail', kwargs={'file_id': vault_file.id})
            if not is_batch:
                if vault_file.is_passphrase_locked:
                    messages.success(
                        request,
                        f'Uploaded "{vault_file.original_name}" (passphrase-locked).',
                    )
                else:
                    messages.success(request, f'Uploaded "{vault_file.original_name}".')
            if is_xhr:
                return JsonResponse({
                    'file_id': str(vault_file.id),
                    'original_name': vault_file.original_name,
                    'size_bytes': vault_file.size_bytes,
                    'redirect_url': detail_url,
                })
            return redirect(detail_url)

        if is_xhr:
            errors = [
                msg
                for field_errors in form.errors.values()
                for msg in field_errors
            ]
            return JsonResponse({'errors': errors}, status=400)

        target_folder = _resolve_upload_folder(
            request.user,
            request.GET.get('folder', '').strip(),
        )
    else:
        initial = {}
        target_folder = _resolve_upload_folder(
            request.user,
            request.GET.get('folder', '').strip(),
        )
        if target_folder:
            initial['folder'] = target_folder.id
            initial['visibility'] = target_folder.visibility
        form = FileUploadForm(user=request.user, initial=initial)

    return_url = (
        _vault_folder_url(target_folder.id)
        if target_folder
        else reverse('vault:file_list')
    )
    context = {
        'form': form,
        'return_url': return_url,
        'return_folder': target_folder,
    }
    return render(request, 'vault/file_upload.html', context)


@login_required
def file_detail(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    breadcrumbs = vault_file.folder.get_ancestors() if vault_file.folder else []
    context = {
        'vault_file': vault_file,
        'breadcrumbs': breadcrumbs,
        'can_manage': can_manage_file(request.user, vault_file),
        'is_other_users_private': (
            vault_file.is_private and vault_file.owner_id != request.user.id
        ),
        'trash_retention_days': get_trash_retention_days(),
        'unlock_form': FileUnlockForm() if vault_file.is_passphrase_locked else None,
        'can_preview_image': is_previewable_image(vault_file),
        'image_too_large_for_preview': is_image_too_large_for_preview(vault_file),
        'max_image_preview_bytes': MAX_IMAGE_PREVIEW_BYTES,
    }
    return render(request, 'vault/file_detail.html', context)


@login_required
def file_download(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)

    if vault_file.is_passphrase_locked:
        if request.method == 'POST':
            form = FileUnlockForm(request.POST)
            if form.is_valid():
                try:
                    stream = open_decrypted_stream(
                        vault_file.id,
                        bytes(vault_file.wrapped_dek),
                        bytes(vault_file.dek_nonce),
                        passphrase=form.cleaned_data['passphrase'],
                    )
                except VaultPassphraseError:
                    log_event(
                        AuditAction.VAULT_FILE_UNLOCK_FAILED,
                        request=request,
                        target_type='file',
                        target_id=vault_file.id,
                        target_name=vault_file.original_name,
                        details={
                            'owner': vault_file.owner.username,
                            'visibility': vault_file.visibility,
                            'context': 'download',
                        },
                    )
                    form.add_error('passphrase', 'Incorrect passphrase.')
                except FileNotFoundError as exc:
                    raise Http404('Encrypted file payload is missing.') from exc
                else:
                    log_event(
                        AuditAction.VAULT_FILE_DOWNLOAD,
                        request=request,
                        target_type='file',
                        target_id=vault_file.id,
                        target_name=vault_file.original_name,
                        details={
                            'owner': vault_file.owner.username,
                            'visibility': vault_file.visibility,
                            'size_bytes': vault_file.size_bytes,
                            'passphrase_locked': True,
                        },
                    )
                    response = FileResponse(
                        stream,
                        as_attachment=True,
                        filename=vault_file.original_name,
                        content_type='application/octet-stream',
                    )
                    response['Content-Length'] = str(vault_file.size_bytes)
                    response['X-Content-Type-Options'] = 'nosniff'
                    response['Cache-Control'] = 'private, no-store'
                    return response
        else:
            form = FileUnlockForm()

        breadcrumbs = vault_file.folder.get_ancestors() if vault_file.folder else []
        context = {
            'form': form,
            'vault_file': vault_file,
            'breadcrumbs': breadcrumbs,
            'can_manage': can_manage_file(request.user, vault_file),
            'is_other_users_private': (
                vault_file.is_private and vault_file.owner_id != request.user.id
            ),
        }
        response = render(request, 'vault/file_unlock.html', context)
        response['Cache-Control'] = 'private, no-store'
        return response

    try:
        stream = open_decrypted_stream(
            vault_file.id,
            bytes(vault_file.wrapped_dek),
            bytes(vault_file.dek_nonce),
        )
    except FileNotFoundError as exc:
        raise Http404('Encrypted file payload is missing.') from exc

    log_event(
        AuditAction.VAULT_FILE_DOWNLOAD,
        request=request,
        target_type='file',
        target_id=vault_file.id,
        target_name=vault_file.original_name,
        details={
            'owner': vault_file.owner.username,
            'visibility': vault_file.visibility,
            'size_bytes': vault_file.size_bytes,
        },
    )
    response = FileResponse(
        stream,
        as_attachment=True,
        filename=vault_file.original_name,
        content_type='application/octet-stream',
    )
    response['Content-Length'] = str(vault_file.size_bytes)
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    return response

@login_required
@require_http_methods(['GET', 'HEAD', 'POST'])
def file_preview(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    if not is_previewable_image(vault_file):
        raise Http404('Image preview is not available for this file.')

    if vault_file.is_passphrase_locked:
        if request.method != 'POST':
            response = JsonResponse(
                {'error': 'Passphrase unlock requires a POST request.'},
                status=405,
            )
            response['Allow'] = 'POST'
            response['Cache-Control'] = 'private, no-store'
            return response

        form = FileUnlockForm(request.POST)
        if not form.is_valid():
            error_msg = (
                form.errors['passphrase'][0]
                if 'passphrase' in form.errors
                else 'Please enter the passphrase.'
            )
            response = JsonResponse({'error': error_msg}, status=400)
            response['Cache-Control'] = 'private, no-store'
            return response

        try:
            stream = open_decrypted_stream(
                vault_file.id,
                bytes(vault_file.wrapped_dek),
                bytes(vault_file.dek_nonce),
                passphrase=form.cleaned_data['passphrase'],
            )
        except VaultPassphraseError:
            log_event(
                AuditAction.VAULT_FILE_UNLOCK_FAILED,
                request=request,
                target_type='file',
                target_id=vault_file.id,
                target_name=vault_file.original_name,
                details={
                    'owner': vault_file.owner.username,
                    'visibility': vault_file.visibility,
                    'context': 'preview',
                },
            )
            response = JsonResponse({'error': 'Incorrect passphrase.'}, status=403)
            response['Cache-Control'] = 'private, no-store'
            return response
        except FileNotFoundError as exc:
            raise Http404('Encrypted file payload is missing.') from exc
    else:
        if request.method not in ('GET', 'HEAD'):
            return HttpResponseNotAllowed(['GET', 'HEAD'])

        try:
            stream = open_decrypted_stream(
                vault_file.id,
                bytes(vault_file.wrapped_dek),
                bytes(vault_file.dek_nonce),
            )
        except FileNotFoundError as exc:
            raise Http404('Encrypted file payload is missing.') from exc

    try:
        header = stream.read(PREVIEW_HEADER_READ_SIZE)
        mime_type = detect_raster_image_mime(header)
    except BaseException:
        stream.close()
        raise

    if mime_type is None:
        stream.close()
        if vault_file.is_passphrase_locked:
            response = JsonResponse(
                {'error': 'File contents are not a supported raster image.'},
                status=415,
            )
            response['Cache-Control'] = 'private, no-store'
            return response
        response = HttpResponse(
            'File contents are not a supported raster image.',
            status=415,
            content_type='text/plain; charset=utf-8',
        )
        response['Cache-Control'] = 'private, no-store'
        return response

    preview_details = {
        'owner': vault_file.owner.username,
        'visibility': vault_file.visibility,
        'size_bytes': vault_file.size_bytes,
        'content_type': mime_type,
    }
    if vault_file.is_passphrase_locked:
        preview_details['passphrase_locked'] = True

    log_event(
        AuditAction.VAULT_FILE_PREVIEW,
        request=request,
        target_type='file',
        target_id=vault_file.id,
        target_name=vault_file.original_name,
        details=preview_details,
    )

    response = FileResponse(
        PrefixedReader(header, stream),
        as_attachment=False,
        filename=vault_file.original_name,
        content_type=mime_type,
    )
    response['Content-Length'] = str(vault_file.size_bytes)
    response['X-Content-Type-Options'] = 'nosniff'
    response['Cache-Control'] = 'private, no-store'
    response['Content-Security-Policy'] = "default-src 'none'; sandbox"
    return response


@login_required
def file_edit(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    require_file_manage_permission(request, vault_file)

    if request.method == 'POST':
        form = FileEditForm(
            request.POST,
            instance=vault_file,
            owner=vault_file.owner,
        )
        if form.is_valid():
            with transaction.atomic():
                updated = form.save()
                updated.tags.set(get_or_create_tags(form.cleaned_data['tags_input']))
            log_event(
                AuditAction.VAULT_FILE_EDIT,
                request=request,
                target_type='file',
                target_id=updated.id,
                target_name=updated.original_name,
                details={
                    'changed_fields': list(form.changed_data),
                    'visibility': updated.visibility,
                },
            )
            if form.auto_moved_to_root:
                messages.success(
                    request,
                    f'Updated "{updated.original_name}" and moved it to root because the previous folder had a different visibility.',
                )
            else:
                messages.success(request, f'Updated "{updated.original_name}".')
            return redirect('vault:file_detail', file_id=updated.id)
    else:
        form = FileEditForm(instance=vault_file, owner=vault_file.owner)

    context = {
        'form': form,
        'vault_file': vault_file,
    }
    return render(request, 'vault/file_edit.html', context)

@login_required
def file_passphrase(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    require_file_manage_permission(request, vault_file)

    lock_form = None
    change_form = None
    remove_form = None

    if not vault_file.is_passphrase_locked:
        if request.method == 'POST':
            lock_form = FilePassphraseLockForm(request.POST)
            if lock_form.is_valid():
                wrapped_dek, dek_nonce = lock_wrapped_dek(
                    bytes(vault_file.wrapped_dek),
                    bytes(vault_file.dek_nonce),
                    vault_file.id,
                    lock_form.cleaned_data['new_passphrase'],
                )
                with transaction.atomic():
                    updated = VaultFile.objects.filter(
                        pk=vault_file.id,
                        trashed_at__isnull=True,
                        is_passphrase_locked=False,
                    ).update(
                        wrapped_dek=wrapped_dek,
                        dek_nonce=dek_nonce,
                        is_passphrase_locked=True,
                        updated_at=timezone.now(),
                    )
                    if updated:
                        log_event(
                            AuditAction.VAULT_FILE_LOCK_CHANGED,
                            request=request,
                            target_type='file',
                            target_id=vault_file.id,
                            target_name=vault_file.original_name,
                            details={
                                'operation': 'lock',
                                'owner': vault_file.owner.username,
                                'visibility': vault_file.visibility,
                            },
                        )
                if not updated:
                    messages.error(
                        request,
                        'File lock state changed while saving. Please review and try again.',
                    )
                    return redirect('vault:file_passphrase', file_id=vault_file.id)

                messages.success(
                    request,
                    f'Passphrase lock enabled for "{vault_file.original_name}".',
                )
                return redirect('vault:file_detail', file_id=vault_file.id)
        else:
            lock_form = FilePassphraseLockForm()
    else:
        change_form = FilePassphraseChangeForm(auto_id='id_change_%s')
        remove_form = FilePassphraseRemoveForm(auto_id='id_remove_%s')

        if request.method == 'POST':
            action = request.POST.get('action', '').strip().lower()

            if action == 'change':
                change_form = FilePassphraseChangeForm(
                    request.POST,
                    auto_id='id_change_%s',
                )
                if change_form.is_valid():
                    try:
                        wrapped_dek, dek_nonce = change_wrapped_dek_passphrase(
                            bytes(vault_file.wrapped_dek),
                            bytes(vault_file.dek_nonce),
                            vault_file.id,
                            change_form.cleaned_data['current_passphrase'],
                            change_form.cleaned_data['new_passphrase'],
                        )
                    except VaultPassphraseError:
                        log_event(
                            AuditAction.VAULT_FILE_UNLOCK_FAILED,
                            request=request,
                            target_type='file',
                            target_id=vault_file.id,
                            target_name=vault_file.original_name,
                            details={
                                'owner': vault_file.owner.username,
                                'visibility': vault_file.visibility,
                                'context': 'passphrase_change',
                            },
                        )
                        change_form.add_error(
                            'current_passphrase',
                            'Current passphrase is incorrect.',
                        )
                    else:
                        with transaction.atomic():
                            updated = VaultFile.objects.filter(
                                pk=vault_file.id,
                                trashed_at__isnull=True,
                                is_passphrase_locked=True,
                            ).update(
                                wrapped_dek=wrapped_dek,
                                dek_nonce=dek_nonce,
                                updated_at=timezone.now(),
                            )
                            if updated:
                                log_event(
                                    AuditAction.VAULT_FILE_LOCK_CHANGED,
                                    request=request,
                                    target_type='file',
                                    target_id=vault_file.id,
                                    target_name=vault_file.original_name,
                                    details={
                                        'operation': 'change',
                                        'owner': vault_file.owner.username,
                                        'visibility': vault_file.visibility,
                                    },
                                )
                        if not updated:
                            messages.error(
                                request,
                                'File lock state changed while saving. Please review and try again.',
                            )
                            return redirect('vault:file_passphrase', file_id=vault_file.id)

                        messages.success(
                            request,
                            f'Updated passphrase for "{vault_file.original_name}".',
                        )
                        return redirect('vault:file_detail', file_id=vault_file.id)

            elif action == 'remove':
                remove_form = FilePassphraseRemoveForm(
                    request.POST,
                    auto_id='id_remove_%s',
                )
                if remove_form.is_valid():
                    try:
                        wrapped_dek, dek_nonce = unlock_wrapped_dek(
                            bytes(vault_file.wrapped_dek),
                            bytes(vault_file.dek_nonce),
                            vault_file.id,
                            remove_form.cleaned_data['current_passphrase'],
                        )
                    except VaultPassphraseError:
                        log_event(
                            AuditAction.VAULT_FILE_UNLOCK_FAILED,
                            request=request,
                            target_type='file',
                            target_id=vault_file.id,
                            target_name=vault_file.original_name,
                            details={
                                'owner': vault_file.owner.username,
                                'visibility': vault_file.visibility,
                                'context': 'passphrase_remove',
                            },
                        )
                        remove_form.add_error(
                            'current_passphrase',
                            'Current passphrase is incorrect.',
                        )
                    else:
                        with transaction.atomic():
                            updated = VaultFile.objects.filter(
                                pk=vault_file.id,
                                trashed_at__isnull=True,
                                is_passphrase_locked=True,
                            ).update(
                                wrapped_dek=wrapped_dek,
                                dek_nonce=dek_nonce,
                                is_passphrase_locked=False,
                                updated_at=timezone.now(),
                            )
                            if updated:
                                log_event(
                                    AuditAction.VAULT_FILE_LOCK_CHANGED,
                                    request=request,
                                    target_type='file',
                                    target_id=vault_file.id,
                                    target_name=vault_file.original_name,
                                    details={
                                        'operation': 'remove',
                                        'owner': vault_file.owner.username,
                                        'visibility': vault_file.visibility,
                                    },
                                )
                        if not updated:
                            messages.error(
                                request,
                                'File lock state changed while saving. Please review and try again.',
                            )
                            return redirect('vault:file_passphrase', file_id=vault_file.id)

                        messages.success(
                            request,
                            f'Removed passphrase lock from "{vault_file.original_name}".',
                        )
                        return redirect('vault:file_detail', file_id=vault_file.id)
            else:
                messages.error(request, 'Invalid passphrase action.')
                return redirect('vault:file_passphrase', file_id=vault_file.id)

    context = {
        'vault_file': vault_file,
        'lock_form': lock_form,
        'change_form': change_form,
        'remove_form': remove_form,
        'is_other_users_private': (
            vault_file.is_private and vault_file.owner_id != request.user.id
        ),
    }
    response = render(request, 'vault/file_passphrase.html', context)
    response['Cache-Control'] = 'private, no-store'
    return response


@login_required
@require_POST
def file_trash(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    require_file_manage_permission(request, vault_file)

    is_other_private = vault_file.is_private and vault_file.owner_id != request.user.id
    folder_id = vault_file.folder_id
    retention_days = get_trash_retention_days()

    vault_file.trashed_at = timezone.now()
    vault_file.trashed_by = request.user
    vault_file.save(update_fields=['trashed_at', 'trashed_by', 'updated_at'])

    log_event(
        AuditAction.VAULT_FILE_TRASH,
        request=request,
        target_type='file',
        target_id=vault_file.id,
        target_name=vault_file.original_name,
        details={
            'owner': vault_file.owner.username,
            'visibility': vault_file.visibility,
            'retention_days': retention_days,
        },
    )

    messages.success(request, f'Moved "{vault_file.original_name}" to trash.')
    return redirect(_vault_folder_url(folder_id, scope_all=is_other_private))


@login_required
def folder_create(request):
    folder = Folder(owner=request.user)
    if request.method == 'POST':
        form = FolderForm(request.POST, instance=folder, owner=request.user)
        if form.is_valid():
            created = form.save()
            log_event(
                AuditAction.VAULT_FOLDER_CREATE,
                request=request,
                target_type='folder',
                target_id=created.id,
                target_name=created.name,
                details={
                    'visibility': created.visibility,
                    'parent': created.parent.name if created.parent else None,
                },
            )
            messages.success(request, f'Created folder "{created.name}".')
            return redirect(_vault_folder_url(created.id))
    else:
        initial = {}
        parent_param = request.GET.get('parent', '').strip()
        vis_param = request.GET.get('visibility', '').strip().lower()
        if parent_param:
            parent_uuid = _parse_folder_param(parent_param)
            parent_folder = get_assignable_folders_queryset(request.user).filter(
                pk=parent_uuid
            ).first()
            if parent_folder:
                initial['parent'] = parent_folder.id
                initial['visibility'] = parent_folder.visibility
        elif vis_param in (Visibility.PRIVATE, Visibility.SHARED):
            initial['visibility'] = vis_param
        form = FolderForm(instance=folder, owner=request.user, initial=initial)

    context = {
        'form': form,
        'is_edit': False,
        'cancel_url': _vault_folder_url(request.GET.get('parent') or None),
    }
    return render(request, 'vault/folder_form.html', context)


@login_required
def folder_edit(request, folder_id):
    folder = get_accessible_folder_or_404(request.user, folder_id)
    require_folder_manage_permission(request, folder)

    if request.method == 'POST':
        form = FolderForm(request.POST, instance=folder, owner=folder.owner)
        if form.is_valid():
            updated = form.save()
            log_event(
                AuditAction.VAULT_FOLDER_EDIT,
                request=request,
                target_type='folder',
                target_id=updated.id,
                target_name=updated.name,
                details={
                    'changed_fields': list(form.changed_data),
                    'parent': updated.parent.name if updated.parent else None,
                },
            )
            messages.success(request, f'Updated folder "{updated.name}".')
            return redirect(_vault_folder_url(updated.id))
    else:
        form = FolderForm(instance=folder, owner=folder.owner)

    context = {
        'form': form,
        'folder': folder,
        'is_edit': True,
        'cancel_url': _vault_folder_url(folder.id),
    }
    return render(request, 'vault/folder_form.html', context)


@login_required
@require_POST
def folder_delete(request, folder_id):
    folder = get_accessible_folder_or_404(request.user, folder_id)
    require_folder_manage_permission(request, folder)

    folder_id_snapshot = folder.id
    name = folder.name
    owner_username = folder.owner.username
    visibility = folder.visibility
    parent_id = folder.parent_id
    is_other_private = folder.visibility == Visibility.PRIVATE and folder.owner_id != request.user.id
    folder.delete_and_reparent()

    log_event(
        AuditAction.VAULT_FOLDER_DELETE,
        request=request,
        target_type='folder',
        target_id=folder_id_snapshot,
        target_name=name,
        details={
            'owner': owner_username,
            'visibility': visibility,
        },
    )

    messages.success(
        request,
        f'Deleted folder "{name}". Its subfolders and files were moved up one level.',
    )
    return redirect(_vault_folder_url(parent_id, scope_all=is_other_private))

@login_required
def trash_list(request):
    query = request.GET.get('q', '').strip()
    scope = request.GET.get('scope', '').strip().lower()
    show_all_users = request.user.is_superuser and scope == 'all'

    files = (
        get_trashed_files_queryset(request.user, include_all=show_all_users)
        .select_related('owner', 'folder', 'trashed_by')
        .order_by('-trashed_at')
    )

    if query:
        files = files.filter(
            Q(original_name__icontains=query) | Q(description__icontains=query)
        )

    own_trash_count = get_trashed_files_queryset(request.user).count()

    paginator = Paginator(files, FILES_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get('page'))
    page_range = list(
        paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)
    )

    context = {
        'page_obj': page_obj,
        'page_range': page_range,
        'query': query,
        'show_all_users': show_all_users,
        'own_trash_count': own_trash_count,
        'retention_days': get_trash_retention_days(),
        'can_access_purge': can_access_purge_queue(request.user),
        'purge_due_count': get_purge_due_count() if can_access_purge_queue(request.user) else 0,
    }
    return render(request, 'vault/trash_list.html', context)


@login_required
@require_POST
def trash_restore(request, file_id):
    vault_file = get_accessible_trashed_file_or_404(request.user, file_id)
    scope_all = request.user.is_superuser and request.POST.get('scope') == 'all'

    if vault_file.folder_id and (
        vault_file.folder.visibility != vault_file.visibility
        or (vault_file.is_private and vault_file.folder.owner_id != vault_file.owner_id)
    ):
        vault_file.folder = None

    vault_file.trashed_at = None
    vault_file.trashed_by = None
    vault_file.save(update_fields=['trashed_at', 'trashed_by', 'folder', 'updated_at'])

    log_event(
        AuditAction.VAULT_FILE_RESTORE,
        request=request,
        target_type='file',
        target_id=vault_file.id,
        target_name=vault_file.original_name,
        details={
            'owner': vault_file.owner.username,
            'visibility': vault_file.visibility,
            'folder': vault_file.folder.name if vault_file.folder else None,
        },
    )

    messages.success(request, f'Restored "{vault_file.original_name}" to the vault.')
    return redirect(_trash_url(scope_all=scope_all))


@login_required
@require_POST
def trash_delete(request, file_id):
    vault_file = get_accessible_trashed_file_or_404(request.user, file_id)
    scope_all = request.user.is_superuser and request.POST.get('scope') == 'all'

    file_id_snapshot = vault_file.id
    name = vault_file.original_name
    owner_username = vault_file.owner.username
    owner_id = vault_file.owner_id
    visibility = vault_file.visibility
    size_bytes = vault_file.size_bytes
    was_due = vault_file.is_purge_due

    vault_file.delete()

    log_event(
        AuditAction.VAULT_FILE_DELETE,
        request=request,
        target_type='file',
        target_id=file_id_snapshot,
        target_name=name,
        details={
            'owner': owner_username,
            'visibility': visibility,
            'size_bytes': size_bytes,
            'source': 'superuser_trash' if owner_id != request.user.id else 'owner_trash',
            'early_delete': not was_due,
        },
    )

    messages.success(request, f'Permanently deleted "{name}".')
    return redirect(_trash_url(scope_all=scope_all))


@login_required
@require_POST
def trash_empty(request):
    scope_all = request.user.is_superuser and request.POST.get('scope') == 'all'
    qs = get_trashed_files_queryset(request.user)

    with transaction.atomic():
        items = [
            (
                item.id,
                item.original_name,
                item.visibility,
                item.size_bytes,
                item.is_purge_due,
            )
            for item in qs
        ]
        if not items:
            messages.info(request, 'Your trash is already empty.')
            return redirect(_trash_url(scope_all=scope_all))

        qs.delete()
        for file_id, name, visibility, size_bytes, was_due in items:
            log_event(
                AuditAction.VAULT_FILE_DELETE,
                request=request,
                target_type='file',
                target_id=file_id,
                target_name=name,
                details={
                    'owner': request.user.username,
                    'visibility': visibility,
                    'size_bytes': size_bytes,
                    'source': 'empty_trash',
                    'early_delete': not was_due,
                },
            )

    count = len(items)
    messages.success(
        request,
        f'Permanently deleted {count} file{"s" if count != 1 else ""} from your trash.',
    )
    return redirect(_trash_url(scope_all=scope_all))

@login_required
def purge_queue(request):
    require_purge_queue_permission(request)

    query = request.GET.get('q', '').strip()
    status = request.GET.get('status', 'all').strip().lower()
    if status not in ('all', 'due', 'pending'):
        status = 'all'

    cutoff = get_trash_cutoff()
    all_trashed = VaultFile.objects.filter(trashed_at__isnull=False)

    stats = all_trashed.aggregate(
        due_count=Count('id', filter=Q(trashed_at__lte=cutoff)),
        due_size=Sum('size_bytes', filter=Q(trashed_at__lte=cutoff)),
        pending_count=Count('id', filter=Q(trashed_at__gt=cutoff)),
        pending_size=Sum('size_bytes', filter=Q(trashed_at__gt=cutoff)),
    )

    files = all_trashed.select_related('owner', 'folder', 'trashed_by').order_by('trashed_at')

    if status == 'due':
        files = files.filter(trashed_at__lte=cutoff)
    elif status == 'pending':
        files = files.filter(trashed_at__gt=cutoff)

    if query:
        files = files.filter(
            Q(original_name__icontains=query)
            | Q(description__icontains=query)
            | Q(owner__username__icontains=query)
        )

    paginator = Paginator(files, FILES_PER_PAGE)
    page_obj = paginator.get_page(request.GET.get('page'))
    page_range = list(
        paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)
    )

    for entry in page_obj.object_list:
        entry.is_due_now = entry.trashed_at <= cutoff

    context = {
        'page_obj': page_obj,
        'page_range': page_range,
        'query': query,
        'status': status,
        'due_count': stats['due_count'] or 0,
        'due_size': stats['due_size'] or 0,
        'pending_count': stats['pending_count'] or 0,
        'pending_size': stats['pending_size'] or 0,
        'retention_days': get_trash_retention_days(),
    }
    return render(request, 'vault/purge_queue.html', context)


@login_required
@require_POST
def purge_file(request, file_id):
    require_purge_queue_permission(request)

    status = request.POST.get('status', 'all').strip().lower()
    vault_file = get_object_or_404(
        VaultFile.objects.filter(trashed_at__isnull=False).select_related('owner', 'trashed_by'),
        pk=file_id,
    )

    file_id_snapshot = vault_file.id
    name = vault_file.original_name
    owner_username = vault_file.owner.username
    visibility = vault_file.visibility
    size_bytes = vault_file.size_bytes
    was_due = vault_file.is_purge_due

    vault_file.delete()

    log_event(
        AuditAction.VAULT_FILE_DELETE,
        request=request,
        target_type='file',
        target_id=file_id_snapshot,
        target_name=name,
        details={
            'owner': owner_username,
            'visibility': visibility,
            'size_bytes': size_bytes,
            'source': 'staff_purge',
            'early_delete': not was_due,
        },
    )

    messages.success(request, f'Purged "{name}" permanently from disk.')
    return redirect(_purge_queue_url(status))


@login_required
@require_POST
def purge_expired(request):
    require_purge_queue_permission(request)

    status = request.POST.get('status', 'all').strip().lower()
    cutoff = get_trash_cutoff()

    with transaction.atomic():
        expired_qs = VaultFile.objects.filter(
            trashed_at__isnull=False,
            trashed_at__lte=cutoff,
        ).select_related('owner')

        items = [
            (
                item.id,
                item.original_name,
                item.owner.username,
                item.visibility,
                item.size_bytes,
            )
            for item in expired_qs
        ]
        if not items:
            messages.info(request, 'No expired files are ready to purge.')
            return redirect(_purge_queue_url(status))

        file_ids = [item[0] for item in items]
        VaultFile.objects.filter(pk__in=file_ids).delete()

        for file_id, name, owner_username, visibility, size_bytes in items:
            log_event(
                AuditAction.VAULT_FILE_DELETE,
                request=request,
                target_type='file',
                target_id=file_id,
                target_name=name,
                details={
                    'owner': owner_username,
                    'visibility': visibility,
                    'size_bytes': size_bytes,
                    'source': 'staff_purge_expired',
                    'early_delete': False,
                },
            )

    count = len(items)
    messages.success(
        request,
        f'Purged {count} expired file{"s" if count != 1 else ""} permanently from disk.',
    )
    return redirect(_purge_queue_url(status))

@login_required
@require_POST
def file_bulk_action(request):
    next_url = _safe_next_url(request)
    action = request.POST.get('action', '').strip().lower()
    if action not in ('move', 'trash'):
        messages.error(request, 'Invalid bulk action.')
        return redirect(next_url)

    raw_ids = request.POST.getlist('file_ids')
    file_uuids = []
    seen_ids = set()
    for raw_id in raw_ids:
        try:
            parsed = uuid.UUID(str(raw_id))
        except (ValueError, TypeError) as exc:
            raise Http404('Invalid file ID.') from exc
        if parsed not in seen_ids:
            seen_ids.add(parsed)
            file_uuids.append(parsed)

    if not file_uuids:
        messages.error(request, 'Select at least one file first.')
        return redirect(next_url)

    files = list(
        get_visible_files_queryset(request.user, include_all=True)
        .filter(pk__in=file_uuids)
        .select_related('owner', 'folder')
    )
    if len(files) != len(file_uuids):
        raise Http404('One or more selected files were not found.')

    for vault_file in files:
        require_file_manage_permission(request, vault_file)

    if action == 'trash':
        now = timezone.now()
        retention_days = get_trash_retention_days()
        with transaction.atomic():
            VaultFile.objects.filter(
                pk__in=file_uuids,
                trashed_at__isnull=True,
            ).update(
                trashed_at=now,
                trashed_by=request.user,
                updated_at=now,
            )
            for vault_file in files:
                log_event(
                    AuditAction.VAULT_FILE_TRASH,
                    request=request,
                    target_type='file',
                    target_id=vault_file.id,
                    target_name=vault_file.original_name,
                    details={
                        'owner': vault_file.owner.username,
                        'visibility': vault_file.visibility,
                        'retention_days': retention_days,
                        'source': 'bulk_trash',
                    },
                )

        count = len(files)
        messages.success(
            request,
            f'Moved {count} file{"s" if count != 1 else ""} to trash.',
        )
        return redirect(next_url)

    # action == 'move'
    target_raw = request.POST.get('target_folder', '').strip()
    target_folder = None
    if target_raw:
        target_uuid = _parse_folder_param(target_raw)
        target_folder = get_accessible_folder_or_404(request.user, target_uuid)

        mismatched_visibility = [
            f for f in files if f.visibility != target_folder.visibility
        ]
        mismatched_owner = [
            f
            for f in files
            if target_folder.visibility == Visibility.PRIVATE
            and f.owner_id != target_folder.owner_id
        ]
        if mismatched_visibility or mismatched_owner:
            incompatible_ids = {f.id for f in mismatched_visibility} | {
                f.id for f in mismatched_owner
            }
            reasons = []
            if mismatched_visibility:
                reasons.append('visibility_mismatch')
            if mismatched_owner:
                reasons.append('private_owner_mismatch')

            log_event(
                AuditAction.VAULT_BULK_MOVE_REJECTED,
                request=request,
                target_type='folder',
                target_id=target_folder.id,
                target_name=target_folder.name,
                details={
                    'target_visibility': target_folder.visibility,
                    'target_owner': target_folder.owner.username,
                    'selected_count': len(files),
                    'incompatible_count': len(incompatible_ids),
                    'reasons': reasons,
                    'visibilities': sorted({f.visibility for f in files}),
                },
            )

            if mismatched_visibility and mismatched_owner:
                messages.error(
                    request,
                    f'Bulk move cancelled: "{target_folder.name}" is a private folder owned by '
                    f'@{target_folder.owner.username}, and {len(incompatible_ids)} selected '
                    f'file{"s do" if len(incompatible_ids) != 1 else " does"} not match its '
                    f'visibility or owner. No files were moved.',
                )
            elif mismatched_visibility:
                messages.error(
                    request,
                    f'Bulk move cancelled: "{target_folder.name}" is a '
                    f'{target_folder.get_visibility_display().lower()} folder, but '
                    f'{len(mismatched_visibility)} selected '
                    f'file{"s have" if len(mismatched_visibility) != 1 else " has"} a different '
                    f'visibility. No files were moved.',
                )
            else:
                messages.error(
                    request,
                    f'Bulk move cancelled: "{target_folder.name}" is a private folder owned by '
                    f'@{target_folder.owner.username}, but {len(mismatched_owner)} selected '
                    f'file{"s belong" if len(mismatched_owner) != 1 else " belongs"} to another '
                    f'user. No files were moved.',
                )
            return redirect(next_url)

    target_folder_id = target_folder.id if target_folder else None
    dest_label = f'"{target_folder.name}"' if target_folder else 'Vault root'
    to_move = [f for f in files if f.folder_id != target_folder_id]

    if not to_move:
        messages.info(
            request,
            f'Selected file{"s are" if len(files) != 1 else " is"} already in {dest_label}.',
        )
        return redirect(next_url)

    now = timezone.now()
    with transaction.atomic():
        VaultFile.objects.filter(pk__in=[f.id for f in to_move]).update(
            folder=target_folder,
            updated_at=now,
        )
        for vault_file in to_move:
            log_event(
                AuditAction.VAULT_FILE_EDIT,
                request=request,
                target_type='file',
                target_id=vault_file.id,
                target_name=vault_file.original_name,
                details={
                    'changed_fields': ['folder'],
                    'visibility': vault_file.visibility,
                    'folder': target_folder.name if target_folder else 'Vault root',
                    'source': 'bulk_move',
                },
            )

    moved_count = len(to_move)
    messages.success(
        request,
        f'Moved {moved_count} file{"s" if moved_count != 1 else ""} to {dest_label}.',
    )
    return redirect(next_url)
