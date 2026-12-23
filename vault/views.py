import uuid
from pathlib import Path

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db.models import Q
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from .crypto import delete_vault_file, encrypt_stream_to_file, open_decrypted_stream
from .forms import FileEditForm, FileUploadForm
from .models import VaultFile, Visibility

# Create your views here.
def get_visible_files_queryset(user):
    if user.is_superuser:
        return VaultFile.objects.all()
    return VaultFile.objects.filter(
        Q(owner=user) | Q(visibility=Visibility.SHARED)
    )


def get_accessible_file_or_404(user, file_id):
    return get_object_or_404(
        get_visible_files_queryset(user).select_related('owner', 'folder'),
        pk=file_id,
    )


def can_manage_file(user, vault_file) -> bool:
    return user.is_superuser or vault_file.owner_id == user.id


def require_file_manage_permission(user, vault_file) -> None:
    if not can_manage_file(user, vault_file):
        raise PermissionDenied("You don't have permission to modify this file.")


def _sanitize_filename(name: str) -> str:
    cleaned = Path(name or '').name.replace('\x00', '').replace('\r', '').replace('\n', '').strip()
    return (cleaned or 'untitled')[:255]


@login_required
def file_list(request):
    files = (
        get_visible_files_queryset(request.user)
        .select_related('owner')
        .order_by('-created_at')
    )
    return render(request, 'vault/file_list.html', {'files': files})


@login_required
def file_upload(request):
    if request.method == 'POST':
        form = FileUploadForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data['file']
            file_uuid = uuid.uuid4()
            blob = encrypt_stream_to_file(uploaded_file, file_uuid)

            try:
                vault_file = VaultFile.objects.create(
                    id=file_uuid,
                    owner=request.user,
                    original_name=_sanitize_filename(uploaded_file.name),
                    description=form.cleaned_data['description'].strip(),
                    size_bytes=blob.size_bytes,
                    visibility=form.cleaned_data['visibility'],
                    wrapped_dek=blob.wrapped_dek,
                    dek_nonce=blob.dek_nonce,
                    key_version=blob.key_version,
                    sha256=blob.sha256,
                )
            except BaseException:
                delete_vault_file(file_uuid)
                raise

            messages.success(request, f'Uploaded "{vault_file.original_name}".')
            return redirect('vault:file_detail', file_id=vault_file.id)
    else:
        form = FileUploadForm()

    return render(request, 'vault/file_upload.html', {'form': form})


@login_required
def file_detail(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    context = {
        'vault_file': vault_file,
        'can_manage': can_manage_file(request.user, vault_file),
    }
    return render(request, 'vault/file_detail.html', context)


@login_required
def file_download(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)

    try:
        stream = open_decrypted_stream(
            vault_file.id,
            bytes(vault_file.wrapped_dek),
            bytes(vault_file.dek_nonce),
        )
    except FileNotFoundError as exc:
        raise Http404('Encrypted file payload is missing.') from exc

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
def file_edit(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    require_file_manage_permission(request.user, vault_file)

    if request.method == 'POST':
        form = FileEditForm(request.POST, instance=vault_file)
        if form.is_valid():
            updated = form.save(commit=False)
            if updated.folder_id and updated.folder.visibility != updated.visibility:
                updated.folder = None
            updated.save()
            messages.success(request, f'Updated "{updated.original_name}".')
            return redirect('vault:file_detail', file_id=updated.id)
    else:
        form = FileEditForm(instance=vault_file)

    context = {
        'form': form,
        'vault_file': vault_file,
    }
    return render(request, 'vault/file_edit.html', context)


@login_required
@require_POST
def file_delete(request, file_id):
    vault_file = get_accessible_file_or_404(request.user, file_id)
    require_file_manage_permission(request.user, vault_file)

    name = vault_file.original_name
    vault_file.delete()
    messages.success(request, f'Deleted "{name}".')
    return redirect('vault:file_list')
