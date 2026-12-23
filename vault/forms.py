from pathlib import Path

from django import forms
from django.db.models import Q
from django.utils.text import slugify

from .models import Folder, Tag, VaultFile, Visibility


def get_assignable_folders_queryset(owner):
    """Folders an owner can assign files or subfolders into."""
    return Folder.objects.filter(
        Q(visibility=Visibility.SHARED)
        | Q(owner=owner, visibility=Visibility.PRIVATE)
    ).order_by('name')


def get_descendant_ids(root_id, folders) -> set:
    children_map = {}
    for folder in folders:
        children_map.setdefault(folder.parent_id, []).append(folder.id)

    excluded = {root_id}
    stack = [root_id]
    while stack:
        current = stack.pop()
        for child_id in children_map.get(current, ()):
            if child_id not in excluded:
                excluded.add(child_id)
                stack.append(child_id)
    return excluded


def build_folder_choices(folders, *, exclude_ids=None):
    """Build optgrouped (Private / Shared) folder choices with full path labels."""
    exclude_ids = set(exclude_ids or ())
    by_id = {folder.id: folder for folder in folders}

    def label_for(folder):
        parts = [folder.name]
        seen = {folder.id}
        parent_id = folder.parent_id
        while parent_id is not None and parent_id not in seen:
            parent = by_id.get(parent_id)
            if parent is None:
                break
            parts.append(parent.name)
            seen.add(parent_id)
            parent_id = parent.parent_id
        parts.reverse()
        return ' / '.join(parts)

    private_choices = []
    shared_choices = []
    for folder in folders:
        if folder.id in exclude_ids:
            continue
        pair = (folder.id, label_for(folder))
        if folder.visibility == Visibility.PRIVATE:
            private_choices.append(pair)
        else:
            shared_choices.append(pair)

    private_choices.sort(key=lambda item: item[1].lower())
    shared_choices.sort(key=lambda item: item[1].lower())

    choices = [('', 'Root (no folder)')]
    if private_choices:
        choices.append(('Private', private_choices))
    if shared_choices:
        choices.append(('Shared', shared_choices))
    return choices


def _configure_folder_field(field, owner, *, exclude_root_id=None):
    qs = get_assignable_folders_queryset(owner)
    folders = list(qs)
    exclude_ids = (
        get_descendant_ids(exclude_root_id, folders)
        if exclude_root_id is not None
        else set()
    )
    field.queryset = qs.exclude(id__in=exclude_ids) if exclude_ids else qs
    field.choices = build_folder_choices(folders, exclude_ids=exclude_ids)


def parse_tags_input(raw: str) -> list[tuple[str, str]]:
    """Normalize comma-separated tags into unique (name, slug) pairs."""
    pairs = []
    seen_slugs = set()
    for part in (raw or '').split(','):
        name = ' '.join(part.strip().lower().split())
        if not name:
            continue
        if len(name) > 50:
            raise forms.ValidationError(
                f'Tag "{name[:20]}..." is too long (max 50 characters).'
            )
        slug = slugify(name)
        if not slug:
            continue
        if len(slug) > 60:
            raise forms.ValidationError(
                f'Tag "{name[:20]}..." is too long (max 60 characters).'
            )
        if slug not in seen_slugs:
            seen_slugs.add(slug)
            pairs.append((name, slug))
    return pairs


def get_or_create_tags(tag_pairs: list[tuple[str, str]]) -> list[Tag]:
    tags = []
    for name, slug in tag_pairs:
        tag, _ = Tag.objects.get_or_create(slug=slug, defaults={'name': name})
        tags.append(tag)
    return tags


class FolderForm(forms.ModelForm):
    parent = forms.ModelChoiceField(
        queryset=Folder.objects.none(),
        required=False,
        label='Parent folder',
    )

    class Meta:
        model = Folder
        fields = ['name', 'visibility', 'parent']
        labels = {
            'name': 'Folder name',
        }
        widgets = {
            'name': forms.TextInput(attrs={'placeholder': 'e.g. Receipts'}),
        }

    def __init__(self, *args, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner
        self.instance.owner = owner

        is_edit = not self.instance._state.adding
        if is_edit:
            self.fields.pop('visibility', None)

        _configure_folder_field(
            self.fields['parent'],
            owner,
            exclude_root_id=self.instance.id if is_edit else None,
        )

    def clean_name(self):
        name = self.cleaned_data.get('name', '').strip()
        if not name:
            raise forms.ValidationError('Please enter a folder name.')
        return name


MIN_PASSPHRASE_LENGTH = 8
MAX_PASSPHRASE_LENGTH = 256


def validate_new_passphrase(
    form,
    passphrase: str,
    confirm: str,
    *,
    field_name: str = 'passphrase',
    confirm_field_name: str = 'passphrase_confirm',
    required: bool = False,
) -> str | None:
    if field_name in form.errors or confirm_field_name in form.errors:
        return None

    if not passphrase and not confirm:
        if required:
            form.add_error(field_name, 'Please enter a passphrase.')
        return None

    if not passphrase:
        form.add_error(
            field_name,
            'Please enter a passphrase.'
            if required
            else 'Enter a passphrase or leave both passphrase fields blank.',
        )
        return None

    if not passphrase.strip():
        form.add_error(field_name, 'Passphrase cannot consist only of spaces.')
        return None

    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        form.add_error(
            field_name,
            f'Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long.',
        )
        return None

    if len(passphrase) > MAX_PASSPHRASE_LENGTH:
        form.add_error(
            field_name,
            f'Passphrase must be {MAX_PASSPHRASE_LENGTH} characters or fewer.',
        )
        return None

    if not confirm:
        form.add_error(confirm_field_name, 'Please confirm the passphrase.')
        return None

    if passphrase != confirm:
        form.add_error(confirm_field_name, 'Passphrases do not match.')
        return None

    return passphrase


class FileUploadForm(forms.Form):
    file = forms.FileField(label='File')
    visibility = forms.ChoiceField(
        choices=Visibility.choices,
        initial=Visibility.PRIVATE,
    )
    folder = forms.ModelChoiceField(
        queryset=Folder.objects.none(),
        required=False,
        label='Folder',
    )
    tags_input = forms.CharField(
        required=False,
        label='Tags',
        widget=forms.TextInput(attrs={'placeholder': 'taxes, 2026, receipts'}),
    )
    description = forms.CharField(
        required=False,
        widget=forms.Textarea(
            attrs={
                'rows': 3,
                'placeholder': 'Optional notes about this file...',
            }
        ),
    )
    passphrase = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Passphrase (optional)',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'Leave blank for standard encryption',
            }
        ),
    )
    passphrase_confirm = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Confirm passphrase',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'Re-enter passphrase',
            }
        ),
    )

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        _configure_folder_field(self.fields['folder'], user)

    def clean_tags_input(self):
        return parse_tags_input(self.cleaned_data.get('tags_input', ''))

    def clean(self):
        cleaned_data = super().clean()
        folder = cleaned_data.get('folder')
        visibility = cleaned_data.get('visibility')
        if folder and visibility:
            if folder.visibility != visibility:
                self.add_error(
                    'folder',
                    'Folder visibility must match the file visibility.',
                )
            elif visibility == Visibility.PRIVATE and folder.owner_id != self.user.id:
                self.add_error(
                    'folder',
                    'Private files can only be placed in your own private folders.',
                )

        cleaned_data['passphrase'] = validate_new_passphrase(
            self,
            cleaned_data.get('passphrase') or '',
            cleaned_data.get('passphrase_confirm') or '',
            required=False,
        )
        return cleaned_data


class FileEditForm(forms.ModelForm):
    folder = forms.ModelChoiceField(
        queryset=Folder.objects.none(),
        required=False,
        label='Folder',
    )
    tags_input = forms.CharField(
        required=False,
        label='Tags',
        widget=forms.TextInput(attrs={'placeholder': 'taxes, 2026, receipts'}),
    )

    class Meta:
        model = VaultFile
        fields = ['original_name', 'visibility', 'folder', 'description']
        labels = {
            'original_name': 'File name',
        }
        widgets = {
            'description': forms.Textarea(
                attrs={
                    'rows': 3,
                    'placeholder': 'Optional notes about this file...',
                }
            ),
        }

    def __init__(self, *args, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner
        self._initial_folder_id = self.instance.folder_id
        self.auto_moved_to_root = False
        _configure_folder_field(self.fields['folder'], owner)
        if not self.is_bound and not self.instance._state.adding:
            self.fields['tags_input'].initial = ', '.join(
                tag.name for tag in self.instance.tags.all()
            )

    def clean_original_name(self):
        raw = self.cleaned_data.get('original_name', '')
        cleaned = Path(raw).name.replace('\x00', '').replace('\r', '').replace('\n', '').strip()
        if not cleaned or cleaned in ('.', '..'):
            raise forms.ValidationError('Please enter a valid file name.')
        return cleaned[:255]

    def clean_tags_input(self):
        return parse_tags_input(self.cleaned_data.get('tags_input', ''))

    def clean(self):
        cleaned_data = super().clean()
        folder = cleaned_data.get('folder')
        visibility = cleaned_data.get('visibility')

        # If visibility changed while leaving the old folder selected, move cleanly to root.
        if (
            folder
            and visibility
            and folder.visibility != visibility
            and folder.id == self._initial_folder_id
            and 'visibility' in self.changed_data
        ):
            cleaned_data['folder'] = None
            self.auto_moved_to_root = True

        return cleaned_data

class FileUnlockForm(forms.Form):
    passphrase = forms.CharField(
        required=True,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Passphrase',
        error_messages={'required': 'Please enter the passphrase.'},
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'current-password',
                'placeholder': 'Enter file passphrase',
            }
        ),
    )


class FilePassphraseLockForm(forms.Form):
    new_passphrase = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Passphrase',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'At least 8 characters',
                'required': True,
            }
        ),
    )
    new_passphrase_confirm = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Confirm passphrase',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'Re-enter passphrase',
                'required': True,
            }
        ),
    )

    def clean(self):
        cleaned_data = super().clean()
        cleaned_data['new_passphrase'] = validate_new_passphrase(
            self,
            cleaned_data.get('new_passphrase') or '',
            cleaned_data.get('new_passphrase_confirm') or '',
            field_name='new_passphrase',
            confirm_field_name='new_passphrase_confirm',
            required=True,
        )
        return cleaned_data


class FilePassphraseChangeForm(forms.Form):
    current_passphrase = forms.CharField(
        required=True,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Current passphrase',
        error_messages={'required': 'Please enter the current passphrase.'},
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'current-password',
                'placeholder': 'Current passphrase',
            }
        ),
    )
    new_passphrase = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='New passphrase',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'At least 8 characters',
                'required': True,
            }
        ),
    )
    new_passphrase_confirm = forms.CharField(
        required=False,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Confirm new passphrase',
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'new-password',
                'placeholder': 'Re-enter new passphrase',
                'required': True,
            }
        ),
    )

    def clean(self):
        cleaned_data = super().clean()
        cleaned_data['new_passphrase'] = validate_new_passphrase(
            self,
            cleaned_data.get('new_passphrase') or '',
            cleaned_data.get('new_passphrase_confirm') or '',
            field_name='new_passphrase',
            confirm_field_name='new_passphrase_confirm',
            required=True,
        )
        return cleaned_data


class FilePassphraseRemoveForm(forms.Form):
    current_passphrase = forms.CharField(
        required=True,
        max_length=MAX_PASSPHRASE_LENGTH,
        strip=False,
        label='Current passphrase',
        error_messages={'required': 'Please enter the current passphrase.'},
        widget=forms.PasswordInput(
            attrs={
                'autocomplete': 'current-password',
                'placeholder': 'Current passphrase',
            }
        ),
    )
