from django import forms
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import UploadedFile

from .models import Profile

User = get_user_model()

MAX_AVATAR_SIZE_MB = 10
MAX_AVATAR_SIZE = MAX_AVATAR_SIZE_MB * 1024 * 1024


class UserUpdateForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']

class ProfileAvatarForm(forms.ModelForm):
    max_size_mb = MAX_AVATAR_SIZE_MB
    remove_avatar = forms.BooleanField(
        required=False,
        widget=forms.HiddenInput(),
    )

    class Meta:
        model = Profile
        fields = ['avatar']
        widgets = {
            'avatar': forms.FileInput(attrs={'accept': 'image/*'}),
        }

    def clean_avatar(self):
        avatar = self.cleaned_data.get('avatar')
        if isinstance(avatar, UploadedFile) and avatar.size > MAX_AVATAR_SIZE:
            raise forms.ValidationError(
                f'Image file must be {self.max_size_mb} MB or smaller.'
            )
        return avatar
