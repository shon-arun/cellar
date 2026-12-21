from django import forms
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import UploadedFile

from .models import Profile

User = get_user_model()

MAX_AVATAR_SIZE = 2 * 1024 * 1024  # 2 MB


class UserUpdateForm(forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']

class ProfileAvatarForm(forms.ModelForm):
    remove_avatar = forms.BooleanField(required=False, label='Remove current photo')

    class Meta:
        model = Profile
        fields = ['avatar']
        widgets = {
            'avatar': forms.FileInput(attrs={'accept': 'image/*'}),
        }

    def clean_avatar(self):
        avatar = self.cleaned_data.get('avatar')
        if isinstance(avatar, UploadedFile) and avatar.size > MAX_AVATAR_SIZE:
            raise forms.ValidationError('Image file must be 2 MB or smaller.')
        return avatar
