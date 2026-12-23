from pathlib import Path

from django import forms

from .models import VaultFile, Visibility


class FileUploadForm(forms.Form):
    file = forms.FileField(label='File')
    visibility = forms.ChoiceField(
        choices=Visibility.choices,
        initial=Visibility.PRIVATE,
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

class FileEditForm(forms.ModelForm):
    class Meta:
        model = VaultFile
        fields = ['original_name', 'visibility', 'description']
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

    def clean_original_name(self):
        raw = self.cleaned_data.get('original_name', '')
        cleaned = Path(raw).name.replace('\x00', '').replace('\r', '').replace('\n', '').strip()
        if not cleaned or cleaned in ('.', '..'):
            raise forms.ValidationError('Please enter a valid file name.')
        return cleaned[:255]
    