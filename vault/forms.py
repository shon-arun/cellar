from django import forms

from .models import Visibility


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