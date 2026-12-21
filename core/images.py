from io import BytesIO

from django.core.files.base import ContentFile
from PIL import Image, ImageOps

AVATAR_SIZE = (300, 300)
AVATAR_QUALITY = 85


def process_avatar(image_file):
    """Fix EXIF rotation, center-crop to 300x300, strip metadata, and convert to WebP."""
    image_file.seek(0)

    with Image.open(image_file) as source:
        img = ImageOps.exif_transpose(source)

        has_alpha = img.mode in ('RGBA', 'LA') or (
            img.mode == 'P' and 'transparency' in img.info
        )
        img = img.convert('RGBA' if has_alpha else 'RGB')
        img = ImageOps.fit(
            img,
            AVATAR_SIZE,
            method=Image.Resampling.LANCZOS,
            centering=(0.5, 0.5),
        )

        buffer = BytesIO()
        img.save(buffer, format='WEBP', quality=AVATAR_QUALITY)

    return ContentFile(buffer.getvalue(), name='avatar.webp')