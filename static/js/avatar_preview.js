const uploadRow = document.querySelector('[data-avatar-upload]');

if (uploadRow) {
    const fileInput = uploadRow.querySelector('input[type="file"]');
    const preview = uploadRow.querySelector('[data-avatar-preview]');

    if (fileInput && preview) {
        const originalNodes = Array.from(preview.childNodes).map((node) =>
            node.cloneNode(true)
        );
        let activeObjectUrl = null;

        const revokeActiveUrl = () => {
            if (activeObjectUrl) {
                URL.revokeObjectURL(activeObjectUrl);
                activeObjectUrl = null;
            }
        };

        const restoreOriginal = () => {
            revokeActiveUrl();
            preview.replaceChildren(
                ...originalNodes.map((node) => node.cloneNode(true))
            );
        };

        fileInput.addEventListener('change', () => {
            const [file] = fileInput.files;

            if (!file || !file.type.startsWith('image/')) {
                restoreOriginal();
                return;
            }

            revokeActiveUrl();
            activeObjectUrl = URL.createObjectURL(file);

            const img = document.createElement('img');
            img.src = activeObjectUrl;
            img.alt = 'Selected profile picture preview';
            img.addEventListener('error', restoreOriginal);

            preview.replaceChildren(img);
        });

        window.addEventListener('pagehide', revokeActiveUrl);
    }
}