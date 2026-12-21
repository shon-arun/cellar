const uploadRow = document.querySelector('[data-avatar-upload]');

if (uploadRow) {
    const fileInput = uploadRow.querySelector('input[type="file"]');
    const preview = uploadRow.querySelector('[data-avatar-preview]');
    const removeInput = uploadRow.querySelector('input[name="remove_avatar"]');
    const removeBtn = uploadRow.querySelector('[data-avatar-remove]');
    const statusHint = uploadRow.querySelector('[data-avatar-status]');

    if (fileInput && preview) {
        const originalNodes = Array.from(preview.childNodes).map((node) =>
            node.cloneNode(true)
        );
        const fallbackInitial = preview.dataset.fallbackInitial || '';
        let activeObjectUrl = null;
        let removalStaged = false;

        const revokeActiveUrl = () => {
            if (activeObjectUrl) {
                URL.revokeObjectURL(activeObjectUrl);
                activeObjectUrl = null;
            }
        };

        const setStatus = (text) => {
            if (!statusHint) return;
            statusHint.textContent = text;
            statusHint.hidden = !text;
        };

        const setRemoveButtonState = (staged) => {
            if (!removeBtn) return;
            const label = staged ? 'Undo photo removal' : 'Remove profile picture';
            removeBtn.classList.toggle('is-undo', staged);
            removeBtn.setAttribute('aria-label', label);
            removeBtn.setAttribute('title', label);
        };

        const restoreOriginal = () => {
            revokeActiveUrl();
            removalStaged = false;
            if (removeInput) removeInput.value = '';
            setRemoveButtonState(false);
            setStatus('');
            preview.replaceChildren(
                ...originalNodes.map((node) => node.cloneNode(true))
            );
        };

        const stageRemoval = () => {
            revokeActiveUrl();
            fileInput.value = '';
            removalStaged = true;
            if (removeInput) removeInput.value = '1';
            setRemoveButtonState(true);
            setStatus('Photo will be removed when you save.');
            preview.replaceChildren(document.createTextNode(fallbackInitial));
        };

        if (removeBtn && removeInput) {
            if (['1', 'true'].includes(removeInput.value.toLowerCase())) {
                stageRemoval();
            }

            removeBtn.addEventListener('click', () => {
                if (removalStaged) {
                    restoreOriginal();
                } else {
                    stageRemoval();
                }
            });
        }

        fileInput.addEventListener('change', () => {
            const [file] = fileInput.files;

            if (!file || !file.type.startsWith('image/')) {
                restoreOriginal();
                return;
            }

            revokeActiveUrl();
            removalStaged = false;
            if (removeInput) removeInput.value = '';
            setRemoveButtonState(false);
            setStatus('');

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