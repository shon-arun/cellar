(() => {
    const previewWrap = document.querySelector('[data-image-preview-wrap]');
    const trigger = document.querySelector('[data-image-preview-trigger]');
    const previewImg = document.querySelector('[data-image-preview-img]');
    const fallbackEl = document.querySelector('[data-image-preview-fallback]');
    const hideBtn = document.querySelector('[data-preview-hide-btn]');

    const unlockForm = document.querySelector('[data-unlock-form]');
    const unlockBtn = document.querySelector('[data-preview-unlock-btn]');
    const unlockError = document.querySelector('[data-preview-unlock-error]');

    const lightbox = document.getElementById('image-lightbox');
    const lightboxImg = lightbox ? lightbox.querySelector('[data-image-lightbox-img]') : null;
    const lightboxTitle = lightbox ? lightbox.querySelector('#image-lightbox-title') : null;
    const lightboxClose = lightbox ? lightbox.querySelector('[data-image-lightbox-close]') : null;

    if (!previewWrap || !previewImg) {
        return;
    }

    const isLockedMode = Boolean(unlockBtn);
    let activeObjectUrl = null;
    let isUnlocking = false;

    const closeLightbox = () => {
        if (lightbox && lightbox.open) {
            lightbox.close();
        }
    };

    const revokeObjectUrl = () => {
        if (activeObjectUrl) {
            URL.revokeObjectURL(activeObjectUrl);
            activeObjectUrl = null;
        }
    };

    const setUnlockError = (message) => {
        if (!unlockError) return;
        unlockError.textContent = message || '';
        unlockError.hidden = !message;
    };

    const clearLockedPreview = () => {
        closeLightbox();
        previewImg.removeAttribute('src');
        if (lightboxImg) {
            lightboxImg.removeAttribute('src');
        }
        revokeObjectUrl();
        previewWrap.hidden = true;
    };

    const showUnlockedFallback = () => {
        closeLightbox();
        previewWrap.hidden = true;
        if (fallbackEl) {
            fallbackEl.hidden = false;
        }
    };

    // Lightbox modal wiring (shared by unlocked and unlocked-in-memory previews).
    if (lightbox && lightboxImg && trigger && typeof lightbox.showModal === 'function') {
        trigger.addEventListener('click', () => {
            const rawSrc = previewImg.getAttribute('src');
            if (!rawSrc || !previewImg.complete || previewImg.naturalWidth === 0) {
                return;
            }

            lightboxImg.src = previewImg.currentSrc || rawSrc;
            lightboxImg.alt = previewImg.alt || 'Image preview';
            if (lightboxTitle) {
                lightboxTitle.textContent =
                    trigger.dataset.previewTitle || previewImg.alt || 'Image preview';
            }

            lightbox.showModal();
            if (lightboxClose) {
                lightboxClose.focus();
            }
        });

        if (lightboxClose) {
            lightboxClose.addEventListener('click', () => {
                lightbox.close();
            });
        }

        lightbox.addEventListener('click', (event) => {
            if (event.target === lightbox) {
                lightbox.close();
            }
        });

        lightbox.addEventListener('close', () => {
            lightboxImg.removeAttribute('src');
        });
    }

    // Unlocked image decode-error fallback (e.g., spoofed 415 or corrupted image).
    if (!isLockedMode) {
        previewImg.addEventListener('error', () => {
            if (!previewImg.getAttribute('src')) return;
            showUnlockedFallback();
        });

        if (
            previewImg.getAttribute('src') &&
            previewImg.complete &&
            previewImg.naturalWidth === 0
        ) {
            showUnlockedFallback();
        }
        return;
    }

    // Locked image mode: enhance with in-memory POST unlock & preview.
    previewImg.removeAttribute('src');

    if (
        !unlockForm ||
        typeof window.fetch !== 'function' ||
        typeof URL === 'undefined' ||
        typeof URL.createObjectURL !== 'function'
    ) {
        return;
    }

    const passphraseInput = unlockForm.querySelector('[name="passphrase"]');
    const csrfInput = unlockForm.querySelector('[name="csrfmiddlewaretoken"]');
    const previewUrl = unlockBtn.dataset.previewUrl;

    if (!previewUrl) {
        return;
    }

    const defaultBtnLabel = unlockBtn.textContent;
    unlockBtn.hidden = false;

    previewImg.addEventListener('error', () => {
        if (!previewImg.getAttribute('src')) return;
        clearLockedPreview();
        setUnlockError('Unable to render image preview. Use Unlock & download instead.');
    });

    if (hideBtn) {
        hideBtn.addEventListener('click', () => {
            clearLockedPreview();
            setUnlockError('');
        });
    }

    unlockBtn.addEventListener('click', async () => {
        if (isUnlocking) return;

        const passphrase = passphraseInput ? passphraseInput.value : '';
        if (!passphrase) {
            setUnlockError('Please enter the passphrase.');
            if (passphraseInput) {
                passphraseInput.focus();
            }
            return;
        }

        setUnlockError('');
        isUnlocking = true;
        unlockBtn.disabled = true;
        unlockBtn.textContent = 'Unlocking...';

        const body = new FormData();
        if (csrfInput && csrfInput.value) {
            body.append('csrfmiddlewaretoken', csrfInput.value);
        }
        body.append('passphrase', passphrase);

        try {
            const response = await fetch(previewUrl, {
                method: 'POST',
                body,
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                },
            });

            if (!response.ok) {
                let errorMessage = '';
                try {
                    const data = await response.json();
                    if (data && typeof data.error === 'string') {
                        errorMessage = data.error;
                    }
                } catch {
                    errorMessage = '';
                }

                if (!errorMessage) {
                    if (response.status === 403) {
                        errorMessage = 'Incorrect passphrase.';
                    } else if (response.status === 415) {
                        errorMessage = 'File contents are not a supported raster image.';
                    } else {
                        errorMessage = `Unable to unlock preview (HTTP ${response.status}).`;
                    }
                }

                clearLockedPreview();
                setUnlockError(errorMessage);
                if (passphraseInput) {
                    passphraseInput.focus();
                }
                return;
            }

            const contentType = (response.headers.get('Content-Type') || '').toLowerCase();
            if (response.redirected || !contentType.startsWith('image/')) {
                clearLockedPreview();
                setUnlockError('Session expired or unexpected response. Refresh the page and try again.');
                return;
            }

            const blob = await response.blob();
            clearLockedPreview();
            activeObjectUrl = URL.createObjectURL(blob);
            previewImg.src = activeObjectUrl;
            previewWrap.hidden = false;
        } catch {
            clearLockedPreview();
            setUnlockError('Network error while unlocking preview. Please try again.');
        } finally {
            isUnlocking = false;
            unlockBtn.disabled = false;
            unlockBtn.textContent = defaultBtnLabel;
        }
    });

    window.addEventListener('pagehide', clearLockedPreview);
})();