const form = document.querySelector('[data-upload-form]');

if (form && typeof XMLHttpRequest !== 'undefined' && typeof FormData !== 'undefined') {
    const fileInput = form.querySelector('input[type="file"]');
    const submitBtn = form.querySelector('[data-upload-submit]');
    const cancelLink = form.querySelector('[data-upload-cancel-link]');
    const abortBtn = form.querySelector('[data-upload-abort]');
    const progressWrap = form.querySelector('[data-upload-progress]');
    const progressBar = form.querySelector('[data-upload-bar]');
    const progressStatus = form.querySelector('[data-upload-status]');
    const progressDetail = form.querySelector('[data-upload-detail]');
    const errorBox = form.querySelector('[data-upload-error]');

    let activeXhr = null;

    const formatBytes = (bytes) => {
        if (bytes < 1024) return `${bytes} B`;
        const units = ['KB', 'MB', 'GB', 'TB'];
        let value = bytes;
        let idx = -1;
        do {
            value /= 1024;
            idx += 1;
        } while (value >= 1024 && idx < units.length - 1);
        return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[idx]}`;
    };

    const showErrors = (messages) => {
        if (!errorBox) return;
        errorBox.replaceChildren();
        messages.forEach((msg) => {
            const line = document.createElement('div');
            line.textContent = msg;
            errorBox.appendChild(line);
        });
        errorBox.hidden = messages.length === 0;
    };

    const setUploadingState = (uploading) => {
        if (submitBtn) submitBtn.disabled = uploading;
        if (cancelLink) cancelLink.hidden = uploading;
        if (abortBtn) abortBtn.hidden = !uploading;
        if (progressWrap) progressWrap.hidden = !uploading;
        if (!uploading && progressBar) {
            progressBar.classList.remove('is-encrypting');
            progressBar.style.width = '0%';
            progressBar.setAttribute('aria-valuenow', '0');
        }
    };

    if (abortBtn) {
        abortBtn.addEventListener('click', () => {
            if (activeXhr) {
                activeXhr.abort();
            }
        });
    }

    form.addEventListener('submit', (event) => {
        if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
            return;
        }

        event.preventDefault();
        showErrors([]);
        setUploadingState(true);

        const xhr = new XMLHttpRequest();
        activeXhr = xhr;

        const targetUrl = form.getAttribute('action') || window.location.href;
        xhr.open('POST', targetUrl, true);
        xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');

        xhr.upload.addEventListener('progress', (e) => {
            if (!e.lengthComputable) return;
            const pct = Math.min(100, Math.round((e.loaded / e.total) * 100));
            if (progressBar) {
                progressBar.style.width = `${pct}%`;
                progressBar.setAttribute('aria-valuenow', String(pct));
            }
            if (progressDetail) {
                progressDetail.textContent = `${formatBytes(e.loaded)} / ${formatBytes(e.total)} (${pct}%)`;
            }
            if (progressStatus) {
                if (pct >= 100) {
                    progressStatus.textContent = 'Encrypting and saving...';
                    if (progressBar) progressBar.classList.add('is-encrypting');
                } else {
                    progressStatus.textContent = 'Uploading...';
                }
            }
        });

        xhr.upload.addEventListener('load', () => {
            if (progressStatus) progressStatus.textContent = 'Encrypting and saving...';
            if (progressBar) {
                progressBar.style.width = '100%';
                progressBar.setAttribute('aria-valuenow', '100');
                progressBar.classList.add('is-encrypting');
            }
        });

        xhr.addEventListener('load', () => {
            activeXhr = null;
            let payload = null;
            try {
                payload = JSON.parse(xhr.responseText);
            } catch {
                payload = null;
            }

            if (xhr.status >= 200 && xhr.status < 300 && payload && payload.redirect_url) {
                window.location.assign(payload.redirect_url);
                return;
            }

            setUploadingState(false);
            if (payload && Array.isArray(payload.errors) && payload.errors.length > 0) {
                showErrors(payload.errors);
            } else {
                showErrors([`Upload failed (HTTP ${xhr.status}). Please try again.`]);
            }
        });

        xhr.addEventListener('error', () => {
            activeXhr = null;
            setUploadingState(false);
            showErrors(['Network error while uploading. Please check your connection and try again.']);
        });

        xhr.addEventListener('abort', () => {
            activeXhr = null;
            setUploadingState(false);
            showErrors(['Upload canceled.']);
        });

        if (progressStatus) progressStatus.textContent = 'Uploading...';
        if (progressDetail) {
            const [selected] = fileInput.files;
            progressDetail.textContent = `0 B / ${formatBytes(selected.size)} (0%)`;
        }

        xhr.send(new FormData(form));
    });
}