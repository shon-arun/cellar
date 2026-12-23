(() => {
    const form = document.querySelector('[data-upload-form]');
    if (!form || typeof XMLHttpRequest === 'undefined' || typeof FormData === 'undefined') {
        return;
    }

    const MIN_PASSPHRASE_LENGTH = 8;
    const MAX_PASSPHRASE_LENGTH = 256;

    const fileInput = form.querySelector('input[type="file"]');
    const dropzone = form.querySelector('[data-upload-dropzone]');
    const browseBtn = form.querySelector('[data-upload-browse]');
    const queueWrap = form.querySelector('[data-upload-queue]');
    const queueSummary = form.querySelector('[data-upload-summary]');
    const clearBtn = form.querySelector('[data-upload-clear]');
    const queueList = form.querySelector('[data-upload-list]');
    const completeWrap = form.querySelector('[data-upload-complete]');
    const completeText = form.querySelector('[data-upload-complete-text]');
    const returnLink = form.querySelector('[data-upload-return-link]');
    const retryBtn = form.querySelector('[data-upload-retry]');
    const resetBtn = form.querySelector('[data-upload-reset]');
    const metadataWrap = form.querySelector('[data-upload-metadata]');
    const submitBtn = form.querySelector('[data-upload-submit]');
    const cancelLink = form.querySelector('[data-upload-cancel-link]');
    const abortBtn = form.querySelector('[data-upload-abort]');
    const errorBox = form.querySelector('[data-upload-error]');
    const noticeBox = form.querySelector('[data-upload-notice]');

    if (!fileInput || !dropzone || !queueWrap || !queueList) {
        return;
    }

    const visibilityField = form.querySelector('[name="visibility"]');
    const folderField = form.querySelector('[name="folder"]');
    const tagsField = form.querySelector('[name="tags_input"]');
    const descriptionField = form.querySelector('[name="description"]');
    const passphraseField = form.querySelector('[name="passphrase"]');
    const passphraseConfirmField = form.querySelector('[name="passphrase_confirm"]');
    const csrfField = form.querySelector('[name="csrfmiddlewaretoken"]');

    const initialReturnUrl = form.dataset.returnUrl || '/vault/';
    const initialReturnLabel = form.dataset.returnLabel || 'Vault';
    const initialFolderValue = folderField ? folderField.value : '';
    const uploadEndpoint = form.getAttribute('action') || window.location.href;

    const metadataFields = metadataWrap
        ? Array.from(metadataWrap.querySelectorAll('input, select, textarea'))
        : [];

    let items = [];
    let nextId = 1;
    let isUploading = false;
    let cancelRequested = false;
    let activeXhr = null;
    let dragDepth = 0;

    // Enhance native single-file input into a multi-file queue picker.
    fileInput.multiple = true;
    fileInput.required = false;
    dropzone.classList.add('is-enhanced');
    if (browseBtn) {
        browseBtn.hidden = false;
    }

    const formatBytes = (bytes) => {
        if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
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

    const pluralize = (count, singular, plural = `${singular}s`) =>
        `${count} ${count === 1 ? singular : plural}`;

    const isSafeRelativeUrl = (url) =>
        typeof url === 'string' && url.startsWith('/') && !url.startsWith('//');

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

    const showNotice = (message) => {
        if (!noticeBox) return;
        noticeBox.textContent = message || '';
        noticeBox.hidden = !message;
    };

    const clearPassphraseInputs = () => {
        if (passphraseField) passphraseField.value = '';
        if (passphraseConfirmField) passphraseConfirmField.value = '';
    };

    const validatePassphraseInputs = () => {
        const passphrase = passphraseField ? passphraseField.value : '';
        const confirm = passphraseConfirmField ? passphraseConfirmField.value : '';

        if (!passphrase && !confirm) {
            return { ok: true };
        }
        if (!passphrase) {
            return {
                ok: false,
                error: 'Enter a passphrase or leave both passphrase fields blank.',
                focusEl: passphraseField,
            };
        }
        if (!passphrase.trim()) {
            return {
                ok: false,
                error: 'Passphrase cannot consist only of spaces.',
                focusEl: passphraseField,
            };
        }
        if (passphrase.length < MIN_PASSPHRASE_LENGTH) {
            return {
                ok: false,
                error: `Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long.`,
                focusEl: passphraseField,
            };
        }
        if (passphrase.length > MAX_PASSPHRASE_LENGTH) {
            return {
                ok: false,
                error: `Passphrase must be ${MAX_PASSPHRASE_LENGTH} characters or fewer.`,
                focusEl: passphraseField,
            };
        }
        if (!confirm) {
            return {
                ok: false,
                error: 'Please confirm the passphrase.',
                focusEl: passphraseConfirmField,
            };
        }
        if (passphrase !== confirm) {
            return {
                ok: false,
                error: 'Passphrases do not match.',
                focusEl: passphraseConfirmField,
            };
        }
        return { ok: true };
    };

    const resolveDestination = () => {
        if (!folderField || folderField.value === initialFolderValue) {
            return { url: initialReturnUrl, label: initialReturnLabel };
        }
        const base = new URL(initialReturnUrl, window.location.origin);
        base.search = '';
        if (folderField.value) {
            base.searchParams.set('folder', folderField.value);
            const selectedOption = folderField.options[folderField.selectedIndex];
            const rawLabel = selectedOption ? selectedOption.textContent.trim() : 'folder';
            const leafName = rawLabel.split('/').pop().trim() || rawLabel;
            return { url: `${base.pathname}${base.search}`, label: leafName };
        }
        return { url: base.pathname, label: 'Vault' };
    };

    const updateReturnLink = () => {
        if (!returnLink) return;
        const { url, label } = resolveDestination();
        returnLink.href = url;
        returnLink.textContent = `Go to ${label}`;
    };

    const createItemDom = (item) => {
        const li = document.createElement('li');
        li.className = 'upload-queue-item';
        li.dataset.queueItemId = String(item.id);

        const top = document.createElement('div');
        top.className = 'upload-queue-item-top';

        const main = document.createElement('div');
        main.className = 'upload-queue-item-main';

        const nameSlot = document.createElement('span');
        nameSlot.className = 'upload-queue-name';
        nameSlot.textContent = item.file.name;
        nameSlot.title = item.file.name;

        const meta = document.createElement('span');
        meta.className = 'upload-queue-meta muted mono';

        main.append(nameSlot, meta);

        const actions = document.createElement('div');
        actions.className = 'upload-queue-item-actions';

        const badge = document.createElement('span');
        badge.className = 'role-badge';

        const viewLink = document.createElement('a');
        viewLink.className = 'btn btn-ghost btn-sm';
        viewLink.textContent = 'View';
        viewLink.hidden = true;

        const removeBtn = document.createElement('button');
        removeBtn.type = 'button';
        removeBtn.className = 'btn btn-ghost btn-sm';
        removeBtn.textContent = 'Remove';
        removeBtn.setAttribute('aria-label', `Remove ${item.file.name} from queue`);
        removeBtn.addEventListener('click', () => {
            if (isUploading) return;
            items = items.filter((entry) => entry.id !== item.id);
            li.remove();
            if (items.length === 0) {
                hideCompletion();
            }
            syncUi();
        });

        actions.append(badge, viewLink, removeBtn);
        top.append(main, actions);

        const track = document.createElement('div');
        track.className = 'progress-track';

        const fill = document.createElement('div');
        fill.className = 'progress-fill';
        fill.setAttribute('role', 'progressbar');
        fill.setAttribute('aria-valuemin', '0');
        fill.setAttribute('aria-valuemax', '100');
        fill.setAttribute('aria-valuenow', '0');
        track.appendChild(fill);

        const errorEl = document.createElement('div');
        errorEl.className = 'upload-queue-item-error';
        errorEl.hidden = true;

        li.append(top, track, errorEl);

        item.dom = {
            li,
            main,
            nameNode: nameSlot,
            meta,
            badge,
            viewLink,
            removeBtn,
            fill,
            errorEl,
        };
        return li;
    };

    const renderItem = (item) => {
        const { dom } = item;
        if (!dom) return;

        // Upgrade filename into a clickable detail link once uploaded.
        if (item.status === 'done' && item.result && isSafeRelativeUrl(item.result.redirect_url)) {
            if (dom.nameNode.tagName !== 'A') {
                const link = document.createElement('a');
                link.className = 'upload-queue-name';
                link.href = item.result.redirect_url;
                link.textContent = item.result.original_name || item.file.name;
                link.title = link.textContent;
                dom.nameNode.replaceWith(link);
                dom.nameNode = link;
            }
            dom.viewLink.href = item.result.redirect_url;
            dom.viewLink.hidden = false;
        } else {
            if (dom.nameNode.tagName === 'A') {
                const span = document.createElement('span');
                span.className = 'upload-queue-name';
                span.textContent = item.file.name;
                span.title = item.file.name;
                dom.nameNode.replaceWith(span);
                dom.nameNode = span;
            }
            dom.viewLink.hidden = true;
        }

        const sizeLabel = formatBytes(
            item.result && typeof item.result.size_bytes === 'number'
                ? item.result.size_bytes
                : item.file.size
        );

        dom.badge.className = 'role-badge';
        dom.fill.className = 'progress-fill';

        if (item.status === 'queued') {
            dom.badge.textContent = 'Queued';
            dom.meta.textContent = sizeLabel;
            dom.fill.style.width = '0%';
            dom.fill.setAttribute('aria-valuenow', '0');
        } else if (item.status === 'uploading') {
            dom.badge.textContent = 'Uploading';
            dom.meta.textContent = `${formatBytes(item.loaded)} / ${formatBytes(item.total)} (${item.percent}%)`;
            dom.fill.style.width = `${item.percent}%`;
            dom.fill.setAttribute('aria-valuenow', String(item.percent));
        } else if (item.status === 'encrypting') {
            dom.badge.textContent = 'Uploading';
            dom.meta.textContent = `${sizeLabel} · Encrypting and saving...`;
            dom.fill.style.width = '100%';
            dom.fill.setAttribute('aria-valuenow', '100');
            dom.fill.classList.add('is-encrypting');
        } else if (item.status === 'done') {
            dom.badge.textContent = 'Done';
            dom.badge.classList.add('role-badge-success');
            dom.meta.textContent = sizeLabel;
            dom.fill.style.width = '100%';
            dom.fill.setAttribute('aria-valuenow', '100');
            dom.fill.classList.add('is-done');
        } else if (item.status === 'failed') {
            dom.badge.textContent = 'Failed';
            dom.badge.classList.add('role-badge-danger');
            dom.meta.textContent = sizeLabel;
            dom.fill.style.width = `${Math.max(item.percent, 0)}%`;
            dom.fill.setAttribute('aria-valuenow', String(Math.max(item.percent, 0)));
            dom.fill.classList.add('is-error');
        } else if (item.status === 'cancelled') {
            dom.badge.textContent = 'Cancelled';
            dom.badge.classList.add('role-badge-danger');
            dom.meta.textContent = sizeLabel;
            dom.fill.style.width = `${Math.max(item.percent, 0)}%`;
            dom.fill.setAttribute('aria-valuenow', String(Math.max(item.percent, 0)));
            dom.fill.classList.add('is-error');
        }

        dom.removeBtn.hidden = isUploading || item.status === 'done';

        if (item.error) {
            dom.errorEl.textContent = item.error;
            dom.errorEl.hidden = false;
        } else {
            dom.errorEl.textContent = '';
            dom.errorEl.hidden = true;
        }
    };

    const getCounts = () => {
        let queued = 0;
        let done = 0;
        let failed = 0;
        let cancelled = 0;
        let totalBytes = 0;
        for (const item of items) {
            totalBytes += item.file.size;
            if (item.status === 'queued') queued += 1;
            else if (item.status === 'done') done += 1;
            else if (item.status === 'failed') failed += 1;
            else if (item.status === 'cancelled') cancelled += 1;
        }
        return {
            total: items.length,
            queued,
            done,
            failed,
            cancelled,
            retryable: failed + cancelled,
            totalBytes,
        };
    };

    const hideCompletion = () => {
        if (completeWrap) completeWrap.hidden = true;
        if (retryBtn) retryBtn.hidden = true;
    };

    const showCompletion = () => {
        if (!completeWrap || !completeText) return;
        const counts = getCounts();
        if (counts.total === 0) {
            hideCompletion();
            return;
        }

        const parts = [`Uploaded ${counts.done} of ${pluralize(counts.total, 'file')}`];
        if (counts.failed > 0) parts.push(`${counts.failed} failed`);
        if (counts.cancelled > 0) parts.push(`${counts.cancelled} cancelled`);
        if (counts.queued > 0) parts.push(`${counts.queued} remaining`);

        completeText.textContent = `${parts.join(' · ')}.`;
        updateReturnLink();

        if (returnLink) {
            returnLink.classList.toggle('btn-primary', counts.done > 0);
            returnLink.classList.toggle('btn-ghost', counts.done === 0);
        }
        if (retryBtn) {
            retryBtn.hidden = counts.retryable === 0;
        }
        completeWrap.hidden = false;
    };

    const syncUi = () => {
        const counts = getCounts();
        queueWrap.hidden = counts.total === 0;

        if (queueSummary) {
            const summaryParts = [
                pluralize(counts.total, 'file'),
                formatBytes(counts.totalBytes),
            ];
            if (counts.done > 0) summaryParts.push(`${counts.done} done`);
            if (counts.failed > 0) summaryParts.push(`${counts.failed} failed`);
            if (counts.cancelled > 0) summaryParts.push(`${counts.cancelled} cancelled`);
            queueSummary.textContent = summaryParts.join(' · ');
        }

        if (clearBtn) {
            clearBtn.hidden = isUploading || counts.total === 0;
        }

        dropzone.classList.toggle('is-disabled', isUploading);
        if (browseBtn) {
            browseBtn.disabled = isUploading;
        }
        metadataFields.forEach((field) => {
            field.disabled = isUploading;
        });

        if (submitBtn) {
            if (isUploading) {
                submitBtn.disabled = true;
                submitBtn.textContent = 'Uploading...';
            } else if (counts.queued > 1) {
                submitBtn.disabled = false;
                submitBtn.textContent = `Encrypt & upload (${counts.queued})`;
            } else if (counts.queued === 1) {
                submitBtn.disabled = false;
                submitBtn.textContent = 'Encrypt & upload';
            } else if (counts.total > 0) {
                submitBtn.disabled = true;
                submitBtn.textContent = 'Encrypt & upload';
            } else {
                submitBtn.disabled = false;
                submitBtn.textContent = 'Encrypt & upload';
            }
        }

        if (cancelLink) cancelLink.hidden = isUploading;
        if (abortBtn) abortBtn.hidden = !isUploading;

        items.forEach(renderItem);
    };

    const appendFiles = (fileList, { rejectedFolders = 0 } = {}) => {
        if (isUploading) return;

        showErrors([]);
        const files = Array.from(fileList || []).filter((f) => f instanceof File);

        if (rejectedFolders > 0) {
            showNotice(
                `Skipped ${pluralize(rejectedFolders, 'folder')} — folders aren't supported. Drop individual files instead.`
            );
        } else {
            showNotice('');
        }

        if (files.length === 0) {
            return;
        }

        hideCompletion();

        files.forEach((file) => {
            const item = {
                id: nextId++,
                file,
                status: 'queued',
                loaded: 0,
                total: file.size,
                percent: 0,
                error: '',
                result: null,
                dom: null,
            };
            items.push(item);
            queueList.appendChild(createItemDom(item));
        });

        syncUi();
    };

    const snapshotMetadata = () => ({
        csrf: csrfField ? csrfField.value : '',
        visibility: visibilityField ? visibilityField.value : 'private',
        folder: folderField ? folderField.value : '',
        tags_input: tagsField ? tagsField.value : '',
        description: descriptionField ? descriptionField.value : '',
        passphrase: passphraseField ? passphraseField.value : '',
        passphrase_confirm: passphraseConfirmField ? passphraseConfirmField.value : '',
    });

    const uploadSingleItem = (item, meta, { isBatch }) =>
        new Promise((resolve) => {
            const xhr = new XMLHttpRequest();
            activeXhr = xhr;

            item.status = 'uploading';
            item.loaded = 0;
            item.total = item.file.size;
            item.percent = 0;
            item.error = '';
            renderItem(item);

            const body = new FormData();
            if (meta.csrf) body.append('csrfmiddlewaretoken', meta.csrf);
            body.append('file', item.file, item.file.name);
            body.append('visibility', meta.visibility);
            body.append('folder', meta.folder);
            body.append('tags_input', meta.tags_input);
            body.append('description', meta.description);
            if (meta.passphrase) {
                body.append('passphrase', meta.passphrase);
                body.append('passphrase_confirm', meta.passphrase_confirm);
            }
            if (isBatch) {
                body.append('batch', '1');
            }

            xhr.open('POST', uploadEndpoint, true);
            xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');

            xhr.upload.addEventListener('progress', (event) => {
                if (!event.lengthComputable) return;
                item.loaded = event.loaded;
                item.total = event.total || item.file.size;
                item.percent =
                    item.total > 0
                        ? Math.min(100, Math.round((event.loaded / item.total) * 100))
                        : 100;
                if (item.percent >= 100) {
                    item.status = 'encrypting';
                }
                renderItem(item);
            });

            xhr.upload.addEventListener('load', () => {
                item.loaded = item.file.size;
                item.total = item.file.size;
                item.percent = 100;
                item.status = 'encrypting';
                renderItem(item);
            });

            xhr.addEventListener('load', () => {
                activeXhr = null;
                let payload = null;
                try {
                    payload = JSON.parse(xhr.responseText);
                } catch {
                    payload = null;
                }

                if (
                    xhr.status >= 200 &&
                    xhr.status < 300 &&
                    payload &&
                    isSafeRelativeUrl(payload.redirect_url)
                ) {
                    item.status = 'done';
                    item.percent = 100;
                    item.result = payload;
                    item.error = '';
                    renderItem(item);
                    resolve({ ok: true, payload });
                    return;
                }

                item.status = 'failed';
                if (payload && Array.isArray(payload.errors) && payload.errors.length > 0) {
                    item.error = payload.errors.join(' ');
                } else if (xhr.status === 403) {
                    item.error = 'Permission or session error (HTTP 403). Refresh the page and try again.';
                } else {
                    item.error = `Upload failed (HTTP ${xhr.status}).`;
                }
                renderItem(item);
                resolve({ ok: false });
            });

            xhr.addEventListener('error', () => {
                activeXhr = null;
                item.status = 'failed';
                item.error = 'Network error while uploading.';
                renderItem(item);
                resolve({ ok: false });
            });

            xhr.addEventListener('abort', () => {
                activeXhr = null;
                item.status = 'cancelled';
                item.error = 'Upload cancelled.';
                renderItem(item);
                resolve({ ok: false, cancelled: true });
            });

            xhr.send(body);
        });

    const runQueue = async () => {
        if (isUploading) return;

        const queuedItems = items.filter((item) => item.status === 'queued');
        if (queuedItems.length === 0) {
            if (items.length === 0) {
                showErrors(['Please select at least one file to upload.']);
            }
            return;
        }

        const passphraseCheck = validatePassphraseInputs();
        if (!passphraseCheck.ok) {
            showErrors([passphraseCheck.error]);
            if (passphraseCheck.focusEl) {
                passphraseCheck.focusEl.focus();
            }
            return;
        }

        const isBatch = items.length > 1;
        const meta = snapshotMetadata();

        showErrors([]);
        showNotice('');
        hideCompletion();

        isUploading = true;
        cancelRequested = false;
        syncUi();

        let singleRedirectUrl = null;

        for (const item of queuedItems) {
            if (cancelRequested) {
                break;
            }
            const outcome = await uploadSingleItem(item, meta, { isBatch });
            syncUi();
            if (!isBatch && outcome.ok && outcome.payload) {
                singleRedirectUrl = outcome.payload.redirect_url;
            }
        }

        isUploading = false;
        activeXhr = null;

        const counts = getCounts();
        if (counts.retryable === 0 && counts.queued === 0) {
            clearPassphraseInputs();
        }

        syncUi();

        if (!isBatch && singleRedirectUrl) {
            window.location.assign(singleRedirectUrl);
            return;
        }

        showCompletion();
    };

    // Browse button & dropzone click forwarding.
    if (browseBtn) {
        browseBtn.addEventListener('click', () => {
            if (!isUploading) {
                fileInput.click();
            }
        });
    }

    dropzone.addEventListener('click', (event) => {
        if (isUploading) return;
        if (
            event.target === fileInput ||
            (browseBtn && (event.target === browseBtn || browseBtn.contains(event.target)))
        ) {
            return;
        }
        fileInput.click();
    });

    fileInput.addEventListener('change', () => {
        if (fileInput.files && fileInput.files.length > 0) {
            appendFiles(fileInput.files);
        }
        fileInput.value = '';
    });

    // Drag-and-drop with folder rejection.
    dropzone.addEventListener('dragenter', (event) => {
        event.preventDefault();
        if (isUploading) return;
        dragDepth += 1;
        dropzone.classList.add('is-dragover');
    });

    dropzone.addEventListener('dragover', (event) => {
        event.preventDefault();
        if (event.dataTransfer) {
            event.dataTransfer.dropEffect = isUploading ? 'none' : 'copy';
        }
    });

    dropzone.addEventListener('dragleave', (event) => {
        event.preventDefault();
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) {
            dropzone.classList.remove('is-dragover');
        }
    });

    dropzone.addEventListener('drop', (event) => {
        event.preventDefault();
        event.stopPropagation();
        dragDepth = 0;
        dropzone.classList.remove('is-dragover');

        if (isUploading || !event.dataTransfer) {
            return;
        }

        const accepted = [];
        let rejectedFolders = 0;

        if (event.dataTransfer.items && event.dataTransfer.items.length > 0) {
            for (const dtItem of Array.from(event.dataTransfer.items)) {
                if (dtItem.kind !== 'file') continue;
                const entry =
                    typeof dtItem.webkitGetAsEntry === 'function'
                        ? dtItem.webkitGetAsEntry()
                        : null;
                if (entry && entry.isDirectory) {
                    rejectedFolders += 1;
                    continue;
                }
                const file = dtItem.getAsFile();
                if (file) {
                    accepted.push(file);
                }
            }
        } else if (event.dataTransfer.files) {
            accepted.push(...Array.from(event.dataTransfer.files));
        }

        appendFiles(accepted, { rejectedFolders });
    });

    // Queue actions.
    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            if (isUploading) return;
            items = [];
            queueList.replaceChildren();
            showErrors([]);
            showNotice('');
            hideCompletion();
            syncUi();
        });
    }

    if (resetBtn) {
        resetBtn.addEventListener('click', () => {
            if (isUploading) return;
            items = [];
            queueList.replaceChildren();
            clearPassphraseInputs();
            showErrors([]);
            showNotice('');
            hideCompletion();
            syncUi();
        });
    }

    if (retryBtn) {
        retryBtn.addEventListener('click', () => {
            if (isUploading) return;
            let resetCount = 0;
            items.forEach((item) => {
                if (item.status === 'failed' || item.status === 'cancelled') {
                    item.status = 'queued';
                    item.loaded = 0;
                    item.percent = 0;
                    item.error = '';
                    resetCount += 1;
                }
            });
            if (resetCount > 0 || items.some((item) => item.status === 'queued')) {
                syncUi();
                runQueue();
            }
        });
    }

    if (abortBtn) {
        abortBtn.addEventListener('click', () => {
            if (!isUploading) return;
            cancelRequested = true;
            if (activeXhr) {
                activeXhr.abort();
            }
        });
    }

    form.addEventListener('submit', (event) => {
        event.preventDefault();
        runQueue();
    });

    window.addEventListener('beforeunload', (event) => {
        if (!isUploading) return;
        event.preventDefault();
        event.returnValue = '';
    });

    // Pick up any file restored by browser back/forward cache.
    if (fileInput.files && fileInput.files.length > 0) {
        appendFiles(fileInput.files);
        fileInput.value = '';
    } else {
        syncUi();
    }
})();