(() => {
    const bulkBar = document.getElementById('vault-bulk-bar');
    const selectAll = document.getElementById('bulk-select-all');
    const countEl = document.getElementById('bulk-selected-count');
    const clearBtn = document.getElementById('bulk-clear-btn');
    const trashForm = document.getElementById('bulk-trash-form');
    const inputContainers = Array.from(document.querySelectorAll('[data-bulk-inputs]'));
    const checkboxes = Array.from(document.querySelectorAll('[data-bulk-item]'));

    if (!bulkBar || !checkboxes.length) {
        return;
    }

    let lastClickedIndex = null;

    function syncState() {
        const selected = [];
        for (const cb of checkboxes) {
            const row = cb.closest('[data-file-row]');
            if (cb.checked) {
                selected.push(cb.value);
                if (row) {
                    row.classList.add('is-selected');
                }
            } else if (row) {
                row.classList.remove('is-selected');
            }
        }

        const count = selected.length;
        bulkBar.hidden = count === 0;
        if (countEl) {
            countEl.textContent = String(count);
        }

        if (selectAll) {
            selectAll.checked = count > 0 && count === checkboxes.length;
            selectAll.indeterminate = count > 0 && count < checkboxes.length;
        }

        for (const container of inputContainers) {
            container.replaceChildren();
            for (const id of selected) {
                const hidden = document.createElement('input');
                hidden.type = 'hidden';
                hidden.name = 'file_ids';
                hidden.value = id;
                container.appendChild(hidden);
            }
        }

        if (trashForm) {
            const noun = count === 1 ? '1 selected file' : `${count} selected files`;
            trashForm.dataset.confirmTitle =
                count === 1 ? 'Move file to trash?' : `Move ${count} files to trash?`;
            trashForm.dataset.confirmMessage =
                `${noun} will be hidden from the vault and unavailable for download until restored. Encrypted files stay in Trash until permanently deleted or purged.`;
        }
    }

    checkboxes.forEach((cb, index) => {
        cb.addEventListener('click', (event) => {
            if (event.shiftKey && lastClickedIndex !== null) {
                const start = Math.min(lastClickedIndex, index);
                const end = Math.max(lastClickedIndex, index);
                for (let i = start; i <= end; i += 1) {
                    checkboxes[i].checked = cb.checked;
                }
            }
            lastClickedIndex = index;
            syncState();
        });
    });

    if (selectAll) {
        selectAll.addEventListener('change', () => {
            for (const cb of checkboxes) {
                cb.checked = selectAll.checked;
            }
            lastClickedIndex = null;
            syncState();
        });
    }

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            for (const cb of checkboxes) {
                cb.checked = false;
            }
            lastClickedIndex = null;
            syncState();
        });
    }

    // Re-sync on load in case browser restores form state on back-navigation.
    syncState();
})();