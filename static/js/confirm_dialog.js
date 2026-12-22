const dialog = document.getElementById('confirm-dialog');

if (dialog && typeof dialog.showModal === 'function') {
    const titleEl = dialog.querySelector('#confirm-dialog-title');
    const messageEl = dialog.querySelector('#confirm-dialog-message');
    const cancelBtn = dialog.querySelector('[data-confirm-cancel]');
    const acceptBtn = dialog.querySelector('[data-confirm-accept]');

    let pendingForm = null;
    let pendingSubmitter = null;
    let bypassForm = null;

    const resetPending = () => {
        pendingForm = null;
        pendingSubmitter = null;
    };

    const openDialog = (form, submitter) => {
        const {
            confirmTitle = 'Confirm action',
            confirmMessage = 'Are you sure you want to continue?',
            confirmOk = 'Confirm',
            confirmCancel = 'Cancel',
            confirmVariant = 'primary',
        } = form.dataset;

        titleEl.textContent = confirmTitle;
        messageEl.textContent = confirmMessage;
        acceptBtn.textContent = confirmOk;
        cancelBtn.textContent = confirmCancel;

        acceptBtn.classList.remove('btn-primary', 'btn-danger');
        acceptBtn.classList.add(
            confirmVariant === 'danger' ? 'btn-danger' : 'btn-primary'
        );

        pendingForm = form;
        pendingSubmitter = submitter || null;
        dialog.showModal();
        cancelBtn.focus();
    };

    document.addEventListener('submit', (event) => {
        const form = event.target;
        if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-confirm')) {
            return;
        }

        if (form === bypassForm) {
            bypassForm = null;
            return;
        }

        event.preventDefault();
        openDialog(form, event.submitter);
    });

    acceptBtn.addEventListener('click', () => {
        if (!pendingForm) {
            dialog.close('cancel');
            return;
        }

        const formToSubmit = pendingForm;
        const submitterToUse = pendingSubmitter;
        dialog.close('confirm');

        bypassForm = formToSubmit;
        try {
            if (typeof formToSubmit.requestSubmit === 'function') {
                if (submitterToUse) {
                    formToSubmit.requestSubmit(submitterToUse);
                } else {
                    formToSubmit.requestSubmit();
                }
            } else {
                formToSubmit.submit();
            }
        } finally {
            bypassForm = null;
        }
    });

    cancelBtn.addEventListener('click', () => {
        dialog.close('cancel');
    });

    dialog.addEventListener('click', (event) => {
        if (event.target === dialog) {
            dialog.close('cancel');
        }
    });

    dialog.addEventListener('close', resetPending);
}