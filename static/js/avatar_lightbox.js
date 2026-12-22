const lightbox = document.getElementById('avatar-lightbox');
const trigger = document.querySelector('[data-avatar-trigger]');

if (lightbox && trigger && typeof lightbox.showModal === 'function') {
    const lightboxImg = lightbox.querySelector('[data-avatar-lightbox-img]');
    const titleEl = lightbox.querySelector('#avatar-lightbox-title');
    const closeBtn = lightbox.querySelector('[data-avatar-close]');

    trigger.addEventListener('click', () => {
        const thumb = trigger.querySelector('img');
        if (!thumb) return;

        lightboxImg.src = thumb.src;
        lightboxImg.alt = thumb.alt || 'Profile picture';
        titleEl.textContent = trigger.dataset.avatarTitle || 'Profile picture';

        lightbox.showModal();
        closeBtn.focus();
    });

    closeBtn.addEventListener('click', () => {
        lightbox.close();
    });

    lightbox.addEventListener('click', (event) => {
        if (event.target === lightbox) {
            lightbox.close();
        }
    });
}