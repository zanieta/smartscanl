(() => {
    const menu = document.querySelector('.s360-menu');
    function toggle(open) { menu.setAttribute('aria-expanded', String(open)); }
    menu.addEventListener('click', () => toggle(menu.getAttribute('aria-expanded') !== 'true'));
    document.addEventListener('keydown', event => {
        if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
            toggle(false);
            menu.focus();
        }
    });
    matchMedia('(max-width: 850px)').addEventListener('change', () => toggle(false));
})();
