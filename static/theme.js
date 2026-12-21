// FILE IN ONE LINE: the light / dark mode setting. It has no effect on security
// or on what the program does.
//
// Loaded in <head> without defer, so the theme is set before the page is drawn
// and a dark-mode visitor never sees a white flash. With no saved choice the
// page follows the operating system. Buttons are wired here rather than with
// inline onclick, to avoid adding to the handlers that force 'unsafe-inline'
// in the CSP.
(function () {
    const KEY = "bmc-theme";
    const root = document.documentElement;
    const system = window.matchMedia("(prefers-color-scheme: dark)");

    // Storage can be blocked by browser privacy settings. The toggle still
    // works then, it just is not remembered.
    function saved() {
        try {
            const value = localStorage.getItem(KEY);
            return value === "dark" || value === "light" ? value : null;
        } catch (e) {
            return null;
        }
    }

    function apply(theme) {
        root.dataset.theme = theme;
        const dark = theme === "dark";
        const label = dark ? "Switch to light mode" : "Switch to dark mode";
        document.querySelectorAll(".theme-toggle").forEach(function (btn) {
            btn.setAttribute("aria-label", label);
            btn.title = label;
            btn.innerHTML = '<i class="fa-solid ' + (dark ? "fa-sun" : "fa-moon") +
                '" aria-hidden="true"></i>';
        });
    }

    function preferred() {
        return saved() || (system.matches ? "dark" : "light");
    }

    apply(preferred());

    document.addEventListener("DOMContentLoaded", function () {
        apply(root.dataset.theme);
        document.querySelectorAll(".theme-toggle").forEach(function (btn) {
            btn.addEventListener("click", function () {
                const next = root.dataset.theme === "dark" ? "light" : "dark";
                try { localStorage.setItem(KEY, next); } catch (e) { /* not remembered */ }
                apply(next);
            });
        });
    });

    system.addEventListener("change", function () { apply(preferred()); });
    // Keeps other open tabs in step.
    window.addEventListener("storage", function (e) {
        if (e.key === KEY) apply(preferred());
    });
})();
