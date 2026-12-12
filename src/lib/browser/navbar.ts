export function initNavbar() {
    const onReady = () => {
        document
            .getElementById("display-settings-switch")
            ?.addEventListener("click", () => {
                document
                    .getElementById("display-setting")
                    ?.classList.toggle("float-panel-closed");
            });

        document
            .getElementById("more-menu-switch")
            ?.addEventListener("click", () => {
                const panel = document.getElementById("more-menu-panel");
                const icon = document.querySelector(
                    "#more-menu-group .rotate-icon",
                );

                panel?.classList.toggle("float-panel-closed");
                icon?.classList.toggle("open");
            });

        document
            .getElementById("nav-menu-switch")
            ?.addEventListener("click", () => {
                document
                    .getElementById("nav-menu-panel")
                    ?.classList.toggle("float-panel-closed");
            });
    };

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", onReady, { once: true });
    } else {
        onReady();
    }
}
