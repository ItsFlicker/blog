import { ClickScrollPlugin, OverlayScrollbars } from "overlayscrollbars";

OverlayScrollbars.plugin(ClickScrollPlugin);

let bodyOsInstance: ReturnType<typeof OverlayScrollbars> | null = null;

/**
 * Initialize custom scrollbar for the body element (once) and KaTeX blocks
 */
export function initCustomScrollbar() {
    const bodyElement = document.body;
    if (!bodyElement) return;

    if (!bodyOsInstance || !OverlayScrollbars.valid(bodyOsInstance)) {
        bodyOsInstance = OverlayScrollbars(
            {
                target: bodyElement,
                cancel: {
                    nativeScrollbarsOverlaid: true,
                },
            },
            {
                scrollbars: {
                    theme: "scrollbar-base scrollbar-auto",
                    autoHide: "never",
                    clickScroll: true,
                    dragScroll: true,
                },
            },
        );
    }

    initKatexScrollbars();
}

/**
 * Refresh body scrollbar measurements and initialize KaTeX scrollbars after Swup navigation
 */
export function refreshCustomScrollbar() {
    if (bodyOsInstance && OverlayScrollbars.valid(bodyOsInstance)) {
        bodyOsInstance.update(true);
    } else {
        initCustomScrollbar();
        return;
    }
    initKatexScrollbars();
}

/**
 * Initialize scrollbars for KaTeX mathematical formulas using Intersection Observer
 */
export function initKatexScrollbars() {
    const katexElements = document.querySelectorAll(
        ".katex-display:not([data-scrollbar-initialized])",
    ) as NodeListOf<HTMLElement>;

    if (katexElements.length === 0) return;

    const katexObserverOptions = {
        root: null,
        rootMargin: "100px",
        threshold: 0.1,
    };

    const processKatexElement = (element: HTMLElement) => {
        if (!element.parentNode) return;
        if (element.hasAttribute("data-scrollbar-initialized")) return;

        const container = document.createElement("div");
        container.className = "katex-display-container";
        container.setAttribute(
            "aria-label",
            "scrollable container for formulas",
        );

        element.parentNode.insertBefore(container, element);
        container.appendChild(element);

        OverlayScrollbars(container, {
            scrollbars: {
                theme: "scrollbar-base scrollbar-auto",
                autoHide: "leave",
                autoHideDelay: 500,
                autoHideSuspend: false,
                clickScroll: true,
            },
        });

        element.setAttribute("data-scrollbar-initialized", "true");
    };

    const katexObserver = new IntersectionObserver((entries, observer) => {
        entries.forEach((entry) => {
            if (entry.isIntersecting) {
                processKatexElement(entry.target as HTMLElement);
                observer.unobserve(entry.target);
            }
        });
    }, katexObserverOptions);

    katexElements.forEach((element) => {
        katexObserver.observe(element);
    });
}
