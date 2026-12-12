import type Lenis from "lenis";
import { siteConfig } from "@/config";

declare global {
    interface Window {
        lenisInstance?: Lenis;
    }
}

let lenis: Lenis | null = null;
let lenisRafId: number | null = null;

/**
 * Destroy the current Lenis instance and cleanup
 */
export function destroyLenis() {
    if (lenisRafId !== null) {
        cancelAnimationFrame(lenisRafId);
        lenisRafId = null;
    }
    lenis?.destroy();
    lenis = null;
    if (window.lenisInstance) {
        delete window.lenisInstance;
    }
}

/**
 * Start the Lenis request animation frame loop
 */
function startLenisRaf() {
    const update = (time: number) => {
        if (!lenis) return;
        lenis.raf(time);
        lenisRafId = requestAnimationFrame(update);
    };
    lenisRafId = requestAnimationFrame(update);
}

/**
 * Initialize Lenis smooth scrolling lazily only when enabled in siteConfig
 */
export async function initLenis() {
    destroyLenis();

    if (!siteConfig.scrolling.smooth) return;

    const { default: LenisCtor } = await import("lenis");

    lenis = new LenisCtor({
        lerp: 0.1,
        smoothWheel: true,
    });

    window.lenisInstance = lenis;

    startLenisRaf();
}

/**
 * Get the current Lenis instance
 */
export function getLenis() {
    return lenis;
}
