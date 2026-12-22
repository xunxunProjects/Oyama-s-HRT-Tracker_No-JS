import React, { useEffect, useState } from 'react';

const DISMISS_KEY = 'js-dependency-notice-dismissed';

function isTorBrowser(): boolean {
    try {
        const ua = navigator.userAgent || '';
        return /TorBrowser|Tor Browser/i.test(ua);
    } catch {
        return false;
    }
}

/**
 * Shown to Tor Browser users (best-effort detection). The full tracker needs
 * JavaScript for local calculations and end-to-end encryption; this points
 * them at the server-readable No-JS logbook without asking them to weaken
 * Tor Browser's security level.
 * English only, per the request.
 */
const JsDependencyNotice: React.FC = () => {
    const [show, setShow] = useState(false);

    useEffect(() => {
        try {
            if (localStorage.getItem(DISMISS_KEY) === '1') return;
        } catch {
            /* private mode */
        }
        if (isTorBrowser()) setShow(true);
    }, []);

    if (!show) return null;

    const dismiss = () => {
        try {
            localStorage.setItem(DISMISS_KEY, '1');
        } catch {
            /* private mode */
        }
        setShow(false);
    };

    return (
        <div className="shrink-0 pt-2.5 pb-1.5 text-xs text-[var(--warning)]">
            <div className="max-w-5xl mx-auto px-4 flex items-start gap-2">
                <p className="flex-1 min-w-0">
                    The full tracker requires JavaScript. With JavaScript disabled, you can still use the{' '}
                    <a href="/nojs" className="underline">
                        No-JavaScript logbook
                    </a>{' '}
                    (server-readable: records are stored unencrypted on the server). You do not need to lower Tor
                    Browser&rsquo;s security level to use it; for local encryption, use hrt-tool.
                </p>
                <button
                    onClick={dismiss}
                    aria-label="Dismiss"
                    className="tap-target -mt-[3px] -me-1.5 grid h-6 w-6 shrink-0 place-items-center rounded-full text-[var(--text-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--text)]"
                >
                    ×
                </button>
            </div>
        </div>
    );
};

export default JsDependencyNotice;
