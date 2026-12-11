import { useEffect, useRef } from "react";

/**
 * Renders Cloudflare Turnstile explicitly when `siteKey` is configured.
 * Increments of `resetKey` reset the single-use widget after each scan attempt.
 */
export default function TurnstileWidget({
  siteKey,
  resetKey,
  onVerify,
  onExpire,
  onError,
}) {
  const containerRef = useRef(null);
  const widgetIdRef = useRef(null);

  const callbacksRef = useRef({ onVerify, onExpire, onError });
  useEffect(() => {
    callbacksRef.current = { onVerify, onExpire, onError };
  }, [onVerify, onExpire, onError]);

  useEffect(() => {
    if (!siteKey) return undefined;

    let cancelled = false;
    let pollTimer = null;

    const mountWidget = () => {
      if (cancelled || !containerRef.current || !window.turnstile) {
        return false;
      }
      if (widgetIdRef.current !== null) {
        return true;
      }
      widgetIdRef.current = window.turnstile.render(containerRef.current, {
        sitekey: siteKey,
        theme: "dark",
        action: "scan",
        callback: (token) => {
          callbacksRef.current.onVerify?.(token);
        },
        "expired-callback": () => {
          callbacksRef.current.onExpire?.();
        },
        "error-callback": () => {
          callbacksRef.current.onError?.();
        },
      });
      return true;
    };

    if (!mountWidget()) {
      pollTimer = setInterval(() => {
        if (mountWidget()) {
          clearInterval(pollTimer);
          pollTimer = null;
        }
      }, 200);
    }

    return () => {
      cancelled = true;
      if (pollTimer) clearInterval(pollTimer);
      if (widgetIdRef.current !== null && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // ignore cleanup failures
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey]);

  useEffect(() => {
    if (!siteKey || resetKey === 0) return;
    if (widgetIdRef.current !== null && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // ignore reset error
      }
    }
  }, [siteKey, resetKey]);

  if (!siteKey) return null;

  return (
    <div className="turnstile-wrapper">
      <div ref={containerRef} />
    </div>
  );
}
