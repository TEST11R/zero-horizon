# Phase 8 — Gateway / Terminal Marketplace shipped-asset browser regression

AI work, NOT RELEASE, not independently reviewed by a human specialist.

Exact test-source commit `a2ef5da534f4e06861abba4de1358a060488d99e`, tree `3895a983240b73adda4cfd0bf106d5347d6006dc`, descended from `c145ec0555fda440fd7ba2d1890def9d8d522b88`. Only the existing Chromium fixture was extended; product HTML, CSS and JavaScript are unchanged.

Actual ERA run of the exact shipped-asset fixture with Chromium 158.0.8127.0 and isolated Playwright 1.55.0 passed both `TERMINAL-GATEWAY-BROWSER-EXPIRY-PASS` and `TERMINAL-GATEWAY-BROWSER-TAB-ISOLATION-PASS`, exit 0 (2.936 seconds). Chromium sandbox remains enabled. Existing lab portable Chromium was reused; pinned Python packages were installed only in the new private test workspace, not globally. All page requests were intercepted on the synthetic private origin; no server listener or real credentials/provider were used.

Assertions: existing expiry/denial/resume behavior remains; Gateway → Terminal → Gateway shows Marketplace and hides Gateway controls on Terminal, initiates no Gateway request from Terminal, cancels the specific pending stale binding read, and on return permits only the fresh CPU fixture binding response. This is actual Chromium rendering/interaction against shipped assets, not authenticated final-candidate or active provider acceptance. No R2D2 activation occurred.

Evidence: `/data/zeromium-build/phase8-tab-browser.D80i1u11`, manifest SHA-256 `3599fc70618ca66face0798e7f8839a476120f06aa66fb68a50fdf734117fbb4`, browser log `1fc49793dbe8be86d7cef1a6005843eb6457a3ba5f5b25c84c9cb0dd8e124e36`, pinned Python installation log `e49adac306c483551dc77a0fb5d31580d0a825046e8d530a1f8d47d5bcf07fb1`. Exact source and logs preserved. Root 77%, /data 84% at evidence check.

Remaining: actual current native SSDB backup and independently authenticated active DROID provider operation/closure; actual final-candidate signed-in browser acceptance and CPU-only owner-panel browser execution. No service or candidate changes; this is source qualification only.
