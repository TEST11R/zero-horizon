import chromium from '@sparticuz/chromium';

/**
 * Launch the disposable UI fixtures with the pinned packaged Chromium by
 * default. Set ZH_CHROMIUM_EXECUTABLE to use a host-managed browser on hosts
 * where the bundled serverless binary is not compatible.
 */
export async function launchTestBrowser(puppeteer, options = {}) {
  const hostExecutable = process.env.ZH_CHROMIUM_EXECUTABLE?.trim();
  const useHostBrowser = Boolean(hostExecutable);
  return puppeteer.launch({
    executablePath: hostExecutable || await chromium.executablePath(),
    args: useHostBrowser
      ? ['--disable-background-networking', '--no-proxy-server']
      : chromium.args,
    headless: true,
    ...(useHostBrowser ? {pipe: true, env: process.env} : {}),
    ...options,
  });
}
