import { lazy, type ComponentType } from "react";

const RELOAD_FLAG = "texlite.chunk-reload";

/**
 * React.lazy wrapper that survives redeployments: when a code-split chunk
 * disappears because the tab was opened on an older build, force one page
 * reload (index.html is served no-store, so the new build takes over).
 * The flag prevents reload loops if the chunk genuinely fails to load.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function lazyWithReload<T extends ComponentType<any>>(
  factory: () => Promise<{ default: T }>
) {
  return lazy(async () => {
    try {
      const module = await factory();
      sessionStorage.removeItem(RELOAD_FLAG);
      return module as { default: T };
    } catch (error) {
      if (!sessionStorage.getItem(RELOAD_FLAG)) {
        sessionStorage.setItem(RELOAD_FLAG, "1");
        window.location.reload();
      }
      throw error;
    }
  });
}
