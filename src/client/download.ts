/**
 * Download helpers. When the File System Access API is available (Chromium,
 * and hosts like lazycat that intercept `showSaveFilePicker`), saving goes
 * through a save dialog so the file can be routed to the host's cloud drive;
 * otherwise we fall back to a plain anchor download.
 */

interface SaveFilePickerOptions {
  suggestedName?: string;
}

interface WritableFileStream {
  write(data: Blob): Promise<void>;
  close(): Promise<void>;
}

interface FileSystemFileHandle {
  createWritable(): Promise<WritableFileStream>;
}

declare global {
  interface Window {
    showSaveFilePicker?: (options?: SaveFilePickerOptions) => Promise<FileSystemFileHandle>;
  }
}

export function canUseSaveFilePicker(): boolean {
  return typeof window !== "undefined" && typeof window.showSaveFilePicker === "function";
}

/**
 * Download `url` as `suggestedName`. Returns false when the user cancelled the
 * save dialog; callers can treat that as a no-op.
 */
export async function downloadFile(url: string, suggestedName: string): Promise<boolean> {
  if (canUseSaveFilePicker()) {
    try {
      const handle = await window.showSaveFilePicker!({ suggestedName });
      const response = await fetch(url, { credentials: "same-origin" });
      if (!response.ok) throw new Error(`Download failed with status ${response.status}`);
      const writable = await handle.createWritable();
      await writable.write(await response.blob());
      await writable.close();
      return true;
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") return false;
      // Picker/stream failures fall through to the legacy anchor download.
    }
  }
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = suggestedName;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  return true;
}

/**
 * Click handler for legacy `<a href download>` elements: intercepts the click
 * only when the File System Access API is available, leaving the default
 * browser behavior untouched otherwise.
 */
export function interceptDownloadClick(
  event: { preventDefault(): void },
  url: string,
  suggestedName: string
): void {
  if (!canUseSaveFilePicker()) return;
  event.preventDefault();
  void downloadFile(url, suggestedName);
}
