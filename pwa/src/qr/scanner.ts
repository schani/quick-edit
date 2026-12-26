/**
 * Lazy-loaded in-app QR code scanner for pairing with QuickEdit desktop.
 * Keeps `jsqr` completely out of the initial PWA boot bundle.
 */

export interface QrScannerHandle {
  stop(): void;
}

export interface QrScannerOptions {
  video: HTMLVideoElement;
  validate: (candidate: string) => boolean;
  onDetected: (syncCode: string) => void;
  onError: (message: string) => void;
}

export async function startQrScanner(options: QrScannerOptions): Promise<QrScannerHandle> {
  let stopped = false;
  let stream: MediaStream | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;

  const stop = () => {
    if (stopped) return;
    stopped = true;
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    if (stream) {
      for (const track of stream.getTracks()) {
        track.stop();
      }
      stream = null;
    }
    options.video.srcObject = null;
  };

  if (!navigator.mediaDevices?.getUserMedia) {
    options.onError('Camera access is unavailable in this browser. Paste the sync code instead.');
    return { stop };
  }

  try {
    const [{ default: jsQR }, media] = await Promise.all([
      import('jsqr'),
      navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: 'environment' },
          width: { ideal: 1280 },
          height: { ideal: 1280 },
        },
        audio: false,
      }),
    ]);

    if (stopped) {
      for (const track of media.getTracks()) track.stop();
      return { stop };
    }

    stream = media;
    options.video.srcObject = stream;
    options.video.setAttribute('playsinline', 'true');
    await options.video.play();

    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    if (!ctx) {
      stop();
      options.onError('Could not initialize camera frame decoder.');
      return { stop };
    }

    timer = setInterval(() => {
      if (stopped) return;
      const w = options.video.videoWidth;
      const h = options.video.videoHeight;
      if (w === 0 || h === 0) return;

      // Downscale slightly for fast 10fps scanning on mobile CPUs while keeping QR modules crisp.
      const scale = Math.min(1, 720 / Math.max(w, h));
      const cw = Math.round(w * scale);
      const ch = Math.round(h * scale);
      if (canvas.width !== cw || canvas.height !== ch) {
        canvas.width = cw;
        canvas.height = ch;
      }
      ctx.drawImage(options.video, 0, 0, cw, ch);
      const imageData = ctx.getImageData(0, 0, cw, ch);
      const decoded = jsQR(imageData.data, cw, ch, { inversionAttempts: 'dontInvert' });
      if (decoded?.data) {
        const candidate = decoded.data.trim();
        if (options.validate(candidate)) {
          stop();
          options.onDetected(candidate);
        }
      }
    }, 100);
  } catch (err) {
    stop();
    const message =
      err instanceof Error ? err.message : 'Camera permission was denied or unavailable.';
    options.onError(message);
  }

  return { stop };
}
