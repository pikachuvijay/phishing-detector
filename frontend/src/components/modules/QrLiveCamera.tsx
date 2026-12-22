import { useCallback, useEffect, useRef, useState } from "react";
import { BrowserQRCodeReader, type IScannerControls } from "@zxing/browser";

interface QrLiveCameraProps {
  disabled?: boolean;
  onDetected: (payload: string) => void;
}

function formatCameraError(err: unknown): string {
  if (!(err instanceof Error)) return "Could not access the camera.";
  if (err.name === "NotAllowedError" || err.name === "PermissionDeniedError") {
    return "Camera permission was denied. Allow camera access in your browser settings and try again.";
  }
  if (err.name === "NotFoundError" || err.name === "DevicesNotFoundError") {
    return "No camera device was found on this device.";
  }
  if (err.name === "NotReadableError" || err.name === "TrackStartError") {
    return "The camera is already in use by another application.";
  }
  if (err.name === "OverconstrainedError") {
    return "The selected camera does not support the requested video constraints.";
  }
  return err.message || "Could not start camera preview.";
}

export default function QrLiveCamera({ disabled = false, onDetected }: QrLiveCameraProps) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const controlsRef = useRef<IScannerControls | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const lockedRef = useRef(false);
  const mountedRef = useRef(true);

  const [active, setActive] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [devices, setDevices] = useState<MediaDeviceInfo[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>("");

  const stopStream = useCallback(() => {
    try {
      controlsRef.current?.stop();
    } catch {
      /* ignore stop errors */
    }
    controlsRef.current = null;

    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }

    const video = videoRef.current;
    if (video) {
      const src = video.srcObject as MediaStream | null;
      if (src) {
        for (const track of src.getTracks()) {
          track.stop();
        }
      }
      video.srcObject = null;
    }

    if (mountedRef.current) {
      setActive(false);
      setStarting(false);
    }
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      stopStream();
    };
  }, [stopStream]);

  const startCamera = useCallback(async () => {
    if (disabled || starting) return;
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setError("Camera access requires a supported browser on HTTPS or localhost.");
      return;
    }

    stopStream();
    setError(null);
    setStarting(true);
    lockedRef.current = false;

    try {
      const constraints: MediaStreamConstraints = selectedDeviceId
        ? { video: { deviceId: { exact: selectedDeviceId } }, audio: false }
        : { video: { facingMode: { ideal: "environment" } }, audio: false };

      const stream = await navigator.mediaDevices.getUserMedia(constraints);
      if (!mountedRef.current) {
        for (const track of stream.getTracks()) track.stop();
        return;
      }

      streamRef.current = stream;
      const video = videoRef.current;
      if (!video) {
        stopStream();
        return;
      }

      video.srcObject = stream;
      await video.play();

      try {
        const list = await BrowserQRCodeReader.listVideoInputDevices();
        if (mountedRef.current) setDevices(list);
      } catch {
        /* device enumeration is optional */
      }

      const reader = new BrowserQRCodeReader();
      const controls = await reader.decodeFromVideoElement(video, (result) => {
        if (!result || lockedRef.current) return;
        const text = result.getText().trim();
        if (!text) return;
        lockedRef.current = true;
        stopStream();
        onDetected(text);
      });

      if (!mountedRef.current) {
        controls.stop();
        return;
      }

      controlsRef.current = controls;
      setActive(true);
      setStarting(false);
    } catch (err) {
      stopStream();
      if (mountedRef.current) {
        setError(formatCameraError(err));
      }
    }
  }, [disabled, onDetected, selectedDeviceId, starting, stopStream]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        {!active ? (
          <button type="button" onClick={startCamera} disabled={disabled || starting} className="btn-primary disabled:opacity-50">
            {starting ? "Starting camera..." : "Start Camera"}
          </button>
        ) : (
          <button type="button" onClick={stopStream} className="btn-ghost border-lure/60 text-lure hover:border-lure">
            Stop Camera
          </button>
        )}

        {devices.length > 1 && (
          <label className="flex items-center gap-2 text-sm text-mist">
            <span>Camera</span>
            <select
              value={selectedDeviceId}
              onChange={(e) => {
                setSelectedDeviceId(e.target.value);
                if (active) stopStream();
              }}
              className="rounded-full border border-reef bg-abyss px-3 py-2 text-sm text-foam focus:outline-none focus:ring-2 focus:ring-biolume"
            >
              <option value="">Default (Rear preferred)</option>
              {devices.map((d, idx) => (
                <option key={d.deviceId || idx} value={d.deviceId}>
                  {d.label || `Camera ${idx + 1}`}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      {error && (
        <div className="rounded-2xl border border-lure/50 bg-lure/5 p-4 text-sm text-lure" role="alert">
          {error}
        </div>
      )}

      <div className="relative overflow-hidden rounded-[24px] border border-reef bg-abyss/80">
        <video
          ref={videoRef}
          muted
          playsInline
          className={`aspect-video w-full object-cover ${active ? "block" : "hidden"}`}
        />
        {active && (
          <div className="pointer-events-none absolute inset-0 grid place-items-center">
            <div className="h-48 w-48 rounded-3xl border-2 border-biolume/80 shadow-[0_0_0_9999px_rgba(4,18,31,0.35)]" />
          </div>
        )}
        {!active && (
          <div className="grid aspect-video place-items-center p-8 text-center text-sm text-mist">
            <div>
              <p className="font-display text-lg font-bold text-foam">Live QR Camera Preview</p>
              <p className="mt-2 max-w-[44ch]">
                Frames are decoded locally inside your browser. Only the decoded QR payload is sent to PhishGuard when detected.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
