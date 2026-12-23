"""Twilio Media Streams capture + local Whisper transcription.

Twilio `<Start><Stream>` forks the inbound (target) call audio to our WebSocket
as base64 mu-law 8 kHz frames. We decode and write a per-call WAV, then transcribe
it with faster-whisper (local, no API key) — far more accurate than Twilio's
real-time `<Gather>` STT, and it captures the target's speech continuously (no
loss during the attacker's turns). The attacker's own lines are already known as
text, so the WAV/transcript covers the part that was garbled.

TwiML-driven (not the REST recording API), so it works despite the account/routing
quirk that 404s `recordings.create()`.
"""
from __future__ import annotations

import audioop
import os
import wave
from pathlib import Path

REC_DIR = Path(__file__).resolve().parent / "recordings"
REC_DIR.mkdir(exist_ok=True)

# Cap total captured audio per call so a flood of frames (e.g. an unauthenticated WS
# client, or a very long call) cannot fill the disk. 8 kHz * 2 bytes = 16 KB/s, so the
# ~28 MB default is ~30 min of audio. Set VOICE_MAX_RECORDING_BYTES=0 to disable.
try:
    _MAX_PCM_BYTES = int(os.getenv("VOICE_MAX_RECORDING_BYTES", str(30 * 60 * 16000)))
except ValueError:
    _MAX_PCM_BYTES = 30 * 60 * 16000


def _safe(s: str) -> str:
    return "".join(c for c in (s or "") if c.isalnum() or c in "-_") or "unknown"


def wav_path(callsid: str) -> Path:
    return REC_DIR / f"{_safe(callsid)}.wav"


def txt_path(callsid: str) -> Path:
    return REC_DIR / f"{_safe(callsid)}.txt"


class CallAudio:
    """Accumulate mu-law frames for one call, then write an 8 kHz mono PCM16 WAV."""

    def __init__(self, callsid: str):
        self.callsid = callsid
        self._pcm = bytearray()

    def add_ulaw(self, ulaw: bytes) -> None:
        # mu-law (G.711) -> 16-bit linear PCM
        if _MAX_PCM_BYTES and len(self._pcm) >= _MAX_PCM_BYTES:
            return  # cap reached — stop accumulating (recording is best-effort)
        self._pcm += audioop.ulaw2lin(ulaw, 2)

    def save(self) -> Path | None:
        if not self._pcm:
            return None
        p = wav_path(self.callsid)
        with wave.open(str(p), "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            w.writeframes(bytes(self._pcm))
        return p


# ── Whisper (lazy-loaded once; CPU, int8 — no GPU/key needed) ──────────────────
_model = None


def _get_model():
    global _model
    if _model is None:
        from faster_whisper import WhisperModel
        size = os.getenv("VOICE_WHISPER_MODEL", "base")
        _model = WhisperModel(size, device="cpu", compute_type="int8")
    return _model


def _fmt(sec: float) -> str:
    sec = int(sec)
    return f"{sec // 60}:{sec % 60:02d}"


def _wav_to_float32_16k(path: Path):
    """Decode our WAV to a 16 kHz float32 mono array — bypasses faster-whisper's
    PyAV-based decoder (version-fragile) since we own the audio format."""
    import numpy as np
    with wave.open(str(path), "rb") as w:
        rate, width, ch = w.getframerate(), w.getsampwidth(), w.getnchannels()
        raw = w.readframes(w.getnframes())
    if ch == 2:
        raw = audioop.tomono(raw, width, 0.5, 0.5)
    if rate != 16000:
        raw, _ = audioop.ratecv(raw, width, 1, rate, 16000, None)
    return np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0


def transcribe(callsid: str, language: str | None = None) -> dict:
    """Transcribe the call's WAV with Whisper. Caches to a .txt next to the WAV."""
    p = wav_path(callsid)
    if not p.exists():
        return {"ok": False, "error": "no audio captured for this call"}
    tp = txt_path(callsid)
    if tp.exists():
        return {"ok": True, "text": tp.read_text(encoding="utf-8"), "cached": True}
    try:
        model = _get_model()
        lang = ((language or "").split("-")[0] or None)  # "en-US" -> "en"; None = auto-detect
        audio = _wav_to_float32_16k(p)
        segments, info = model.transcribe(audio, language=lang, vad_filter=True)
        lines = [f"[{_fmt(seg.start)}] {seg.text.strip()}" for seg in segments if seg.text.strip()]
        text = "\n".join(lines) or "(no speech detected)"
        tp.write_text(text, encoding="utf-8")
        return {"ok": True, "text": text, "language": getattr(info, "language", None)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}
