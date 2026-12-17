"""PingPlotter-style endpoint audio alerts (good / warning / critical / lost packet)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .engine import latency_band

# Same filenames shipped with PingPlotter.app Contents/Resources/Alert Audio.
ALERT_SOUNDS = (
    "buzzer.mp3",
    "dark-church-bell.mp3",
    "goblet-ping.mp3",
    "sonar.mp3",
    "tibetan-bell.mp3",
)

SOUND_LABELS = {
    "buzzer.mp3": "Buzzer",
    "dark-church-bell.mp3": "Dark church bell",
    "goblet-ping.mp3": "Goblet ping",
    "sonar.mp3": "Sonar",
    "tibetan-bell.mp3": "Tibetan bell",
}

# Defaults inspired by PingPlotter's PlayAudioAlerts file slots.
DEFAULT_SOUND_GOOD = "goblet-ping.mp3"
DEFAULT_SOUND_WARNING = "sonar.mp3"
DEFAULT_SOUND_CRITICAL = "dark-church-bell.mp3"
DEFAULT_SOUND_LOST = "buzzer.mp3"

EVENT_GOOD = "good"
EVENT_WARNING = "warning"
EVENT_CRITICAL = "critical"
EVENT_LOST = "lost_packet"

# Speaker icon (cone) shown next to a host only while its alert sound is playing.
# Prefer the plain speaker over the multi-wave "sound" glyph.
AUDIO_INDICATOR = "🔈"

# Ignore alerts until this many destination samples exist for the target (avoids
# startup chatter as hosts are first added / continuous scan begins).
AUDIO_WARMUP_SAMPLES = 3


def alert_audio_dir() -> Path:
    """Return the directory that holds bundled PingPlotter alert MP3s."""
    here = Path(__file__).resolve().parent / "assets" / "alert_audio"
    if here.is_dir():
        return here
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        frozen = Path(meipass) / "traceplotter" / "assets" / "alert_audio"
        if frozen.is_dir():
            return frozen
    return here


def available_sounds() -> list[str]:
    root = alert_audio_dir()
    found = [name for name in ALERT_SOUNDS if (root / name).is_file()]
    return found or list(ALERT_SOUNDS)


def sound_path(filename: str) -> Path | None:
    name = Path(filename).name
    path = alert_audio_dir() / name
    return path if path.is_file() else None


def band_to_event(band: str) -> str | None:
    if band == "green":
        return EVENT_GOOD
    if band == "yellow":
        return EVENT_WARNING
    if band == "red":
        return EVENT_CRITICAL
    if band == "none":
        return EVENT_LOST
    return None


def event_for_latency(ms: float | None) -> str:
    return band_to_event(latency_band(ms)) or EVENT_LOST


@dataclass
class NotificationSettings:
    enabled: bool = False
    on_band_change_only: bool = True
    event_good: bool = True
    event_warning: bool = True
    event_critical: bool = True
    event_lost_packet: bool = True
    sound_good: str = DEFAULT_SOUND_GOOD
    sound_warning: str = DEFAULT_SOUND_WARNING
    sound_critical: str = DEFAULT_SOUND_CRITICAL
    sound_lost_packet: str = DEFAULT_SOUND_LOST
    # None = every target; empty set = none; otherwise only listed targets.
    armed_targets: set[str] | None = None

    def event_enabled(self, event: str) -> bool:
        return {
            EVENT_GOOD: self.event_good,
            EVENT_WARNING: self.event_warning,
            EVENT_CRITICAL: self.event_critical,
            EVENT_LOST: self.event_lost_packet,
        }.get(event, False)

    def sound_for_event(self, event: str) -> str:
        return {
            EVENT_GOOD: self.sound_good,
            EVENT_WARNING: self.sound_warning,
            EVENT_CRITICAL: self.sound_critical,
            EVENT_LOST: self.sound_lost_packet,
        }.get(event, self.sound_lost_packet)

    def target_armed(self, target: str) -> bool:
        if self.armed_targets is None:
            return True
        return target in self.armed_targets


class AlertPlayer:
    """Play PingPlotter alert MP3s via macOS ``afplay`` (no QtMultimedia dependency)."""

    def __init__(
        self,
        on_playback_changed: Callable[[str | None], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._last_event_by_target: dict[str, str] = {}
        self._proc: subprocess.Popen | None = None
        self._playing_target: str | None = None
        self._on_playback_changed = on_playback_changed

    def reset_target(self, target: str | None = None) -> None:
        with self._lock:
            if target is None:
                self._last_event_by_target.clear()
            else:
                self._last_event_by_target.pop(target, None)

    def playing_target(self) -> str | None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return self._playing_target
            return None

    def is_playing(self, target: str) -> bool:
        return bool(target) and self.playing_target() == target

    def observe_latency(
        self,
        target: str,
        latency_ms: float | None,
        settings: NotificationSettings,
        *,
        has_sample: bool,
        sample_count: int = 0,
        min_samples: int = AUDIO_WARMUP_SAMPLES,
    ) -> str | None:
        """Evaluate endpoint latency and play when configured. Returns fired event or None."""
        if not settings.enabled or not has_sample or not settings.target_armed(target):
            return None
        event = event_for_latency(latency_ms)
        if sample_count < max(1, min_samples):
            # Warm up: learn the current band without playing (stops add/start chatter).
            with self._lock:
                self._last_event_by_target[target] = event
            return None
        if not settings.event_enabled(event):
            # Still track band so re-enabling an event does not spam immediately.
            with self._lock:
                self._last_event_by_target[target] = event
            return None
        with self._lock:
            previous = self._last_event_by_target.get(target)
            self._last_event_by_target[target] = event
        if settings.on_band_change_only and previous == event:
            return None
        if previous is None and settings.on_band_change_only and event == EVENT_GOOD:
            # Healthy first post-warmup sample establishes baseline without a chime.
            # Warning / critical / lost still alert immediately (e.g. already-down host).
            return None
        self.play_event(event, settings, target=target)
        return event

    def play_event(
        self,
        event: str,
        settings: NotificationSettings,
        *,
        target: str | None = None,
    ) -> bool:
        if not settings.event_enabled(event):
            return False
        return self.play_file(settings.sound_for_event(event), target=target)

    def play_file(self, filename: str, *, target: str | None = None) -> bool:
        path = sound_path(filename)
        if path is None:
            return False
        afplay = shutil.which("afplay")
        if not afplay:
            return False
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                try:
                    self._proc.terminate()
                except OSError:
                    pass
            try:
                proc = subprocess.Popen(
                    [afplay, str(path)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                self._proc = None
                self._playing_target = None
                self._notify_playback_changed(None)
                return False
            self._proc = proc
            self._playing_target = target
        self._notify_playback_changed(target)
        threading.Thread(
            target=self._watch_proc,
            args=(proc,),
            daemon=True,
            name="traceplotter-afplay-watch",
        ).start()
        return True

    def _watch_proc(self, proc: subprocess.Popen) -> None:
        try:
            proc.wait()
        except OSError:
            pass
        cleared = False
        with self._lock:
            if self._proc is proc:
                self._proc = None
                self._playing_target = None
                cleared = True
        if cleared:
            self._notify_playback_changed(None)

    def _notify_playback_changed(self, target: str | None) -> None:
        callback = self._on_playback_changed
        if callback is None:
            return
        try:
            callback(target)
        except Exception:
            pass
