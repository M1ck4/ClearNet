"""
ClearNet - plugin_data.py

This file provides the scoped, read-only data layer that is passed to v2
plugins as ``ctx.data``.

Why this file exists
====================

A v2 plugin (folder + plugin.toml) declares which data scopes it needs
in its manifest's ``[capabilities]`` block. The plugin manager parses
that manifest, then constructs a ``PluginDataLayer`` that exposes ONLY
the subobjects matching the granted scopes. A plugin without
``snapshots:read`` does not have a ``ctx.data.snapshots`` attribute at
all — ``hasattr(ctx.data, 'snapshots')`` returns False.

This is honest about the contract:

  - the manifest declares what the plugin will read
  - the user sees that declaration in the install dialog
  - the data layer exposes exactly that surface and no more

It is NOT a security boundary. Plugins are local Python and could in
principle bypass the data layer entirely by importing ClearNet's modules
directly. The point of scoping is:

  - well-behaved plugins get a clear error when they accidentally
    exceed their declared scope
  - misbehaving plugins' misbehaviour is visible at the API level
    rather than being silently allowed
  - users have a meaningful contract to inspect before installing

Design notes
============

Each subobject (SnapshotsView, ProfilesView, ...) is a small class with
read methods. They are constructed only when the corresponding scope is
granted. The data layer itself is just a holder.

All methods return FRESH dataclass instances rebuilt from disk. A plugin
mutating a returned snapshot does not affect ClearNet's internal state.

Reads happen on every call. There is no caching in v1. Plugins are
invoked occasionally enough that this is fine; if it later proves to be
a hotspot, we can add a per-event-cycle cache without changing the API.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from models import (
    NetworkSnapshot,
    PluginPermissionError,
    VALID_PLUGIN_SCOPES,
)


# ============================================================
# Scope Constants
# ============================================================

SCOPE_SNAPSHOTS_READ = "snapshots:read"
SCOPE_PROFILES_READ = "profiles:read"
SCOPE_FINDINGS_READ = "findings:read"
SCOPE_TIMELINE_READ = "timeline:read"
SCOPE_SETTINGS_READ = "settings:read"
SCOPE_DIAGNOSTICS_READ = "diagnostics:read"
SCOPE_EXPOSURE_READ = "exposure:read"
SCOPE_NEIGHBORHOOD_READ = "neighborhood:read"
SCOPE_PULSE_READ = "pulse:read"
SCOPE_HEALTH_READ = "health:read"


# ============================================================
# Snapshots View
# ============================================================

class SnapshotsView:
    """
    Read-only access to the snapshot history.

    Available when the plugin declares ``snapshots:read`` in its
    manifest. Methods return fresh ``NetworkSnapshot`` instances; the
    plugin can mutate them freely without affecting ClearNet.

    Common patterns:

        latest = ctx.data.snapshots.latest()
        last_day = ctx.data.snapshots.recent(hours=24)
        snap = ctx.data.snapshots.get("snapshot_id")
        ids = ctx.data.snapshots.all_ids()

    The history available here is whatever ClearNet has saved on disk
    so far. Snapshots older than the user's retention policy may be
    absent.
    """

    def latest(self) -> Optional[NetworkSnapshot]:
        """
        Return the most recent saved snapshot, or None if none exist.
        """

        from snapshot_engine import list_snapshot_files, load_snapshot

        try:
            files = list_snapshot_files()
        except Exception:
            return None

        if not files:
            return None

        # list_snapshot_files returns paths sorted oldest-first by name,
        # which for ClearNet's timestamped filenames is also chronological.
        # Take the last one.
        try:
            return load_snapshot(files[-1])
        except Exception:
            return None

    def all_ids(self) -> List[str]:
        """
        Return the snapshot ids of every saved snapshot, oldest first.

        Cheap because it does not load full snapshots — only filenames.
        """

        from snapshot_engine import list_snapshot_files

        try:
            files = list_snapshot_files()
        except Exception:
            return []

        ids: List[str] = []

        for path in files:
            stem = path.stem
            if stem:
                ids.append(stem)

        return ids

    def get(self, snapshot_id: str) -> Optional[NetworkSnapshot]:
        """
        Load a specific snapshot by its id (filename stem). Returns
        None if no matching snapshot is found.
        """

        from snapshot_engine import list_snapshot_files, load_snapshot

        target = (snapshot_id or "").strip()
        if not target:
            return None

        try:
            files = list_snapshot_files()
        except Exception:
            return None

        for path in files:
            if path.stem == target:
                try:
                    return load_snapshot(path)
                except Exception:
                    return None

        return None

    def recent(self, hours: int = 24, limit: int = 200) -> List[NetworkSnapshot]:
        """
        Return snapshots from the last ``hours`` hours, newest first.

        ``limit`` caps how many snapshots are returned in case the
        history is large. Default 200 is generous for typical use.
        """

        from snapshot_engine import list_snapshot_files, load_snapshot
        from datetime import datetime, timedelta, timezone

        try:
            hours_int = max(0, int(hours))
        except (TypeError, ValueError):
            hours_int = 24

        try:
            limit_int = max(1, int(limit))
        except (TypeError, ValueError):
            limit_int = 200

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_int)
        results: List[NetworkSnapshot] = []

        try:
            files = list_snapshot_files()
        except Exception:
            return results

        # Walk newest-first.
        for path in reversed(files):
            try:
                snapshot = load_snapshot(path)
            except Exception:
                continue

            if snapshot is None:
                continue

            timestamp_text = (snapshot.timestamp or "").rstrip("Z")
            if timestamp_text:
                try:
                    snap_time = datetime.fromisoformat(timestamp_text).replace(
                        tzinfo=timezone.utc
                    )
                except ValueError:
                    snap_time = None
            else:
                snap_time = None

            # If we cannot parse the timestamp, fall back to including
            # the snapshot — better to overshare than to drop data the
            # plugin might need.
            if snap_time is not None and snap_time < cutoff:
                # Files are roughly time-ordered; once we go past cutoff
                # we can stop walking.
                break

            results.append(snapshot)

            if len(results) >= limit_int:
                break

        return results

    def count(self) -> int:
        """
        Return how many snapshots are saved on disk.
        """

        return len(self.all_ids())


# ============================================================
# Profiles View
# ============================================================

class ProfilesView:
    """
    Read-only access to remembered network profiles.

    Available when the plugin declares ``profiles:read``. Returns the
    same ``KnownNetworkProfile`` and ``CurrentNetworkIdentity`` types
    used by ClearNet itself.

    Common patterns:

        profiles = ctx.data.profiles.all()
        current_id = ctx.data.profiles.current_identity()
        match = ctx.data.profiles.current_match()
        trust = ctx.data.profiles.current_trust_label()
    """

    def all(self) -> List[Any]:
        """
        Return every saved network profile.
        """

        from network_profiles import load_network_profiles

        try:
            return list(load_network_profiles())
        except Exception:
            return []

    def get(self, profile_id: str) -> Optional[Any]:
        """
        Return the profile with the given id, or None if not found.
        """

        target = (profile_id or "").strip()
        if not target:
            return None

        for profile in self.all():
            if getattr(profile, "profile_id", "") == target:
                return profile

        return None

    def current_identity(self) -> Optional[Any]:
        """
        Return the ``CurrentNetworkIdentity`` for the network ClearNet
        is currently connected to. May return an identity with sparse
        fields if the OS does not expose much.
        """

        from network_profiles import build_current_network_identity

        try:
            return build_current_network_identity()
        except Exception:
            return None

    def current_match(self) -> Optional[Any]:
        """
        Return the saved profile that best matches the current network,
        or None if no match.
        """

        from network_profiles import (
            build_current_network_identity,
            find_best_profile_match,
            load_network_profiles,
        )

        try:
            identity = build_current_network_identity()
            profiles = load_network_profiles()
            matched, _score = find_best_profile_match(identity, profiles)
            return matched
        except Exception:
            return None

    def current_trust_label(self) -> str:
        """
        Return the trust label for the current network, or
        ``"unknown"`` if no profile matched.

        Equivalent to looking up the matched profile's trust_label,
        but does not require the plugin to chain calls.
        """

        match = self.current_match()
        if match is None:
            return "unknown"

        return getattr(match, "trust_label", "unknown") or "unknown"

    def count(self) -> int:
        """
        Return how many profiles are saved.
        """

        return len(self.all())


# ============================================================
# Findings View
# ============================================================

class FindingsView:
    """
    Read-only access to findings produced by ClearNet's analysis modules.

    Available when the plugin declares ``findings:read``.

    v1 limitation
    -------------

    Findings are not persisted as a queryable historical ledger in v1.
    This view returns findings derived from the LATEST snapshot —
    exposure findings (from exposure.py) and change findings (from
    compare_engine.py against the previous snapshot, when available).

    A future Black Box / integrity log feature will turn this into a
    true historical store. Plugins authored against v1 should expect
    "current state" semantics from this view.
    """

    def latest_exposures(self) -> List[Any]:
        """
        Return exposure findings analysed from the latest snapshot.
        """

        from exposure import analyze_exposure
        from snapshot_engine import list_snapshot_files, load_snapshot

        try:
            files = list_snapshot_files()
        except Exception:
            return []

        if not files:
            return []

        try:
            snapshot = load_snapshot(files[-1])
        except Exception:
            return []

        if snapshot is None:
            return []

        try:
            return list(analyze_exposure(snapshot))
        except Exception:
            return []

    def latest_changes(self) -> List[Any]:
        """
        Return change findings comparing the latest two snapshots.
        Returns an empty list if fewer than two snapshots exist.
        """

        from compare_engine import compare_snapshots
        from snapshot_engine import list_snapshot_files, load_snapshot

        try:
            files = list_snapshot_files()
        except Exception:
            return []

        if len(files) < 2:
            return []

        try:
            old = load_snapshot(files[-2])
            new = load_snapshot(files[-1])
        except Exception:
            return []

        if old is None or new is None:
            return []

        try:
            return list(compare_snapshots(old, new))
        except Exception:
            return []


# ============================================================
# Timeline View
# ============================================================

class TimelineView:
    """
    Read-only access to ClearNet's timeline events.

    Available when the plugin declares ``timeline:read``.

    Timeline events represent things that happened — snapshots taken,
    networks joined, profiles created, findings emitted. They are
    derived from the snapshot history by ``timeline_engine`` rather
    than persisted as a separate ledger, so what's available here
    follows whatever snapshots ClearNet has on disk.
    """

    def recent(self, hours: int = 24, limit: int = 500) -> List[Any]:
        """
        Return timeline events from the last ``hours`` hours, newest
        first. Capped at ``limit`` entries.

        Note: "recent" here means "events derived from snapshots in
        the last ``hours`` hours." If snapshots predate the cutoff,
        the events derived from them are excluded. This is consistent
        with how the rest of the timeline engine works.
        """

        try:
            from timeline_engine import build_recent_timeline
        except Exception:
            return []

        try:
            limit_int = max(1, int(limit))
        except (TypeError, ValueError):
            limit_int = 500

        try:
            hours_int = max(0, int(hours))
        except (TypeError, ValueError):
            hours_int = 24

        # Pull a generous number of recent snapshots, then filter.
        # build_recent_timeline takes a snapshot count, not a time
        # window, so we ask for 200 and let the time filter narrow it.
        try:
            result = build_recent_timeline(limit=200)
        except Exception:
            return []

        events = list(getattr(result, "events", []))
        if not events:
            return []

        from datetime import datetime, timedelta, timezone

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours_int)
        results: List[Any] = []

        for event in reversed(events):
            timestamp_text = getattr(event, "timestamp", "") or ""
            timestamp_text = timestamp_text.rstrip("Z")

            include = True
            if timestamp_text:
                try:
                    event_time = datetime.fromisoformat(timestamp_text).replace(
                        tzinfo=timezone.utc
                    )
                    if event_time < cutoff:
                        include = False
                except ValueError:
                    pass

            if include:
                results.append(event)

            if len(results) >= limit_int:
                break

        return results

    def all(self, limit: int = 1000) -> List[Any]:
        """
        Return all timeline events, oldest first, up to ``limit``.
        """

        try:
            from timeline_engine import build_timeline
        except Exception:
            return []

        try:
            limit_int = max(1, int(limit))
        except (TypeError, ValueError):
            limit_int = 1000

        try:
            result = build_timeline()
        except Exception:
            return []

        events = list(getattr(result, "events", []))
        return events[-limit_int:]


# ============================================================
# Settings View
# ============================================================

class SettingsView:
    """
    Read-only access to ClearNet's user settings.

    Available when the plugin declares ``settings:read``. Returns a
    fresh copy of the settings dict each call; mutations do not
    affect ClearNet's stored settings.

    Use this when a plugin needs to honour a user preference (default
    ping target, retention policy, theme, etc).
    """

    def get(self, key: str, default: Any = None) -> Any:
        """
        Return a single setting value, or ``default`` if absent.
        """

        return self.all().get(key, default)

    def all(self) -> Dict[str, Any]:
        """
        Return a fresh copy of all settings.
        """

        from config import load_settings

        try:
            settings = load_settings()
        except Exception:
            return {}

        # Defensive copy.
        try:
            return dict(settings)
        except Exception:
            return {}




# ============================================================
# Additional Read Views for Plugin API v2
# ============================================================

class DiagnosticsView:
    """Read or run basic diagnostics in a defensive, read-style way."""

    def basic(self, include_traceroute: bool = False) -> Any:
        from diagnostics import run_basic_diagnostics
        try:
            return run_basic_diagnostics(include_traceroute=bool(include_traceroute))
        except TypeError:
            try:
                return run_basic_diagnostics()
            except Exception:
                return None
        except Exception:
            return None


class ExposureView:
    """Read exposure analysis for the latest saved snapshot."""

    def latest(self) -> List[Any]:
        from snapshot_engine import get_latest_snapshot
        from exposure import analyze_exposure
        try:
            snapshot = get_latest_snapshot()
            return list(analyze_exposure(snapshot)) if snapshot else []
        except Exception:
            return []


class NeighborhoodView:
    """Read local-neighborhood awareness through ClearNet's existing engine."""

    def current(self) -> Optional[Any]:
        from neighborhood import analyze_neighborhood
        from snapshot_engine import get_latest_snapshot
        try:
            snapshot = get_latest_snapshot()
            return analyze_neighborhood(snapshot) if snapshot else None
        except Exception:
            return None


class PulseView:
    """Read saved pulse history."""

    def history(self, limit: int = 100) -> List[Any]:
        from pulse_engine import load_pulse_history
        try:
            data = list(load_pulse_history())
        except Exception:
            return []
        try:
            limit_int = max(1, int(limit))
        except Exception:
            limit_int = 100
        return data[-limit_int:]


class HealthView:
    """Calculate health from the current/latest ClearNet-derived findings."""

    def latest(self) -> Optional[Any]:
        try:
            from health_engine import calculate_health
            from exposure import analyze_exposure
            from compare_engine import compare_snapshots
            from snapshot_engine import list_snapshot_files, load_snapshot, get_latest_snapshot

            snapshot = get_latest_snapshot()
            exposures = list(analyze_exposure(snapshot)) if snapshot else []
            changes = []
            files = list_snapshot_files()
            if len(files) >= 2:
                old = load_snapshot(files[-2])
                new = load_snapshot(files[-1])
                if old and new:
                    changes = list(compare_snapshots(old, new))
            return calculate_health(changes=changes, exposures=exposures, diagnostics=[], plugin_results=[])
        except Exception:
            return None

# ============================================================
# Composed Data Layer
# ============================================================

# Map from scope string to (attribute name on PluginDataLayer, class).
_SCOPE_TO_VIEW = {
    SCOPE_SNAPSHOTS_READ: ("snapshots", SnapshotsView),
    SCOPE_PROFILES_READ: ("profiles", ProfilesView),
    SCOPE_FINDINGS_READ: ("findings", FindingsView),
    SCOPE_TIMELINE_READ: ("timeline", TimelineView),
    SCOPE_SETTINGS_READ: ("settings", SettingsView),
    SCOPE_DIAGNOSTICS_READ: ("diagnostics", DiagnosticsView),
    SCOPE_EXPOSURE_READ: ("exposure", ExposureView),
    SCOPE_NEIGHBORHOOD_READ: ("neighborhood", NeighborhoodView),
    SCOPE_PULSE_READ: ("pulse", PulseView),
    SCOPE_HEALTH_READ: ("health", HealthView),
}


class PluginDataLayer:
    """
    The object passed to plugins as ``ctx.data``.

    Its attributes are determined by which scopes the plugin declared
    in its manifest. A plugin with::

        scopes = ["snapshots:read", "profiles:read"]

    receives an object with ``data.snapshots`` and ``data.profiles`` and
    nothing else. Accessing ``data.findings`` raises
    ``PluginPermissionError``.

    This class is constructed by ``build_plugin_data_layer`` below.
    Plugins should not construct it directly.
    """

    def __init__(self, granted_scopes: List[str]) -> None:
        # Normalise: dedupe, lowercase, strip.
        self._granted_scopes: List[str] = sorted(
            {(scope or "").strip().lower() for scope in granted_scopes if scope}
        )

        # Attach a view for each granted scope. Unknown scopes are
        # silently ignored here because the manifest validator will
        # have already flagged them; if they slipped through, we don't
        # want to crash the plugin's first call to ctx.data.
        for scope in self._granted_scopes:
            mapping = _SCOPE_TO_VIEW.get(scope)
            if mapping is None:
                continue

            attr_name, view_class = mapping
            setattr(self, attr_name, view_class())

    # ----- Helpers -----

    def granted_scopes(self) -> List[str]:
        """
        Return the list of scopes this data layer was constructed with.
        """

        return list(self._granted_scopes)

    def has_scope(self, scope: str) -> bool:
        """
        Return True if the given scope was granted.
        """

        return (scope or "").strip().lower() in self._granted_scopes

    # ----- Attribute access for ungranted scopes -----

    def __getattr__(self, name: str) -> Any:
        """
        Plugins reaching for a view they did not request get a clear,
        actionable error rather than a confusing AttributeError.

        ``__getattr__`` is only called for attributes Python can't find
        normally, so views attached during ``__init__`` for granted
        scopes are returned by the regular path before we get here.
        """

        # Only intercept the known view names. Unknown attributes
        # (typos, internal Python lookups) should still raise the
        # standard AttributeError so debugging is not misleading.
        view_attribute_names = {entry[0] for entry in _SCOPE_TO_VIEW.values()}

        if name in view_attribute_names:
            # Find which scope would have granted this attribute.
            required_scope = ""
            for scope, (attr_name, _cls) in _SCOPE_TO_VIEW.items():
                if attr_name == name:
                    required_scope = scope
                    break

            raise PluginPermissionError(
                f"Plugin tried to access ctx.data.{name} without "
                f"declaring the required scope '{required_scope}' in "
                f"its plugin.toml manifest. Add it to "
                f"capabilities.scopes to use this view."
            )

        raise AttributeError(
            f"PluginDataLayer has no attribute '{name}'. "
            f"Available views with the granted scopes: "
            f"{[entry[0] for scope, entry in _SCOPE_TO_VIEW.items() if scope in self._granted_scopes]}"
        )


# ============================================================
# Construction
# ============================================================

def build_plugin_data_layer(scopes: Optional[List[str]] = None) -> PluginDataLayer:
    """
    Construct a ``PluginDataLayer`` for a plugin with the given granted
    scopes.

    Unknown scopes are silently dropped (manifest validation handles
    them upstream). Empty/None scopes produces a data layer with no
    views attached, which is the correct behaviour for a plugin that
    declared no capabilities — the plugin can run, it just cannot
    read any ClearNet data.
    """

    raw = list(scopes or [])
    cleaned: List[str] = []

    for scope in raw:
        text = (scope or "").strip().lower()
        if text in VALID_PLUGIN_SCOPES:
            cleaned.append(text)

    return PluginDataLayer(cleaned)