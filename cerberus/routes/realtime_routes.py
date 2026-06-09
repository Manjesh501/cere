"""Routes Blueprint — /realtime, /api/realtime/*."""
from __future__ import annotations

import logging

from flask import Blueprint, current_app, jsonify, render_template, request

logger = logging.getLogger(__name__)
bp = Blueprint("realtime", __name__)


def _components() -> dict:
    return current_app.extensions["cerberus_components"]


@bp.route("/realtime", methods=["GET", "POST"])
def realtime_monitoring():
    """Render or manage the real-time monitoring UI."""
    components = _components()
    monitor = components.get("realtime_monitor", {})
    instance = monitor.get("instance")
    if instance is None:
        return render_template("realtime.html", status="not_initialized")

    if request.method == "POST":
        action = request.form.get("action", "")
        try:
            if action == "start":
                directory = request.form.get("directory", "")
                dirs = [d.strip() for d in directory.split(",") if d.strip()] if directory else []
                instance.start_monitoring(dirs if dirs else None)
                return render_template("realtime.html", status="running", directory=", ".join(dirs) if dirs else "~/Downloads")
            if action == "stop":
                instance.stop_monitoring()
                return render_template("realtime.html", status="stopped")
        except Exception as exc:
            logger.error("Realtime monitor action '%s' failed: %s", action, exc)
            return render_template("realtime.html", status="error", error=str(exc))

    status = "running" if getattr(instance, "is_running", False) else "stopped"
    return render_template("realtime.html", status=status)


@bp.route("/api/realtime/start", methods=["POST"])
def start_realtime():
    """Start the real-time file-system monitor."""
    components = _components()
    instance = components.get("realtime_monitor", {}).get("instance")
    if instance is None:
        return jsonify({"error": "Realtime monitor not available"}), 503

    data = request.get_json(silent=True) or {}
    directory = data.get("directory", "")
    dirs = [d.strip() for d in directory.split(",") if d.strip()] if directory else []
    try:
        instance.start_monitoring(dirs if dirs else None)
        return jsonify({"status": "started", "directory": ", ".join(dirs) if dirs else "~/Downloads"})
    except Exception as exc:
        logger.error("Failed to start realtime monitor: %s", exc)
        return jsonify({"error": str(exc)}), 500


@bp.route("/api/realtime/stop", methods=["POST"])
def stop_realtime():
    """Stop the real-time file-system monitor."""
    components = _components()
    instance = components.get("realtime_monitor", {}).get("instance")
    if instance is None:
        return jsonify({"error": "Realtime monitor not available"}), 503
    try:
        instance.stop_monitoring()
        return jsonify({"status": "stopped"})
    except Exception as exc:
        logger.error("Failed to stop realtime monitor: %s", exc)
        return jsonify({"error": str(exc)}), 500


@bp.route("/api/realtime/status", methods=["GET"])
def get_realtime_status():
    """Return current state of the realtime monitor."""
    components = _components()
    instance = components.get("realtime_monitor", {}).get("instance")
    if instance is None:
        return jsonify({"status": "unavailable"})
    is_running = getattr(instance, "is_running", False)
    return jsonify({"status": "running" if is_running else "stopped"})


@bp.route("/api/realtime/threats", methods=["GET"])
def get_realtime_threats():
    """Return threats detected since monitoring started."""
    components = _components()
    instance = components.get("realtime_monitor", {}).get("instance")
    if instance is None:
        return jsonify({"status": "error", "threats": [], "error": "Monitor not available"})
    try:
        threats = getattr(instance, "get_recent_threats", lambda: [])()
        report = instance.get_status_report() if hasattr(instance, "get_status_report") else {}
        return jsonify({
            "status": "success",
            "threats": threats,
            "total_threats": len(threats),
            "queue_size": report.get("queue_size", 0),
            "monitor_running": getattr(instance, "is_running", False),
        })
    except Exception as exc:
        logger.error("Failed to get realtime threats: %s", exc)
        return jsonify({"status": "error", "threats": [], "error": str(exc)})
