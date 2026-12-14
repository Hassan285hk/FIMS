"""Main Flask application entry point for FIMS (File Integrity Monitoring System)."""

import logging
from logging.handlers import RotatingFileHandler

from flask import Flask, render_template

import config
from core.file_watcher import monitoring_manager
from core.scanner import get_dashboard_stats
from database.database import get_setting, init_db, log_activity
from routes.alerts import alerts_bp
from routes.dashboard import dashboard_bp
from routes.files import files_bp
from routes.monitoring import monitoring_bp
from routes.reports import reports_bp


def _configure_logging() -> None:
    config.ensure_directories()
    handler = RotatingFileHandler(config.APP_LOG_PATH, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler.setFormatter(formatter)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    if not any(isinstance(h, RotatingFileHandler) for h in root_logger.handlers):
        root_logger.addHandler(handler)


def create_app() -> Flask:
    """Application factory for FIMS."""
    _configure_logging()
    init_db()

    app = Flask(__name__)
    app.config["SECRET_KEY"] = config.SECRET_KEY

    app.register_blueprint(dashboard_bp)
    app.register_blueprint(monitoring_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(reports_bp)

    @app.context_processor
    def inject_global_soc_state():
        stats = get_dashboard_stats()
        return {
            "global_stats": stats,
            "global_monitor_status": monitoring_manager.get_status(),
        }

    @app.errorhandler(404)
    def not_found(_err):
        return render_template("error.html", code=404, message="The requested resource was not found."), 404

    @app.errorhandler(500)
    def internal_error(err):
        logging.getLogger(__name__).exception("Unhandled internal error: %s", err)
        return render_template("error.html", code=500, message="An unexpected internal error occurred."), 500

    return app


app = create_app()


if __name__ == "__main__":
    log_activity("APP_STARTED", "FIMS Flask server started", category="SYSTEM")
    if get_setting("auto_monitor_on_start", "false") == "true":
        monitoring_manager.start()
    app.run(host=config.HOST, port=config.PORT, debug=False, use_reloader=False)
