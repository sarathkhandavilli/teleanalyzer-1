import os
import json
import logging
import logging.handlers
from datetime import datetime
import threading
from contextlib import contextmanager

# 1. Using threading.local() to store context information
log_context = threading.local()

# 2. Custom filter to inject the testcaseid into the log record
class ContextFilter(logging.Filter):
    """
    This filter injects the testcaseid from the log_context into the log record.
    """

    def filter(self, record):
        # Get the testcaseid from the context, default to 'N/A' if not set
        record.testcaseid = getattr(log_context, "testcaseid", "N/A")
        return True

# 3. Helper functions and context manager to set/clear the context
def set_testcase_id(testcase_id):
    """Sets the testcaseid for the current thread."""
    if testcase_id:
        log_context.testcaseid = testcase_id

def clear_testcase_id():
    """Clears the testcaseid from the current thread."""
    if hasattr(log_context, "testcaseid"):
        del log_context.testcaseid

@contextmanager
def testcase_log_context(testcase_id):
    """A context manager to automatically set and clear the testcaseid."""
    set_testcase_id(testcase_id)
    try:
        yield
    finally:
        clear_testcase_id()

class LoggingConfig:
    def __init__(self):
        self.src_dir = os.path.dirname(os.path.abspath(__file__))
        # self.hostname = os.uname().nodename
        self.hostname = "localhost"
        self.log_folder = os.path.join(self.src_dir, "app_logs")
        os.makedirs(self.log_folder, exist_ok=True)

        self.environment = self._get_environment()
        self._configured = False

    def _get_environment(self):
        """Read environment from config.json"""
        config_path = os.path.join(
            self.src_dir, "transactional_logs_analysis", "config.json"
        )
        try:
            with open(config_path, "r") as f:
                config = json.load(f)
                env = config.get("environment", "dev").lower()
                if env not in ["dev", "staging", "production"]:
                    logging.warning(
                        f"Invalid environment '{env}' in config.json. Using 'dev'"
                    )
                    return "dev"
                return env
        except Exception as e:
            logging.warning(
                f"Failed to read environment from config.json: {e}. Using 'dev'"
            )
            return "dev"

    def setup_logger(self, service_name=None):
        """Configure logging with environment-specific settings and return named logger"""
        if not self._configured:
            self._configure_root_logger()
        return logging.getLogger(service_name)

    def _configure_root_logger(self):
        """Configure the root logger with handlers and formatters"""
        log_levels = {
            "dev": logging.DEBUG,
            "staging": logging.INFO,
            "production": logging.INFO,
        }
        retention_days = {"dev": 30, "staging": 60, "production": 90}

        base_log_filename = os.path.join(
            self.log_folder, f"application_{self.hostname}.log"
        )

        # 4. Adding %(testcaseid)s to the log format string
        formatter = logging.Formatter(
            fmt="%(asctime)s - %(levelname)s - [%(testcaseid)s] - PID:%(process)d - TID:%(thread)d - [%(name)s:%(lineno)d] - %(funcName)s - %(pathname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = logging.handlers.TimedRotatingFileHandler(
            filename=base_log_filename,
            when="midnight",
            interval=1,
            backupCount=retention_days[self.environment],
        )
        file_handler.setFormatter(formatter)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)

        # 5. Adding the custom filter to the handlers
        context_filter = ContextFilter()
        file_handler.addFilter(context_filter)
        console_handler.addFilter(context_filter)

        root_logger = logging.getLogger()
        root_logger.setLevel(log_levels[self.environment])
        root_logger.handlers.clear()
        root_logger.addHandler(file_handler)
        if self.environment == "dev":
            root_logger.addHandler(console_handler)

        self._configured = True