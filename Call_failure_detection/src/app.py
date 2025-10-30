"""
T-Mobile Anomaly Detection API Server

This Flask application serves as the backend API server for the T-Mobile Anomaly Detection system.
It provides endpoints for uploading and analyzing PCAP files and transactional logs, generating
reports, and managing test cases.

Key Features:
- PCAP file upload and processing
- Transactional logs upload and analysis
- Summary report generation with pagination
- Detailed error reports for test cases
- Dashboard data visualization
- Batch test case management
- Health monitoring

The application uses Gunicorn as the WSGI server and supports CORS for cross-origin requests.
It includes comprehensive logging and error handling for all operations.

Environment Requirements:
- Flask and Flask-CORS
- Gunicorn
- Pandas
- Pytz
- Custom modules: logging_config, ui_utils, db_service, imsi_fetcher

Configuration:
- Server port and other settings are loaded from config.json
- Default port is 5000 if config file is not available
"""

import json
from flask import Flask, request, jsonify
from flask_cors import CORS
from logging_config import LoggingConfig, testcase_log_context
import os
from ui_utils import (
    summary_report,
    error_description,
    dashboard_data,
    validate_for_ui_error_list_report,
)
from db_service import (
    update_status_by_file_path,
    checkTestCaseIdExists,
    checkfile,
    delete_batch_testcase_data,
    get_file_check_value,
    count_queue,
)
import multiprocessing
import gunicorn.app.base
from werkzeug.utils import secure_filename
from datetime import datetime
from imsi_fetcher import get_imsi_from_msisdn, get_msisdn_from_imsi, is_valid_imsi, is_valid_msisdn
from pcap_validation import pcap_magic_validation
import pandas as pd
import pytz

# Application setup
src_dir = os.path.abspath(os.path.dirname(__file__))
app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True)
app.config["CORS_HEADERS"] = "Content-Type"

logging_config = LoggingConfig()
logger = logging_config.setup_logger("api")

# Setup directories
netscout_folder_path = os.path.join(src_dir, "transactional_logs_analysis", "Netscout")
os.makedirs(netscout_folder_path, exist_ok=True)
logger.info(f"netscout_folder_path: {netscout_folder_path}")

# Server port from environment (fallback to 9001)
port = int(os.getenv("PORT") or os.getenv("APP_PORT") or 9001)
logger.info(f"Using port {port}")

def when_exit(server):
    """
    Gunicorn server hook called when the master process exits.
    This provides a clean point for logging the shutdown.
    """
    logger.info("Gunicorn server is shutting down. Allowing workers to finish.")

# Routes
@app.route("/health", methods=["GET"])
def health():
    """
    Health check endpoint to verify server status.
    """
    logger.info("Health endpoint accessed.")
    return jsonify({"msg": "Server up!"})


@app.route("/ui_summary_report", methods=["GET"])
def ui_summary_report():
    """
    Handles a GET request to generate a paginated UI summary report.

    Parses pagination parameters from query arguments, validates them,
    and invokes the summary report generation logic. Returns the report
    as a JSON response or an error message on failure.

    Returns:
        tuple[Response, int]: JSON response containing the summary report
        or an error message with HTTP 500 status code.
    """
    try:
        startpage = int(request.args.get("startpage"))
        limit = int(request.args.get("limit"))
        per_page = int(request.args.get("per_page"))
        validate_for_ui_error_list_report(startpage, limit, per_page)
        response = summary_report(request.args, startpage, limit, per_page)
        logger.info("UI Summary report generated successfully.")
        return response
    except Exception as e:
        logger.error(f"Error generating UI Summary report: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/upload_pcap", methods=["POST"])
def upload_pcap_file():
    """
    Handles PCAP file upload and stores associated metadata for processing.

    Accepts multipart form-data containing a `.pcap` file, test case ID, uploader information,
    comments, optional MSISDN/IMSI, timestamps, and timezone. Validates and saves the file, updates
    processing status, and performs pre-checks like duplicate file detection and timestamp conversion.

    Returns:
        tuple[Response, int]: A Flask JSON response with appropriate HTTP status code indicating
        success or failure reason.
    """
    logger.info("File upload endpoint accessed.")
    if "file" not in request.files:
        return jsonify({"error": "No file part in the request"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected for uploading"}), 400

    if not file.filename.lower().endswith(('.pcap', '.pcapng')):
        return jsonify({"error": "Selected file is not a .pcap or .pcapng"}), 400
    
    if not pcap_magic_validation(file.stream):
        return jsonify({"error": "Selected file is not a valid PCAP or PCAPNG"}), 400

    testCaseId = request.form.get("testCaseId")
    if not testCaseId:
        return jsonify({"error": "Missing testCaseId"}), 400
    
    with testcase_log_context(testCaseId):
        if checkTestCaseIdExists(testCaseId):
            timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            testCaseId = f"{testCaseId}_{timestamp}"
            logger.info(f"Test Case ID exists. Updated to: {testCaseId}")
        filename = secure_filename(file.filename)
        file_check_value = get_file_check_value()

        if file_check_value == "1":
            if checkfile(filename):
                logger.info("after File name check")
                return jsonify({"error": "File already tested"}), 409

        uploaded_by = request.form.get("uploaded_by")
        if not uploaded_by:
            return jsonify({"error": "Missing uploaded person name "}), 400

        comments = request.form.get("comments")
        if not comments:
            return jsonify({"error": "Missing comment"}), 400

        msisdn = request.form.get("msisdn") or None
        imsi = request.form.get("imsi") or None
        start_time = request.form.get("start_time") or None
        end_time = request.form.get("end_time") or None

        if imsi is None and msisdn is not None:
            if not is_valid_msisdn(msisdn):
                return jsonify({"error": "Provide valid msisdn in the request"}), 400
            imsi = get_imsi_from_msisdn(msisdn)
        elif imsi is not None and msisdn is None:
            if not is_valid_imsi(imsi):
                return jsonify({"error": "Provide valid imsi in the request"}), 400
            msisdn = get_msisdn_from_imsi(imsi)
        elif imsi is not None and msisdn is not None:
            if not is_valid_imsi(imsi):
                return jsonify({"error": "Provide valid imsi in the request"}), 400
            if not is_valid_msisdn(msisdn):
                return jsonify({"error": "Provide valid msisdn in the request"}), 400

        def is_valid_datetime(dt_str):
            try:
                datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S")
                return True
            except ValueError:
                return False

        default_tz = "UTC"
        # Try to use the given timezone, fallback to UTC if invalid
        timezone_str = request.form.get("timezone", default_tz)
        try:
            local_tz = pytz.timezone(timezone_str)
        except pytz.UnknownTimeZoneError:
            logger.warning(
                f"Unknown timezone received from UI: '{timezone_str}', falling back to UTC."
            )
            local_tz = pytz.timezone(default_tz)

        if start_time is not None:
            if not is_valid_datetime(start_time):
                return jsonify({"error": "invalid datetime format for start_time"}), 422
            else:
                start_time = (
                    pd.to_datetime(start_time).tz_localize(local_tz).astimezone(pytz.UTC)
                )
                start_time = start_time.strftime("%Y-%m-%d %H:%M:%S")

        if end_time is not None:
            if not is_valid_datetime(end_time):
                return jsonify({"error": "invalid datetime format for end_time"}), 422
            else:
                end_time = (
                    pd.to_datetime(end_time).tz_localize(local_tz).astimezone(pytz.UTC)
                )
                end_time = end_time.strftime("%Y-%m-%d %H:%M:%S")

        if start_time is not None:
            logger.info(f"start_dt from user after converting to UTC: {start_time}")
        if end_time is not None:
            logger.info(f"end_dt from user after converting to UTC: {end_time}")

        count_of_queue = count_queue()

        try:
            filename = f"{os.path.splitext(file.filename)[0]}--{testCaseId}{os.path.splitext(file.filename)[1]}"
            file_path = os.path.join(netscout_folder_path, filename)
            file.save(file_path)
            logger.info(f"File saved to: {file_path}")
            update_status_by_file_path(
                file_path,
                "queued",
                uploaded_by,
                comments,
                count_of_queue,
                imsi,
                msisdn,
                start_time,
                end_time,
                testcaseId=testCaseId,
                call_id=None,
            )
            logger.info(
                f"Inserted imsi, msisdn and timestamps from user for : {testCaseId}"
            )
            return jsonify({"message": "success"}), 200
        except Exception as e:
            logger.error(f"Error saving PCAP file: {e}")
            return jsonify(
                {"message": "File cannot be processed, ensure valid .pcap file"}
            ), 400




@app.route("/get_detailed_report", methods=["GET"])
def get_detailed_report():
    """
    Returns a detailed error report for a given TestCaseId provided as a query parameter.

    Retrieves the 'TestCaseId' from the request, invokes the error reporting logic, and returns
    the result or an error response.

    Returns:
        tuple[Response, int]: A Flask JSON response with the detailed report or error message,
        along with the HTTP status code.
    """
    try:
        TestCaseId = request.args.get("TestCaseId")
        with testcase_log_context(TestCaseId):
            if not TestCaseId:
                return jsonify({"error": "Missing TestCaseId"}), 400

            response = error_description(TestCaseId)
            return response
    except Exception as e:
        logger.error(f"Error generating detailed report: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/ui_dashboard", methods=["GET"])
def ui_dashboard():
    """
    Returns UI dashboard data based on an optional number of nodes parameter.

    Parses the 'number_of_nodes' query parameter (defaults to 5 if not provided), fetches
    dashboard data accordingly, and returns it in a JSON response.

    Returns:
        tuple[Response, int]: A Flask JSON response containing dashboard data or an error
        message, along with the corresponding HTTP status code.
    """
    try:
        number_of_nodes = int(request.args.get("number_of_nodes", 5))
        response = dashboard_data(number_of_nodes)
        logger.info("UI dashboard data generated successfully.")
        return response
    except Exception as e:
        logger.error(f"Error generating UI dashboard: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/remove_testcase_batch", methods=["DELETE"])
def remove_testcase_batch():
    """
    Delete test case data in batch for the provided comma-separated testCaseIds.

    Retrieves the 'testCaseIds' query parameter, deletes corresponding records using
    `delete_batch_testcase_data`, and returns a JSON response indicating success or failure.

    Returns:
        tuple[Response, int]: A Flask JSON response with a message and status code depending on the outcome.
    """
    testCaseIds = request.args.get("testCaseIds")
    if not testCaseIds:
        logger.error("No testCaseIds provided for deletion.")
        return jsonify({"error": "Missing testCaseIds parameter"}), 400

    try:
        testCaseId_list = testCaseIds.split(",")
        result, deleted_ids = delete_batch_testcase_data(testCaseId_list)
        if result:
            return jsonify(
                {
                    "message": "Test data successfully deleted",
                    "deletedTestCaseIds": deleted_ids,
                }
            ), 200
        else:
            return jsonify(
                {
                    "message": "No test data found or already deleted",
                    "deletedTestCaseIds": deleted_ids,
                }
            ), 404
    except Exception as e:
        logger.error(f"Error deleting test data: {e}")
        return jsonify({"error": "Server error"}), 500


# Custom Gunicorn Application
class StandaloneApplication(gunicorn.app.base.BaseApplication):
    def __init__(self, application, options=None):
        self.options = options or {}
        self.application = application
        super().__init__()

    def load_config(self):
        config = {
            key: value
            for key, value in self.options.items()
            if key in self.cfg.settings and value is not None
        }
        for key, value in config.items():
            self.cfg.set(key.lower(), value)

    def load(self):
        return self.application


if __name__ == "__main__":
    # Determine the number of workers (keep small by default)
    num_workers = int(os.getenv("GUNICORN_WORKERS") or 1)
    options = {
        "bind": f"0.0.0.0:{port}",
        "workers": num_workers,
        "timeout": int(os.getenv("GUNICORN_TIMEOUT") or 60),
        "graceful_timeout": int(os.getenv("GUNICORN_GRACEFUL_TIMEOUT") or 30),
        # Note: when_exit is not a standard Gunicorn setting; will be ignored if unsupported.
        "when_exit": when_exit,
    }
    StandaloneApplication(app, options).run()
