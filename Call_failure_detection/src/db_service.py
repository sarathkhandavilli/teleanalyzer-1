"""
Database Service Module for T-Mobile Anomaly Detection System

This module provides database connectivity and operations for the T-Mobile Anomaly Detection system.
It handles all database interactions including connection pooling, data insertion, updates, and queries
across multiple tables in the system.

Key Features:
- Connection pooling for efficient database resource management
- CRUD operations for test cases and analysis results
- Transactional logging and error tracking
- Status management for processing queue
- IMSI/MSISDN data handling
- Call details and test case management

Database Tables:
- call_summary: Stores test case summaries and processing status
- analysis_details: Contains detailed analysis results
- call_details: Tracks call-specific information and RCA reports
- test_case_details: Maintains test case metadata
- transactional_log: Records system transactions and operations
- config_variables: Stores system configuration parameters

Dependencies:
- mysql-connector-python: For MySQL database connectivity
- pandas: For data manipulation and DataFrame operations
- numpy: For numerical operations
- logging_config: Custom logging configuration

Configuration:
- Database credentials are loaded from db_credentials.json
- Table names and other settings are loaded from config.json
- Uses connection pooling with configurable pool size
"""

from logging_config import LoggingConfig
import mysql.connector
from mysql.connector import Error
from mysql.connector import pooling
from contextlib import contextmanager
import os
from datetime import datetime
import json
import numpy as np
import pandas as pd
import time

script_dir = os.path.dirname(__file__)

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("db_service")

# Read configuration from config.json
config_path = os.path.join(script_dir, "transactional_logs_analysis", "config.json")
try:
    with open(config_path) as config_file:
        config = json.load(config_file)
    analysis_details_table = config.get("analysis_details_table", "analysis_details_new")
    pool_size = config.get("db_pool_size", 5)  # Default to 5 if not specified
    logger.info(f"Loaded configuration, using analysis_details_table {analysis_details_table}, pool_size {pool_size}")
except Exception as e:
    logger.warning(f"Could not load config.json: {e}. Using default analysis_details_table 'analysis_details_new' and pool_size 5")
    analysis_details_table = "analysis_details_new"
    pool_size = 5

DB_CREDENTIALS_FILE = os.getenv("DB_CREDENTIALS_JSON")

def load_db_config():
    """
    Load database configuration from environment variables or JSON file.

    Priority:
    1) Environment variables DB_HOST, DB_PORT, DB_USER, DB_PASS, DB_NAME
    2) JSON file specified by DB_CREDENTIALS_JSON
    3) JSON file at ./config/db_credentials.json
    4) Legacy JSON file at ./transactional_logs_analysis/db_credentials.json
    """
    # 1) Env vars first
    env_host = os.getenv("DB_HOST")
    env_user = os.getenv("DB_USER")
    env_pass = os.getenv("DB_PASS")
    env_name = os.getenv("DB_NAME")
    env_port = os.getenv("DB_PORT")
    if env_host and env_user and env_pass and env_name:
        try:
            port = int(env_port) if env_port else 3306
        except ValueError:
            logger.warning(f"Invalid DB_PORT '{env_port}', defaulting to 3306")
            port = 3306
        return {
            "host": env_host,
            "user": env_user,
            "password": env_pass,
            "database": env_name,
            "port": port,
        }

    # 2-4) Try JSON files
    candidate_paths = []
    if DB_CREDENTIALS_FILE:
        candidate_paths.append(DB_CREDENTIALS_FILE)
    candidate_paths.append(os.path.join(script_dir, "config", "db_credentials.json"))
    candidate_paths.append(os.path.join(script_dir, "transactional_logs_analysis", "db_credentials.json"))

    for path in candidate_paths:
        try:
            if os.path.exists(path):
                with open(path, "r") as f:
                    credentials = json.load(f)
                cfg = credentials.get("database") or credentials
                # Normalize/ensure types
                if isinstance(cfg.get("port"), str):
                    try:
                        cfg["port"] = int(cfg["port"]) if cfg.get("port") else 3306
                    except ValueError:
                        logger.warning(f"Invalid port in credentials file '{path}', defaulting to 3306")
                        cfg["port"] = 3306
                return cfg
        except Exception as e:
            logger.warning(f"Failed reading DB credentials from {path}: {e}")

    raise FileNotFoundError(
        "Database configuration not found. Set DB_HOST/DB_USER/DB_PASS/DB_NAME env vars or provide a JSON file via DB_CREDENTIALS_JSON or ./config/db_credentials.json."
    )

# Resolve DB config now
try:
    db_config = load_db_config()
    logger.info("Database configuration loaded successfully.")
except FileNotFoundError as e:
    logger.critical(str(e))
    raise

# Connection Pooling
connection_pool = None

def initialize_db_pool(pool_size=pool_size):
    """
    Initializes the database connection pool.

    Args:
        pool_size (int): Number of connections in the pool.
    """
    global connection_pool
    if connection_pool is None:
        logger.info(f"Initializing database connection pool with size {pool_size}...")
        try:
            connection_pool = mysql.connector.pooling.MySQLConnectionPool(
                pool_name="worker_pool",
                pool_size=pool_size,
                pool_reset_session=True,
                **db_config
            )
            logger.info("Database connection pool initialized successfully.")
        except Exception as e:
            logger.error(f"Failed to initialize database connection pool: {str(e)}", exc_info=True)
            raise

# Initialize the pool at module load time
initialize_db_pool(pool_size=pool_size)

@contextmanager
def get_db_connection(retries=3, delay=2):
    """
    Context manager for safe db connection handling with retries.

    Args:
        retries (int): Number of retry attempts for acquiring a connection.
        delay (int): Delay in seconds between retries.

    Yields:
        connection: A MySQL connection object.
    """
    global connection_pool
    if connection_pool is None:
        logger.critical("Database connection pool is not initialized. Initializing now...")
        initialize_db_pool(pool_size=pool_size)
    
    connection = None
    last_exception = None

    for attempt in range(retries):
        try:
            connection = connection_pool.get_connection()
            logger.info("Acquired DB connection from pool")
            break
        except mysql.connector.errors.PoolError as e:
            last_exception = e
            if attempt < retries - 1:
                logger.warning(f"Pool exhausted. Retrying in {delay}s... ({attempt + 1}/{retries})")
                time.sleep(delay)
            else:
                logger.error(f"DB connection failed after {retries} retries. Pool exhausted.")
                raise last_exception

    try:
        yield connection
    finally:
        if connection and connection.is_connected():
            connection.close()
            logger.info("Released DB connection back to pool")

@contextmanager
def get_cursor(connection, **kwargs):
    """
    Context manager for MySQL cursor that supports optional arguments like
    dictionary=True, buffered=True, etc.

    Args:
        connection: MySQL connection object.
        **kwargs: Optional cursor arguments (e.g., dictionary=True).

    Yields:
        cursor: A MySQL cursor object.
    """
    cursor = connection.cursor(**kwargs)
    try:
        yield cursor
    finally:
        cursor.close()

def insert_dataframe_to_mysql(df):
    """
    Inserts the provided DataFrame into the MySQL database.

    Args:
        df (pandas.DataFrame): The DataFrame containing the data to be inserted.

    Returns:
        None
    """
    if df.empty:
        logger.warning("The provided DataFrame is empty. Nothing to insert.")
        return
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                cols = ",".join([str(i) for i in df.columns.tolist()])
                df = df.replace({np.nan: None})
                df = df.astype(str)
                df = df.applymap(lambda x: str(x) if not pd.isnull(x) else "NA")
                for i, row in df.iterrows():
                    sql = f"INSERT INTO {analysis_details_table} ({cols}) VALUES ({'%s, ' * (len(row) - 1)}%s)"
                    cursor.execute(sql, tuple(row))
                connection.commit()
                logger.info("Anomaly DataFrame inserted successfully.")
    except Exception as e:
        logger.error(f"Failed to insert dataframe: {str(e)}", exc_info=True)

def update_status_by_trans_file_path(
    file_path, Status, uploaded_by, comments, count_of_queue, testcaseId="default"
):
    """
    Updates the status of a record in the `call_summary` table based on the file path.

    Args:
        file_path (str): The file path associated with the record.
        Status (str): The new status to be set.
        uploaded_by (str): The name of the person who uploaded the file.
        comments (str): Additional comments.
        count_of_queue (int): The count of items in the queue.
        testcaseId (str, optional): The test case ID. Defaults to 'default'.

    Returns:
        int: The ID of the updated row.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if testcaseId and testcaseId != "default":
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue)
                    VALUES (%s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        testcaseId,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                    )
                else:
                    Testcaseid = get_unique_testcaseid("default")
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue)
                    VALUES (%s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        Testcaseid,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                    )

                cursor.execute(stm, params)
                connection.commit()
                last_id = cursor.lastrowid
                logger.info(f"Status updated to '{Status}' for file: {file_path}")
                return last_id
    except Exception as e:
        logger.error(f"Error in update_status_by_trans_file_path: {str(e)}", exc_info=True)

def update_analysis_results(report, last_id):
    """
    Updates the analysis results in the `call_summary` table.

    Args:
        report (str): The detailed report to be updated.
        last_id (int): The ID of the record to be updated.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET detailed_report=%s, 
                Status = 'completed'
                WHERE ID = %s
                """
                cursor.execute(stm, (report, last_id))
                connection.commit()
                logger.info(f"Updated analysis report for ID: {last_id}")
    except Exception as e:
        logger.error(f"Error in update_analysis_results: {str(e)}", exc_info=True)

def insert_analysis_results(file_path, results, last_id):
    """
    Inserts analysis results into the `call_summary` table based on the provided results.

    Args:
        file_path (str): The file path associated with the analysis results.
        results (dict): A dictionary containing the analysis results.
        last_id (int): The ID of the row to be updated.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if not results.get("IM放下IMSI"):
                    stm = """
                    UPDATE call_summary
                    SET Protocol = %s, Node = %s, score=%s, error_details=%s, detailed_report=%s, 
                    Status = 'completed', position_weight=%s, protocol_weight=%s, cascade_penalty=%s, 
                    final_score=%s, call_id=%s, process_in_queue=%s
                    WHERE TestCaseId = %s
                    """
                    params = (
                        results["Protocol"],
                        results["Node"],
                        results["score"],
                        results["error_details"],
                        results["report"],
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        results["call_id"],
                        0,
                        results["TestCaseId"],
                    )
                else:
                    stm = """
                    UPDATE call_summary
                    SET TestCaseId = %s, Timestamp = %s, Protocol = %s, Node = %s, MSISDN = %s,
                    IMSI = %s, score=%s, error_details=%s, detailed_report=%s, Status = 'completed',
                    position_weight=%s, protocol_weight=%s, cascade_penalty=%s, final_score=%s, call_id=%s, process_in_queue=%s
                    WHERE TestCaseId = %s
                    """
                    params = (
                        results["TestCaseId"],
                        results["Timestamp"],
                        results["Protocol"],
                        results["Node"],
                        results["MSISDN"],
                        results["IMSI"],
                        results["score"],
                        results["error_details"],
                        results["report"],
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        results["call_id"],
                        0,
                        results["TestCaseId"],
                    )

                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"Analysis results inserted for file: {file_path}")
    except Exception as e:
        logger.error(f"Error in insert_analysis_results: {str(e)}", exc_info=True)

def insert_analysis_results_pcap(call_id, results):
    """
    Inserts analysis results into the `call_summary` table based on the provided results.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        results (dict): A dictionary containing the analysis results.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if not results.get("IMSI"):
                    stm = """
                    UPDATE call_summary
                    SET Protocol = %s, Node = %s, score=%s, error_details=%s, detailed_report=%s, 
                    Status = 'completed', position_weight=%s, protocol_weight=%s, cascade_penalty=%s, final_score=%s, process_in_queue=%s
                    WHERE call_id = %s
                    """
                    params = (
                        results["Protocol"],
                        results["Node"],
                        results["score"],
                        results["error_details"],
                        results["report"],
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        0,
                        call_id,
                    )
                else:
                    stm = """
                    UPDATE call_summary
                    SET TestCaseId = %s, Timestamp = %s, Protocol = %s, Node = %s, MSISDN = %s,
                    IMSI = %s, score=%s, error_details=%s, detailed_report=%s, Status = 'completed',
                    position_weight=%s, protocol_weight=%s, cascade_penalty=%s, final_score=%s, process_in_queue=%s
                    WHERE call_id = %s
                    """
                    params = (
                        results["TestCaseId"],
                        results["Timestamp"],
                        results["Protocol"],
                        results["Node"],
                        results["MSISDN"],
                        results["IMSI"],
                        results["score"],
                        results["error_details"],
                        results["report"],
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        0,
                        call_id,
                    )

                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"Analysis results inserted for call_id: {call_id}")
    except Exception as e:
        logger.error(f"Error in insert_analysis_results for call_id: {call_id} : {str(e)}", exc_info=True)

def insert_new_analysis_results(file_path, results):
    """
    Inserts new analysis results into the `call_summary` table.

    Args:
        file_path (str): The file path associated with the analysis results.
        results (dict): A dictionary containing the analysis results.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if not results.get("IMSI"):
                    stm = """
                    INSERT INTO call_summary (TestCaseId, score, Protocol, Node, error_details, 
                    detailed_report, Status, file_path, position_weight, protocol_weight, 
                    cascade_penalty, final_score, uploaded_by, comments, process_in_queue, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """
                    params = (
                        results["TestCaseId"],
                        results["score"],
                        results["Protocol"],
                        results["Node"],
                        results["error_details"],
                        results["report"],
                        "completed",
                        file_path,
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        results["uploaded_by"],
                        results["comments"],
                        0,
                        results.get("call_id", None),
                    )
                else:
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Timestamp, MSISDN, IMSI, Protocol, 
                    Node, score, error_details, detailed_report, Status, file_path, 
                    position_weight, protocol_weight, cascade_penalty, final_score, 
                    Start, End, uploaded_by, comments, process_in_queue, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """
                    params = (
                        results["TestCaseId"],
                        results["Timestamp"],
                        results["MSISDN"],
                        results["IMSI"],
                        results["Protocol"],
                        results["Node"],
                        results["score"],
                        results["error_details"],
                        results["report"],
                        "completed",
                        file_path,
                        results["position_weight"],
                        results["protocol_weight"],
                        results["cascade_penalty"],
                        results["final_score"],
                        results["start"],
                        results["end"],
                        results["uploaded_by"],
                        results["comments"],
                        0,
                        results.get("call_id", None),
                    )

                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"New analysis results inserted for file: {file_path}")
    except Exception as e:
        logger.error(f"Error in insert_new_analysis_results: {str(e)}", exc_info=True)

def checkTestCaseIdExists(testCaseId):
    """
    Checks if a specific TestCaseId exists in the `call_summary` table.

    Args:
        testCaseId (str): The TestCaseId to check.

    Returns:
        bool: True if the TestCaseId exists in the table, otherwise False.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = f"""
                    select count(*) from call_summary where TestCaseId='{testCaseId}'
                """
                cursor.execute(stm)
                testcaseids = cursor.fetchall()
                return testcaseids[0][0] > 0
    except Exception as e:
        logger.error(f"Error checking test case ID existence: {e}")
        return False

def fetch_flag_value():
    """
    Fetches the value of the `LLM_Flag` from the `config_variables` table.

    Returns:
        int: The value of the `LLM_Flag` (0 or 1).
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                cursor.execute(
                    "SELECT value FROM config_variables WHERE `key` = 'LLM_Flag';"
                )
                result = cursor.fetchone()
                return int(result[0]) if result else 0
    except Exception as e:
        logger.error(f"Error fetching LLM_Flag value: {e}")
        return 0

def update_status(
    Status, testcaseId=None, row_id=None, count_of_queue=None, error_details=None
):
    """
    Updates the status of a record in the `call_summary` table using either TestCaseId or row_id.

    Args:
        Status (str): The status to update the record with.
        testcaseId (str, optional): The TestCaseId of the record to update. Defaults to None.
        row_id (int, optional): The row ID of the record to update. Defaults to None.
        count_of_queue (int, optional): The number of items in the queue to update. Defaults to None.
        error_details (str, optional): Error details to update the record with. Defaults to None.

    Returns:
        int or None: The ID of the updated row, or None if no row was updated.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                count_of_queue = count_of_queue if count_of_queue is not None else 0
                updated_id = None

                if testcaseId:
                    if error_details:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, error_details = %s
                        WHERE TestCaseId = %s;
                        """
                        cursor.execute(
                            stm, (Status, count_of_queue, error_details, testcaseId)
                        )
                    else:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s
                        WHERE TestCaseId = %s;
                        """
                        cursor.execute(stm, (Status, count_of_queue, testcaseId))
                    connection.commit()
                    if cursor.rowcount > 0:
                        select_stm = (
                            "SELECT ID FROM call_summary WHERE TestCaseId = %s;"
                        )
                        cursor.execute(select_stm, (testcaseId,))
                        updated_id = cursor.fetchone()[0]
                        logger.info(
                            f"Status updated for TestCaseId: {testcaseId}. ID: {updated_id}"
                        )
                    else:
                        logger.info(f"No record found with TestCaseId: {testcaseId}")
                elif row_id:
                    if error_details:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, error_details = %s
                        WHERE ID = %s;
                        """
                        cursor.execute(
                            stm, (Status, count_of_queue, error_details, row_id)
                        )
                    else:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s
                        WHERE ID = %s;
                        """
                        cursor.execute(stm, (Status, count_of_queue, row_id))
                    connection.commit()
                    if cursor.rowcount > 0:
                        select_stm = "SELECT ID FROM call_summary WHERE ID = %s;"
                        cursor.execute(select_stm, (row_id,))
                        updated_id = cursor.fetchone()[0]
                        logger.info(f"Status updated for ID: {row_id}")
                    else:
                        logger.info(f"No record found with ID: {row_id}")
                else:
                    logger.warning("No TestCaseId or row_id provided for update.")
                return updated_id
    except Exception as e:
        logger.error(f"Error updating status: {e}")

def update_status_for_call_id(
    call_id,
    Status,
    error_details=None,
):
    """
    Updates the status of a record in the `call_summary` table using call_id.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        Status (str): The status to update the record with.
        error_details (str, optional): Error details to update the record with. Defaults to None.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    logger.info(f"update_status_for_call_id({call_id=}, {Status=}, {error_details=})")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET Status = %s, error_details = %s
                WHERE call_id = %s;
                """
                cursor.execute(stm, (Status, error_details, call_id))
                connection.commit()
                updated_count = cursor.rowcount
                logger.info(
                    f"Updated records: {updated_count} as {Status} for {call_id=}"
                )
    except Exception as e:
        logger.error(f"Error updating status for {call_id=} : {e}", exc_info=True)

def checkfile(file_name):
    """
    Checks if a file with the given file name exists in the `call_summary` table.

    Args:
        file_name (str): The file name to check.

    Returns:
        bool: True if the file exists, otherwise False.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                base_name = os.path.splitext(file_name)[0]
                stm = """
                    SELECT file_path 
                    FROM call_summary 
                    WHERE file_path LIKE %s OR file_path LIKE %s;
                """
                cursor.execute(stm, (f"%{file_name}%", f"%{base_name}--%"))
                result = cursor.fetchall()
                return bool(result)
    except Exception as e:
        logger.error(f"Error checking file existence: {e}")
        return False

def get_file_check_value():
    """
    Fetches the value of the `file_check` configuration variable from the database.

    Returns:
        str or None: The value of the `file_check` configuration variable, or None if it does not exist.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                query = "SELECT value FROM config_variables WHERE `key` = 'file_check';"
                cursor.execute(query)
                result = cursor.fetchone()
                return result[0] if result else None
    except Exception as e:
        logger.error(f"Error fetching file_check value: {e}")

def delete_batch_testcase_data(testCaseIds):
    """
    Deletes entries from the `call_summary` and `analysis_details_new` tables based on the given list of TestCaseIds.

    Args:
        testCaseIds (list): A list of TestCaseIds whose associated data will be deleted.

    Returns:
        tuple: A tuple containing:
            - success (bool): True if any records were deleted, otherwise False.
            - deleted_ids (list): A list of TestCaseIds that were successfully deleted.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                cursor.execute("SET SQL_SAFE_UPDATES = 0;")
                placeholders = ", ".join(["%s"] * len(testCaseIds))
                fetch_ids_stm = f"SELECT TestCaseId FROM call_summary WHERE TestCaseId IN ({placeholders});"
                cursor.execute(fetch_ids_stm, testCaseIds)
                ids_to_delete = cursor.fetchall()
                fetched_ids = [id_tuple[0] for id_tuple in ids_to_delete]
                if not fetched_ids:
                    return False, []
                delete_analysis_stm = f"DELETE FROM analysis_details_new WHERE TestCaseId IN ({placeholders});"
                cursor.execute(delete_analysis_stm, testCaseIds)
                analysis_deleted = cursor.rowcount
                delete_summary_stm = (
                    f"DELETE FROM call_summary WHERE TestCaseId IN ({placeholders});"
                )
                cursor.execute(delete_summary_stm, testCaseIds)
                summary_deleted = cursor.rowcount
                connection.commit()
                success = analysis_deleted > 0 or summary_deleted > 0
                logger.info(
                    f"Deleted {summary_deleted} summary and {analysis_deleted} analysis records."
                )
                cursor.execute("SET SQL_SAFE_UPDATES = 1;")
                return success, fetched_ids
    except Exception as e:
        logger.error(f"Error during batch delete: {e}")
        return False, []

def count_queue():
    """
    Counts the number of records in the `call_summary` table that are in the 'queued' status.

    Returns:
        int: The number of queued records.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = f"""
                    SELECT COUNT(*) AS queued_count
                    FROM call_summary
                    WHERE Status = 'queued';
                """
                cursor.execute(stm)
                result = cursor.fetchone()
                return result[0] if result else 0
    except Exception as e:
        logger.error(f"Error counting queued items: {e}")
        return 0

def update_testcase_id(new_testcase_id, row_id):
    """
    Updates the `TestCaseId` in the `call_summary` table for the given row ID.

    Args:
        new_testcase_id (list or str): The new TestCaseId value. If it's a list,
            it will be converted into a JSON string.
        row_id (int or str): The row ID of the record to be updated.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if isinstance(new_testcase_id, list):
                    new_testcase_id = json.dumps(new_testcase_id)
                stm = "UPDATE call_summary SET TestCaseId = %s WHERE ID = %s;"
                cursor.execute(stm, (new_testcase_id, int(row_id)))
                connection.commit()
                logger.info(f"Updated TestCaseId to {new_testcase_id} for ID {row_id}")
    except Exception as e:
        logger.error(f"Error updating TestCaseId: {e}")

def get_unique_testcaseid(testCaseId):
    """
    Generates a unique TestCaseId by checking if the base TestCaseId already exists.
    If it exists, it appends a numeric suffix to create a new unique ID.

    Args:
        testCaseId (str): The base TestCaseId.

    Returns:
        str: A unique TestCaseId.
    """
    try:
        testCaseId = str(testCaseId)
        logger.info(f"Attempting to generate unique TestCaseId for: {testCaseId}")
        with get_db_connection() as connection:
            logger.debug("Database connection established successfully.")
            with get_cursor(connection) as cursor:
                stm = "SELECT TestCaseId FROM call_summary WHERE TestCaseId LIKE %s ORDER BY ID DESC;"
                cursor.execute(stm, (f"{testCaseId}%",))
                results = cursor.fetchall()
                if not results:
                    logger.info(f"No existing TestCaseId found. Returning base TestCaseId: {testCaseId}")
                    return testCaseId
                suffixes = []
                for result in results:
                    latest_testCaseId = result[0]
                    if isinstance(latest_testCaseId, str):
                        if "_" in latest_testCaseId:
                            base_id, suffix = latest_testCaseId.rsplit("_", 1)
                            if suffix.isdigit() and base_id == testCaseId:
                                suffixes.append(int(suffix))
                        elif latest_testCaseId == testCaseId:
                            suffixes.append(0)
                if not suffixes:
                    logger.info(f"No suffixes found for {testCaseId}. Returning base TestCaseId.")
                    return testCaseId
                highest_suffix = max(suffixes)
                logger.info(f"Highest suffix found: {highest_suffix}")
                new_suffix = highest_suffix + 1
                logger.info(f"Generated new suffix: {new_suffix} for TestCaseId: {testCaseId}")
                return f"{testCaseId}_{new_suffix}"
    except Exception as e:
        logger.error(f"Error generating unique test case ID: {e}")
        return testCaseId

def log_transaction_to_db(data, status="success"):
    """
    Inserts a record into the transactional_log table. The TestcaseId column
    will store a JSON array of IDs (for example, "[5834350, 5834385]").

    Args:
        data (dict): Contains keys 'TestcaseId', 'report_name', and 'data'.
        status (str, optional): A string indicating the status (e.g., 'PASS' or 'FAIL').

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                testcase_id = data["TestcaseId"]
                if isinstance(testcase_id, list):
                    testcase_id = json.dumps(testcase_id)
                else:
                    testcase_id = str(testcase_id)
                report_name = data["report_name"][:255]
                query = "INSERT INTO transactional_log (TestcaseId, status, report_name, data, created_date) VALUES (%s, %s, %s, %s, NOW())"
                cursor.execute(
                    query, (testcase_id, status, report_name, json.dumps(data["data"]))
                )
                connection.commit()
                logger.info(f"Inserted transaction log into database with status: {status}")
    except Exception as e:
        logger.error(f"Error inserting into DB: {e}")

def insert_analysis_results_empty_node(file_path, results, last_id):
    """
    Inserts analysis results into the `call_summary` table based on the provided results.

    Args:
        file_path (str): The file path associated with the analysis results.
        results (dict): A dictionary containing the analysis results.
        last_id (int): The ID of the row to be updated.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                    UPDATE call_summary
                    SET Timestamp = %s, MSISDN = %s,
                    IMSI = %s, error_details=%s, detailed_report=%s, Status = 'completed', call_id=%s, process_in_queue=%s
                    WHERE TestCaseId = %s
                    """
                params = (
                    results["Timestamp"],
                    results["MSISDN"],
                    results["IMSI"],
                    results["error_details"],
                    results["report"],
                    results.get("call_id"),
                    0,
                    results["TestCaseId"],
                )
                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"Analysis results inserted for file for empty node: {file_path}")
    except Exception as e:
        logger.error(f"Error in insert_analysis_results: {str(e)}", exc_info=True)

def update_status_error(
    Status,
    testcaseId=None,
    row_id=None,
    count_of_queue=None,
    error_details=None,
    imsi=None,
    msisdn=None,
    timestamp=None,
):
    """
    Updates the status of a record in the `call_summary` table using either TestCaseId or row_id.

    Args:
        Status (str): The status to update the record with.
        testcaseId (str, optional): The TestCaseId of the record to update. Defaults to None.
        row_id (int, optional): The row ID of the record to update. Defaults to None.
        count_of_queue (int, optional): The number of items in the queue to update. Defaults to None.
        error_details (str, optional): Error details to update the record with. Defaults to None.
        imsi (str, optional): IMSI value to update. Defaults to None.
        msisdn (str, optional): MSISDN value to update. Defaults to None.
        timestamp (str, optional): Timestamp to update. Defaults to None.

    Returns:
        int or None: The ID of the updated row, or None if no row was updated.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                count_of_queue = count_of_queue if count_of_queue is not None else 0
                updated_id = None
                if testcaseId:
                    if error_details:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, error_details = %s, MSISDN = %s, IMSI = %s, Timestamp = %s
                        WHERE TestCaseId = %s;
                        """
                        cursor.execute(
                            stm,
                            (
                                Status,
                                count_of_queue,
                                error_details,
                                msisdn,
                                imsi,
                                timestamp,
                                testcaseId,
                            ),
                        )
                    else:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, MSISDN = %s, IMSI = %s, Timestamp = %s
                        WHERE TestCaseId = %s;
                        """
                        cursor.execute(
                            stm,
                            (
                                Status,
                                count_of_queue,
                                msisdn,
                                imsi,
                                timestamp,
                                testcaseId,
                            ),
                        )
                    connection.commit()
                    if cursor.rowcount > 0:
                        select_stm = (
                            "SELECT ID FROM call_summary WHERE TestCaseId = %s;"
                        )
                        cursor.execute(select_stm, (testcaseId,))
                        updated_id = cursor.fetchone()[0]
                        logger.info(
                            f"Status updated for TestCaseId: {testcaseId}. ID: {updated_id}"
                        )
                    else:
                        logger.info(f"No record found with TestCaseId: {testcaseId}")
                elif row_id:
                    updated_id = row_id
                    if error_details:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, error_details = %s, MSISDN = %s, IMSI = %s, Timestamp = %s
                        WHERE ID = %s;
                        """
                        cursor.execute(
                            stm,
                            (
                                Status,
                                count_of_queue,
                                error_details,
                                msisdn,
                                imsi,
                                timestamp,
                                row_id,
                            ),
                        )
                    else:
                        stm = """
                        UPDATE call_summary
                        SET Status = %s, process_in_queue = %s, MSISDN = %s, IMSI = %s, Timestamp = %s
                        WHERE ID = %s;
                        """
                        cursor.execute(
                            stm,
                            (Status, count_of_queue, msisdn, imsi, timestamp, row_id),
                        )
                    connection.commit()
                else:
                    logger.warning("No TestCaseId or row_id provided for update.")
                return updated_id
    except Exception as e:
        logger.error(f"Error updating status: {e}")

def update_status_by_file_path(
    file_path,
    Status,
    uploaded_by,
    comments,
    count_of_queue,
    imsi,
    msisdn,
    start_time,
    end_time,
    testcaseId="default",
    call_id=None,
):
    """
    Update the status of a record in the `call_summary` table based on the file path.

    Args:
        file_path (str): The file path associated with the record.
        Status (str): The new status to be set.
        uploaded_by (str): The name of the person who uploaded the file.
        comments (str): Additional comments about the upload.
        count_of_queue (int): The number of items in the queue at the time of update.
        imsi (str): The IMSI associated with the record.
        msisdn (str): The MSISDN associated with the record.
        start_time (str): The start time of the operation or test case.
        end_time (str): The end time of the operation or test case.
        testcaseId (str, optional): The test case identifier. Defaults to 'default'.
        call_id (int, optional): An optional call ID for tracking request context.

    Returns:
        int or None: The ID of the updated row, or None if no record was updated.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if testcaseId and testcaseId != "default":
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue, IMSI, MSISDN, Start, End, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        testcaseId,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        call_id,
                    )
                else:
                    Testcaseid = get_unique_testcaseid("default")
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue, IMSI, MSISDN, Start, End, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        Testcaseid,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        call_id,
                    )
                cursor.execute(stm, params)
                connection.commit()
                last_id = cursor.lastrowid
                logger.info(f"Status updated to '{Status}' for file: {file_path}")
                return last_id
    except Exception as e:
        logger.error(f"Error in update_status_by_file_path: {str(e)}", exc_info=True)

def get_imsi_start_end_time(Testcaseid):
    """
    Retrieve IMSI, Start time, End time, and MSISDN from the `call_summary` table for the given Testcase ID.

    Args:
        Testcaseid (str): The test case identifier used to query the database.

    Returns:
        Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
            A tuple containing IMSI, Start time, End time, and MSISDN if found;
            otherwise, a tuple of four None values.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                logger.info(f"Querying for Testcaseid: {Testcaseid}")
                stm = """
                    SELECT IMSI, Start, End, MSISDN
                    FROM call_summary
                    WHERE TestCaseId = %s LIMIT 1;
                """
                cursor.execute(stm, (Testcaseid,))
                result = cursor.fetchone()
                logger.info(f"imsi result: {result}")
                if result:
                    return result[0], result[1], result[2], result[3]
                else:
                    logger.warning(f"No data found for Testcaseid: {Testcaseid}")
                    return None, None, None, None
    except Exception as e:
        logger.error(
            f"Error while fetching imsi, start and end time: {e}", exc_info=True
        )
        return None, None, None, None

def update_comments(call_id, comments):
    """
    Updates the Comments of a record in the `call_details` table using call_id.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        comments (str): The comments to update the record with.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_details
                SET count_comments = %s
                WHERE id = %s;
                """
                cursor.execute(stm, (comments, call_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with call_id: {call_id}")
    except Exception as e:
        logger.error(f"Error updating status: {e}", exc_info=True)

def update_call_id_single_call(
    testcaseId,
    call_id,
):
    """
    Updates the Call Id of single call scenario in the `call_summary` table using either TestCaseId.

    Args:
        testcaseId (str): The test case ID.
        call_id (int): The unique identifier for the call to track request context.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET call_id = %s
                WHERE TestCaseId = %s;
                """
                cursor.execute(stm, (call_id, testcaseId))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with testcaseId: {testcaseId}")
    except Exception as e:
        logger.error(f"Error updating call_id for {testcaseId=} : {e}", exc_info=True)

def update_call_id_for_unique_row_id(
    row_id,
    call_id,
):
    """
    Updates the Call Id of single call scenario in the `call_summary` table using row ID.

    Args:
        row_id (str): The row ID in `call_summary` table.
        call_id (int): The unique identifier for the call to track request context.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET call_id = %s
                WHERE ID = %s;
                """
                cursor.execute(stm, (call_id, row_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with row ID: {row_id}")
    except Exception as e:
        logger.error(f"Error updating call_id for {row_id=} : {e}", exc_info=True)

def get_uploadedby_comments(testCaseId):
    """
    Retrieve the 'uploaded_by' and 'comments' fields for the given TestCaseId from the call_summary table.

    Args:
        testCaseId (str): The identifier of the test case used to query the database.

    Returns:
        Tuple[str, str]: A tuple containing the 'uploaded_by' name and associated comments.
                         Defaults to empty strings if no data is found or on error.
    """
    uploaded_by = ""
    comments = ""
    try:
        with get_db_connection() as connection:
            with get_cursor(connection, dictionary=True, buffered=True) as cursor:
                stm = """
                    SELECT uploaded_by, comments 
                    FROM call_summary 
                    WHERE TestCaseId = %s AND uploaded_by IS NOT NULL 
                    AND comments IS NOT NULL LIMIT 1;
                """
                cursor.execute(stm, (testCaseId,))
                result = cursor.fetchone()
                if result:
                    uploaded_by = result.get("uploaded_by", "Unknown")
                    comments = result.get("comments", "")
                return uploaded_by, comments
    except Exception as e:
        logger.error(
            f"Error while fetching additional info for TestCaseId {testCaseId}: {str(e)}"
        )
        return uploaded_by, comments

def get_uploadedby_comments_for_call_id(call_id):
    """
    Retrieve the 'uploaded_by' and 'comments' fields for the given call ID from the call_summary table.

    Args:
        call_id (int): The call ID used to query the database.

    Returns:
        Tuple[str, str]: A tuple containing the 'uploaded_by' value and associated comments.
                         Defaults to empty strings if no data is found or an error occurs.
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    uploaded_by = ""
    comments = ""
    try:
        with get_db_connection() as connection:
            with get_cursor(connection, dictionary=True, buffered=True) as cursor:
                stm = """
                    SELECT uploaded_by, comments 
                    FROM call_summary 
                    WHERE call_id = %s AND uploaded_by IS NOT NULL 
                    AND comments IS NOT NULL LIMIT 1;
                """
                cursor.execute(stm, (call_id,))
                result = cursor.fetchone()
                if result:
                    uploaded_by = result.get("uploaded_by", "Unknown")
                    comments = result.get("comments", "")
                return uploaded_by, comments
    except Exception as e:
        logger.error(
            f"Error while fetching additional info for TestCaseId {call_id}: {str(e)}",
            exc_info=True,
        )
        return uploaded_by, comments

def insert_call_details(testcaseId, start_time, end_time, failure_level=None):
    """
    Insert a call detail record into the `call_details` table and return the generated call ID.

    Args:
        testcaseId (str): Identifier for the test case.
        start_time (str): Service start time.
        end_time (str): Service end time.
        failure_level (Optional[str], optional): The failure level if applicable. Defaults to None.

    Returns:
        Optional[int]: The auto-generated call ID if insertion is successful; otherwise, None.
    """
    logger.info(
        f"insert_call_details({testcaseId=}, {start_time=}, {end_time=}, {failure_level=})"
    )
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if failure_level is None:
                    stm_insert_call_details = """
                    insert into call_details(testcaseId, serviceStartTime, serviceEndTime)
                    values(%s, %s, %s);
                    """
                    params = (testcaseId, start_time, end_time)
                else:
                    stm_insert_call_details = """
                    insert into call_details(testcaseId, serviceStartTime, serviceEndTime, failure_level)
                    values(%s, %s, %s, %s);
                    """
                    params = (testcaseId, start_time, end_time, failure_level)
                cursor.execute(stm_insert_call_details, params)
                connection.commit()
                call_id = cursor.lastrowid
                logger.info(f"inserted data successfully")
                return call_id
    except Exception as e:
        logger.error(
            f"An occurred while inserting call_details {testcaseId=}: {str(e)}",
            exc_info=True,
        )
        return None

def update_call_details(
    call_id=None,
    rca_report=None,
    root_node=None,
    call_status=None,
    cdr_result=None,
    failure_level=None,
):
    """
    Updates call details in the `call_details` table.

    Args:
        call_id (int, optional): The unique identifier for the call.
        rca_report (str, optional): The root cause analysis report content.
        root_node (str, optional): The root node identified in the call flow or analysis tree.
        call_status (str, optional): The final status of the call after processing.
        cdr_result (str, optional): The result of the CDR (Call Detail Record) analysis.
        failure_level (str, optional): The level of the failure detected.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Received update_call_details({call_id=}, {rca_report=}, {root_node=}, {call_status=})"
            )
            with get_cursor(connection) as cursor:
                if cdr_result is None and failure_level is None:
                    stm = """
                    UPDATE call_details SET rca_report=%s, 
                    root_node=%s, call_status=%s WHERE id=%s
                    """
                    params = (rca_report, root_node, call_status, call_id)
                else:
                    stm = """
                    UPDATE call_details SET cdr_result=%s, failure_level=%s, rca_report=%s, 
                    root_node=%s, call_status=%s WHERE id=%s
                    """
                    params = (
                        cdr_result,
                        failure_level,
                        rca_report,
                        root_node,
                        call_status,
                        call_id,
                    )
                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"Call details are updated.")
    except Exception as e:
        logger.error(f"Error in update_call_details: {str(e)}", exc_info=True)

def insert_test_case_details(
    imsi,
    msisdn,
    start_time,
    end_time,
    testcaseId="default",
):
    """
    Inserts a new record into the `test_case_details` table.

    Args:
        imsi (str): The IMSI (International Mobile Subscriber Identity) value.
        msisdn (str): The MSISDN (Mobile Station International Subscriber Directory Number).
        start_time (str): The start time of the test case.
        end_time (str): The end time of the test case.
        testcaseId (str, optional): The test case identifier. Defaults to 'default'.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"insert_test_case_details({imsi=}, {msisdn=}, {start_time=}, {end_time=}, {testcaseId=})"
            )
            with get_cursor(connection) as cursor:
                if testcaseId and testcaseId != "default":
                    pass
                else:
                    testcaseId = get_unique_testcaseid("default")
                stm_test_case = """
                INSERT INTO test_case_details (testcaseId, imsi, msisdn, pcap_start_time, pcap_end_time)
                VALUES (%s, %s, %s, %s, %s);
                """
                params_test_case = (testcaseId, imsi, msisdn, start_time, end_time)
                cursor.execute(stm_test_case, params_test_case)
                connection.commit()
                last_id = cursor.lastrowid
                logger.info(
                    f"Record inserted successfully in test_case_details {testcaseId=}"
                )
                return last_id
    except mysql.connector.Error as err:
        if err.errno == mysql.connector.errorcode.ER_DUP_ENTRY:
            logger.info(f"Test case details are duplicated")
        else:
            logger.error(
                f"Error in insert_test_case_details: {str(err)}", exc_info=True
            )
    except Exception as e:
        logger.error(f"Error in insert_test_case_details: {str(e)}", exc_info=True)

def insert_call_details_for_transactional_log(
    testcaseId,
    serviceStartTime,
    serviceEndTime,
    cdr_result,
    rca_report,
    root_node,
    call_status,
):
    """
    Insert call details for given transactional log.

    Args:
        testcaseId (str): Unique identifier of the test case.
        serviceStartTime (datetime): Timestamp when the service started.
        serviceEndTime (datetime): Timestamp when the service ended.
        cdr_result (str): Call Detail Record (CDR) result indicating call metrics or summary.
        rca_report (str): Root Cause Analysis report providing issue diagnostics.
        root_node (str): Identifier or name of the root node involved in the call.
        call_status (str): Status of the call (e.g., 'Success', 'Failure').

    Returns:
        int: The unique identifier (call_id) of the inserted transactional log entry.
    """
    logger.info(
        f"insert_call_details({testcaseId=}, {serviceStartTime=}, {serviceEndTime=}, {cdr_result=}, {rca_report=}, {root_node=}, {call_status=})"
    )
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm_insert_call_details = """
                insert into call_details(testcaseId, serviceStartTime, serviceEndTime, cdr_result, rca_report, root_node, call_status)
                values(%s, %s, %s, %s, %s, %s, %s);
                """
                params = (
                    testcaseId,
                    serviceStartTime,
                    serviceEndTime,
                    cdr_result,
                    rca_report,
                    root_node,
                    call_status,
                )
                cursor.execute(stm_insert_call_details, params)
                connection.commit()
                call_id = cursor.lastrowid
                logger.info(f"inserted data successfully")
                return call_id
    except Exception as e:
        logger.error(
            f"An occurred while inserting call_details {testcaseId=}: {str(e)}",
            exc_info=True,
        )
        return None

def fetch_test_case_id(row_id):
    """
    Fetches the value of the `TestCaseId` from the `call_summary` table.

    Args:
        row_id: Unique ID value in `call_summary` table

    Returns:
        str: The value of the `TestCaseId`.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                select_stm = "SELECT TestCaseId FROM call_summary WHERE ID = %s;"
                cursor.execute(select_stm, (row_id,))
                testcaseID = cursor.fetchall()[0][0]
                return testcaseID
    except Exception as e:
        logger.error(f"Error fetching testcaseID value for {row_id=}: {e}")

def update_cdr_result(call_id, cdr_result):
    """
    Updates the cdr_result of a record in the `call_details` table using call_id.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        cdr_result (str): cdr result.

    Returns:
        None
    """
    if call_id is None:
        logger.error("Invalid call_id: None provided")
        raise ValueError("call_id cannot be None")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_details
                SET cdr_result = %s
                WHERE ID = %s;
                """
                cursor.execute(stm, (cdr_result, call_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with call_id: {call_id}")
    except Exception as e:
        logger.error(f"Error updating status: {e}", exc_info=True)

def update_call_details_by_testcaseid(
    testcaseid,
    rca_report=None,
    root_node=None,
    call_status=None,
):
    """
    Updates the call_details table based on the given testcaseid (case-sensitive match).

    Only updates rca_report, root_node, and call_status fields.

    Args:
        testcaseid (str): Test case ID to identify the record.
        rca_report (str, optional): Root cause analysis report.
        root_node (str, optional): Root node name.
        call_status (str, optional): Status of the call.

    Returns:
        int: call_id (id column) of the updated record, or None if not found or error.
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Received update_call_details_by_testcaseid({testcaseid=}, {rca_report=}, {root_node=}, {call_status=})"
            )
            with get_cursor(connection) as cursor:
                cursor.execute(
                    "SELECT id FROM call_details WHERE testcaseid = %s", (testcaseid,)
                )
                result = cursor.fetchone()
                if not result:
                    logger.warning(f"No call_details found for testcaseid={testcaseid}")
                    return None
                call_id = result[0]
                cursor.execute(
                    """
                    UPDATE call_details 
                    SET rca_report=%s, root_node=%s, call_status=%s 
                    WHERE id=%s
                    """,
                    (rca_report, root_node, call_status, call_id),
                )
                connection.commit()
                logger.info(f"Call details updated for call_id={call_id}")
                return call_id
    except Exception as e:
        logger.error(
            f"Error in update_call_details_by_testcaseid: {str(e)}", exc_info=True
        )
        return None

def update_test_case_details_imsi_msisdn(testcaseid, imsi=None, msisdn=None):
    """
    Updates the imsi and msisdn in the test_case_details table for the given testcaseid.

    Args:
        testcaseid (str): The test case identifier to update.
        imsi (str, optional): The updated IMSI value.
        msisdn (str, optional): The updated MSISDN value.

    Returns:
        bool: True if update is successful, False if no record was found or on error.
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Received update_test_case_details_identity({testcaseid=}, {imsi=}, {msisdn=})"
            )
            with get_cursor(connection) as cursor:
                cursor.execute(
                    "SELECT id FROM test_case_details WHERE testcaseid = %s",
                    (testcaseid,),
                )
                result = cursor.fetchone()
                if not result:
                    logger.warning(
                        f"No test_case_details found for testcaseid={testcaseid}"
                    )
                    return False
                cursor.execute(
                    """
                    UPDATE test_case_details
                    SET imsi = %s, msisdn = %s
                    WHERE testcaseid = %s
                    """,
                    (imsi, msisdn, testcaseid),
                )
                connection.commit()
                logger.info(
                    f"test_case_details updated successfully for testcaseid={testcaseid}"
                )
                return True
    except Exception as e:
        logger.error(
            f"Error in update_test_case_details_identity: {str(e)}", exc_info=True
        )
        return False

def get_mapping_from_db(
    table, value_column, desc_column, value, feature=None, protocol=None
):
    """
    Fetches the human-readable description for a given value from a specified table.

    Args:
        table (str): Name of the table to query.
        value_column (str): The column name that contains the value (e.g., 'value').
        desc_column (str): The column name that contains the description (e.g., 'description').
        value (str or int): The value to look up in the table (could be numeric or hexadecimal).
        feature (str, optional): The feature to filter by (e.g., 'nas_eps_emm_cause').
        protocol (str, optional): The protocol to filter by (e.g., 's1ap').

    Returns:
        str: The description for the value, or None if not found.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                query = f"SELECT {desc_column} FROM {table} WHERE {value_column} = %s"
                params = [str(value)]
                if feature:
                    query += f" AND feature = %s"
                    params.append(feature)
                if protocol:
                    query += f" AND protocol = %s"
                    params.append(protocol)
                cursor.execute(query, params)
                result = cursor.fetchone()
                return result[0] if result else value
    except Exception as e:
        logger.error(f"Error fetching data: {e}")


def update_status_by_file_path(
    file_path,
    Status,
    uploaded_by,
    comments,
    count_of_queue,
    imsi,
    msisdn,
    start_time,
    end_time,
    testcaseId="default",
    call_id=None,
):
    """
    Update the status of a record in the `call_summary` table based on the file path.

    Args:
        file_path (str): The file path associated with the record.
        Status (str): The new status to be set.
        uploaded_by (str): The name of the person who uploaded the file.
        comments (str): Additional comments about the upload.
        count_of_queue (int): The number of items in the queue at the time of update.
        imsi (str): The IMSI associated with the record.
        msisdn (str): The MSISDN associated with the record.
        start_time (str): The start time of the operation or test case.
        end_time (str): The end time of the operation or test case.
        testcaseId (str, optional): The test case identifier. Defaults to 'default'.
        call_id (int, optional): An optional call ID for tracking request context.

    Returns:
        int or None: The ID of the updated row, or None if no record was updated.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if testcaseId and testcaseId != "default":
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue, IMSI, MSISDN, Start, End, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        testcaseId,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        call_id,
                    )
                else:
                    Testcaseid = get_unique_testcaseid("default")
                    stm = """
                    INSERT INTO call_summary (TestCaseId, Status, file_path, uploaded_by, comments, process_in_queue, IMSI, MSISDN, Start, End, call_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """
                    params = (
                        Testcaseid,
                        Status,
                        file_path,
                        uploaded_by,
                        comments,
                        count_of_queue,
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        call_id,
                    )

                cursor.execute(stm, params)
                connection.commit()
                last_id = cursor.lastrowid
                logger.info(f"Status updated to '{Status}' for file: {file_path}")
                return last_id
    except Exception as e:
        logger.error(f"Error in update_status_by_file_path: {str(e)}", exc_info=True)


def get_imsi_start_end_time(Testcaseid):
    """
    Retrieve IMSI, Start time, End time, and MSISDN from the `call_summary` table for the given Testcase ID.

    Args:
        Testcaseid (str): The test case identifier used to query the database.

    Returns:
        Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
            A tuple containing IMSI, Start time, End time, and MSISDN if found;
            otherwise, a tuple of four None values.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                logger.info(f"Querying for Testcaseid: {Testcaseid}")
                stm = """
                    SELECT IMSI, Start, End, MSISDN
                    FROM call_summary
                    WHERE TestCaseId = %s LIMIT 1;
                """
                cursor.execute(stm, (Testcaseid,))
                result = cursor.fetchone()
                logger.info(f"imsi result: {result}")
                if result:
                    return result[0], result[1], result[2], result[3]
                else:
                    logger.warning(f"No data found for Testcaseid: {Testcaseid}")
                    return None, None, None, None
    except Exception as e:
        logger.error(
            f"Error while fetching imsi, start and end time: {e}", exc_info=True
        )
        return None, None, None, None


def update_comments(call_id, comments):
    """
    Updates the Comments of a record in the `call_summary` table using call_id.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        comments (str): The comments to update the record with.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_details
                SET count_comments = %s
                WHERE id = %s;
                """
                cursor.execute(stm, (comments, call_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with call_id: {call_id}")
    except Exception as e:
        logger.error(f"Error updating status: {e}", exc_info=True)


def update_call_id_single_call(
    testcaseId,
    call_id,
):
    """
    Updates the Call Id of single call scenario in the `call_summary` table using either TestCaseId.

    Args:
        testcaseId (str): The test case ID..
        call_id (int): The unique identifier for the call to track request context.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET call_id = %s
                WHERE TestCaseId = %s;
                """
                cursor.execute(stm, (call_id, testcaseId))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with testcaseId: {testcaseId}")
    except Exception as e:
        logger.error(f"Error updating call_id for {testcaseId=} : {e}", exc_info=True)


def update_call_id_for_unique_row_id(
    row_id,
    call_id,
):
    """
    Updates the Call Id of single call scenario in the `call_summary` table using row ID.

    Args:
        row_id (str): The row ID in `call_summary` table.
        call_id (int): The unique identifier for the call to track request context.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_summary
                SET call_id = %s
                WHERE ID = %s;
                """
                cursor.execute(stm, (call_id, row_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with row ID: {row_id}")
    except Exception as e:
        logger.error(f"Error updating call_id for {row_id=} : {e}", exc_info=True)


def get_uploadedby_comments(testCaseId):
    """
    Retrieve the 'uploaded_by' and 'comments' fields for the given TestCaseId from the call_summary table.

    Args:
        testCaseId (str): The identifier of the test case used to query the database.

    Returns:
        Tuple[str, str]: A tuple containing the 'uploaded_by' name and associated comments.
                         Defaults to empty strings if no data is found or on error.
    """
    uploaded_by = ""
    comments = ""
    try:
        with get_db_connection() as connection:
            with get_cursor(connection, dictionary=True, buffered=True) as cursor:
                stm = """
                    SELECT uploaded_by, comments 
                    FROM call_summary 
                    WHERE TestCaseId = %s AND uploaded_by IS NOT NULL 
                    AND comments IS NOT NULL LIMIT 1;
                """
                cursor.execute(stm, (testCaseId,))
                result = cursor.fetchone()
                if result:
                    uploaded_by = result.get("uploaded_by", "Unknown")
                    comments = result.get("comments", "")
                return uploaded_by, comments
    except Exception as e:
        logger.error(
            f"Error while fetching additional info for TestCaseId {testCaseId}: {str(e)}"
        )
        return uploaded_by, comments


def get_uploadedby_comments_for_call_id(call_id):
    """
    Retrieve the 'uploaded_by' and 'comments' fields for the given call ID from the call_summary table.

    Args:
        call_id (int): The call ID used to query the database.

    Returns:
        Tuple[str, str]: A tuple containing the 'uploaded_by' value and associated comments.
                         Defaults to empty strings if no data is found or an error occurs.
    """
    uploaded_by = ""
    comments = ""
    try:
        with get_db_connection() as connection:
            stm = """
                SELECT uploaded_by, comments 
                FROM call_summary 
                WHERE call_id = %s AND uploaded_by IS NOT NULL 
                AND comments IS NOT NULL LIMIT 1;
            """
            with get_cursor(connection, dictionary=True, buffered=True) as cursor:
                cursor.execute(stm, (call_id,))
                result = cursor.fetchone()
                if result:
                    uploaded_by = result.get("uploaded_by", "Unknown")
                    comments = result.get("comments", "")
                return uploaded_by, comments
    except Exception as e:
        logger.error(
            f"Error while fetching additional info for TestCaseId {call_id}: {str(e)}",
            exc_info=True,
        )
        return uploaded_by, comments


def insert_call_details(testcaseId, start_time, end_time, failure_level=None):
    """
    Insert a call detail record into the `call_details` table and return the generated call ID.

    Args:
        testcaseId (str): Identifier for the test case.
        start_time (str): Service start time.
        end_time (str): Service end time.
        failure_level (Optional[str], optional): The failure level if applicable. Defaults to None.

    Returns:
        Optional[int]: The auto-generated call ID if insertion is successful; otherwise, None.
    """
    logger.info(
        f"insert_call_details({testcaseId=}, {start_time=}, {end_time=}, {failure_level=})"
    )
    try:
        data = dict()
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                if failure_level is None:
                    stm_insert_call_details = f"""
                    insert into call_details(testcaseId, serviceStartTime, serviceEndTime)
                    values(%s, %s, %s);
                    """
                    params = (testcaseId, start_time, end_time)
                else:
                    stm_insert_call_details = f"""
                    insert into call_details(testcaseId, serviceStartTime, serviceEndTime, failure_level)
                    values(%s, %s, %s, %s);
                    """
                    params = (testcaseId, start_time, end_time, failure_level)
                cursor.execute(stm_insert_call_details, params)
                connection.commit()
                call_id = cursor.lastrowid
                logger.info(f"inserted data successfully")
                return call_id
    except Exception as e:
        logger.error(
            f"An occurred while inserting call_deatils {testcaseId=}: {str(e)}",
            exc_info=True,
        )
        return None
    return data


def update_call_details(
    call_id=None,
    rca_report=None,
    root_node=None,
    call_status=None,
    cdr_result=None,
    failure_level=None,
):
    """
    Inserts new analysis results into the `call_summary` table.

    Args:
        call_id (int, optional): The unique identifier for the call.
        rca_report (str, optional): The root cause analysis report content.
        root_node (str, optional): The root node identified in the call flow or analysis tree.
        call_status (str, optional): The final status of the call after processing.
        cdr_result (str, optional): The result of the CDR (Call Detail Record) analysis.
        failure_level (str, optional): The level of the failure detected.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Recieved update_call_details({call_id=}, {rca_report=}, {root_node=}, {call_status=})"
            )
            with get_cursor(connection) as cursor:
                if cdr_result is None and failure_level is None:
                    stm = """
                    UPDATE call_details SET rca_report=%s, 
                    root_node=%s, call_status=%s WHERE id=%s
                    """
                    params = (rca_report, root_node, call_status, call_id)
                else:
                    stm = """
                    UPDATE call_details SET cdr_result=%s, failure_level=%s, rca_report=%s, 
                    root_node=%s, call_status=%s WHERE id=%s
                    """
                    params = (
                        cdr_result,
                        failure_level,
                        rca_report,
                        root_node,
                        call_status,
                        call_id,
                    )
                cursor.execute(stm, params)
                connection.commit()
                logger.info(f"Call details are updated.")
    except Exception as e:
        logger.error(f"Error in : update_call_details {str(e)}", exc_info=True)


def insert_test_case_details(
    imsi,
    msisdn,
    start_time,
    end_time,
    testcaseId="default",
):
    """
    Inserts a new record into the `test_case_details` table.

    Args:
        imsi (str): The IMSI (International Mobile Subscriber Identity) value.
        msisdn (str): The MSISDN (Mobile Station International Subscriber Directory Number).
        start_time (str): The start time of the test case.
        end_time (str): The end time of the test case.
        testcaseId (str, optional): The test case identifier. Defaults to 'default'.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"insert_test_case_details({imsi=}, {msisdn=}, {start_time=}, {end_time=}, {testcaseId=})"
            )

            with get_cursor(connection) as cursor:
                if testcaseId and testcaseId != "default":
                    pass
                else:
                    testcaseId = get_unique_testcaseid("default")
                stm_test_case = """
                INSERT INTO test_case_details (testcaseId, imsi, msisdn, pcap_start_time, pcap_end_time)
                VALUES (%s, %s, %s, %s, %s);
                """
                params_test_case = (testcaseId, imsi, msisdn, start_time, end_time)
                cursor.execute(stm_test_case, params_test_case)
                connection.commit()
                last_id = cursor.lastrowid
                logger.info(
                    f"Record inserted successfully in test_case_details {testcaseId=}"
                )
                return last_id
    except mysql.connector.Error as err:
        if err.errno == mysql.connector.errorcode.ER_DUP_ENTRY:
            logger.info(f"Test case details are duplicated")
        else:
            logger.error(f"Error in insert_test_case_details: {str(e)}", exc_info=True)

    except Exception as e:
        logger.error(f"Error in insert_test_case_details: {str(e)}", exc_info=True)


def insert_call_details_for_transactional_log(
    testcaseId,
    serviceStartTime,
    serviceEndTime,
    cdr_result,
    rca_report,
    root_node,
    call_status,
):
    """
    Insert call details for given transactional log.

    Args:
        testcaseId (str): Unique identifier of the test case.
        serviceStartTime (datetime): Timestamp when the service started.
        serviceEndTime (datetime): Timestamp when the service ended.
        cdr_result (str): Call Detail Record (CDR) result indicating call metrics or summary.
        rca_report (str): Root Cause Analysis report providing issue diagnostics.
        root_node (str): Identifier or name of the root node involved in the call.
        call_status (str): Status of the call (e.g., 'Success', 'Failure').

    Returns:
        int: The unique identifier (call_id) of the inserted transactional log entry.
    """
    logger.info(
        f"insert_call_details({testcaseId=}, {serviceStartTime=}, {serviceEndTime=}, {cdr_result=}, {rca_report=}, {root_node=}, {call_status=})"
    )
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm_insert_call_details = f"""
                insert into call_details(testcaseId, serviceStartTime, serviceEndTime, cdr_result, rca_report, root_node, call_status)
                values(%s, %s, %s, %s, %s, %s, %s);
                """
                params = (
                    testcaseId,
                    serviceStartTime,
                    serviceEndTime,
                    cdr_result,
                    rca_report,
                    root_node,
                    call_status,
                )
                cursor.execute(stm_insert_call_details, params)
                connection.commit()
                call_id = cursor.lastrowid
                logger.info(f"inserted data successfully")
                return call_id
    except Exception as e:
        logger.error(
            f"An occurred while inserting call_deatils {testcaseId=}: {str(e)}",
            exc_info=True,
        )
        return None


def fetch_test_case_id(row_id):
    """
    Fetches the value of the `TestCaseId` from the `call_summary` table.

    Args:
        row_id: Unique ID value in `call_summary` table

    Returns:
        str: The value of the `TestCaseId`.
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                select_stm = "SELECT TestCaseId FROM call_summary WHERE ID = %s;"
                cursor.execute(select_stm, (row_id,))
                testcaseID = cursor.fetchall()[0][0]
                return testcaseID
    except Exception as e:
        logger.error(f"Error fetching testcaseID value for {row_id=}: {e}")


def update_cdr_result(call_id, cdr_result):
    """
    Updates the cdr_result of a record in the `call_details` table using call_id.

    Args:
        call_id (int): The unique identifier for the call to track request context.
        cdr_result (str): cdr result.

    Returns:
        None
    """
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                stm = """
                UPDATE call_details
                SET cdr_result = %s
                WHERE ID = %s;
                """
                cursor.execute(stm, (cdr_result, call_id))
                connection.commit()
                if cursor.rowcount == 0:
                    logger.info(f"No record found with call_id: {call_id}")
    except Exception as e:
        logger.error(f"Error updating status: {e}", exc_info=True)


def update_call_details_by_testcaseid(
    testcaseid,
    rca_report=None,
    root_node=None,
    call_status=None,
):
    """
    Updates the call_details table based on the given testcaseid (case-sensitive match).
    
    Only updates rca_report, root_node, and call_status fields.

    Args:
        testcaseid (str): Test case ID to identify the record.
        rca_report (str, optional): Root cause analysis report.
        root_node (str, optional): Root node name.
        call_status (str, optional): Status of the call.

    Returns:
        int: call_id (id column) of the updated record, or None if not found or error.
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Received update_call_details_by_testcaseid({testcaseid=}, {rca_report=}, {root_node=}, {call_status=})"
            )
            with get_cursor(connection) as cursor:
                # First, get the call_id for the given testcaseid
                cursor.execute("SELECT id FROM call_details WHERE testcaseid = %s", (testcaseid,))
                result = cursor.fetchone()
                if not result:
                    logger.warning(f"No call_details found for testcaseid={testcaseid}")
                    return None

                call_id = result[0]

                # Then update the record
                cursor.execute(
                    """
                    UPDATE call_details 
                    SET rca_report=%s, root_node=%s, call_status=%s 
                    WHERE id=%s
                    """,
                    (rca_report, root_node, call_status, call_id),
                )
                connection.commit()
                logger.info(f"Call details updated for call_id={call_id}")
                return call_id
    except Exception as e:
        logger.error(f"Error in update_call_details_by_testcaseid: {str(e)}", exc_info=True)
        return None

def update_test_case_details_imsi_msisdn(testcaseid, imsi=None, msisdn=None):
    """
    Updates the imsi and msisdn in the test_case_details table for the given testcaseid.

    Args:
        testcaseid (str): The test case identifier to update.
        imsi (str, optional): The updated IMSI value.
        msisdn (str, optional): The updated MSISDN value.

    Returns:
        bool: True if update is successful, False if no record was found or on error.
    """
    try:
        with get_db_connection() as connection:
            logger.info(
                f"Received update_test_case_details_identity({testcaseid=}, {imsi=}, {msisdn=})"
            )
            with get_cursor(connection) as cursor:
                # Check if record exists
                cursor.execute("SELECT id FROM test_case_details WHERE testcaseid = %s", (testcaseid,))
                result = cursor.fetchone()
                if not result:
                    logger.warning(f"No test_case_details found for testcaseid={testcaseid}")
                    return False

                # Perform the update
                cursor.execute(
                    """
                    UPDATE test_case_details
                    SET imsi = %s, msisdn = %s
                    WHERE testcaseid = %s
                    """,
                    (imsi, msisdn, testcaseid),
                )
                connection.commit()
                logger.info(f"test_case_details updated successfully for testcaseid={testcaseid}")
                return True
    except Exception as e:
        logger.error(f"Error in update_test_case_details_identity: {str(e)}", exc_info=True)
        return False
