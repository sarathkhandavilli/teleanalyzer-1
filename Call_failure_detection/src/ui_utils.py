"""
UI Utilities Module for T-Mobile Anomaly Detection System

This module provides utility functions for the user interface of the T-Mobile Anomaly Detection
system. It handles data retrieval, formatting, and presentation for various UI components
including dashboards, error reports, and summary views.

Key Features:
- Dashboard Data Generation:
  - Protocol-based failure statistics
  - Node-level failure analysis
  - Daily failure trends
  - Top N nodes visualization

- Error Description Management:
  - Detailed error reports for test cases
  - Hierarchical call structure display
  - Node-level scoring and ranking
  - RCA (Root Cause Analysis) integration

- Summary Report Generation:
  - Paginated test case summaries
  - Filtered data retrieval
  - Hierarchical data organization
  - Comprehensive call details

- Data Formatting:
  - DateTime standardization
  - JSON response formatting
  - Data validation
  - Error handling

Dependencies:
- db_service: Database connectivity and operations
- flask: Response formatting and JSON handling
- pandas: Data manipulation and analysis
- logging_config: Logging setup

Configuration:
- Configurable number of nodes for dashboard display
- Pagination settings for summary reports
- Sub-row limit for detailed views
- Dedicated logging for UI operations

Note:
    This module serves as the bridge between the backend data processing and frontend
    visualization, ensuring consistent data presentation and user experience.
"""

from db_service import get_db_connection
import math
from flask import jsonify
from logging_config import LoggingConfig
import os
import pandas as pd
from db_service import get_cursor

src_dir = os.path.dirname(__file__)

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("ui_utils")

def datetime_to_string(dt):
    """Convert a datetime object to a string with format '%Y-%m-%d %H:%M:%S'."""
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def dashboard_data(number_of_nodes):
    """
    Retrieve dashboard data, including counts by protocol, node, and daily summaries.

    Args:
        number_of_nodes (int): The number of top nodes to retrieve.

    Returns:
        dict: Dictionary containing dashboard data.
    """
    logger.info("Retrieving dashboard data.")
    try:
        with get_db_connection() as connection:
            with get_cursor(connection) as cursor:
                # Protocol vs Failures (SIP)
                stm1 = """
                    WITH latest AS (
                        SELECT * FROM call_summary cs1
                        WHERE cs1.ID = (
                            SELECT MAX(ID) FROM call_summary cs2 WHERE cs2.TestCaseId = cs1.TestCaseId
                        )
                    )
                    SELECT COUNT(*)
                    FROM latest
                    WHERE Protocol like 'sip%';
                """
                cursor.execute(stm1)
                rows1 = cursor.fetchall()
                sip_count = rows1[0][0]

                # Protocol vs Failures (Diameter)
                stm2 = """
                    WITH latest AS (
                        SELECT * FROM call_summary cs1
                        WHERE cs1.ID = (
                            SELECT MAX(ID) FROM call_summary cs2 WHERE cs2.TestCaseId = cs1.TestCaseId
                        )
                    )
                    SELECT COUNT(*)
                    FROM latest
                    WHERE Protocol like '%diameter%';
                """
                cursor.execute(stm2)
                rows2 = cursor.fetchall()
                dia_count = rows2[0][0]

                # Node vs Failures
                stm3 = f"""
                    WITH latest AS (
                        SELECT * FROM call_summary cs1
                        WHERE cs1.ID = (
                            SELECT MAX(ID) FROM call_summary cs2 WHERE cs2.TestCaseId = cs1.TestCaseId
                        )
                    ),
                    CountedProtocols AS (
                        SELECT Node, 
                            SUM(CASE WHEN Protocol LIKE '%sip%' THEN 1 ELSE 0 END) AS sip_count, 
                            SUM(CASE WHEN Protocol LIKE '%diameter%' THEN 1 ELSE 0 END) AS diameter_count,
                            (SUM(CASE WHEN Protocol LIKE '%sip%' THEN 1 ELSE 0 END) + 
                                SUM(CASE WHEN Protocol LIKE '%diameter%' THEN 1 ELSE 0 END)) AS total_count
                        FROM latest 
                        GROUP BY Node
                    )
                    SELECT Node, sip_count AS 'Sip count', diameter_count AS 'Diameter count'
                    FROM CountedProtocols
                    ORDER BY total_count DESC
                    LIMIT {number_of_nodes};"""
                cursor.execute(stm3)
                rows3 = cursor.fetchall()

                nodevsfailures = {
                    "label": "Node - Failures",
                    "data": [
                        {"node": row[0], "sip": row[1], "dia": row[2]} for row in rows3
                    ],
                }

                protocolvsfailures = {
                    "label": "Protocol - Failures",
                    "x": ["Diameter", "SIP"],
                    "y": [dia_count, sip_count],
                }

                # Day vs Failures
                stm4 = """SELECT 
                                DATE(a.day) AS day,
                                COALESCE(SUM(b.testcase_count), 0) AS unique_testcase_count
                            FROM (
                                SELECT CURDATE() - INTERVAL c.a DAY AS day
                                FROM (
                                    SELECT 0 AS a UNION ALL SELECT 1 UNION ALL SELECT 2 UNION ALL
                                    SELECT 3 UNION ALL SELECT 4 UNION ALL SELECT 5 UNION ALL SELECT 6
                                ) c
                            ) a
                            LEFT JOIN (
                                SELECT 
                                    DATE(created_date) AS day,
                                    COUNT(DISTINCT testcaseid) AS testcase_count
                                FROM call_summary
                                WHERE created_date >= CURDATE() - INTERVAL 6 DAY
                                GROUP BY DATE(created_date)
                            ) b ON a.day = b.day
                            GROUP BY a.day
                            ORDER BY a.day DESC;"""
                cursor.execute(stm4)
                results = cursor.fetchall()
                days = [result[0].strftime("%Y-%m-%d") for result in results]
                counts = [result[1] for result in results]

                dayvsfailures = {
                    "label": "Day - Failures (IDS)",
                    "x": days,
                    "y": counts,
                }

                data = {
                    "Nodevsfailures": nodevsfailures,
                    "protocolvsfailures": protocolvsfailures,
                    "dayvsfailures": dayvsfailures,
                }
                logger.info("Dashboard data retrieval successful.")
                return jsonify(data)
    except Exception as e:
        logger.error(f"Error: {e}")
        return jsonify({"error": str(e)})

def error_description(testcaseid):
    """
    Retrieve detailed error description for a given TestCaseId.

    Args:
        TestCaseId (str): The TestCaseId to retrieve error details for.

    Returns:
        JSON response containing error details or 404 if not found.
    """
    try:
        with get_db_connection() as connection:
            logger.info(f"Fetching summary report for TestCaseId: {testcaseid}")
            with get_cursor(connection, dictionary=True) as cursor:
                # Get sub_row value
                cursor.execute(
                    "SELECT `value` FROM config_variables WHERE `key`='testcaseid_sub_rows';"
                )
                config = cursor.fetchone()
                sub_rows = int(config["value"]) if config else 5

                # Fetch test_case_details
                cursor.execute(
                    "SELECT * FROM test_case_details WHERE testcaseId = %s;",
                    (testcaseid,),
                )
                test_case = cursor.fetchone()
                if not test_case:
                    return jsonify(
                        {"error": f"TestCaseId {testcaseid} not found."}
                    ), 404

                file_path = None
                uploaded_by = None
                comments = None

                # Fetch call_details for the given testcase
                cursor.execute(
                    "SELECT * FROM call_details WHERE testcaseId = %s;", (testcaseid,)
                )
                call_rows = cursor.fetchall()
                calls = []
                for call in call_rows:
                    call_id = call["id"]

                    # Fetch call_summary top N rows per call_id
                    cursor.execute(
                        """
                        SELECT *, DENSE_RANK() OVER (ORDER BY final_score DESC) AS ranking FROM call_summary
                        WHERE call_id = %s
                        ORDER BY final_score DESC
                        LIMIT %s;
                    """,
                        (call_id, sub_rows),
                    )
                    summary_rows = cursor.fetchall()
                    nodes = []
                    for summary in summary_rows:
                        nodes.append(
                            {
                                "node_name": summary.get("Node") or None,
                                "rank": summary.get("ranking") or 0,
                                "score": float(summary.get("score") or 0),
                                "position_weight": summary.get("position_weight") or 0,
                                "protocol_weight": summary.get("protocol_weight") or 0,
                                "cascade_penalty": summary.get("cascade_penalty") or 0,
                                "final_score": summary.get("final_score") or 0,
                                "error_details": summary.get("error_details") or None,
                                "comments": summary.get("comments") or None,
                                "process_in_queue": summary.get("process_in_queue")
                                or None,
                                "status": summary.get("Status") or None,
                                "protocol": summary.get("Protocol") or None,  
                            }
                        )

                        file_path = summary.get("file_path") or file_path
                        uploaded_by = summary.get("uploaded_by") or uploaded_by
                        comments = summary.get("comments") or comments

                    calls.append(
                        {
                            "call_id": call_id,
                            "service_start_time": datetime_to_string(
                                call.get("serviceStartTime")
                            )
                            if call.get("serviceStartTime")
                            else None,
                            "service_end_time": datetime_to_string(
                                call.get("serviceEndTime")
                            )
                            if call.get("serviceEndTime")
                            else None,
                            "cdr_result": call.get("cdr_result") or None,
                            "count_comments": call.get("count_comments") or None,
                            "failure_level": call.get("failure_level") or None,
                            "rca_report": call.get("rca_report") or None,
                            "root_node": call.get("root_node") or None,
                            "call_status": call.get("call_status") or None,
                            "nodes": nodes,
                        }
                    )

                return jsonify(
                    {
                        "testcase_id": test_case.get("testcaseId") or None,
                        "description": "",
                        "created_at": datetime_to_string(test_case.get("created_at"))
                        if test_case.get("created_at")
                        else None,
                        "msisdn": test_case.get("msisdn") or None,
                        "imsi": test_case.get("imsi") or None,
                        "pcap_start_time": datetime_to_string(
                            test_case.get("pcap_start_time")
                        )
                        if test_case.get("pcap_start_time")
                        else None,
                        "pcap_end_time": datetime_to_string(
                            test_case.get("pcap_end_time")
                        )
                        if test_case.get("pcap_end_time")
                        else None,
                        "file_path": file_path,
                        "uploaded_by": uploaded_by,
                        "comments": comments,
                        "calls": calls,
                    }
                ), 200

    except Exception as e:
        logger.error(f"Error fetching summary for testcase {testcaseid}", exc_info=True)
        return jsonify({"error": str(e)}), 500


def validate_for_ui_error_list_report(startpage, limit, per_page):
    """
    Validate that all pagination inputs are present and of integer type.

    Args:
        startpage (int): The starting page number.
        limit (int): The number of items to retrieve.
        per_page (int): The number of items per page.

    Raises:
        ValueError: If any argument is missing or not an integer.
    """
    if startpage != None:
        if type(startpage) is int:
            pass
        else:
            raise ValueError("startpage should be Number")
    else:
        raise ValueError("startpage Field is Missing")

    if limit != None:
        if type(limit) is int:
            pass
        else:
            raise ValueError("limit should be Number")
    else:
        raise ValueError("limit Field is Missing")

    if per_page != None:
        if type(per_page) is int:
            pass
        else:
            raise ValueError("per_page should be Number")
    else:
        raise ValueError("per_page Field is Missing")


def summary_report(args, startpage, limit, per_page):
    """
    Generate a summary report with pagination.

    Args:
        args (dict): Filter arguments.
        startpage (int): Starting page number.
        limit (int): Number of pages to retrieve.
        per_page (int): Number of records per page.

    Returns:
        JSON response containing paginated summary report data.
    """
    pages_needed = [i for i in range(startpage, startpage + limit)]
    pages = []
    try:
        with get_db_connection() as connection:
            logger.info("Generating summary report.")
            with get_cursor(connection, dictionary=True) as cursor:
                # Build filter conditions
                conditions = []
                args = args or {}
                for key, value in args.items():
                    if key not in ["startpage", "per_page", "limit", "TimeStamp"]:
                        conditions.append(f"cs.{key} LIKE '{value}%'")
                    elif key == "TimeStamp":
                        value = value.replace("+", " ")
                        conditions.append(f"cs.created_date LIKE '{value}%'")
                where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

                # Count total records
                count_query = f"""
                    WITH topTestCases AS (
                        SELECT DISTINCT cs.TestCaseId FROM call_summary cs
                        INNER JOIN test_case_details tcd ON cs.TestCaseId = tcd.testcaseId
                        {where_clause}
                    )
                    SELECT COUNT(*) as total FROM topTestCases;
                """
                cursor.execute(count_query)
                total_records = cursor.fetchone()["total"]
                total_pages = math.ceil(total_records / per_page)

                if startpage > 1 and total_records <= (startpage - 1) * per_page:
                    return jsonify({"total_pages": total_pages, "data": {"pages": []}})

                # Get sub_row value
                cursor.execute(
                    "SELECT `value` FROM config_variables WHERE `key`='testcaseid_sub_rows';"
                )
                config = cursor.fetchone()
                sub_rows = int(config["value"]) if config else 5

                for page in pages_needed:
                    offset = (page - 1) * per_page
                    query = f"""
                        SELECT DISTINCT cs.TestCaseId FROM call_summary cs
                        INNER JOIN call_details cd ON cs.TestCaseId = cd.testcaseId
                        INNER JOIN test_case_details tcd ON cs.TestCaseId = tcd.testcaseId
                        {where_clause}
                        LIMIT {per_page} OFFSET {offset}
                    """
                    cursor.execute(query)
                    testcases = [row["TestCaseId"] for row in cursor.fetchall()]
                    if not testcases:
                        continue

                    page_data = []
                    for tcid in testcases:
                        file_path = None
                        uploaded_by = None
                        comments = None

                        cursor.execute(
                            f"SELECT * FROM test_case_details WHERE testcaseId = '{tcid}';"
                        )
                        test_case = cursor.fetchone()
                        if not test_case:
                            continue

                        cursor.execute(
                            f"SELECT * FROM call_details WHERE testcaseId = '{tcid}';"
                        )
                        calls = []
                        for call in cursor.fetchall():
                            call_id = call["id"]

                            cursor.execute(f"""
                                SELECT *, DENSE_RANK() OVER (ORDER BY final_score DESC) AS ranking FROM call_summary
                                WHERE call_id = {call_id}
                                ORDER BY final_score DESC
                                LIMIT {sub_rows};
                            """)
                            nodes = []
                            for summary in cursor.fetchall():
                                nodes.append(
                                    {
                                        "node_name": summary.get("Node") or None,
                                        "rank": summary.get("ranking") or 0,
                                        "score": float(summary.get("score") or 0),
                                        "position_weight": summary.get(
                                            "position_weight"
                                        )
                                        or 0,
                                        "protocol_weight": summary.get(
                                            "protocol_weight"
                                        )
                                        or 0,
                                        "cascade_penalty": summary.get(
                                            "cascade_penalty"
                                        )
                                        or 0,
                                        "final_score": summary.get("final_score") or 0,
                                        "error_details": summary.get("error_details")
                                        or None,
                                        "comments": summary.get("comments") or None,
                                        "process_in_queue": summary.get(
                                            "process_in_queue"
                                        )
                                        or None,
                                        "status": summary.get("Status") or None,
                                        "protocol": summary.get("Protocol") or None,  
                                    }
                                )

                                file_path = summary.get("file_path") or file_path
                                uploaded_by = summary.get("uploaded_by") or uploaded_by
                                comments = summary.get("comments") or comments

                            calls.append(
                                {
                                    "call_id": call_id,
                                    "service_start_time": datetime_to_string(
                                        call.get("serviceStartTime")
                                    )
                                    if call.get("serviceStartTime")
                                    else None,
                                    "service_end_time": datetime_to_string(
                                        call.get("serviceEndTime")
                                    )
                                    if call.get("serviceEndTime")
                                    else None,
                                    "cdr_result": call.get("cdr_result") or None,
                                    "count_comments": call.get("count_comments") or None,
                                    "failure_level": call.get("failure_level") or None,
                                    "rca_report": call.get("rca_report") or None,
                                    "root_node": call.get("root_node") or None,
                                    "call_status": call.get("call_status") or None,
                                    "nodes": nodes,
                                }
                            )

                        page_data.append(
                            {
                                "testcase_id": test_case.get("testcaseId") or None,
                                "description": "",  # Placeholder; add if needed
                                "created_at": datetime_to_string(
                                    test_case.get("created_at")
                                )
                                if test_case.get("created_at")
                                else None,
                                "msisdn": test_case.get("msisdn") or None,
                                "imsi": test_case.get("imsi") or None,
                                "pcap_start_time": datetime_to_string(
                                    test_case.get("pcap_start_time")
                                )
                                if test_case.get("pcap_start_time")
                                else None,
                                "pcap_end_time": datetime_to_string(
                                    test_case.get("pcap_end_time")
                                )
                                if test_case.get("pcap_end_time")
                                else None,
                                "file_path": file_path,
                                "uploaded_by": uploaded_by,
                                "comments": comments,
                                "calls": calls,
                            }
                        )

                    pages.append(page_data)

        return jsonify(
            {
                "total_pages": total_pages,
                "total_records": total_records,
                "data": {"pages": pages},
            }
        )

    except Exception as e:
        logger.error("Error generating hierarchical summary report", exc_info=True)
        return jsonify({"error": str(e)}), 500
