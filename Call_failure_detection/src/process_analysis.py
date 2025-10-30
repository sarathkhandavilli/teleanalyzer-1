"""
Process Analysis Module for T-Mobile Anomaly Detection System

This module handles the core processing logic for both PCAP files and transactional logs in the
T-Mobile Anomaly Detection system. It coordinates the analysis workflow, database updates, and
file management for different types of network analysis data.

Key Features:
- PCAP File Processing:
  - Asynchronous analysis of network capture files
  - Model inference and anomaly detection
  - LLM-based report generation
  - Automatic file cleanup after processing

- Transactional Logs Processing:
  - CSV report analysis and categorization
  - Status tracking (PASS/FAIL/IONIC)
  - Correlation with PCAP files
  - Batch processing of multiple test cases

- Database Integration:
  - Status updates and tracking
  - Analysis results storage
  - Test case management
  - Call details and RCA reporting

Processing Workflow:
1. PCAP Analysis:
   - Updates call status to 'in-progress'
   - Performs model inference
   - Generates LLM reports
   - Updates database with results
   - Cleans up processed files

2. Transactional Logs:
   - Validates CSV structure and required columns
   - Categorizes rows by status
   - Correlates with PCAP files
   - Updates database with analysis results
   - Manages file lifecycle

Dependencies:
- db_service: Database operations and management
- main: Core analysis functions
- pandas: Data manipulation
- logging_config: Logging setup

Configuration:
- Maintains dedicated directories for PCAP and transactional logs
- Implements comprehensive logging
- Handles file cleanup after processing
"""

from db_service import (
    insert_new_analysis_results,
    insert_dataframe_to_mysql,
    update_status_for_call_id,
    update_call_details,
    get_uploadedby_comments_for_call_id,
    insert_analysis_results_pcap,
)
from logging_config import LoggingConfig
import os
import pandas as pd
import csv
from main import get_pcap_analysis

src_dir = os.path.dirname(__file__)

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("process_analysis")



async def process_pcap(call_id, file_path, testcaseId):
    """
    Process pcap file analysis.

    Args:
        call_id (int): The unique identifier for the call, used to track and update results.
        file_path (str): The path to the PCAP file to be processed.
        testcaseId (str): The identifier of the test case associated with this PCAP file.

    Returns:
        None
    """
    logger.info(f"Starting analysis for file: {file_path}")

    update_status_for_call_id(call_id, "in-progress", None)
    testcaseId, nodes_df, report, anomaly_df = await get_pcap_analysis(
        file_path, testcaseId
    )
    report = str(report)
    if testcaseId:
        anomaly_df["testcaseid"] = testcaseId

    cdr_result = "fail"
    call_status = "fail"
    if anomaly_df.empty:
        cdr_result = "success"
        call_status = "success"
    rca_report = report
    nodes_df_1 = pd.DataFrame(nodes_df)
    root_node = None
    if nodes_df_1.shape[0] != 0:
        root_node = nodes_df_1.loc[
            nodes_df_1["final_score"].map(float)
            == nodes_df_1["final_score"].map(float).max(),
            "Node",
        ].values[0]

    logger.info(f"""PCAP Call details analysis:
        {testcaseId=}, 
        {rca_report=},
        {root_node=}, 
        {call_status=},
        {call_id=}
    """)

    update_call_details(
        call_id=call_id,
        rca_report=rca_report,
        root_node=root_node,
        call_status=call_status,
    )

    if anomaly_df.empty:
        update_status_for_call_id(
            call_id, "completed", "no errors found based on pcap analysis"
        )
        logger.info(
            f"There is no error packets in the pcap file: {file_path}, {call_id=}"
        )
    else:
        logger.info(f"Anomaly df before insert_dataframe_to_mysql :{anomaly_df}")
        insert_dataframe_to_mysql(anomaly_df)
        logger.info("Anomaly DataFrame inserted successfully.")

        uploaded_by, comments = get_uploadedby_comments_for_call_id(call_id)

        for i, node_dict in enumerate(nodes_df):
            analysis_results = {
                "TestCaseId": str(testcaseId if testcaseId else "Unknown"),
                "Protocol": node_dict["responsible_protocol"],
                "Node": str(node_dict["Node"]),
                "score": str(node_dict["score"]),
                "error_details": str(node_dict["error_details"]),
                "report": report,
                "position_weight": str(node_dict["position_weight"]),
                "protocol_weight": str(node_dict["protocol_weight"]),
                "cascade_penalty": str(node_dict["cascade_penalty"]),
                "final_score": str(node_dict["final_score"]),
                "uploaded_by": uploaded_by,
                "comments": comments,
                "call_id": call_id,
            }
            if i == 0:
                insert_analysis_results_pcap(call_id, analysis_results)
            else:
                insert_new_analysis_results(file_path, analysis_results)

        logger.info(f"Analysis completed for file: {file_path}")

