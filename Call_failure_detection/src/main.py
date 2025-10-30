"""
Main Processing Module for T-Mobile Anomaly Detection System

This module serves as the core processing engine for the T-Mobile Anomaly Detection system.
It handles asynchronous processing of PCAP files and transactional logs, coordinating model
inference and LLM-based analysis to generate comprehensive reports.

Key Features:
- Asynchronous PCAP file analysis with model inference
- Transactional logs processing and correlation
- LLM-based report generation for anomaly detection
- Concurrent processing using ProcessPoolExecutor
- Automatic file cleanup after processing
- Integration with model inference and LLM services

Processing Flow:
1. PCAP Analysis:
   - Performs model inference on PCAP files
   - Generates LLM-based analysis reports
   - Produces anomaly detection results
   - Cleans up processed files

2. Transactional Logs Analysis:
   - Processes transactional log files
   - Correlates logs with PCAP files
   - Generates comprehensive analysis reports
   - Handles multiple test cases concurrently

Dependencies:
- asyncio: For asynchronous operations
- multiprocessing: For parallel processing
- concurrent.futures: For process pool management
- model_inference: Custom module for model predictions
- llm_inference: Custom module for LLM report generation
- transactional_logs_analysis: Custom module for log processing

Configuration:
- Uses CPU core-based worker pool sizing
- Maintains dedicated Netscout directory for PCAP files
- Implements comprehensive logging
"""

import os
import asyncio
from logging_config import LoggingConfig
from model_inference import model_inference
from llm_inference import get_llm_report

src_dir = os.path.abspath(os.path.dirname(__file__))

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("main")

async def get_pcap_analysis(pcap_file_path, testcase=None):
    """
    Perform model inference on a PCAP file and generate an LLM-based analysis report.

    Args:
        pcap_file_path (str): Path to the PCAP file for analysis.
        testcase (Optional[Dict[str, Any]]): Optional test case metadata.

    Returns:
        Tuple[Optional[Dict[str, Any]], pd.DataFrame, str, pd.DataFrame]:
            A tuple containing the test case dictionary (if any),
            the nodes DataFrame, the LLM-generated report or 'no report',
            and the anomaly DataFrame.
    """
    report = None
    loop = asyncio.get_event_loop()
    final_prediction, anomaly_df, nodes_df = await loop.run_in_executor(
        None, model_inference, pcap_file_path
    )

    if not anomaly_df.empty:
        try:
            logger.info("Generating LLM Report")
            report = await loop.run_in_executor(None, get_llm_report, nodes_df.copy())
            logger.info("LLM report generated successfully")
        except Exception as e:
            logger.error(f"Error occurred while generating LLM report: {e}")
            report = "no report"

    if os.path.exists(pcap_file_path):
        try:
            os.remove(pcap_file_path)
            logger.info(f"Deleted file {pcap_file_path}")
        except Exception as e:
            logger.error(f"Failed to delete file {pcap_file_path}: {e}")

    return testcase, nodes_df, report, anomaly_df


