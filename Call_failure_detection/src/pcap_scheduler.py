"""
This script implements an automated scheduler and watcher for processing PCAP files in a telecom analysis pipeline.
It monitors a directory for new PCAP files, triggers trimming and analysis, manages error handling, and moves failed files
to a designated folder. The script includes custom preprocessing utilities, label encoding, and supports concurrent and
asynchronous processing for efficient handling of large volumes of network capture files.

Key operations include:
- Monitoring a directory for new PCAP/PCAPNG files using watchdog.
- Extracting test case metadata and invoking PCAP trimming and analysis routines.
- Handling errors and moving failed files to a separate folder.
- Preprocessing and encoding CDR data for downstream ML models.
- Supporting concurrent and asynchronous processing for scalability.
"""

import os
import time
import shutil
import concurrent.futures
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from db_service import get_imsi_start_end_time, update_status_error, update_comments
from trim_pcap import get_failure_level, trim_pcap, create_call_id, build_time_mismatch_comment
from process_analysis import process_pcap
from encoder import ExtendedLabelEncoder
import asyncio
from logging_config import LoggingConfig, testcase_log_context
from datetime import datetime
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.preprocessing import StandardScaler, KBinsDiscretizer
from sklearn.svm import OneClassSVM
from sklearn.pipeline import Pipeline
import joblib
import os
from sklearn.neighbors import LocalOutlierFactor
import traceback
import signal

# Your ExtendedLabelEncoder class
from sklearn.preprocessing import LabelEncoder

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("pcap_scheduler")

try:
    src_dir = os.path.abspath(os.path.dirname(__file__))
    netscout_folder_path = os.path.join(
        src_dir, "transactional_logs_analysis", "Netscout"
    )
    failed_folder_path = os.path.join(
        src_dir, "transactional_logs_analysis", "process_failed_pcap"
    )

    # Ensure necessary folders exist
    os.makedirs(netscout_folder_path, exist_ok=True)
    os.makedirs(failed_folder_path, exist_ok=True)
except Exception as e:
    logger.critical(f"Failed to set up folder paths: {e}")
    raise


class ExtendedLabelEncoder(LabelEncoder):
    def __init__(self):
        """
        Initializes the ExtendedLabelEncoder with support for unknown values.
        """
        super().__init__()
        self.unknown_mapping = {}
        self.max_label = -1

    def fit(self, y):
        """
        Fits the label encoder to the input array, including an 'unknown' class.

        Args:
            y (array-like): Input array to fit.

        Returns:
            ExtendedLabelEncoder: The fitted encoder instance.
        """
        super().fit(list(y) + ["unknown"])
        self.classes_ = np.array(sorted(set(self.classes_)))
        self.max_label = max(super().transform(self.classes_))
        return self

    def transform(self, y):
        """
        Transforms input values to integer labels, assigning new labels to unknown values.

        Args:
            y (array-like): Input array to transform.

        Returns:
            numpy.ndarray: Array of integer labels.
        """
        new_y = []
        for item in y:
            if item not in self.classes_:
                if item not in self.unknown_mapping:
                    self.max_label += 1
                    self.unknown_mapping[item] = self.max_label
                new_y.append(self.unknown_mapping[item])
            else:
                new_y.append(super().transform([item])[0])
        return np.array(new_y)

    def fit_transform(self, y):
        """
        Fits the encoder and transforms the input array.

        Args:
            y (array-like): Input array to fit and transform.

        Returns:
            numpy.ndarray: Array of integer labels.
        """
        return self.fit(y).transform(y)


# Custom Transformer for Preprocessing
class CustomPreprocessor(BaseEstimator, TransformerMixin):
    def __init__(self):
        """
        Initializes the custom preprocessor with discretizer and feature lists.
        """
        self.discretizer = KBinsDiscretizer(
            n_bins=5, encode="ordinal", strategy="uniform"
        )
        self.num_features = ["recordExtensions.callDuration", "serviceReasonReturnCode"]
        self.categorical_features = [
            "role-of-Node",
            "sIP-Method",
            "causeForRecordClosing",
        ]
        self.label_encoders = {}

    def _clean_numeric(self, series):
        """
        Cleans a numeric pandas Series by coercing invalid values to NaN and filling with a default.

        Args:
            series (pandas.Series): Series to clean.

        Returns:
            pandas.Series: Cleaned and integer-typed series.
        """
        return pd.to_numeric(series, errors="coerce").fillna(-100000).astype(int)

    def fit(self, X, y=None):
        """
        Fits the discretizer and label encoders on the input DataFrame.

        Args:
            X (pandas.DataFrame): Input DataFrame to fit.
            y (ignored): Not used, present for compatibility.

        Returns:
            CustomPreprocessor: The fitted preprocessor instance.
        """
        df = X.copy()
        # clean both numeric columns
        for col in self.num_features:
            df[col] = self._clean_numeric(df[col])

        # fit discretizer on callDuration
        self.discretizer.fit(df[["recordExtensions.callDuration"]])

        # categorical as before
        df[self.categorical_features] = df[self.categorical_features].fillna("missing")
        for col in self.categorical_features:
            le = ExtendedLabelEncoder()
            le.fit(df[col])
            self.label_encoders[col] = le
        return self

    def transform(self, X):
        """
        Transforms the input DataFrame using fitted discretizer and label encoders.

        Args:
            X (pandas.DataFrame): Input DataFrame to transform.

        Returns:
            pandas.DataFrame: Transformed DataFrame.
        """
        df = X.copy()
        # clean numeric again
        for col in self.num_features:
            df[col] = self._clean_numeric(df[col])

        # discretize duration
        df["recordExtensions.callDuration"] = self.discretizer.transform(
            df[["recordExtensions.callDuration"]]
        )

        # categorical as before
        df[self.categorical_features] = df[self.categorical_features].fillna("missing")
        for col in self.categorical_features:
            df[col] = self.label_encoders[col].transform(df[col])
        return df


async def process_pcap_with_error_handling(file_path):
    """
    Process a single PCAP file and move it to the "Failed" folder if processing fails.

    Args:
        file_path (str): The path to the PCAP file.
    """

    try:
        # Determine the file extension and split accordingly
        if file_path.endswith(".pcap"):
            # Split on the last .pcap to get the base name
            base_name = file_path.rsplit(".pcap", 1)[0]
        elif file_path.endswith(".pcapng"):
            # Split on the last .pcapng to get the base name
            base_name = file_path.rsplit(".pcapng", 1)[0]
        else:
            # Fallback: split on the first . if no .pcap or .pcapng
            base_name = file_path.split(".")[0]

        # Extract testCaseId as the part after the last --
        TestCaseId = base_name.rsplit("--", 1)[-1]
        with testcase_log_context(TestCaseId):
            logger.info(f"testcaseid : {TestCaseId}")
            time.sleep(2)
            imsi, start_time, end_time, msisdn = get_imsi_start_end_time(TestCaseId)
            logger.info(f"Retrieved from DB: imsi={imsi}, start_time={start_time}, end_time={end_time}, msisdn={msisdn}")
            
            # Check if we have time-based trimming parameters
            if start_time is not None and end_time is not None:
                logger.info(f"Time-based trimming enabled for {TestCaseId}")
                file_path_call_id = trim_pcap(
                    file_path, TestCaseId, imsi, start_time, end_time, msisdn
                )
                logger.info(f"Results post trim_pcap: {TestCaseId=}, {file_path_call_id=}")
                
                if (
                    (file_path_call_id is not None)
                    and isinstance(file_path_call_id, (tuple, list))
                    and all(item is not None for item in file_path_call_id)
                ):
                    if type(file_path_call_id) == tuple:
                        call_id, trimmed_file_path = file_path_call_id
                        logger.info(f"Processing single trimmed PCAP: {trimmed_file_path}")
                        await process_pcap(call_id, trimmed_file_path, TestCaseId)
                    elif type(file_path_call_id) == list and len(file_path_call_id):
                        logger.info(f"Processing multiple trimmed PCAPs: {len(file_path_call_id)} files")
                        if len(file_path_call_id[0]) != 0:
                            for call_id, file in file_path_call_id:
                                await process_pcap(call_id, file, TestCaseId)
                        else:
                            # Fallback to original processing
                            failure_level = get_failure_level(file_path)
                            call_id = create_call_id(
                                imsi,
                                msisdn,
                                start_time,
                                end_time,
                                TestCaseId,
                                failure_level=failure_level,
                            )
                            await process_pcap(call_id, file_path, TestCaseId)
                else:
                    logger.warning(f"Trimming failed for {TestCaseId}, processing original file")
                    # Build a helpful trimming comment for UI when the user time window does not overlap
                    mismatch_comment = build_time_mismatch_comment(
                        file_path, start_time or "N/A", end_time or "N/A"
                    )
                    failure_level = get_failure_level(file_path)
                    call_id = create_call_id(
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        TestCaseId,
                        failure_level=failure_level,
                    )
                    # Attach trimming info to count_comments
                    try:
                        update_comments(call_id, mismatch_comment)
                    except Exception as e:
                        logger.error(f"Failed to update count_comments for {TestCaseId}: {e}")
                    await process_pcap(call_id, file_path, TestCaseId)
            else:
                # No time-based trimming parameters provided, use trim_pcap for automatic detection
                logger.info(f"No user-provided time range, using automatic trimming for {TestCaseId}")
                call_id, trimmed_pcap_filepath = trim_pcap(file_path, TestCaseId)
                if trimmed_pcap_filepath is not None:
                    logger.info(f"Processing auto-trimmed PCAP: {trimmed_pcap_filepath}")
                    await process_pcap(call_id, trimmed_pcap_filepath, TestCaseId)
                else:
                    logger.info(f"Auto-trimming not applicable, processing original file: {file_path}")
                    failure_level = get_failure_level(file_path)
                    call_id = create_call_id(
                        imsi,
                        msisdn,
                        start_time,
                        end_time,
                        TestCaseId,
                        failure_level=failure_level,
                    )
                    await process_pcap(call_id, file_path, TestCaseId)
        logger.info(f"Successfully processed PCAP file: {file_path}")
    except Exception as e:
        logger.error(f"Error processing PCAP file {file_path}: {e}", exc_info=True)
        err = traceback.format_exc()
        logger.error(err)

        # Determine the file extension and split accordingly
        if file_path.endswith(".pcap"):
            # Split on the last .pcap to get the base name
            base_name = file_path.rsplit(".pcap", 1)[0]
        elif file_path.endswith(".pcapng"):
            # Split on the last .pcapng to get the base name
            base_name = file_path.rsplit(".pcapng", 1)[0]
        else:
            # Fallback: split on the first . if no .pcap or .pcapng
            base_name = file_path.split(".")[0]

        # Extract testCaseId as the part after the last --
        TestCaseId = base_name.rsplit("--", 1)[-1]
        # simplified_error = str(e).split(":")[0]
        update_status_error(
            Status="failed",
            testcaseId=TestCaseId,
            error_details=f"Failed to process PCAP file",
        )
        failed_destination = os.path.join(
            failed_folder_path, os.path.basename(file_path)
        )
        try:
            shutil.move(file_path, failed_destination)
            logger.info(
                f"Moved unprocessed PCAP file to failed folder: {failed_destination}"
            )
        except Exception as move_error:
            logger.error(f"Failed to move unprocessed PCAP file: {move_error}")


async def process_all_pcaps_in_folder(folder_path):
    """
    Process all .pcap and .pcapng files in the given folder concurrently.

    Args:
        folder_path (str): The path to the folder containing PCAP files.
    """
    pcap_files = [
        os.path.join(folder_path, file)
        for file in os.listdir(folder_path)
        if file.endswith((".pcap", ".pcapng"))
    ]

    with concurrent.futures.ThreadPoolExecutor() as executor:
        loop = asyncio.get_event_loop()
        tasks = [
            loop.run_in_executor(
                executor,
                lambda p=pcap: asyncio.run(process_pcap_with_error_handling(p)),
            )
            for pcap in pcap_files
        ]
        for task in asyncio.as_completed(tasks):
            try:
                await task
            except Exception as e:
                logger.error(f"Unexpected error during task execution: {e}")

shutdown_flag = False

def graceful_shutdown(signum, frame):
    """Signal handler to initiate a graceful shutdown."""
    global shutdown_flag
    if not shutdown_flag:
        logger.info(
            "Shutdown signal received. The scheduler will stop after the current file processing completes."
        )
        shutdown_flag = True

class Watcher:
    """
    A file system watcher that monitors a directory for new PCAP files
    and triggers processing when they are detected.
    """

    def __init__(self, directory_to_watch):
        """
        Initialize the Watcher with the directory to watch.

        Args:
            directory_to_watch (str): The path of the directory to monitor.
        """
        self.observer = Observer()
        self.directory_to_watch = directory_to_watch

    def run(self):
        """
        Start the watcher and run indefinitely until stopped.
        """
        event_handler = Handler()
        self.observer.schedule(event_handler, self.directory_to_watch, recursive=False)
        self.observer.start()
        try:
            while not shutdown_flag:
                time.sleep(1)
        except KeyboardInterrupt:
            logger.info("Watcher stopped by user (KeyboardInterrupt).")
        except Exception as e:
            logger.error(f"Error occurred in Watcher run loop: {e}")
        finally:
            logger.info("Stopping watcher observer...")
            self.observer.stop()
            self.observer.join()
            logger.info("Observer stopped. PCAP scheduler is shutting down.")

class Handler(FileSystemEventHandler):
    """
    Handles file system events for newly created files.
    """

    def on_created(self, event):
        """
        Event handler for file creation.

        Args:
            event (FileSystemEvent): The file system event.
        """
        if shutdown_flag:
            logger.info(f"Shutdown in progress. Ignoring new file: {event.src_path}")
            return
        
        if event.is_directory:
            return None
        else:
            if event.src_path.endswith((".pcap", ".pcapng")):
                logger.info(f"New PCAP file detected: {event.src_path}")
                # The asyncio.run call is blocking, which is what we want.
                # The loop will only continue after it finishes.
                asyncio.run(process_all_pcaps_in_folder(netscout_folder_path))


if __name__ == "__main__":

    signal.signal(signal.SIGTERM, graceful_shutdown)
    signal.signal(signal.SIGINT, graceful_shutdown)

    try:
        w = Watcher(netscout_folder_path)
        w.run()
    except Exception as e:
        logger.critical(f"Unhandled exception in the main block: {e}")
        raise

    logger.info("PCAP Scheduler has shut down gracefully.")

