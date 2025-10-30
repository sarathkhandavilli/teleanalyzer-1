import os
from datetime import datetime, timedelta, timezone
import re
import shutil
import json
import numpy as np
import pandas as pd
import binascii
import math
import csv
import time
import pyshark
from scapy.all import wrpcap, PacketList
from logging_config import LoggingConfig
from cdr_analysis import cdr_inference
from db_service import (
    count_queue,
    get_uploadedby_comments,
    update_comments,
    update_status_by_file_path,
    insert_call_details,
    update_call_details,
    insert_test_case_details,
    update_status_for_call_id,
    update_call_id_single_call,
    update_cdr_result,
)
import asyncio
import nest_asyncio

# Apply nest_asyncio to allow nested event loops (workaround for macOS)
nest_asyncio.apply()

# Initialize logging
logging_config = LoggingConfig()
logger = logging_config.setup_logger("trim_pcap")

src_dir = os.path.abspath(os.path.dirname(__file__))
pcap_trimmed_path = os.path.join(
    src_dir, "transactional_logs_analysis", "Netscout_trimmed_pcap"
)
if not os.path.isdir(pcap_trimmed_path):
    os.makedirs(pcap_trimmed_path)


def parse_custom_timestamp(hex_value):
    """
    Parses a hexadecimal string or float as a timestamp and returns a formatted string, or 'Invalid timestamp' if parsing fails.

    Args:
        hex_value (str or float): Hexadecimal string or float representing a timestamp.

    Returns:
        str: Formatted timestamp string or 'Invalid timestamp'.
    """
    if isinstance(hex_value, float):
        if math.isnan(hex_value):
            return "NaN"
        hex_string = format(int(hex_value), "X").zfill(18)
    elif isinstance(hex_value, str):
        hex_string = hex_value.strip()

    try:
        year = int(hex_string[0:2]) + 2000
        month = int(hex_string[2:4])
        day = int(hex_string[4:6])
        hour = int(hex_string[6:8])
        minute = int(hex_string[8:10])
        second = int(hex_string[10:12])

        utc_offset_hex = hex_string[12:16]
        utc_offset = int(utc_offset_hex, 16)

        offset_hours = utc_offset // 100
        offset_minutes = utc_offset % 100

        dt = datetime(year, month, day, hour, minute, second)

        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, IndexError) as e:
        logger.info(f"Exception when parsing timestamp: {e}")
        return "Invalid timestamp"


def parse_mixed_payload(value):
    """
    Attempts to parse a string as JSON and returns the parsed object, or None if parsing fails.

    Args:
        value (str): Value to parse as JSON.

    Returns:
        any: Parsed JSON object if valid, otherwise None or the original value.
    """
    if isinstance(value, str):
        try:
            value = json.loads(value)
            return value
        except json.JSONDecodeError:
            return None
    else:
        return value


def hex_to_string(hex_value):
    """
    Converts a valid hexadecimal string to a UTF-8 string, or returns the original value if conversion fails.

    Args:
        hex_value (str): Hexadecimal string to convert.

    Returns:
        str: Decoded string or original value if conversion fails.
    """
    try:
        if (
            isinstance(hex_value, str)
            and re.fullmatch(r"[0-9A-Fa-f]+", hex_value)
            and len(hex_value) % 2 == 0
        ):
            return binascii.unhexlify(hex_value).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        pass
    return hex_value


def clean_tas_data(data):
    """
    Cleans and formats the 'tas_data' field for JSON compatibility.

    Args:
        data (str): Input data to clean.

    Returns:
        str: Cleaned and formatted string.
    """
    if not isinstance(data, str):
        data = str(data) if data is not None else ""
    # 1. Remove newline characters
    data = re.sub(r"\n", "", data)
    # 2. Remove unwanted prefix (MMTelChargingDataTypes.MMTelRecord)
    data = re.sub(r"MMTelChargingDataTypes\.MMTelRecord", "", data)
    # 3. Replace single quotes with double quotes for JSON compatibility
    data = data.replace("'", '"')
    # 4. Fix misplaced double quotes before H/D
    data = re.sub(r"\"H", '"', data)
    data = re.sub(r"\"D", '"', data)
    # 5. Convert unquoted JSON keys into proper key-value pairs
    data = re.sub(r"(\w[\w-]*)\s*:", r'"\1":', data)  # Keys before ':'
    data = re.sub(r"(\w[\w-]*)\s*{", r'"\1": {', data)  # Keys before '{'
    data = re.sub(r"\[(\d+)\]\s*{", r'"\1": {', data)  # Indexed keys before '{'
    data = re.sub(r"\[(\d+)\]\s*:", r'"\1":', data)  # Indexed keys before ':'
    # 6. Remove extra spaces
    data = re.sub(r"\s+", "", data)
    # 7. Fix misplaced commas in JSON structure
    data = re.sub(r'("\s*[^"]+"\s*)(?=")', r"\1,", data)
    # 8. Fix incorrect object endings
    data = re.sub(r'}\s*"', r'},"', data)
    # 9. Convert NULL to JSON-friendly null
    data = re.sub(r"\bNULL\b", "null", data)
    data = re.sub(r'null\s*"', 'null,"', data)
    return data


def tas_cdr_to_csv(input_folder, testcaseid):
    """
    Processes text files in the input folder, cleans and normalizes the data, and outputs it as a CSV.

    Args:
        input_folder (str): Path to the folder containing text files.
        testcaseid (str): Test case identifier.

    Returns:
        pandas.DataFrame: The processed DataFrame.
    """
    # Generate an intermediate CSV from the parsed .txt files
    csv_folder_path = "tas_files/tas_csv_outputs"
    if not os.path.exists(csv_folder_path):
        os.makedirs(csv_folder_path)

    output_csv = os.path.join(csv_folder_path, f"tascdr_intermediate_{testcaseid}.csv")
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["filename", "tas_data"])  # Column headers

        for root, _, files in os.walk(input_folder):
            for file_name in files:
                if file_name.endswith(".txt"):
                    file_path = os.path.join(root, file_name)
                    # Store the relative path (with subfolder structure) in the CSV
                    relative_file_path = os.path.relpath(file_path, input_folder)
                    with open(file_path, "r", encoding="utf-8") as file:
                        data = file.read()

                    records = re.split(r"(?=MMTelChargingDataTypes\.MMTelRecord)", data)
                    cleaned_records = [
                        record.strip().replace("\n", " ")
                        for record in records
                        if record.strip()
                    ]

                    for record in cleaned_records:
                        writer.writerow([relative_file_path, record])
    intermediate_df = pd.read_csv(output_csv)
    logger.info(f"CSV file '{output_csv}' has been created successfully.")

    if not intermediate_df.empty:
        df_sample = intermediate_df.copy()
        df_sample["tas_data"] = df_sample["tas_data"].map(clean_tas_data)
        df_sample["tas_data"] = df_sample["tas_data"].apply(parse_mixed_payload)
        df_sample = df_sample.dropna(subset=["tas_data"], ignore_index=True)
        tas_cdr_final = pd.json_normalize(df_sample["tas_data"], max_level=5)
        tas_cdr_final["filename"] = df_sample["filename"].values
        cols = ["filename"] + [
            col for col in tas_cdr_final.columns if col != "filename"
        ]
        tas_cdr_final = tas_cdr_final[cols]

        for column in tas_cdr_final.columns:
            if "time" in str.lower(column):
                if "fraction" not in str.lower(column):
                    tas_cdr_final[column] = tas_cdr_final[column].apply(
                        parse_custom_timestamp
                    )

        for col in tas_cdr_final.columns:
            tas_cdr_final[col] = tas_cdr_final[col].apply(hex_to_string)

        os.remove(output_csv)
        for file_name in os.listdir(input_folder):
            file_path = os.path.join(input_folder, file_name)
            try:
                if os.path.isfile(file_path) or os.path.islink(file_path):
                    os.unlink(file_path)  # Remove file or symlink
                logger.info(f"Removed the file in {input_folder}")
            except Exception as e:
                logger.error(f"Error deleting {file_path}: {e}")
        return tas_cdr_final


def rename_and_copy_gz_files(root_folder, testcaseid):
    """
    Renames and copies .gz files from the source directory to the destination folder as .txt files, preserving the original subfolder structure.

    Args:
        root_folder (str): Path to the folder containing .gz files.
        testcaseid (str): Test case identifier.

    Returns:
        pandas.DataFrame: DataFrame from processed files.
    """
    destination_folder = "tas_files/parsed_tas_files"
    if not os.path.exists(destination_folder):
        os.makedirs(destination_folder)

    for foldername, _, filenames in os.walk(root_folder):
        for filename in filenames:
            if filename.endswith(".gz"):
                old_file_path = os.path.join(foldername, filename)
                new_filename = filename[:-3] + ".txt"
                relative_folder = os.path.relpath(foldername, root_folder)
                target_folder = os.path.join(destination_folder, relative_folder)
                if not os.path.exists(target_folder):
                    os.makedirs(target_folder)
                new_file_path = os.path.join(target_folder, new_filename)
                shutil.copy(old_file_path, new_file_path)
                logger.info(
                    f"converted and renamed: {old_file_path} -> {new_file_path}"
                )

    for file_name in os.listdir(root_folder):
        file_path = os.path.join(root_folder, file_name)
        try:
            if os.path.isfile(file_path) or os.path.islink(file_path):
                os.unlink(file_path)  # Remove file or symlink
            logger.info(f"removed the file in {root_folder}")
        except Exception as e:
            logger.error(f"Error deleting {file_path}: {e}")
    tas_df = tas_cdr_to_csv(destination_folder, testcaseid)
    return tas_df


def find_matching_tas_files(cdr_directory, sigos_end_time, time_threshold):
    """
    Finds files in the directory with timestamps within the specified time threshold and end time.

    Args:
        cdr_directory (str): Directory to search for files.
        sigos_end_time (datetime): End time for matching.
        time_threshold (datetime): Start time threshold.

    Returns:
        list[str]: List of matched file paths.
    """
    matched_files = []
    pattern = re.compile(r"_(\d{14})_")
    for root, _, files in os.walk(cdr_directory):
        for filename in files:
            match = pattern.search(filename)
            if match:
                file_time = datetime.strptime(match.group(1), "%Y%m%d%H%M%S")
                if time_threshold <= file_time < sigos_end_time:
                    matched_files.append(os.path.join(root, filename))
    return matched_files


def tas_cdr_records(df, testcaseid, imsi, sigos_start_time, sigos_end_time):
    """
    Filters TAS CDR records matching the given IMSI and time range.

    Args:
        df (pandas.DataFrame): DataFrame of TAS CDR records.
        testcaseid (str): Test case identifier.
        imsi (str): IMSI to match.
        sigos_start_time (datetime or str): Start time.
        sigos_end_time (datetime or str): End time.

    Returns:
        list[dict]: List of matched record dictionaries.
    """
    df = df.astype(dtype={"list-of-subscription-ID.1.subscriptionIDData": str})

    if isinstance(sigos_start_time, str):
        try:
            sigos_start_time = datetime.strptime(
                sigos_start_time, "%Y-%m-%d %H:%M:%S"
            )  # Adjust format as needed
        except ValueError as v:
            logger.error(
                f"The string format is incorrect for datetime conversion: {v}."
            )

    if isinstance(sigos_end_time, str):
        try:
            sigos_end_time = datetime.strptime(
                sigos_end_time, "%Y-%m-%d %H:%M:%S"
            )  # Adjust format as needed
        except ValueError as v:
            logger.error(
                f"The string format is incorrect for datetime conversion: {v}."
            )

    matched_records = []
    for _, row in df.iterrows():
        cdr_imsi = str(row["list-of-subscription-ID.1.subscriptionIDData"])
        cdr_timestamp = pd.to_datetime(row["serviceRequestTimeStamp"])

        if cdr_imsi == imsi:
            logger.info(f"imsi matched for {cdr_imsi} and imsi :{imsi}")
            if sigos_start_time <= cdr_timestamp <= sigos_end_time:
                logger.info(
                    f"Timestamp matched for {cdr_timestamp} between {sigos_start_time} and {sigos_end_time}"
                )
                cdr_dict = row.to_dict()
                cdr_dict.update(
                    {
                        "imsi_matched": "yes",
                        "sigos_starttime": sigos_start_time,
                        "sigos_endtime": sigos_end_time,
                        "timestamp_difference": abs(cdr_timestamp - sigos_end_time),
                        "timestamp_matched": "yes",
                        "final_match": True,
                        "sigos_TestcaseId": testcaseid,
                    }
                )
                matched_records.append(cdr_dict)
    return matched_records


def tas_cdr_correlate(testcaseid, imsi, sigos_start_time, sigos_end_time):
    """
    Finds and processes TAS CDR files correlated with the given IMSI and time range.

    Args:
        testcaseid (str): Test case identifier.
        imsi (str): IMSI to match.
        sigos_start_time (datetime or str): Start time.
        sigos_end_time (datetime or str): End time.

    Returns:
        pandas.DataFrame or None: DataFrame of matched records or None if not found.
    """
    cdr_directory = "/src/lab_tas_cdr"
    if not os.path.exists(cdr_directory):
        os.makedirs(cdr_directory)
    log_dir = "tas_files/matched_tas_cdrs"
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    if isinstance(sigos_end_time, str):
        try:
            sigos_end_time = datetime.strptime(sigos_end_time, "%Y-%m-%d %H:%M:%S")
        except ValueError as v:
            logger.error(
                f"The string format is incorrect for datetime conversion: {v}."
            )

    matched_files = []
    time_threshold = sigos_end_time - timedelta(minutes=30)  # Define 30-minute range
    logger.info(
        f"Sigos time: {sigos_end_time} (Checking for files in range: {time_threshold} to {sigos_end_time})"
    )

    date_folder = sigos_end_time.strftime("%Y-%m-%d")
    directory = os.path.join(cdr_directory, date_folder)

    matched_files = find_matching_tas_files(directory, sigos_end_time, time_threshold)

    if matched_files:
        for file_path in matched_files:
            filename = os.path.basename(file_path)
            destination_path = os.path.join(log_dir, filename)
            shutil.copy(file_path, destination_path)
            logger.info(f"Copied matched file to: {destination_path}")
        df = rename_and_copy_gz_files(log_dir, testcaseid)  # Process the copied files
        matched_records = tas_cdr_records(
            df, testcaseid, imsi, sigos_start_time, sigos_end_time
        )

        if matched_records:
            logger.info(f"Found correlated records for TestCaseId: {testcaseid}")
            matched_tas_df = pd.DataFrame(matched_records)
            return matched_tas_df
        else:
            logger.info(
                f"Not found any correlated records with imsi:{imsi} or sigos_endtime: {sigos_end_time}."
            )
            return None
    else:
        logger.info(
            f"No matching any correlated files found within the 30-minute range ({time_threshold} to {sigos_end_time})."
        )
        return None


def get_first_timestamp_for_filter(
    pcap_file: str, display_filter: str, retries=3, delay=5
):
    """
    Returns the first timestamp (epoch) for packets matching the given display filter using pyshark.

    Args:
        pcap_file (str): Path to the .pcap file.
        display_filter (str): Wireshark display filter.
        retries (int): Number of retry attempts.
        delay (int): Delay in seconds between retries.

    Returns:
        str or None: First matching timestamp in epoch format, or None if not found.
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for attempt in range(1, retries + 1):
            logger.info(f"Running pyshark for filter '{display_filter}' [Attempt {attempt}]")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    display_filter=display_filter,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                for packet in capture:
                    if hasattr(packet, 'frame_info') and hasattr(packet.frame_info, 'time_epoch'):
                        timestamp = packet.frame_info.time_epoch
                        capture.close()
                        logger.info(f"Pyshark matched filter '{display_filter}' at epoch {timestamp}")
                        return timestamp
                capture.close()
                logger.info(f"No matching packets found for filter: '{display_filter}'")
                return None
            except Exception as e:
                logger.error(f"[Attempt {attempt}] Pyshark error for filter '{display_filter}': {e}")
                if attempt < retries:
                    logger.info(f"Retrying after {delay} seconds...")
                    time.sleep(delay)
                else:
                    logger.warning(f"Pyshark failed after {retries} attempts. Returning None.")
                    return None
    finally:
        loop.close()


def get_first_packet_timestamp(pcap_file):
    """
    Returns the first packet timestamp (epoch) for SIP INVITE, REGISTER, or S1AP/NGAP packets.

    Args:
        pcap_file (str): Path to the .pcap file.

    Returns:
        str or None: First matching timestamp in epoch format, or None if not found.
    """
    filters = ['sip.Method == "INVITE"', 'sip.Method == "REGISTER"', "s1ap || ngap"]

    for filt in filters:
        ts = get_first_timestamp_for_filter(pcap_file, filt)
        if ts is not None:
            logger.info(f"Pyshark matched filter '{filt}' at epoch {ts}")
            return ts
    return None

def get_failure_level(pcap_file: str) -> str | None:
    """
    Determines the failure level based on the presence of specific protocol packets in the pcap file.

    Args:
        pcap_file (str): Path to the .pcap file.

    Returns:
        str or None: Failure level string or None if not determined.
    """
    if not os.path.exists(pcap_file):
        logger.error(f"PCAP file not found: {pcap_file}")
        return None

    filters = {
        "CALL": 'sip.Method == "INVITE"',
        "REGISTER": 'sip.Method == "REGISTER"',
        "S1AP": "s1ap",
        "NGAP": "ngap",
    }
    
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for key, value in filters.items():
            logger.info(f"Checking for packets with filter '{value}'")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    display_filter=value,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                for packet in capture:
                    capture.close()
                    return key
                capture.close()
            except Exception as e:
                logger.error(f"Pyshark error for filter '{value}': {e}")
                continue
        logger.info("No matching packets found for any filter")
        return "OTHER"
    finally:
        loop.close()

# def get_failure_level(pcap_file: str):
#     """
#     Determines the failure level based on the presence of specific protocol packets in the pcap file.

#     Args:
#         pcap_file (str): Path to the .pcap file.

#     Returns:
#         str or None: Failure level string or None if not determined.
#     """
#     filters = {
#         "CALL": 'sip.Method == "INVITE"',
#         "REGISTER": 'sip.Method == "REGISTER"',
#         "S1AP": "s1ap",
#         "NGAP": "ngap",
#     }
    
#     loop = asyncio.new_event_loop()
#     asyncio.set_event_loop(loop)
#     try:
#         for key, value in filters.items():
#             logger.info(f"Checking for packets with filter '{value}'")
#             try:
#                 capture = pyshark.FileCapture(
#                     input_file=pcap_file,
#                     display_filter=value,
#                     use_json=True,
#                     include_raw=True,
#                     eventloop=loop
#                 )
#                 for packet in capture:
#                     capture.close()
#                     return key
#                 capture.close()
#             except Exception as e:
#                 logger.error(f"Pyshark error for filter '{value}': {e}")
#                 continue
#         return "OTHER"
#     finally:
#         loop.close()


def get_last_packet_timestamp(pcap_file, retries=3, delay=5):
    """
    Returns the last packet timestamp (epoch) from a pcap file using pyshark.

    Args:
        pcap_file (str): Path to the .pcap file.
        retries (int): Number of retry attempts.
        delay (int): Delay in seconds between retries.

    Returns:
        str or None: Last packet timestamp in epoch format, or None if unavailable.
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for attempt in range(1, retries + 1):
            logger.info(f"[Attempt {attempt}] Getting last packet timestamp from {pcap_file}")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                last_timestamp = None
                for packet in capture:
                    if hasattr(packet, 'frame_info') and hasattr(packet.frame_info, 'time_epoch'):
                        last_timestamp = packet.frame_info.time_epoch
                capture.close()
                if last_timestamp:
                    logger.info(f"Last packet timestamp: {last_timestamp}")
                    return last_timestamp
                logger.info("No packets found in the pcap file.")
                return None
            except Exception as e:
                logger.error(f"[Attempt {attempt}] Pyshark error: {e}")
                if attempt < retries:
                    logger.info(f"Retrying after {delay} seconds...")
                    time.sleep(delay)
                else:
                    logger.warning(f"Failed to retrieve last packet timestamp after {retries} attempts.")
                    return None
    finally:
        loop.close()


def format_high_precision_epoch(epoch_str):
    """
    Formats a high-precision epoch string into a human-readable timestamp with nanoseconds.

    Args:
        epoch_str (str): Epoch time as a string.

    Returns:
        str: Formatted timestamp with nanoseconds.
    """
    from decimal import Decimal
    ts = Decimal(epoch_str)
    seconds = int(ts)
    nanos = int((ts - seconds) * Decimal("1_000_000_000"))
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S") + f".{nanos:09d}"


def no_tas_cdr(pcap_file):
    """
    Determines start and end times for PCAP trimming when no TAS CDR is available.

    Args:
        pcap_file (str): Path to the .pcap file.

    Returns:
        tuple[str, str] or tuple[None, None]: Start and end times as strings, or (None, None) if unavailable.
    """
    logger.info("No correlated records for TAS CDR, analyzing PCAP with Pyshark")

    # Get last packet time
    end_epoch = get_last_packet_timestamp(pcap_file)
    if end_epoch is None:
        logger.error("Could not determine the last packet timestamp")
        return None, None
    from decimal import Decimal
    end_ts = Decimal(end_epoch) + Decimal("1.0")  # Add 1 sec buffer
    end_time = format_high_precision_epoch(str(end_ts))
    logger.info(f"Set end_time to last packet timestamp: {end_time}")

    # Get first relevant packet time
    start_epoch = get_first_packet_timestamp(pcap_file)
    if start_epoch is None:
        logger.info(
            "No SIP INVITE, REGISTER, or S1AP/NGAP packets found for start_time"
        )
        return None, None
    start_time = format_high_precision_epoch(start_epoch)
    logger.info(f"Set start_time from first matched packet: {start_time}")
    return start_time, end_time


def packet_filter(start_str, end_str, pcap_file, pcap_trimmed_file_path, retries=3, delay=5):
    """
    Filters packets in the given time range and writes them to a trimmed pcap file.

    Args:
        start_str (str): Start timestamp in Wireshark format.
        end_str (str): End timestamp in Wireshark format.
        pcap_file (str): Path to the original pcap file.
        pcap_trimmed_file_path (str): Path where the trimmed pcap will be saved.
        retries (int): Number of retry attempts on failure.
        delay (int): Delay in seconds between retries.

    Returns:
        str: Path to the trimmed pcap file.

    Raises:
        RuntimeError: If no packets matched the filter after all retries.
    """
    # Convert timestamps to datetime for comparison
    start_dt = pd.to_datetime(start_str, utc=True)
    end_dt = pd.to_datetime(end_str, utc=True)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for attempt in range(1, retries + 1):
            logger.info(f"[Attempt {attempt}] Filtering packets from {start_str} to {end_str}")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                filtered_packets = []
                for packet in capture:
                    packet_time = pd.to_datetime(packet.frame_info.time, utc=True)
                    if start_dt <= packet_time <= end_dt:
                        # Extract raw packet data
                        raw_packet = packet.get_raw_packet()
                        filtered_packets.append(raw_packet)
                capture.close()
                
                if filtered_packets:
                    # Write filtered packets to a new PCAP file using scapy
                    wrpcap(pcap_trimmed_file_path, PacketList(filtered_packets))
                    if os.path.exists(pcap_trimmed_file_path) and os.path.getsize(pcap_trimmed_file_path) > 0:
                        logger.info(f"Successfully created trimmed PCAP at {pcap_trimmed_file_path}")
                        return pcap_trimmed_file_path
                    else:
                        logger.warning(f"[Attempt {attempt}] No packets matched the time range. File is empty.")
                else:
                    logger.warning(f"[Attempt {attempt}] No packets matched the time range.")
            except Exception as e:
                logger.error(f"[Attempt {attempt}] Pyshark error: {e}")
                if attempt < retries:
                    logger.info(f"Retrying after {delay} seconds...")
                    time.sleep(delay)
                else:
                    raise RuntimeError(
                        f"Failed to trim PCAP: No packets matched the time window [{start_str} - {end_str}] "
                        f"after {retries} attempts."
                    )
    finally:
        loop.close()


def tas_start_end_time(tas_correlated_df):
    """
    Determines the start and end time from a TAS correlated DataFrame.

    Args:
        tas_correlated_df (DataFrame): DataFrame with TAS CDR records.

    Returns:
        tuple[str, str]: Start and end times as formatted strings.
    """
    if pd.notnull(tas_correlated_df["serviceRequestTimeStamp"].iloc[0]):
        tas_start_time = pd.to_datetime(
            tas_correlated_df["serviceRequestTimeStamp"].iloc[0]
        )
    elif pd.notnull(tas_correlated_df["recordOpeningTime"].iloc[0]):
        tas_start_time = pd.to_datetime(tas_correlated_df["recordOpeningTime"].iloc[0])
    else:
        tas_start_time = pd.to_datetime(
            tas_correlated_df["serviceDeliveryStartTimeStamp"].iloc[0]
        )

    if pd.notnull(tas_correlated_df["recordClosureTime"].iloc[0]):
        tas_end_time = pd.to_datetime(tas_correlated_df["recordClosureTime"].iloc[0])
    else:
        tas_end_time = pd.to_datetime(
            tas_correlated_df["serviceDeliveryEndTimeStamp"].iloc[0]
        )

    logger.info(
        f"before tas_start_time: {tas_start_time}, before tas_end_time: {tas_end_time}"
    )
    tas_end_time += pd.Timedelta(seconds=1)
    delta = pd.Timedelta(milliseconds=200)
    # Convert to UTC
    tas_start_time = tas_start_time.tz_localize("UTC")
    tas_end_time = tas_end_time.tz_localize("UTC")

    start_str = tas_start_time.strftime("%Y-%m-%d %H:%M:%S.%f")
    end_str = tas_end_time.strftime("%Y-%m-%d %H:%M:%S.%f")
    logger.info(f"tas_start_time: {start_str}, tas_end_time: {end_str}")
    return start_str, end_str


def count_packets(pcap_file, retries=3, delay=5):
    """
    Counts the number of packets in a PCAP file using pyshark.

    Args:
        pcap_file (str): Path to the .pcap file.
        retries (int): Number of retry attempts.
        delay (int): Delay in seconds between retries.

    Returns:
        int: Number of packets in the pcap file (0 if failed or empty).
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for attempt in range(1, retries + 1):
            logger.info(f"[Attempt {attempt}] Counting packets in file: {pcap_file}")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                count = sum(1 for _ in capture)
                capture.close()
                logger.info(f"Packet count of {pcap_file}: {count}")
                return count
            except Exception as e:
                logger.error(f"[Attempt {attempt}] Pyshark error: {e}")
                if attempt < retries:
                    logger.info(f"Retrying after {delay} seconds...")
                    time.sleep(delay)
                else:
                    logger.error(f"Failed to count packets in {pcap_file} after {retries} attempts.")
                    return 0
    finally:
        loop.close()


def get_start_end_packet_info(pcap_file, retries=3, delay=5):
    """
    Extracts the frame number and timestamp of the first and last packets in a PCAP file.

    Args:
        pcap_file (str): Path to the .pcap file.
        retries (int): Number of retry attempts on failure.
        delay (int): Delay in seconds between retries.

    Returns:
        dict or None: Dictionary with start/end packet numbers and times, or None if unavailable.
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        for attempt in range(1, retries + 1):
            logger.info(f"[Attempt {attempt}] Getting start and end packet info from {pcap_file}")
            try:
                capture = pyshark.FileCapture(
                    input_file=pcap_file,
                    use_json=True,
                    include_raw=True,
                    eventloop=loop
                )
                first_packet = None
                last_packet = None
                for packet in capture:
                    if not first_packet:
                        first_packet = packet
                    last_packet = packet
                capture.close()
                
                if first_packet and last_packet:
                    return {
                        "start_packet": int(first_packet.number),
                        "start_time": first_packet.frame_info.time,
                        "end_packet": int(last_packet.number),
                        "end_time": last_packet.frame_info.time,
                    }
                logger.warning(f"No packets found in file: {pcap_file}")
                return None
            except Exception as e:
                logger.error(f"[Attempt {attempt}] Pyshark error: {e}")
                if attempt < retries:
                    logger.info(f"Retrying in {delay} seconds...")
                    time.sleep(delay)
                else:
                    logger.error(f"Failed to get start/end packet info after {retries} attempts.")
                    return None
    finally:
        loop.close()


def get_count_comments(pcap_file, output_file):
    """
    Generates comments about the packet counts and start/end times for original and trimmed PCAP files.

    Args:
        pcap_file (str): Path to the original pcap file.
        output_file (str): Path to the trimmed pcap file.

    Returns:
        str: Comments summarizing packet counts and time ranges.
    """
    original_packet_count = count_packets(pcap_file)
    logger.info(f"Original pcap packet count of {pcap_file}: {original_packet_count}")
    trimmed_packet_count = count_packets(output_file)
    logger.info(f"Trimmed pcap packet count of {output_file}: {trimmed_packet_count}")
    trimmed_pcap_info = get_start_end_packet_info(output_file)

    first_packet_number = None
    first_packet_timestamp = None
    last_packet_number = None
    last_packet_timestamp = None

    if trimmed_pcap_info is not None:
        first_packet_number = trimmed_pcap_info["start_packet"]
        first_packet_timestamp = trimmed_pcap_info["start_time"]
        last_packet_number = trimmed_pcap_info["end_packet"]
        last_packet_timestamp = trimmed_pcap_info["end_time"]
        
        logger.info(f"Trimmed PCAP starts with timestamp {first_packet_timestamp}")
        logger.info(f"Trimmed PCAP ends with timestamp {last_packet_timestamp}")
    comments = (
        f"Total packets in original PCAP: {original_packet_count}\n"
        f"Total packets in trimmed PCAP: {trimmed_packet_count}\n"
        f"Trimmed PCAP starts at packet {first_packet_number} (timestamp: {first_packet_timestamp})\n"
        f"Trimmed PCAP ends at packet {last_packet_number} (timestamp: {last_packet_timestamp})"
    )
    return comments


def time_range_check(pcap_file, user_start_time, user_end_time):
    """
    Checks if the user-specified time range overlaps with the PCAP file's time range.

    Args:
        pcap_file (str): Path to the .pcap file.
        user_start_time (str): User-specified start time.
        user_end_time (str): User-specified end time.

    Returns:
        bool: True if ranges overlap, False otherwise.
    """
    original_pcap_info = get_start_end_packet_info(pcap_file)
    if original_pcap_info is not None:
        pcap_start_time = original_pcap_info["start_time"]
        pcap_end_time = original_pcap_info["end_time"]
    try:
        # Convert user times to datetime objects, assuming UTC
        user_start_dt = pd.to_datetime(user_start_time, utc=True)
        user_end_dt = pd.to_datetime(user_end_time, utc=True)

        # Convert PCAP times to datetime objects, assuming UTC
        pcap_start_dt = pd.to_datetime(pcap_start_time, utc=True)
        pcap_end_dt = pd.to_datetime(pcap_end_time, utc=True)

        # Validate that times are in correct order
        if user_start_dt > user_end_dt:
            logger.error("User start time is after end time")
            return False
        if pcap_start_dt > pcap_end_dt:
            logger.error("PCAP start time is after end time")
            return False
            
        overlap_condition = not (pcap_end_dt < user_start_dt or pcap_start_dt > user_end_dt)

        if overlap_condition:
            logger.info(
                f"PCAP time range ({pcap_start_dt} to {pcap_end_dt}) overlaps with "
                f"user time range ({user_start_dt} to {user_end_dt})"
            )
            return True
        else:
            logger.info(
                f"PCAP time range ({pcap_start_dt} to {pcap_end_dt}) does not overlap with "
                f"user time range ({user_start_dt} to {user_end_dt})"
            )
            return False

    except (ValueError, TypeError) as e:
        logger.error(f"Error parsing timestamps in time_range_check: {e}")
        return False


def build_time_mismatch_comment(pcap_file: str, user_start_time: str, user_end_time: str) -> str:
    """
    Build a descriptive count_comments string when user-provided time window
    does not overlap with the PCAP capture window. Includes both ranges and
    the packet count of the original PCAP to aid debugging.

    Args:
        pcap_file (str): Path to original PCAP.
        user_start_time (str): User-provided start time (UTC string '%Y-%m-%d %H:%M:%S').
        user_end_time (str): User-provided end time (UTC string '%Y-%m-%d %H:%M:%S').

    Returns:
        str: Message suitable for call_details.count_comments.
    """
    try:
        info = get_start_end_packet_info(pcap_file)
        orig_cnt = count_packets(pcap_file)
        if info is None:
            return (
                f"Could not read PCAP time range. User time range ({user_start_time} to {user_end_time}). "
                f"Proceeding with original PCAP. Total packets in original PCAP: {orig_cnt}"
            )
        pcap_start_dt = pd.to_datetime(info["start_time"], utc=True)
        pcap_end_dt = pd.to_datetime(info["end_time"], utc=True)
        user_start_dt = pd.to_datetime(user_start_time, utc=True)
        user_end_dt = pd.to_datetime(user_end_time, utc=True)
        return (
            f"PCAP time range ({pcap_start_dt} to {pcap_end_dt}) does not overlap with user time range "
            f"({user_start_dt} to {user_end_dt}). No trimming performed. Proceeded with original PCAP. "
            f"Total packets in original PCAP: {orig_cnt}"
        )
    except Exception as e:
        logger.error(f"Failed to build time mismatch comment: {e}")
        return (
            f"User time range ({user_start_time} to {user_end_time}) did not match PCAP window. "
            f"Proceeding with original PCAP."
        )


def sort_by_prediction_and_time_range(tas_analysis_df, user_st_time, user_end_time):
    user_st_time = pd.to_datetime(user_st_time)
    user_end_time = pd.to_datetime(user_end_time)

    tas_analysis_df['serviceRequestTimeStamp'] = pd.to_datetime(tas_analysis_df['serviceRequestTimeStamp'])
    tas_analysis_df['recordClosureTime'] = pd.to_datetime(tas_analysis_df['recordClosureTime'])

    df = tas_analysis_df.copy()

    df['in_time_range'] = (
        (df['serviceRequestTimeStamp'] <= user_end_time) &
        (df['recordClosureTime'] >= user_st_time)
    )

    if not df['in_time_range'].any():
        logger.warning("No rows fall within the user provided time range.")

    sorted_df = df.sort_values(
        by=['prediction', 'in_time_range', 'serviceRequestTimeStamp', 'recordClosureTime'],
        ascending=[True, False, True, True]
    ).drop(columns=['in_time_range'])

    return sorted_df


def trim_pcap(
    pcap_file, testcaseid, imsi=None, start_time=None, end_time=None, msisdn=None
):
    """
    Trims the PCAP file based on correlated TAS CDR records or user-specified time range.

    Args:
        pcap_file (str): Path to the .pcap file.
        testcaseid (str): Test case identifier.
        imsi (str, optional): IMSI to match.
        start_time (str, optional): Start time for trimming.
        end_time (str, optional): End time for trimming.
        msisdn (str, optional): MSISDN value.

    Returns:
        tuple or list or None: Call ID and output file path(s), or None if trimming not performed.
    """
    logger.info(f"Starting PCAP trimming for testcase {testcaseid} with IMSI {imsi} for file {pcap_file}")
    original_pcap_info = get_start_end_packet_info(pcap_file)
    if original_pcap_info is None:
        logger.error(f"Failed to retrieve packet info for {pcap_file}. Cannot proceed with trimming.")
        return None, None

    pcap_start_time = original_pcap_info["start_time"].replace(" UTC", "")
    pcap_start_time = pcap_start_time[: pcap_start_time.find(".") + 7]
    pcap_start_dt = datetime.strptime(pcap_start_time, "%b %d, %Y %H:%M:%S.%f")
    pcap_start_time = pcap_start_dt.strftime("%Y-%m-%d %H:%M:%S")

    pcap_end_time = original_pcap_info["end_time"].replace(" UTC", "")
    pcap_end_time = pcap_end_time[: pcap_end_time.find(".") + 7]
    pcap_end_dt = datetime.strptime(pcap_end_time, "%b %d, %Y %H:%M:%S.%f")
    pcap_end_time = pcap_end_dt.strftime("%Y-%m-%d %H:%M:%S")

    if imsi is not None:
        if start_time is None:
            start_time = pcap_start_time

        if end_time is None:
            end_time = pcap_end_time
        
        try:
            insert_test_case_details(imsi, msisdn, start_time, end_time, testcaseid)
        except Exception as e:
            if "Duplicate entry" in str(e):
                logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
            else:
                logger.error(f"Failed to insert test case details: {e}")
                return None, None

        tas_correlated_df = tas_cdr_correlate(testcaseid, imsi, pcap_start_time, pcap_end_time)
        if tas_correlated_df is not None:
            if len(tas_correlated_df) == 1:
                pcap_file_name = os.path.basename(pcap_file)
                trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_trimmed.pcapng"
                trimmed_pcap_path = os.path.join(pcap_trimmed_path, trimmed_pcap_file)
                tas_start_time, tas_end_time = tas_start_end_time(tas_correlated_df)
                output_file = packet_filter(
                    tas_start_time, tas_end_time, pcap_file, trimmed_pcap_path
                )
                count_comments = get_count_comments(pcap_file, output_file)
                call_id = insert_call_details(testcaseid, tas_start_time, tas_end_time)
                update_call_id_single_call(testcaseid, call_id)
                update_comments(call_id, count_comments)
                if pcap_file and os.path.exists(pcap_file):
                    os.remove(pcap_file)
                    logger.info(f"Deleted original PCAP file: {pcap_file}")
                return (call_id, output_file)
            elif len(tas_correlated_df) > 1:
                output_file_lst = []
                _, tas_analysis_df = cdr_inference(tas_correlated_df)
                tas_analysis_df = sort_by_prediction_and_time_range(tas_analysis_df, start_time, end_time)
                logger.info(f"tas_analysis_df : {tas_analysis_df}")
                for i in range(len(tas_analysis_df)):
                    df = tas_analysis_df.iloc[[i]]
                    pcap_file_name = os.path.basename(pcap_file)
                    tas_start_time, tas_end_time = tas_start_end_time(df)
                    call_id = insert_call_details(testcaseid, tas_start_time, tas_end_time)
                    logger.info(f"Inserted call_details successfully : {call_id}")
                    if i == 0:
                        trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_trimmed.pcapng"
                        update_call_id_single_call(testcaseid, call_id)
                    else:
                        trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_{i + 1}.pcapng"
                        count_of_queue = count_queue()
                        pcap_file_name = os.path.basename(pcap_file)
                        uploaded_by, comments = get_uploadedby_comments(testcaseid)
                        update_status_by_file_path(
                            trimmed_pcap_file,
                            "inprogress",
                            uploaded_by,
                            comments,
                            count_of_queue,
                            imsi,
                            msisdn,
                            tas_start_time, 
                            tas_end_time,
                            testcaseId=testcaseid,
                            call_id=call_id,
                        )
                    trimmed_pcap_path = os.path.join(
                        pcap_trimmed_path, trimmed_pcap_file
                    )
                    if df.iloc[0]["prediction"] == 1:
                        output_file = packet_filter(
                            tas_start_time, tas_end_time, pcap_file, trimmed_pcap_path
                        )
                        count_comments = get_count_comments(pcap_file, output_file)
                        update_comments(call_id, count_comments)
                        if trimmed_pcap_path and os.path.exists(trimmed_pcap_path):
                            os.remove(trimmed_pcap_path)
                            logger.info(
                                f"Deleted trimmed PCAP file because it is success pcap: {trimmed_pcap_path}"
                            )
                        update_call_details(
                            call_id=call_id,
                            rca_report=None,
                            root_node=None,
                            call_status="success",
                            cdr_result="success",
                            failure_level=None,
                        )
                        update_status_for_call_id(
                            call_id,
                            "completed", "no errors found based on TAS cdr analysis",
                        )
                    else:
                        output_file = packet_filter(
                            tas_start_time, tas_end_time, pcap_file, trimmed_pcap_path
                        )
                        count_comments = get_count_comments(pcap_file, output_file)
                        update_comments(call_id, count_comments)
                        update_cdr_result(call_id, "fail")
                        output_file_lst.append((call_id, output_file))
                        logger.info(f"output_file_lst: {i} {output_file_lst}")
                if pcap_file and os.path.exists(pcap_file):
                    os.remove(pcap_file)
                    logger.info(f"Deleted original PCAP file: {pcap_file}")
                return output_file_lst
        else:
            start_time, end_time = no_tas_cdr(pcap_file)
            logger.info(f"else block Start time: {start_time}, End time: {end_time} for no TAS CDR records found in pcap file {pcap_file}")
            failure_level = get_failure_level(pcap_file)
            if start_time is not None and end_time is not None:
                try:
                    insert_test_case_details(imsi, msisdn, start_time, end_time, testcaseid)
                except Exception as e:
                    if "Duplicate entry" in str(e):
                        logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
                    else:
                        logger.error(f"Failed to insert test case details: {e}")
                        return None, None
                call_id = insert_call_details(
                    testcaseid, start_time, end_time, failure_level=failure_level
                )
                update_call_id_single_call(testcaseid, call_id)
                pcap_file_name = os.path.basename(pcap_file)
                trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_trimmed.pcapng"
                trimmed_pcap_path = os.path.join(pcap_trimmed_path, trimmed_pcap_file)
                output_file = packet_filter(
                    start_time, end_time, pcap_file, trimmed_pcap_path
                )
                count_comments = get_count_comments(pcap_file, output_file)
                update_comments(call_id, count_comments)
                if pcap_file and os.path.exists(pcap_file):
                    os.remove(pcap_file)
                    logger.info(f"Deleted original PCAP file: {pcap_file}")
                return (call_id, output_file)
            else:
                logger.info(
                    "No correlated records found and sip invite, register start found and s1ap,ngap messages are not found, not proceeding with trimming PCAP"
                )
                return None, None
    else:
        if start_time is None and end_time is None:
            start_time, end_time = no_tas_cdr(pcap_file)
            logger.info(f"Start time: {start_time}, End time: {end_time} for no TAS CDR records found in pcap file {pcap_file}")
            failure_level = get_failure_level(pcap_file)
            if start_time is not None and end_time is not None:
                try:
                    insert_test_case_details(imsi, msisdn, start_time, end_time, testcaseid)
                except Exception as e:
                    if "Duplicate entry" in str(e):
                        logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
                    else:
                        logger.error(f"Failed to insert test case details: {e}")
                        return None, None
                call_id = insert_call_details(
                    testcaseid, start_time, end_time, failure_level=failure_level
                )
                update_call_id_single_call(testcaseid, call_id)
                pcap_file_name = os.path.basename(pcap_file)
                trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_trimmed.pcapng"
                trimmed_pcap_path = os.path.join(pcap_trimmed_path, trimmed_pcap_file)
                output_file = packet_filter(
                    start_time, end_time, pcap_file, trimmed_pcap_path
                )
                count_comments = get_count_comments(pcap_file, output_file)
                update_comments(call_id, count_comments)
                if pcap_file and os.path.exists(pcap_file):
                    os.remove(pcap_file)
                    logger.info(f"Deleted original PCAP file: {pcap_file}")
                return (call_id, output_file)
            else:
                logger.info(
                    "No correlated records found and sip invite, register start found and s1ap,ngap messages are not found, not proceeding with trimming PCAP"
                )
                return None, None
        else:
            if start_time is None:
                start_time = pcap_start_time
            if end_time is None:
                end_time = pcap_end_time

            check_range = time_range_check(
                pcap_file, user_start_time=start_time, user_end_time=end_time
            )
            if check_range:
                pcap_file_name = os.path.basename(pcap_file)
                trimmed_pcap_file = f"{os.path.splitext(pcap_file_name)[0]}_trimmed.pcapng"
                trimmed_pcap_path = os.path.join(pcap_trimmed_path, trimmed_pcap_file)
                dt = datetime.strptime(end_time, "%Y-%m-%d %H:%M:%S")
                end_time = pd.Timestamp(dt) + pd.Timedelta(seconds=1)
                end_time = end_time.strftime("%Y-%m-%d %H:%M:%S")
                output_file = packet_filter(
                    start_time, end_time, pcap_file, trimmed_pcap_path
                )
                count_comments = get_count_comments(pcap_file, output_file)
                
                no_tas_start_time, no_tas_end_time = no_tas_cdr(output_file)
                logger.info(f"Inside if Check Range condition Start time: {no_tas_start_time}, End time: {no_tas_end_time} for no TAS CDR records found in pcap file {pcap_file}")
                failure_level = get_failure_level(output_file)
                if no_tas_start_time is not None and no_tas_end_time is not None:
                    try:
                        insert_test_case_details(imsi, msisdn, no_tas_start_time, no_tas_end_time, testcaseid)
                    except Exception as e:
                        if "Duplicate entry" in str(e):
                            logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
                        else:
                            logger.error(f"Failed to insert test case details: {e}")
                            return None, None
                    call_id = insert_call_details(
                        testcaseid, no_tas_start_time, no_tas_end_time, failure_level=failure_level
                    )
                    update_call_id_single_call(testcaseid, call_id)
                    pcap_file_name_notas = os.path.basename(pcap_file)
                    trimmed_pcap_file_notas = f"{os.path.splitext(pcap_file_name_notas)[0]}_trimmed_no_tas.pcapng"
                    trimmed_pcap_path_notas = os.path.join(pcap_trimmed_path, trimmed_pcap_file_notas)
                    no_tas_output_file = packet_filter(
                        no_tas_start_time, no_tas_end_time, output_file, trimmed_pcap_path_notas
                    )
                    no_tas_count_comments = get_count_comments(output_file, no_tas_output_file)
                    update_comments(call_id, no_tas_count_comments)
                    if pcap_file and os.path.exists(pcap_file):
                        os.remove(pcap_file)
                        logger.info(f"Deleted original PCAP file: {pcap_file}")
                    if output_file and os.path.exists(output_file):
                        os.remove(output_file)
                        logger.info(f"Deleted 1st trimmed PCAP file: {output_file}")
                    
                    return (call_id, no_tas_output_file)

                try:
                    insert_test_case_details(imsi, msisdn, start_time, end_time, testcaseid)
                except Exception as e:
                    if "Duplicate entry" in str(e):
                        logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
                    else:
                        logger.error(f"Failed to insert test case details: {e}")
                        return None, None
                call_id = insert_call_details(testcaseid, start_time, end_time)
                update_call_id_single_call(testcaseid, call_id)

                update_comments(call_id, count_comments)
                if pcap_file and os.path.exists(pcap_file):
                    os.remove(pcap_file)
                    logger.info(f"Deleted original PCAP file: {pcap_file}")
                return (call_id, output_file)
            return None, None


def create_call_id(imsi, msisdn, start_time, end_time, testcaseid, failure_level=None):
    """
    Creates a unique call ID for a PCAP record.

    Args:
        imsi (str): IMSI value.
        msisdn (str): MSISDN value.
        start_time (str): Call start timestamp.
        end_time (str): Call end timestamp.
        testcaseid (str): Test case identifier.
        failure_level (str, optional): Failure level.

    Returns:
        str: Unique call ID for the PCAP record.
    """
    try:
        insert_test_case_details(imsi, msisdn, start_time, end_time, testcaseid)
    except Exception as e:
        if "Duplicate entry" in str(e):
            logger.warning(f"Test case {testcaseid} already exists in test_case_details. Skipping insertion.")
        else:
            logger.error(f"Failed to insert test case details: {e}")
            return None
    call_id = insert_call_details(
        testcaseid, start_time, end_time, failure_level=failure_level
    )
    update_call_id_single_call(testcaseid, call_id)
    return call_id
