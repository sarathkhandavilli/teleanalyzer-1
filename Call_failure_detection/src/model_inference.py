"""
This script provides end-to-end model inference utilities for anomaly detection and root cause analysis
on telecom network packet capture (PCAP) files. It supports multiple telecom protocols (SIP, Diameter, NGAP,
HTTP2, LDAP, S1AP, GTPv2, DNS, HTTP), loads trained ML models, preprocesses packet data, and aggregates anomaly results
to identify responsible nodes and protocols. The script also maps IPs to nodes, assigns probabilities,
and formats error details for downstream reporting and RCA.

Key operations include:
- Loading and applying protocol-specific anomaly detection models.
- Extracting and preprocessing protocol packet data from PCAP files.
- Assigning probabilities and mapping IPs to network nodes.
- Aggregating and ranking nodes by anomaly scores and protocol responsibility.
- Formatting error details and generating structured RCA responses.
- Supporting robust error handling, retries, and database lookups for metadata.
"""

import os
from pdb import set_trace
import joblib
import pandas as pd
import pickle
import math
import numpy as np
from sklearn.preprocessing import LabelEncoder
from db_service import get_db_connection, get_mapping_from_db
from logging_config import LoggingConfig, testcase_log_context
import asyncio
import warnings
import xml.etree.ElementTree as ET
warnings.filterwarnings("ignore")
import mysql.connector
from datetime import datetime
import pytz
import time
import pyshark
import requests
import json
import math
from datetime import datetime
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.decomposition import PCA
from preprocess import (
    SIPDataPreprocessor,
    DNSDataPreprocessor,
    WeightedAnomalyEnsemble,
    httpPreprocessor,
)

src_dir = os.path.abspath(os.path.dirname(__file__))

logging_config = LoggingConfig()
logger = logging_config.setup_logger("model_inference")

# Define protocol label mappings
PROTOCOL_LABELS = {"gtpv2": "GTP-C"}
# Loading model paths
sip_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "sip_model.joblib"
)
sip_model_path = os.path.abspath(sip_model_relative_path)
dia_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "diameter_model.pkl"
)
dia_model_path = os.path.abspath(dia_model_relative_path)
dia_request_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "diameter_request_model.pkl"
)
dia_request_model_path = os.path.abspath(dia_request_model_relative_path)
ngap_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "ngap_model.pkl"
)
ngap_model_path = os.path.abspath(ngap_model_relative_path)
http2_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "http2_model.pkl"
)
http2_model_path = os.path.abspath(http2_model_relative_path)
ldap_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "ldap_model.pkl"
)
ldap_model_path = os.path.abspath(ldap_model_relative_path)
s1ap_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "s1ap_model.pkl"
)
s1ap_model_path = os.path.abspath(s1ap_model_relative_path)
gtpv2_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "gtpv2_model.pkl"
)
gtpv2_model_path = os.path.abspath(gtpv2_model_relative_path)
http2_json_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "http2_json_model.pkl"
)
http2_json_model_path = os.path.abspath(http2_json_model_relative_path)

dns_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "dns_model.joblib"
)
dns_model_path = os.path.abspath(dns_model_relative_path)

http_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "http_model.joblib"
)
http_model_path = os.path.abspath(http_model_relative_path)

encoders_path = os.path.join(src_dir, "models", "anomaly_detection", "encoders")
encoders_path = os.path.abspath(encoders_path)


def load_pickle(file_path):
    """
    Loads a pickled object from a file.

    Args:
        file_path (str): The path to the pickle file.

    Returns:
        object: The object loaded from the pickle file.
    """
    with open(file_path, "rb") as file:
        return pickle.load(file)


def load_model(file_path):
    """
    Loads a pickled object from a file.

    Args:
        file_path (str): The path to the pickle file.

    Returns:
        object: The object loaded from the pickle file.
    """
    with open(file_path, "rb") as file:
        return joblib.load(file)


def read_table_to_dataframe():
    """
    Reads data from the `ip_interface_node` table in the database and returns it as a DataFrame.

    Returns:
        pd.DataFrame: DataFrame containing the data from the `ip_interface_node` table, or None if the connection fails.
    """
    df = None
    try:
        with get_db_connection() as connection:
            query = f"SELECT * FROM ip_interface_node"
            df = pd.read_sql(query, con=connection)
    except Exception as e:
        logger.error(f"Error occurred while fetching the ip_interface_node table: {e}")
    return df


# Loading IP to Node mapping
# ip_node_df = pd.read_excel(ip_node_mapping_path)

# Loading SIP and Diameter models
sip_model = load_model(sip_model_path)
dia_model = load_pickle(dia_model_path)
dia_req_model = load_pickle(dia_request_model_path)
ngap_model = load_pickle(ngap_model_path)
http2_model = load_pickle(http2_model_path)
ldap_model = load_pickle(ldap_model_path)
s1ap_model = load_pickle(s1ap_model_path)
gtpv2_model = load_pickle(gtpv2_model_path)
http2_json_model = load_pickle(http2_json_model_path)
dns_model = load_model(dns_model_path)
http_model = load_model(http_model_path)
logger.info("Unsupervised models loaded")

required_columns = {
    "sip": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "status_code",
        "status_line",
        "cseq_method",
        "reason_cause_sip",
        "reason_protocols",
        "reason_text",
        "reason_cause_other",
    ],
    "diameter": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "result_code",
        "experimental_result",
        "flags",
        "error_message",
        "experimental_result_code",
        "cmd_code",
    ],
    "ngap": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "nas_5gs_mm_message_type",
        "nas_5gs_sm_message_type",
        "nas_5gs_mm_5gmm_cause",
        "nas_5gs_sm_5gsm_cause",
        "ngap_pdu",
        "procedurecode",
        "cause",
        "radionetwork",
        "transport",
        "nas",
        "protocol",
        "misc",
    ],
    "http2": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "headers_status",
        "headers_content_type",
        "json_payload",
    ],
    "ldap": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "protocolop",
        "resultcode",
    ],
    "s1ap": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "nas_eps_nas_msg_emm_type",
        "nas_eps_nas_msg_esm_type",
        "nas_eps_emm_cause",
        "nas_eps_esm_cause",
        "s1ap_pdu",
        "procedurecode",
        "cause",
        "radionetwork",
        "transport",
        "nas",
        "protocol",
        "misc",
    ],
    "gtpv2": ["packet_number", "packet_timestamp", "src_ip", "dst_ip", "cause"],
    "dns": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "flags_rcode",
    ],
    "http": [
        "packet_number",
        "packet_timestamp",
        "src_ip",
        "dst_ip",
        "response_code",
        "response_phrase",
        "content_type",
        "json_payload",
        "errorMessage",
    ],
}

selected_features = {
    "sip": ["status_code", "status_line", "cseq_method"],
    "diameter": ["result_code", "experimental_result", "flags"],
    "diameter_req": ["cmd_code"],
    "ngap": [
        "nas_5gs_mm_message_type",
        "nas_5gs_sm_message_type",
        "nas_5gs_mm_5gmm_cause",
        "nas_5gs_sm_5gsm_cause",
        "ngap_pdu",
        "cause",
        "radionetwork",
        "transport",
        "nas",
        "protocol",
        "misc",
    ],
    "http2": ["headers_status"],
    "ldap": ["protocolop", "resultcode"],
    "s1ap": [
        "nas_eps_nas_msg_emm_type",
        "nas_eps_nas_msg_esm_type",
        "nas_eps_emm_cause",
        "nas_eps_esm_cause",
        "s1ap_pdu",
        "cause",
        "radionetwork",
        "transport",
        "nas",
        "protocol",
        "misc",
    ],
    "gtpv2": ["cause"],
    "dns": ["flags_rcode"],
    "http": ["response_code", "content_type", "json_payload", "errorMessage"],
}


class ExtendedLabelEncoder(LabelEncoder):
    def __init__(self, *args, **kwargs):
        super(ExtendedLabelEncoder, self).__init__(*args, **kwargs)
        self.classes_ = None
        self.unknown_mapping = {}
        self.max_label = -1

    def fit(self, y):
        super().fit(list(y) + ["unknown"])
        self.classes_ = np.array(sorted(set(self.classes_)))
        self.max_label = max(self.transform(self.classes_))

    def transform(self, y):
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


def convert_to_mysql_timestamp(timestamp):
    """
    Converts a timestamp to MySQL timestamp format, handling both 12-hour and 24-hour formats.

    Args:
        timestamp (str or datetime): The timestamp to convert.

    Returns:
        str: The MySQL timestamp in the format '%Y-%m-%d %H:%M:%S.%f'.
    """
    if isinstance(timestamp, datetime):
        dt = timestamp
    else:
        # Attempt to parse with two formats
        try:
            dt = datetime.strptime(timestamp, "%m/%d/%Y %I:%M:%S.%f")  # 12-hour format
        except ValueError:
            try:
                dt = datetime.strptime(
                    timestamp, "%Y-%m-%d %H:%M:%S.%f"
                )  # 24-hour format
            except ValueError:
                raise ValueError(
                    f"Timestamp '{timestamp}' doesn't match expected formats."
                )

    # Ensure the timestamp is in UTC if it has timezone info
    if dt.tzinfo is not None:
        dt = dt.astimezone(pytz.utc)

    # Return the MySQL formatted timestamp
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f")


def get_node_by_ip(ip_value, ip_node_df):
    """
    Retrieves the node associated with a given IP address from the `ip_node_df` DataFrame.

    Args:
        ip_value (str): The IP address to look up.
        ip_node_df (pd.DataFrame): The DataFrame containing IP to node mappings.

    Returns:
        str: The node associated with the given IP address, or the IP address itself if not found.
    """
    if not ip_value:
        ip_value = "NA"
    node_value = []
    if len(ip_node_df) > 0:
        node_value = ip_node_df.loc[
            ip_node_df["IP"].str.strip() == ip_value.strip(), "Node"
        ].values

    if len(node_value) > 0:
        return node_value[0].strip()
    else:
        return ip_value.strip()


def extract_data(packet, protocol):
    """
    Extracts relevant data from a packet based on the specified protocol.

    Args:
        packet (pyshark.packet.packet.Packet): The packet from which to extract data.
        protocol (str): The protocol to use for extracting data (e.g., 'sip', 'diameter').

    Returns:
        dict: A dictionary of extracted data fields from the packet.
    """
    results = {}
    results["packet_number"] = packet.number
    results["packet_timestamp"] = packet.sniff_time.strftime("%m/%d/%Y %I:%M:%S.%f")

    if protocol.lower() == "sip":
        if "IPv6" in packet:
            results["src_ip"] = packet.ipv6.src
            results["dst_ip"] = packet.ipv6.dst
        elif "IP" in packet:
            results["src_ip"] = packet.ip.src
            results["dst_ip"] = packet.ip.dst
    else:
        if "IP" in packet:
            results["src_ip"] = packet.ip.src
            results["dst_ip"] = packet.ip.dst
        elif "IPv6" in packet:
            results["src_ip"] = packet.ipv6.src
            results["dst_ip"] = packet.ipv6.dst

    if protocol.lower() == "http2":
        for layer in packet.layers:
            if layer.layer_name == protocol:
                for field_name in layer.field_names:
                    field_value = getattr(layer, field_name, None)
                    results[field_name] = field_value

                    # Only attempt to decode data_data if it exists
                    if hasattr(layer, "data_data"):
                        data_data = layer.data_data.replace(":", "")

                        # Check if data_data is valid hexadecimal before converting
                        if all(c in "0123456789abcdefABCDEF" for c in data_data):
                            raw_payload = bytes.fromhex(data_data)

                            # Try to decode as UTF-8 (assuming it's a string-based format like JSON)
                            try:
                                decoded_payload = raw_payload.decode("utf-8")

                                # If it's JSON, parse it
                                try:
                                    json_data = json.loads(decoded_payload)
                                    results["json_payload"] = json_data
                                except json.JSONDecodeError:
                                    results["raw_payload"] = (
                                        decoded_payload  # If not JSON, store as string
                                    )
                            except UnicodeDecodeError:
                                results["raw_payload"] = raw_payload
                        else:
                            results["raw_payload"] = f"Invalid hex data: {data_data}"

    elif protocol.lower() == "http":
        for layer in packet.layers:
            if layer.layer_name == protocol.lower():
                for field_name in layer.field_names:
                    field_value = getattr(layer, field_name, None)
                    if field_name.lower() != "file_data":
                        results[field_name] = field_value
                if hasattr(layer, "file_data"):
                    data_data = layer.file_data.replace(":", "")

                    if all(c in "0123456789abcdefABCDEF" for c in data_data):
                        raw_payload = bytes.fromhex(data_data)

                        try:
                            decoded_payload = raw_payload.decode("utf-8")

                            # Try to parse as JSON first
                            try:
                                json_data = json.loads(decoded_payload)
                                json_str = json.dumps(json_data, ensure_ascii=False)
                                results["json_payload"] = json_str.replace('\n', '\\n').replace('\r', '\\r')
                                results["errorMessage"] = None  # No errorMessage since it's JSON
                            except json.JSONDecodeError:
                                # Try to parse as XML
                                try:
                                    root = ET.fromstring(decoded_payload)
                                    xml_str = ET.tostring(root, encoding='unicode', method='xml')
                                    sanitized_xml = xml_str.replace('\n', '').replace('\r', '')
                                    results["json_payload"] = None

                                    # Extract errorMessage if exists
                                    error_elem = root.find(".//errorMessage")
                                    if error_elem is not None and error_elem.text:
                                        results["errorMessage"] = error_elem.text.strip()
                                    else:
                                        results["errorMessage"] = None
                                except ET.ParseError:
                                    # Neither JSON nor XML
                                    safe_payload = decoded_payload.replace('\n', '\\n').replace('\r', '\\r')
                                    results["json_payload"] = safe_payload
                                    results["errorMessage"] = None
                        except UnicodeDecodeError:
                            results["raw_payload"] = str(raw_payload)
                            results["errorMessage"] = None
                    else:
                        results["raw_payload"] = f"Invalid hex data: {data_data}"
                        results["errorMessage"] = None

    else:
        for layer in packet.layers:
            if layer.layer_name == protocol:
                for field_name in layer.field_names:
                    results[field_name] = getattr(layer, field_name, None)

    return results


def get_packets_df(pcap_file, protocol, export=False, retries=3, delay=5):
    """
    Reads a pcap file and extracts relevant packet data for a specified protocol.

    Args:
        pcap_file (str): The path to the pcap file.
        protocol (str): The protocol to filter packets by (e.g., 'sip', 'diameter').
        export (bool, optional): Whether to export the data to an Excel file. Defaults to False.
        retries (int): Number of retry attempts on failure.
        delay (int): Delay in seconds between retries.

    Returns:
        pd.DataFrame: A DataFrame containing the extracted packet data (or empty if exception or no data).
    """
    for attempt in range(1, retries + 1):
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            dns_display_filter = '((udp.port == 1053 or udp.port == 1055 or udp.port == 1054 or udp.port == 53) and (dns.qry.type == 255 or dns.qry.type == 1 or dns.qry.type == 28 or dns.qry.type == 33 or dns.qry.type == 35)) and (dns.flags.response == True) and !icmp'

            if protocol.lower() == "dns":
                packets = pyshark.FileCapture(
                    pcap_file,
                    display_filter=dns_display_filter,
                    keep_packets=False,
                )
            elif protocol.lower() == "http2":
                packets = pyshark.FileCapture(
                    pcap_file,
                    display_filter=protocol,
                    override_prefs={
                    'http2.tcp.port': '1090,16800,7893,80,8000,8080,8112,8192,8193,8212,8292,9082',  # Specify HTTP/2 ports
                    },
                    keep_packets=False,
                )
            # Safer capture with keep_packets=False and name resolution disabled
            else:
                packets = pyshark.FileCapture(
                    pcap_file,
                    display_filter=protocol,
                    keep_packets=False,
                )
            packet_list = []

            for packet in packets:
                try:
                    results_dict = extract_data(packet, protocol)
                    if results_dict:
                        packet_list.append(results_dict)
                except Exception as packet_error:
                    logger.warning(f"Failed to process a packet: {packet_error}")
                    continue

            packets.close()
            df = pd.DataFrame(packet_list)

            # Ensure all required columns are present
            for column in required_columns.get(protocol, []):
                if column not in df.columns:
                    df[column] = None

            if export:
                df.to_excel(f"data/{protocol}_fields.xlsx", index=False)
                logger.info(f"{protocol} packet data exported successfully.")

            return df

        except Exception as e:
            logger.error(
                f"[Attempt {attempt}] Failed to process {protocol} packets: {e}"
            )
            if attempt < retries:
                logger.info(f"Retrying after {delay} seconds...")
                time.sleep(delay)
            else:
                logger.error(
                    f"{protocol.upper()} failed after {retries} attempts. Returning empty DataFrame."
                )
                # Return empty DataFrame with expected columns
                empty_df = pd.DataFrame(columns=required_columns.get(protocol, []))
                return empty_df


def is_text_column(series):
    """
    Checks if a column in a DataFrame is likely to contain text data.

    Args:
        series (pd.Series): The column to check.

    Returns:
        bool: True if the column contains text-like data, False otherwise.
    """
    # Flatten lists or other non-hashable objects into a hashable form (like strings)
    flattened_values = series.dropna().apply(
        lambda x: str(x) if isinstance(x, (list, dict)) else x
    )
    unique_values = flattened_values.unique()
    # Check if the number of unique values exceeds a threshold
    return len(unique_values) > 10  # Arbitrary threshold to identify text-like columns


# Automatically Handle Categorical Variables
def is_categorical_column(series):
    """
    Checks if a column in a DataFrame is likely to contain categorical data.

    Args:
        series (pd.Series): The column to check.

    Returns:
        bool: True if the column contains categorical data, False otherwise.
    """
    # Convert non-hashable types (e.g., lists, dictionaries) to strings
    series_as_str = series.dropna().apply(
        lambda x: str(x) if isinstance(x, (list, dict)) else x
    )
    unique_values = series_as_str.unique()
    return (
        len(unique_values) <= 10
    )  # Arbitrary threshold to identify categorical columns


def preprocess_for_inference(df, protocol):
    """
    Preprocesses the input DataFrame for inference based on the specified protocol.

    Args:
        df (pd.DataFrame): The input DataFrame to preprocess.
        protocol (str): The protocol to use for preprocessing (e.g., 'sip', 'diameter').

    Returns:
        pd.DataFrame: The preprocessed DataFrame ready for model inference.
    """
    logger.info(f"Preprocessing DataFrame for inference using protocol: {protocol}")
    if protocol.lower() == "http2_json":
        flattened_data = df.copy()
        # flattened_data = pd.json_normalize(df_copy['json_payload'], max_level=1).drop(['revalidationTime','invocationTimeStamp'],axis=1)

        # 2. Automatically Handle Missing or Inconsistent Fields
        # Identify missing fields and fill them dynamically
        # Handle missing fields
        logger.info("Handling missing fields in HTTP2 JSON protocol")
        default_values = {
            col: "unknown" if flattened_data[col].dtype == "object" else 0
            for col in flattened_data.columns
            if flattened_data[col].isnull().any()
        }
        flattened_data.fillna(default_values, inplace=True)

        # 3
        # Identify text-like columns
        text_columns = [
            col for col in flattened_data.columns if is_text_column(flattened_data[col])
        ]

        # Process text-like columns using CountVectorizer
        # logger.info(f"Text columns identified for vectorization: {text_columns}")
        for text_col in text_columns:
            vectorizer = TfidfVectorizer(max_features=250, min_df=1, max_df=0.9)
            # Convert the column into a list of strings
            text_features = vectorizer.fit_transform(
                flattened_data[text_col].dropna().astype(str)
            ).toarray()
            text_feature_names = vectorizer.get_feature_names_out()

            # Create DataFrame for vectorized features
            text_df = pd.DataFrame(
                text_features,
                columns=[f"{text_col}_{name}" for name in text_feature_names],
            )

            # Drop original text column and append encoded text features
            flattened_data = flattened_data.drop(text_col, axis=1).reset_index(
                drop=True
            )
            flattened_data = pd.concat(
                [flattened_data, text_df.reset_index(drop=True)], axis=1
            )

        # 4. Automatically Handle Categorical Variables
        # Identify and encode categorical columns
        categorical_columns = [
            col
            for col in flattened_data.columns
            if is_categorical_column(flattened_data[col])
        ]
        # logger.info(f"Categorical columns identified for encoding: {categorical_columns}")
        if len(categorical_columns) > 0:
            one_hot_encoder = OneHotEncoder(
                sparse_output=False, handle_unknown="ignore", max_categories=25
            )
            for col in categorical_columns:
                flattened_data[col] = flattened_data[col].apply(
                    lambda x: str(x) if isinstance(x, bool) else x
                )
            categorical_data = flattened_data[categorical_columns].applymap(
                lambda x: str(x) if isinstance(x, (list, dict)) else x
            )

            encoded_cats = one_hot_encoder.fit_transform(categorical_data)
            encoded_cat_df = pd.DataFrame(
                encoded_cats,
                columns=one_hot_encoder.get_feature_names_out(categorical_columns),
            )

            # Drop original categorical columns and append encoded ones
            flattened_data = flattened_data.drop(categorical_columns, axis=1)
            flattened_data = pd.concat(
                [
                    flattened_data.reset_index(drop=True),
                    encoded_cat_df.reset_index(drop=True),
                ],
                axis=1,
            )

        # 6. Perform PCA and reduce to 3 dimensions
        logger.info("Performing PCA for dimensionality reduction")
        pca = PCA(n_components=3)
        pca_features = pca.fit_transform(flattened_data)
        # Convert PCA features to DataFrame
        reduced_df = pd.DataFrame(pca_features, columns=["pca1", "pca2", "pca3"])

        return reduced_df
    else:
        logger.info(f"Preprocessing data for protocol: {protocol}")
        df_copy = df.copy()
        categorical_features = num_fea = None
        if protocol.lower() == "diameter":
            if "cmd_code" in df_copy.columns:
                num_fea = ["cmd_code"]
            else:
                num_fea = ["result_code"]
                categorical_features = ["experimental_result", "flags"]
        elif protocol.lower() == "http2":
            num_fea = ["headers_status"]
            # categorical_features = ['headers_content_type']
        elif protocol.lower() == "ldap":
            num_fea = ["protocolop", "resultcode"]
        elif protocol.lower() == "gtpv2":
            num_fea = []
            categorical_features = ["cause"]
        elif protocol.lower() == "ngap":
            num_fea = [
                "nas_5gs_mm_5gmm_cause",
                "nas_5gs_sm_5gsm_cause",
                "ngap_pdu",
                "cause",
                "radionetwork",
                "transport",
                "nas",
                "protocol",
                "misc",
            ]
            categorical_features = [
                "nas_5gs_mm_message_type",
                "nas_5gs_sm_message_type",
            ]
        elif protocol.lower() == "s1ap":
            num_fea = [
                "nas_eps_emm_cause",
                "nas_eps_esm_cause",
                "s1ap_pdu",
                "cause",
                "radionetwork",
                "transport",
                "nas",
                "protocol",
                "misc",
            ]
            categorical_features = [
                "nas_eps_nas_msg_emm_type",
                "nas_eps_nas_msg_esm_type",
            ]
            for col in categorical_features:
                if col not in df_copy.columns:
                    logger.warning(f"Missing column: {col} in S1AP data")
                    df_copy[col] = np.nan  # Add missing columns with NaN values

        if num_fea:
            df_copy[num_fea] = df_copy[num_fea].fillna(-1).astype(int)

        if categorical_features:
            df_copy[categorical_features] = df_copy[categorical_features].fillna(
                "missing"
            )

            if protocol.lower() == "gtpv2" and "cause" in categorical_features:
                df_copy["cause"] = df_copy["cause"].apply(
                    lambda x: f"{float(x):.1f}"
                    if x.replace(".", "", 1).isdigit()
                    else x
                )

            for col in categorical_features:
                encoder = load_pickle(
                    os.path.join(encoders_path, f"{protocol.lower()}_{col}_encoder.pkl")
                )
                df_copy[col] = encoder.transform(df_copy[col])

        return df_copy


def decision_score_to_probability(scores):
    """
    Converts decision scores into probabilities using a sigmoid function.

    Args:
        scores (list or np.array): The decision scores to convert.

    Returns:
        np.array: The probabilities corresponding to the decision scores.
    """
    threshold = 1e9

    scores = np.array(scores).reshape(-1)
    abs_scores = np.abs(scores)
    abs_scores = np.clip(abs_scores, None, threshold)
    probabilities = 1 / (1 + np.exp(-abs_scores))

    return np.round(probabilities.flatten(), 2)


def assign_probabilities(df, protocol):
    """
    Assigns probabilities to the source and destination IP addresses in the DataFrame.

    Args:
        df (pd.DataFrame): The DataFrame containing prediction scores.
        protocol (str): The protocol used for inference (e.g., 'sip', 'diameter').

    Returns:
        pd.DataFrame: The DataFrame with assigned probabilities for `src_probability` and `dst_probability`.
    """
    if protocol.lower() in [
        "sip",
        "ngap",
        "http2",
        "ldap",
        "s1ap",
        "gtpv2",
        "dns",
        "http",
    ]:
        df["src_probability"] = np.round(df["probability_score"] * 1, 2)
        df["dst_probability"] = np.round(df["probability_score"] * 1, 2)
    else:  # Diameter
        df["src_probability"] = np.round(df["probability_score"] * 0.75, 2)
        df["dst_probability"] = np.round(df["probability_score"] * 0.25, 2)
    return df


def map_ip_to_node(df, ip_node_df):
    """
    Maps IP addresses in the DataFrame to their corresponding nodes using the `ip_node_df` DataFrame.

    Args:
        df (pd.DataFrame): The DataFrame containing IP addresses.
        ip_node_df (pd.DataFrame): The DataFrame containing IP to node mappings.

    Returns:
        pd.DataFrame: The DataFrame with `src_node` and `dst_node` columns added.
    """
    df["src_node"] = df["src_ip"].apply(lambda ip: get_node_by_ip(ip, ip_node_df))
    df["dst_node"] = df["dst_ip"].apply(lambda ip: get_node_by_ip(ip, ip_node_df))
    return df


def calculate_node_scores(df):
    """
    Calculates the total scores for each node based on their source and destination probabilities.

    Args:
        df (pd.DataFrame): The DataFrame containing the source and destination probabilities.

    Returns:
        pd.DataFrame: The DataFrame containing the calculated scores for each node.
    """
    src_node_scores = df.groupby("src_node")["src_probability"].sum().reset_index()
    src_node_scores.columns = ["Node", "score"]
    filtered_df = df[(df["responsible_protocol"] == "diameter")]
    dst_node_scores = (
        filtered_df.groupby("dst_node")["dst_probability"].sum().reset_index()
    )
    dst_node_scores.columns = ["Node", "score"]
    node_scores = (
        pd.concat([src_node_scores, dst_node_scores])
        .groupby("Node")["score"]
        .sum()
        .reset_index()
    )
    node_scores = node_scores.round(2)
    return node_scores


def assign_weightages_based_on_positions(node_scores, df, pcap_file):
    """
    Assigns weightages to nodes based on their positions in the packet trace.

    Args:
        node_scores (pd.DataFrame): The DataFrame containing node scores.
        df (pd.DataFrame): The DataFrame containing packet data.
        pcap_file (str): The path to the pcap file.

    Returns:
        pd.DataFrame: The DataFrame with weightages assigned to each node.
    """
    df = df.drop_duplicates(subset=["src_node", "dst_node"])
    df = df.sort_values(by="packet_timestamp")
    df = df.reset_index(drop=True)
    node_scores["position_weight"] = np.round(
        node_scores["Node"].apply(lambda x: calculate_position_weight(x, df)), 2
    )
    node_scores["protocol_weight"] = 1
    node_scores["cascade_penalty"] = np.round(
        node_scores["Node"].apply(lambda x: calculate_cascade_penalty(x, df)), 2
    )
    node_scores["final_score"] = np.round(
        node_scores["score"]
        * node_scores["position_weight"]
        * node_scores["protocol_weight"]
        * node_scores["cascade_penalty"],
        2,
    )
    node_scores = node_scores.sort_values(by="final_score", ascending=False)
    return node_scores


def calculate_position_weight(node, df, k=5):
    """
    Calculates the position weight for a node based on its occurrence in the packet trace.

    Args:
        node (str): The node to calculate the position weight for.
        df (pd.DataFrame): The DataFrame containing packet data.

    Returns:
        float: The position weight for the given node.
    """
    matches = df.loc[df["src_node"] == node]
    if not matches.empty:
        index = matches.index[0]
    else:
        index = df.loc[df["dst_node"] == node].index[0]
    return 1 / ((1 + index) ** 0.5)


def calculate_cascade_penalty(node, df):
    """
    Calculates the cascade penalty for a node based on its interaction with other nodes in the packet trace.

    Args:
        node (str): The node to calculate the cascade penalty for.
        df (pd.DataFrame): The DataFrame containing packet data.

    Returns:
        float: The cascade penalty for the given node.
    """
    if node in df["dst_node"].values:
        dst_packet_number = df.loc[df["dst_node"] == node, "packet_number"].values[0]

        if node in df["src_node"].values:
            src_packet_numbers = df.loc[
                (df["src_node"] == node) & (df["packet_number"] > dst_packet_number),
                "packet_number",
            ].values

            if len(src_packet_numbers) > 0:
                cascade_count = len(src_packet_numbers)
                penalty = 1 / (1 + np.log1p(cascade_count))
                return penalty
    return 1


def get_responsible_protocol(node, anomaly_df):
    """
    Determines the responsible protocol for a given node based on the anomaly data.

    Args:
        node (str): The node to identify the responsible protocol for.
        anomaly_df (pd.DataFrame): The DataFrame containing anomaly data.

    Returns:
        str: The protocol responsible for the anomaly in the node.
    """
    responsible_protocols = (
        anomaly_df.loc[
            ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
            ["responsible_protocol"],
        ]
        .dropna()
        .drop_duplicates()
        .values.flatten()
        .tolist()
    )
    if len(responsible_protocols) > 1:
        return ", ".join(responsible_protocols)
    return responsible_protocols[0]


def format_errors(errors, columns, protocol, s1ap_cols=None):
    """
    Formats error rows into a string with column-value pairs, applying database mappings for S1AP.

    Args:
        errors (pd.DataFrame): The DataFrame containing error rows.
        columns (list): The columns to format.
        protocol (str): The protocol being processed (e.g., 's1ap', 'sip').
        s1ap_cols (list, optional): List of S1AP columns for database mapping.

    Returns:
        str: The formatted error string (e.g., 'column - value, column - value | next row').
    """
    formatted_errors = []
    for row in errors.itertuples(index=False):
        error_parts = []
        for col, val in zip(columns, row):
            if val is not None and not (isinstance(val, float) and math.isnan(val)):
                ngap_cols = [
                    "procedurecode",
                    "cause",
                    "nas_5gs_mm_message_type",
                    "nas_5gs_mm_5gmm_cause",
                    "nas_5gs_sm_message_type",
                    "nas_5gs_sm_5gsm_cause",
                    "radionetwork",
                    "transport",
                    "nas",
                    "protocol",
                    "misc",
                ]
                if protocol.lower() == "s1ap" and col in (s1ap_cols or []):
                    if col == "cause":
                        # Resolve cause value from cause features
                        cause_features = [
                            "radionetwork",
                            "transport",
                            "nas",
                            "protocol",
                            "misc",
                        ]
                        cause_value = val
                        cause_description = None
                        for feature in cause_features:
                            if feature in errors.columns:
                                feature_val = row[errors.columns.get_loc(feature)]
                                if (
                                    feature_val is not None
                                    and not (
                                        isinstance(feature_val, float)
                                        and math.isnan(feature_val)
                                    )
                                    and str(feature_val) != "NA"
                                ):
                                    cause_value = feature_val
                                    # Fetch description for the feature value
                                    cause_description = get_mapping_from_db(
                                        table="error_details_map",
                                        value_column="value",
                                        desc_column="description",
                                        value=str(cause_value),
                                        feature=feature,
                                        protocol="s1ap",
                                    )
                                    break
                        # Use full description for cause
                        error_parts.append(
                            f"{col} - {cause_description if cause_description else cause_value}"
                        )
                    else:
                        # Fetch full description for all other S1AP columns
                        description = get_mapping_from_db(
                            table="error_details_map",
                            value_column="value",
                            desc_column="description",
                            value=str(val),
                            feature=col,
                            protocol="s1ap",
                        )
                        error_parts.append(
                            f"{col} - {description if description else val}"
                        )

                elif protocol.lower() == "ngap" and col in (ngap_cols or []):
                    if col == "cause":
                        # Resolve cause value from cause features
                        cause_features = [
                            "radionetwork",
                            "transport",
                            "nas",
                            "protocol",
                            "misc",
                        ]
                        cause_value = val
                        cause_description = None
                        for feature in cause_features:
                            if feature in errors.columns:
                                feature_val = row[errors.columns.get_loc(feature)]
                                if (
                                    feature_val is not None
                                    and not (
                                        isinstance(feature_val, float)
                                        and math.isnan(feature_val)
                                    )
                                    and str(feature_val) != "NA"
                                ):
                                    cause_value = feature_val
                                    # Fetch description for the feature value
                                    cause_description = get_mapping_from_db(
                                        table="error_details_map",
                                        value_column="value",
                                        desc_column="description",
                                        value=str(cause_value),
                                        feature=feature,
                                        protocol="ngap",
                                    )
                                    break
                        # Use full description for cause
                        error_parts.append(
                            f"{col} - {cause_description if cause_description else cause_value}"
                        )
                    else:
                        # Fetch full description for all other NGAP columns
                        description = get_mapping_from_db(
                            table="error_details_map",
                            value_column="value",
                            desc_column="description",
                            value=str(val),
                            feature=col,
                            protocol="ngap",
                        )
                        error_parts.append(
                            f"{col} - {description if description else val}"
                        )
                else:
                    error_parts.append(f"{col} - {val}")
        formatted_errors.append(", ".join(error_parts))
    return " | ".join(formatted_errors)


def get_unique_error_details(node, protocol_string, anomaly_df):
    """
    Retrieves unique error details for a given node and protocol(s), mapping S1AP values to descriptions from the database.

    Args:
        node (str): The node to retrieve error details for.
        protocol_string (str): A comma-separated list of protocols to consider.
        anomaly_df (pd.DataFrame): The DataFrame containing anomaly data.

    Returns:
        str: The formatted error details for the given node and protocol(s).
    """
    protocol_list = [p.strip().lower() for p in protocol_string.split(",")]
    error_details_list = []

    for protocol in protocol_list:
        if protocol == "sip":
            sip_cols = ["status_line", "reason_cause_sip", "reason_text"]
            sip_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "sip")
                & (anomaly_df["src_node"] == node),
                sip_cols,
            ].drop_duplicates()
            if not sip_errs.empty:
                error_details_list.append(
                    f"SIP: {format_errors(sip_errs, sip_cols, protocol)}"
                )

        elif protocol == "diameter":
            dia_cols = [
                "result_code",
                "error_message",
                "experimental_result_code",
                "cmd_code",
            ]
            dia_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "diameter")
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                dia_cols,
            ].drop_duplicates()
            if not dia_errs.empty:
                error_details_list.append(
                    f"DIAMETER: {format_errors(dia_errs, dia_cols, protocol)}"
                )

        elif protocol == "ngap":
            ngap_cols = [
                "procedurecode",
                "cause",
                "nas_5gs_mm_message_type",
                "nas_5gs_mm_5gmm_cause",
                "nas_5gs_sm_message_type",
                "nas_5gs_sm_5gsm_cause",
                "radionetwork",
                "transport",
                "nas",
                "protocol",
                "misc",
            ]

            ngap_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "ngap")
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                ngap_cols,
            ].drop_duplicates()
            if not ngap_errs.empty:
                # error_details_list.append(f"NGAP: {format_errors(ngap_errs, ngap_cols, protocol)}")
                # Priority 1: esm_type, esm_cause
                priority_1_cols = ["nas_5gs_sm_message_type", "nas_5gs_sm_5gsm_cause"]
                priority_1_valid = ngap_errs[priority_1_cols].notna().all(axis=1) & (
                    ngap_errs[priority_1_cols] != "NA"
                ).all(axis=1)

                if priority_1_valid.any():
                    # Display only Priority 1 columns
                    valid_errs = ngap_errs.loc[
                        priority_1_valid,
                        priority_1_cols
                        + ["radionetwork", "transport", "nas", "protocol", "misc"],
                    ]
                    error_details_list.append(
                        f"NGAP: {format_errors(valid_errs, priority_1_cols, protocol, ngap_cols)}"
                    )
                else:
                    # Priority 2: emm_type, emm_cause
                    priority_2_cols = [
                        "nas_5gs_mm_message_type",
                        "nas_5gs_mm_5gmm_cause",
                    ]
                    priority_2_valid = ngap_errs[priority_2_cols].notna().all(
                        axis=1
                    ) & (ngap_errs[priority_2_cols] != "NA").all(axis=1)

                    if priority_2_valid.any():
                        # Display only Priority 2 columns
                        valid_errs = ngap_errs.loc[
                            priority_2_valid,
                            priority_2_cols
                            + ["radionetwork", "transport", "nas", "protocol", "misc"],
                        ]
                        error_details_list.append(
                            f"NGAP: {format_errors(valid_errs, priority_2_cols, protocol, ngap_cols)}"
                        )
                    else:
                        # Priority 3: procedurecode, cause
                        priority_3_cols = ["procedurecode", "cause"]
                        valid_errs = ngap_errs[
                            priority_3_cols
                            + ["radionetwork", "transport", "nas", "protocol", "misc"]
                        ]
                        error_details_list.append(
                            f"NGAP: {format_errors(valid_errs, priority_3_cols, protocol, ngap_cols)}"
                        )

                # logger.info(f"ngap_error_details_list : {error_details_list}")

        elif protocol == "http2":
            http2_cols = ["headers_status", "headers_content_type"]
            http2_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "http2")
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                http2_cols,
            ].drop_duplicates()
            if not http2_errs.empty:
                error_details_list.append(
                    f"HTTP2: {format_errors(http2_errs, http2_cols, protocol)}"
                )

        elif protocol == "ldap":
            ldap_cols = ["protocolop", "resultcode"]
            ldap_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "ldap")
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                ldap_cols,
            ].drop_duplicates()
            if not ldap_errs.empty:
                error_details_list.append(
                    f"LDAP: {format_errors(ldap_errs, ldap_cols, protocol)}"
                )

        elif protocol == "s1ap":
            s1ap_cols = [
                "procedurecode",
                "cause",
                "nas_eps_nas_msg_emm_type",
                "nas_eps_emm_cause",
                "nas_eps_nas_msg_esm_type",
                "nas_eps_esm_cause",
                "radionetwork",
                "transport",
                "nas",
                "protocol",
                "misc",
            ]
            s1ap_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "s1ap")
                & (anomaly_df["src_node"] == node),
                s1ap_cols,
            ].drop_duplicates()
            logger.info(f"s1ap_errs : {s1ap_errs}")

            if not s1ap_errs.empty:
                # Priority 1: esm_type, esm_cause
                priority_1_cols = ["nas_eps_nas_msg_esm_type", "nas_eps_esm_cause"]
                priority_1_valid = s1ap_errs[priority_1_cols].notna().all(axis=1) & (
                    s1ap_errs[priority_1_cols] != "NA"
                ).all(axis=1)

                if priority_1_valid.any():
                    # Display only Priority 1 columns
                    valid_errs = s1ap_errs.loc[
                        priority_1_valid,
                        priority_1_cols
                        + ["radionetwork", "transport", "nas", "protocol", "misc"],
                    ]
                    error_details_list.append(
                        f"S1AP: {format_errors(valid_errs, priority_1_cols, protocol, s1ap_cols)}"
                    )
                else:
                    # Priority 2: emm_type, emm_cause
                    priority_2_cols = ["nas_eps_nas_msg_emm_type", "nas_eps_emm_cause"]
                    priority_2_valid = s1ap_errs[priority_2_cols].notna().all(
                        axis=1
                    ) & (s1ap_errs[priority_2_cols] != "NA").all(axis=1)

                    if priority_2_valid.any():
                        # Display only Priority 2 columns
                        valid_errs = s1ap_errs.loc[
                            priority_2_valid,
                            priority_2_cols
                            + ["radionetwork", "transport", "nas", "protocol", "misc"],
                        ]
                        error_details_list.append(
                            f"S1AP: {format_errors(valid_errs, priority_2_cols, protocol, s1ap_cols)}"
                        )
                    else:
                        # Priority 3: procedurecode, cause
                        priority_3_cols = ["procedurecode", "cause"]
                        valid_errs = s1ap_errs[
                            priority_3_cols
                            + ["radionetwork", "transport", "nas", "protocol", "misc"]
                        ]
                        error_details_list.append(
                            f"S1AP: {format_errors(valid_errs, priority_3_cols, protocol, s1ap_cols)}"
                        )

                # logger.info(f"error_details_list : {error_details_list}")

        elif protocol in ("gtpv2", "gtp-c"):
            gtpv2_cols = ["cause"]
            gtpv2_errs = anomaly_df.loc[
                (
                    anomaly_df["responsible_protocol"]
                    .str.lower()
                    .isin(["gtpv2", "gtp-c"])
                )
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                gtpv2_cols,
            ].drop_duplicates()
            if not gtpv2_errs.empty:
                error_details_list.append(
                    f"GTP-C: {format_errors(gtpv2_errs, gtpv2_cols, protocol)}"
                )
        elif protocol == "dns":
            dns_cols = ["flags_rcode"]
            dns_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "dns")
                & (anomaly_df["src_node"] == node),
                dns_cols,
            ].drop_duplicates()
            if not dns_errs.empty:
                error_details_list.append(
                    f"DNS: {format_errors(dns_errs, dns_cols, protocol)}"
                )
        elif protocol == "http":
            http_cols = [
                "response_code",
                "response_phrase",
                "content_type",
                "json_payload",
                "errorMessage",
            ]
            http_errs = anomaly_df.loc[
                (anomaly_df["responsible_protocol"] == "http")
                & ((anomaly_df["src_node"] == node) | (anomaly_df["dst_node"] == node)),
                http_cols,
            ].drop_duplicates()
            if not http_errs.empty:
                error_details_list.append(
                    f"HTTP: {format_errors(http_errs, http_cols, protocol)}"
                )

    return " | ".join(error_details_list) if error_details_list else None


def finalize_error_list(nodes_df, anomaly_df):
    """
    Finalizes the list of errors for the nodes based on the anomaly data.

    Args:
        nodes_df (pd.DataFrame): The DataFrame containing node information.
        anomaly_df (pd.DataFrame): The DataFrame containing anomaly data.

    Returns:
        list: A list of dictionaries containing error details for each node.
    """
    # We do NOT slice or filter nodes_df here.
    final_error_list = []
    for rank, row in enumerate(nodes_df, start=1):
        node = row["Node"]
        protocol_string = row["responsible_protocol"]  # e.g. "s1ap, gtpv2"

        # Recompute (or retrieve) errordetail with your function:
        errordetail = get_unique_error_details(node, protocol_string, anomaly_df)

        final_error_list.append(
            {
                "errordetail": errordetail if errordetail else "None",
                "probableerrornode": node,
                "protocol": protocol_string,
                "rank": rank,
            }
        )

    return final_error_list


def get_error_description_response(testcase_id, nodes_df, anomaly_df):
    """
    Generates the final error description response in JSON format.

    Args:
        testcase_id (str): The TestCaseId for the response.
        nodes_df (pd.DataFrame): The DataFrame containing node information.
        anomaly_df (pd.DataFrame): The DataFrame containing anomaly data.

    Returns:
        dict: A dictionary containing the error description response.
    """
    error_list = finalize_error_list(nodes_df, anomaly_df)

    final_response = {
        "IMSI": None,
        "MSISDN": None,
        "TestcaseId": testcase_id,
        "Timestamp": datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S GMT"),
        "errorlist": error_list,
        "errorreason": "No report",
    }
    return final_response


def parse_mixed_payload(value):
    """
    Attempts to parse a value as JSON, or returns the value itself if parsing fails.

    Args:
        value (str): The value to parse.

    Returns:
        object: The parsed JSON object if valid, or the original value if parsing fails.
    """
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError as e:
            return value
    else:
        return value


def model_inference(pcap_file):
    """
    Performs model inference on the given pcap file for anomaly detection across various protocols.

    Args:
        pcap_file (str): The path to the pcap file.

    Returns:
        tuple: A tuple containing:
            - final_prediction (dict): The final prediction result.
            - anomaly_df (pd.DataFrame): The DataFrame with anomaly data.
            - nodes_df (list): A list of dictionaries with node scores and error details.
    """
    testcase_id = "N/A"
    try:
        testcase_id = os.path.basename(pcap_file).split("--")[-1].split(".")[0]
    except IndexError:
        logger.warning(f"Could not parse testcaseid from pcap_file name: {pcap_file}")

    # Wrap the entire function logic in the context manager
    with testcase_log_context(testcase_id):
        logger.info(f"Starting model inference for pcap: {pcap_file}")

        final_prediction = {"final_prediction": "success", "responsible_protocol": []}
        sip_df = get_packets_df(pcap_file, "sip")
        dia_df = get_packets_df(pcap_file, "diameter")
        ngap_df = get_packets_df(pcap_file, "ngap")
        http2_df = get_packets_df(pcap_file, "http2")
        ldap_df = get_packets_df(pcap_file, "ldap")
        s1ap_df = get_packets_df(pcap_file, "s1ap")
        dns_df = get_packets_df(pcap_file, "dns")
        http_df = get_packets_df(pcap_file, "http")
        anomaly_df = pd.DataFrame()
        ip_node_df = read_table_to_dataframe()

        # SIP Analysis
        if not sip_df.empty:
            logger.info("extracted packets of sip ")
            # sip_features = ['src_ip', 'dst_ip', 'status_code', 'status_line', 'cseq_method', 'reason_cause_sip', 'reason_protocols', 'reason_text', 'reason_cause_other']
            sip_features = required_columns["sip"]
            available_sip_features = [
                col for col in sip_features if col in sip_df.columns
            ]
            sip_df = sip_df[available_sip_features]
            # sip_preprocessed = preprocess_for_inference(sip_df[selected_features['sip']].copy(), 'sip')
            sip_train_fea_df = sip_df[selected_features["sip"]].copy()
            sip_predictions = sip_model.predict(sip_train_fea_df)
            sip_anomalies = sip_predictions < 0

            sip_df["prediction"] = np.where(sip_anomalies, "anomaly", "normal")
            sip_df["probability_score"] = np.where(sip_anomalies, 1, 0)

            if sip_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("sip")

            sip_failures_df = sip_df[sip_df["prediction"] == "anomaly"]
            # sip_failures_df.drop_duplicates(subset=['src_ip','dst_ip','status_code','status_line','reason_cause_sip','reason_text'],
            #                                 inplace=True)
            sip_failures_df["responsible_protocol"] = "sip"
            sip_failures_df = assign_probabilities(sip_failures_df, "sip")
            sip_failures_df = map_ip_to_node(sip_failures_df, ip_node_df)

            # Apply the special condition first
            sip_failures_df["src_node_adjusted"] = np.where(
                sip_failures_df["src_node"] == "Stable SBG",
                sip_failures_df["src_node"],
                sip_failures_df["src_node"] + "_" + sip_failures_df["dst_node"],
            )

            sip_failures_df.drop_duplicates(
                subset=[
                    "src_node_adjusted",
                    "status_code",
                    "status_line",
                    "cseq_method",
                ],
                inplace=True,
            )

            sip_failures_df.drop(columns=["src_node_adjusted"], inplace=True)
            anomaly_df = pd.concat([anomaly_df, sip_failures_df], ignore_index=True)

        # Diameter Analysis
        if not dia_df.empty:
            dia_features = required_columns["diameter"]
            available_dia_features = [
                col for col in dia_features if col in dia_df.columns
            ]
            dia_df = dia_df[available_dia_features]

            # Ignoring all request packets
            non_request_df = dia_df[dia_df["flags"] != "0xc0"]
            if not non_request_df.empty:
                dia_preprocessed = preprocess_for_inference(
                    non_request_df[selected_features["diameter"]].copy(), "diameter"
                )
                dia_preprocessed = dia_preprocessed.values
                dia_predictions = dia_model.predict(dia_preprocessed)
                dia_anomalies = dia_predictions < 0
                non_request_df["prediction"] = np.where(
                    dia_anomalies, "anomaly", "normal"
                )
                non_request_df["probability_score"] = np.where(dia_anomalies, 1, 0)

            # Considering only request packets
            request_df = dia_df[dia_df["flags"] == "0xc0"]
            if not request_df.empty:
                dia_preprocessed_req = preprocess_for_inference(
                    request_df[selected_features["diameter_req"]].copy(), "diameter"
                )
                dia_preprocessed_req = dia_preprocessed_req.values
                dia_predictions_req = dia_req_model.predict(dia_preprocessed_req)
                dia_anomalies_req = dia_predictions_req < 0
                request_df["prediction"] = np.where(
                    dia_anomalies_req, "anomaly", "normal"
                )
                request_df["probability_score"] = np.where(dia_anomalies_req, 1, 0)

            # Combine non-request and request results
            dia_df = pd.concat([non_request_df, request_df], ignore_index=True)

            if dia_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("diameter")

            # Filter out anomalies and drop duplicates
            dia_failures_df = dia_df[dia_df["prediction"] == "anomaly"]
            dia_failures_df["responsible_protocol"] = "diameter"

            # Assign probabilities and map IP to node
            dia_failures_df = assign_probabilities(dia_failures_df, "DIAMETER")
            dia_failures_df = map_ip_to_node(dia_failures_df, ip_node_df)
            dia_failures_df.drop_duplicates(
                subset=[
                    "src_node",
                    "dst_node",
                    "result_code",
                    "experimental_result",
                    "error_message",
                    "experimental_result_code",
                ],
                inplace=True,
            )

            # Append to anomaly_df
            anomaly_df = pd.concat([anomaly_df, dia_failures_df], ignore_index=True)

        # NGAP Analysis
        if not ngap_df.empty:
            ngap_features = required_columns["ngap"]
            available_ngap_features = [
                col for col in ngap_features if col in ngap_df.columns
            ]
            ngap_df = ngap_df[available_ngap_features]
            ngap_preprocessed = preprocess_for_inference(
                ngap_df[selected_features["ngap"]].copy(), "ngap"
            )
            ngap_preprocessed = ngap_preprocessed.values
            ngap_predictions = ngap_model.predict(ngap_preprocessed)
            ngap_anomalies = ngap_predictions < 0

            ngap_df["prediction"] = np.where(ngap_anomalies, "anomaly", "normal")
            ngap_df["probability_score"] = np.where(ngap_anomalies, 1, 0)

            if ngap_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("ngap")

            ngap_failures_df = ngap_df[ngap_df["prediction"] == "anomaly"]
            ngap_failures_df["responsible_protocol"] = "ngap"
            ngap_failures_df = assign_probabilities(ngap_failures_df, "ngap")
            ngap_failures_df = map_ip_to_node(ngap_failures_df, ip_node_df)
            ngap_failures_df.drop_duplicates(
                subset=[
                    "src_node",
                    "dst_node",
                    "nas_5gs_mm_message_type",
                    "nas_5gs_sm_message_type",
                    "nas_5gs_mm_5gmm_cause",
                    "nas_5gs_sm_5gsm_cause",
                    "ngap_pdu",
                    "cause",
                    "radionetwork",
                    "transport",
                    "nas",
                    "protocol",
                    "misc",
                ],
                inplace=True,
            )
            anomaly_df = pd.concat([anomaly_df, ngap_failures_df], ignore_index=True)

        # HTTP2 Analysis
        if not http2_df.empty:
            # logger.info(f"http2_json_payload 8:{http2_df['json_payload']}")
            http2_features = required_columns["http2"]
            available_http2_features = [
                col for col in http2_features if col in http2_df.columns
            ]
            http2_df = http2_df[available_http2_features]
            http2_df["headers_status"] = pd.to_numeric(
                http2_df["headers_status"], errors="coerce"
            )
            http2_df = http2_df[
                (http2_df["headers_status"] >= 200)
                & (http2_df["headers_status"] <= 600)
            ].reset_index(drop=True)
            if not http2_df.empty:
                http2_preprocessed = preprocess_for_inference(
                    http2_df[selected_features["http2"]].copy(), "http2"
                )
                http2_preprocessed = http2_preprocessed.values
                http2_predictions = http2_model.predict(http2_preprocessed)
                http2_anomalies = http2_predictions < 0

                http2_df["prediction"] = np.where(http2_anomalies, "anomaly", "normal")
                http2_df["probability_score"] = np.where(http2_anomalies, 1, 0)

                json_error_available = False
                http2_json_df = http2_df[http2_df["prediction"] == "normal"]
                for value in http2_json_df["json_payload"]:
                    if (
                        "nchf session in failed state - chf error or timeout"
                        in str(value).lower()
                    ):
                        json_error_available = False
                    elif "error" in str(value).lower():
                        json_error_available = True

                # http2 level 2 model
                if http2_json_df.empty and json_error_available:
                    http2_json_df["json_payload"] = http2_json_df["json_payload"].apply(
                        parse_mixed_payload
                    )
                    http2_json_df = http2_json_df[
                        http2_json_df["json_payload"].apply(type) == dict
                    ].reset_index(drop=True)
                    http2_json_df = http2_json_df[
                        http2_json_df["json_payload"] != {}
                    ].reset_index(drop=True)
                    flatten_data = pd.json_normalize(
                        http2_json_df["json_payload"], max_level=1
                    )
                    if "invocationTimeStamp" in flatten_data.columns:
                        flatten_data = flatten_data.drop(
                            ["invocationTimeStamp"], axis=1
                        )
                    if "revalidationTime" in flatten_data.columns:
                        flatten_data = flatten_data.drop(["revalidationTime"], axis=1)
                    http2_json_preprocessed = preprocess_for_inference(
                        flatten_data, "http2_json"
                    )
                    scaler = StandardScaler()
                    http2_json_normalized = scaler.fit_transform(
                        http2_json_preprocessed
                    )
                    reconstructed = http2_json_model.predict(http2_json_normalized)
                    reconstruction_error = np.mean(
                        np.square(http2_json_normalized - reconstructed), axis=1
                    )
                    threshold = np.percentile(reconstruction_error, 99.5)
                    http2_json_anomalies = reconstruction_error > threshold
                    http2_json_df["prediction"] = np.where(
                        http2_json_anomalies, "anomaly", "normal"
                    )
                    http2_json_df["probability_score"] = np.where(
                        http2_json_anomalies, 1, 0
                    )

                http2_total_df = pd.concat([http2_df, http2_json_df], ignore_index=True)

                # http2_total_df = http2_df
                if http2_total_df["prediction"].eq("anomaly").any():
                    final_prediction["final_prediction"] = "failure"
                    final_prediction["responsible_protocol"].append("http2")

                http2_failures_df = http2_total_df[
                    http2_total_df["prediction"] == "anomaly"
                ]
                http2_failures_df["responsible_protocol"] = "http2"
                http2_failures_df = assign_probabilities(http2_failures_df, "http2")
                http2_failures_df = map_ip_to_node(http2_failures_df, ip_node_df)
                http2_failures_df.drop_duplicates(
                    subset=["src_node", "dst_node", "headers_status"], inplace=True
                )
                anomaly_df = pd.concat(
                    [anomaly_df, http2_failures_df], ignore_index=True
                )
            else:
                logger.info("No response packets available for HTTP2 Analysis")

        # LDAP Analysis
        if not ldap_df.empty:
            ldap_features = required_columns["ldap"]
            available_ldap_features = [
                col for col in ldap_features if col in ldap_df.columns
            ]
            ldap_df = ldap_df[available_ldap_features]
            ldap_preprocessed = preprocess_for_inference(
                ldap_df[selected_features["ldap"]].copy(), "ldap"
            )
            ldap_preprocessed["resultcode"] = ldap_preprocessed["resultcode"].replace(
                -1, 0
            )
            ldap_preprocessed = ldap_preprocessed.values
            ldap_predictions = ldap_model.predict(ldap_preprocessed)
            ldap_anomalies = ldap_predictions < 0

            ldap_df["prediction"] = np.where(ldap_anomalies, "anomaly", "normal")
            ldap_df["probability_score"] = np.where(ldap_anomalies, 1, 0)

            if ldap_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("ldap")

            ldap_failures_df = ldap_df[ldap_df["prediction"] == "anomaly"]
            ldap_failures_df["responsible_protocol"] = "ldap"
            ldap_failures_df = assign_probabilities(ldap_failures_df, "ldap")
            ldap_failures_df = map_ip_to_node(ldap_failures_df, ip_node_df)
            ldap_failures_df.drop_duplicates(
                subset=["src_node", "dst_node", "protocolop", "resultcode"],
                inplace=True,
            )
            anomaly_df = pd.concat([anomaly_df, ldap_failures_df], ignore_index=True)

        # S1AP
        if not s1ap_df.empty:
            s1ap_features = required_columns["s1ap"]
            available_s1ap_features = [
                col for col in s1ap_features if col in s1ap_df.columns
            ]
            s1ap_df = s1ap_df[available_s1ap_features]
            s1ap_preprocessed = preprocess_for_inference(
                s1ap_df[selected_features["s1ap"]].copy(), "s1ap"
            )
            s1ap_predictions = s1ap_model.predict(s1ap_preprocessed)
            s1ap_anomalies = s1ap_predictions < 0
            s1ap_df["prediction"] = np.where(s1ap_anomalies, "anomaly", "normal")
            s1ap_df["probability_score"] = np.where(s1ap_anomalies, 1, 0)
            if s1ap_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("s1ap")
            s1ap_failures_df = s1ap_df[s1ap_df["prediction"] == "anomaly"]
            s1ap_failures_df["responsible_protocol"] = "s1ap"
            s1ap_failures_df = assign_probabilities(s1ap_failures_df, "s1ap")
            s1ap_failures_df = map_ip_to_node(s1ap_failures_df, ip_node_df)
            s1ap_failures_df.drop_duplicates(
                subset=[
                    "src_node",
                    "dst_node",
                    "packet_number",
                    "packet_timestamp",
                    "nas_eps_nas_msg_emm_type",
                    "nas_eps_nas_msg_esm_type",
                    "nas_eps_emm_cause",
                    "nas_eps_esm_cause",
                    "s1ap_pdu",
                    "cause",
                    "radionetwork",
                    "transport",
                    "nas",
                    "protocol",
                    "misc",
                ],
                inplace=True,
            )
            anomaly_df = pd.concat([anomaly_df, s1ap_failures_df], ignore_index=True)

        # GTPv2
        gtpv2_df = get_packets_df(pcap_file, "gtpv2")
        if not gtpv2_df.empty:
            gtpv2_features = required_columns["gtpv2"]
            available_gtpv2_features = [
                col for col in gtpv2_features if col in gtpv2_df.columns
            ]
            gtpv2_df = gtpv2_df[available_gtpv2_features]
            gtpv2_preprocessed = preprocess_for_inference(
                gtpv2_df[selected_features["gtpv2"]].copy(), "gtpv2"
            )
            gtpv2_preprocessed = gtpv2_preprocessed.values
            gtpv2_predictions = gtpv2_model.predict(gtpv2_preprocessed)
            gtpv2_anomalies = gtpv2_predictions < 0

            gtpv2_df["prediction"] = np.where(gtpv2_anomalies, "anomaly", "normal")
            gtpv2_df["probability_score"] = np.where(gtpv2_anomalies, 1, 0)
            if gtpv2_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append(
                    PROTOCOL_LABELS.get("gtpv2", "gtpv2")
                )  # Changed to 'GTP-C'
            gtpv2_failures_df = gtpv2_df[gtpv2_df["prediction"] == "anomaly"]
            gtpv2_failures_df["responsible_protocol"] = PROTOCOL_LABELS.get(
                "gtpv2", "gtpv2"
            )  # Changed to 'GTP-C'
            gtpv2_failures_df = assign_probabilities(gtpv2_failures_df, "gtpv2")
            gtpv2_failures_df = map_ip_to_node(gtpv2_failures_df, ip_node_df)
            gtpv2_failures_df.drop_duplicates(
                subset=["src_node", "dst_node", "cause"], inplace=True
            )
            anomaly_df = pd.concat([anomaly_df, gtpv2_failures_df], ignore_index=True)

        if not dns_df.empty:
            logger.info("Extracted packets of dns ")
            dns_features = required_columns["dns"]
            available_dns_features = [
                col for col in dns_features if col in dns_df.columns
            ]
            dns_df = dns_df[available_dns_features]
            dns_train_fea_df = dns_df[selected_features["dns"]].copy()
            dns_predictions = dns_model.predict(dns_train_fea_df)
            dns_anomalies = dns_predictions < 0
            dns_df["prediction"] = np.where(dns_anomalies, "anomaly", "normal")
            dns_df["probability_score"] = np.where(dns_anomalies, 1, 0)
            if dns_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("dns")
            dns_failures_df = dns_df[dns_df["prediction"] == "anomaly"]

            dns_failures_df["responsible_protocol"] = "dns"
            dns_failures_df = assign_probabilities(dns_failures_df, "dns")
            dns_failures_df = map_ip_to_node(dns_failures_df, ip_node_df)

            dns_failures_df.drop_duplicates(
                subset=["src_node", "dst_node", "flags_rcode"],
                inplace=True,
            )
            anomaly_df = pd.concat([anomaly_df, dns_failures_df], ignore_index=True)
            logger.debug(
                f"Anomaly DataFrame after adding DNS failures: {anomaly_df.shape}"
            )

        if not http_df.empty:
            logger.info("extracted packets of http ")
            # http_features = ['src_ip', 'dst_ip', 'response_code', 'response', 'response_phrase', 'response_version','content_type','json_payload','errorMessage']
            http_features = required_columns["http"]
            available_http_features = [
                col for col in http_features if col in http_df.columns
            ]
            http_df = http_df[available_http_features]
            http_df = http_df.dropna(subset=["response_code"])

            http_train_fea_df = http_df[selected_features["http"]].copy()
            http_predictions = http_model.predict(http_train_fea_df)
            http_anomalies = http_predictions < 0

            http_df["prediction"] = np.where(http_anomalies, "anomaly", "normal")
            http_df["probability_score"] = np.where(http_anomalies, 1, 0)

            if http_df["prediction"].eq("anomaly").any():
                final_prediction["final_prediction"] = "failure"
                final_prediction["responsible_protocol"].append("http")

            http_failures_df = http_df[http_df["prediction"] == "anomaly"]

            http_failures_df["responsible_protocol"] = "http"
            http_failures_df = assign_probabilities(http_failures_df, "http")
            http_failures_df = map_ip_to_node(http_failures_df, ip_node_df)

            http_failures_df.drop_duplicates(
                subset=[
                    "src_node",
                    "dst_node",
                    "response_code",
                    "content_type",
                    "json_payload",
                    "errorMessage",
                ],
                inplace=True,
            )
            anomaly_df = pd.concat([anomaly_df, http_failures_df], ignore_index=True)

        if not final_prediction["responsible_protocol"]:
            final_prediction["final_prediction"] = "success"
        # 5) Convert timestamps to MySQL format
        if "packet_timestamp" in anomaly_df.columns:
            anomaly_df["packet_timestamp"] = anomaly_df["packet_timestamp"].apply(
                convert_to_mysql_timestamp
            )

        # If 'src_node' doesn't exist or anomaly_df is empty, skip node scoring
        if anomaly_df.empty or "src_node" not in anomaly_df.columns:
            logger.info("No anomalies or 'src_node' missing => skipping node scoring.")
            nodes_df = []
        else:
            # Calculating Node weights based on PCAP Analysis
            nodes_df = calculate_node_scores(anomaly_df)
            nodes_df["responsible_protocol"] = nodes_df["Node"].apply(
                lambda node: get_responsible_protocol(node, anomaly_df)
            )
            nodes_df["error_details"] = nodes_df.apply(
                lambda row: get_unique_error_details(
                    row["Node"], row["responsible_protocol"], anomaly_df
                ),
                axis=1,
            )

            nodes_df = assign_weightages_based_on_positions(
                nodes_df, anomaly_df, pcap_file
            )

            nodes_df = nodes_df.to_dict(orient="records")
            nodes_df = sorted(nodes_df, key=lambda x: x["final_score"], reverse=True)

        return final_prediction, anomaly_df, nodes_df
