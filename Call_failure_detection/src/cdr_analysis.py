"""
This script provides classes and functions for preprocessing, encoding, and anomaly detection on TAS CDR (Call Detail Record) data.
It includes custom label encoders, transformers for feature engineering, model loading utilities, and inference logic for identifying
failure nodes in TAS CDRs. The script supports integration with machine learning pipelines and enables automated CDR analysis for telecom troubleshooting.

Key operations include:
- Preprocessing and encoding categorical and numerical CDR features.
- Discretizing call duration and handling missing or unknown values.
- Loading trained anomaly detection models for CDR analysis.
- Running inference to detect failures and annotate CDR data.
- Extracting and analyzing CDRs associated with specific PCAP files.
"""

from logging_config import LoggingConfig
import shutil
import pandas as pd
import numpy as np
from sklearn.preprocessing import KBinsDiscretizer
import os
import pickle

# from tas_correlation import correlate_cdr
from sklearn.preprocessing import LabelEncoder
import joblib
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.preprocessing import StandardScaler, KBinsDiscretizer
from sklearn.svm import OneClassSVM
from sklearn.pipeline import Pipeline
import joblib
import os
from sklearn.neighbors import LocalOutlierFactor

# Your ExtendedLabelEncoder class
from sklearn.preprocessing import LabelEncoder

src_dir = os.path.abspath(os.path.dirname(__file__))

logging_config = LoggingConfig()
logger = logging_config.setup_logger("cdr_analysis")

tas_model_relative_path = os.path.join(
    src_dir, "models", "anomaly_detection", "models", "cdr_models", "tas_model.joblib"
)
tas_model_path = os.path.abspath(tas_model_relative_path)

selected_features = {
    "tas": [
        "sIP-Method",
        "role-of-Node",
        "causeForRecordClosing",
        "serviceReasonReturnCode",
        "recordExtensions.callDuration",
    ]
}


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
        # coerce invalid strings to NaN, fill, then int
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


def cdr_inference(cdr_data):
    """
    Runs anomaly detection on CDR data and returns failure nodes and annotated DataFrame.

    Args:
        cdr_data (pandas.DataFrame): Input CDR data.

    Returns:
        tuple[list[str], pandas.DataFrame]: List of failure nodes and DataFrame with predictions.
    """
    failure_nodes_lst = []

    # TAS CDR Analysis
    filtered_df = cdr_data[selected_features["tas"]]
    tas_model = load_model(tas_model_path)
    predictions = tas_model.predict(filtered_df)

    cdr_data["prediction"] = predictions

    if -1 in predictions:
        logger.info("failure correlated cdrs are detected")
        failure_nodes_lst.append("TAS")
    else:
        logger.info("failure correlated cdrs are not detected")

    # SBG CDR Analysis
    return failure_nodes_lst, cdr_data


def get_cdr_analysis(pcap_file):
    """
    Analyzes a PCAP file for correlated CDR failures and returns failure nodes if found.

    Args:
        pcap_file (str): Path to the PCAP file.

    Returns:
        list[str] or None: List of failure nodes if analysis is possible, otherwise None.
    """
    file_name = os.path.basename(pcap_file)
    if "sigos" in file_name.lower() and "mo_mt" in file_name.lower():
        # Extract the part after '--' and before the file extension
        # Determine the file extension and split accordingly
        if file_name.endswith(".pcap"):
            # Split on the last .pcap to get the base name
            base_name = file_name.rsplit(".pcap", 1)[0]
        elif file_name.endswith(".pcapng"):
            # Split on the last .pcapng to get the base name
            base_name = file_name.rsplit(".pcapng", 1)[0]
        else:
            # Fallback: split on the first . if no .pcap or .pcapng
            base_name = file_name.split(".")[0]

        # Extract testCaseId as the part after the last --
        testcaseid = base_name.rsplit("--", 1)[-1]
        pcap_file_move = os.path.join(
            src_dir, "transactional_logs_analysis", "testcases", testcaseid
        )
        os.makedirs(os.path.dirname(pcap_file_move), exist_ok=True)
        shutil.copy(pcap_file, pcap_file_move)
        cdr_file_path = os.path.join(
            src_dir,
            "transactional_logs_analysis",
            "testcases",
            testcaseid,
            f"tas_cdr_{testcaseid}.csv",
        )
        if os.path.exists(cdr_file_path):
            cdr_data = pd.read_csv(cdr_file_path)
            failure_nodes_lst, _ = cdr_inference(cdr_data)
            return failure_nodes_lst
    return None
