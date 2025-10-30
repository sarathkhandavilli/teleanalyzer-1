"""
This script provides classes of preprocessing utilities and ensemble anomaly detection for SIP, DNS protocol data.
It defines a custom preprocessor for encoding categorical and numerical features, and an ensemble class
for combining multiple anomaly detection models with weighted voting. The script supports saving encoders,
transforming input data, and generating robust anomaly predictions for telecom signaling datasets.

This script utilizes to support preprocessing and anomaly detection for SIP, DNS protocol data.

Key operations include:
- Preprocessing SIP, DNS data with custom feature encoding.
- Saving and loading feature encoders for reproducibility.
- Combining multiple anomaly detection models (Elliptic Envelope, LOF, One-Class SVM) in a weighted ensemble.
- Providing fit, transform, and prediction interfaces for integration in ML pipelines.
"""

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
import pickle
from sklearn.preprocessing import OrdinalEncoder
from sklearn.preprocessing import OneHotEncoder

# Custom Preprocessor class
class SIPDataPreprocessor(BaseEstimator, TransformerMixin):
    def __init__(self, save_encoders=False, encoder_save_path="."):
        """
        Initializes the SIPDataPreprocessor with feature lists and encoder settings.

        Args:
            save_encoders (bool): Whether to save encoders to disk.
            encoder_save_path (str): Directory path to save encoder files.
        """
        self.num_features = ['status_code']
        self.categorical_features = ['status_line', 'cseq_method']
        self.label_encoders = {}
        self.save_encoders = save_encoders
        self.encoder_save_path = encoder_save_path

    def fit(self, X, y=None):
        """
        Fits ordinal encoders to categorical features and prepares numerical features.

        Args:
            X (pandas.DataFrame): Input DataFrame to fit encoders.
            y (ignored): Not used, present for compatibility.

        Returns:
            SIPDataPreprocessor: The fitted preprocessor instance.
        """
        df = X.copy()
        df[self.num_features] = df[self.num_features].fillna(-1).astype(int)
        df[self.categorical_features] = df[self.categorical_features].fillna('missing')

        for col in self.categorical_features:
            oe = OrdinalEncoder(
                handle_unknown="use_encoded_value",
                unknown_value=-1
            )
            oe.fit(df[[col]])
            self.label_encoders[col] = oe

            if self.save_encoders:
                with open(f"{self.encoder_save_path}/{col}_encoder.pkl", "wb") as file:
                    pickle.dump(oe, file)

        return self

    def transform(self, X):
        """
        Transforms the input DataFrame using fitted encoders and fills missing values.

        Args:
            X (pandas.DataFrame): Input DataFrame to transform.

        Returns:
            pandas.DataFrame: Transformed DataFrame with encoded features.
        """
        df = X.copy()
        df[self.num_features] = df[self.num_features].fillna(-1).astype(int)
        df[self.categorical_features] = df[self.categorical_features].fillna('missing')

        for col in self.categorical_features:
            le = self.label_encoders.get(col)
            if le is not None:
                df[col] = le.transform(df[[col]]).ravel()
            else:
                raise ValueError(f"Encoder for column '{col}' not found. Did you forget to call fit()?")

        return df

class DNSDataPreprocessor(BaseEstimator, TransformerMixin):
    def __init__(self, is_test=False):
        self.is_test = is_test
        self.encoders = {}
        self.categorical_features = []  # No categorical features in this case
        self.numeric_features = ['flags_rcode']
        self.expected_output_columns = self.numeric_features

    def fit(self, X, y=None):
        df = X.copy()
        available_numeric = [col for col in self.numeric_features if col in df.columns]
        if not available_numeric:
            raise ValueError("No valid numeric features available for preprocessing.")
        df[available_numeric] = df[available_numeric].fillna(-1).astype(int)
        return self

    def transform(self, X):
        df = X.copy()
        available_numeric = [col for col in self.numeric_features if col in df.columns]
        if available_numeric:
            df[available_numeric] = df[available_numeric].fillna(-1).astype(int)
        if not available_numeric:
            raise ValueError("No valid numeric features available for preprocessing.")
        transformed_cols = available_numeric.copy()
        return df[transformed_cols]

class WeightedAnomalyEnsemble:
    def __init__(self, ee, lof, ocs, weights=None):
        """
        Initializes the ensemble with estimators and their weights.

        Args:
            ee: Estimator for Elliptic Envelope.
            lof: Estimator for Local Outlier Factor.
            ocs: Estimator for One-Class SVM.
            weights (dict, optional): Weights for each estimator.
        """
        self.ee = ee
        self.lof = lof
        self.ocs = ocs
        self.weights = weights or {'ee': 0.2, 'lof': 0.6, 'ocs': 0.2}

    def fit(self, X, y=None):
        """
        Fits all ensemble estimators on the input data.

        Args:
            X (array-like): Feature matrix.
            y (ignored): Not used, present for compatibility.

        Returns:
            WeightedAnomalyEnsemble: The fitted ensemble instance.
        """
        self.ee.fit(X)
        self.lof.fit(X)
        self.ocs.fit(X)
        return self

    def decision_function(self, X):
        """
        Computes the weighted decision function score for input data.

        Args:
            X (array-like): Feature matrix.

        Returns:
            numpy.ndarray: Weighted anomaly scores.
        """
        d1 = self.ee.decision_function(X)
        d2 = self.lof.decision_function(X)
        d3 = self.ocs.decision_function(X)
        return (self.weights['ee'] * d1 +
                self.weights['lof'] * d2 +
                self.weights['ocs'] * d3)

    def predict(self, X):
        """
        Predicts anomaly labels for input data using the weighted decision function.

        Args:
            X (array-like): Feature matrix.

        Returns:
            numpy.ndarray: Array of predictions (1 for normal, -1 for anomaly).
        """
        scores = self.decision_function(X)
        return np.where(scores >= 0, 1, -1)

class httpPreprocessor(BaseEstimator, TransformerMixin):
    def __init__(self, save_encoders=False, encoder_save_path="."):
        self.num_features = ['response_code']
        self.categorical_features = ['content_type','json_payload','errorMessage']
        self.encoders = {}
        self.save_encoders = save_encoders
        self.encoder_save_path = encoder_save_path

    def fit(self, X, y=None):
        df = X.copy()
        df[self.num_features] = df[self.num_features].fillna(-1).astype(int)
        df[self.categorical_features] = df[self.categorical_features].fillna('missing')

        for col in self.categorical_features:
            ohe = OneHotEncoder(handle_unknown='ignore', sparse_output=False)
            ohe.fit(df[[col]])
            self.encoders[col] = ohe

            if self.save_encoders:
                with open(f"{self.encoder_save_path}/{col}_encoder.pkl", "wb") as file:
                    pickle.dump(ohe, file)

        return self

    def transform(self, X):
        df = X.copy()
        df[self.num_features] = df[self.num_features].fillna(-1).astype(int)
        df[self.categorical_features] = df[self.categorical_features].fillna('missing')

        transformed = df[self.num_features].astype(float).values  # numeric features

        # Apply one-hot encoding for each categorical column
        for col in self.categorical_features:
            encoder = self.encoders.get(col)
            if encoder is None:
                raise ValueError(f"Encoder for column '{col}' not found. Did you forget to call fit()?")

            ohe_result = encoder.transform(df[[col]])
            transformed = np.hstack([transformed, ohe_result])  # horizontally stack the encoded columns

        return transformed