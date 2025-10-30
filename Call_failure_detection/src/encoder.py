"""
Extended Label Encoder Module for T-Mobile Anomaly Detection System

This module provides an enhanced version of scikit-learn's LabelEncoder that handles unknown
categories during transformation. It extends the standard LabelEncoder to maintain a mapping
of unknown categories and assign them unique labels during transformation.

Key Features:
- Extends scikit-learn's LabelEncoder functionality
- Handles unknown categories during transformation
- Maintains a mapping of unknown categories to unique labels
- Preserves original encoding for known categories
- Supports incremental label assignment for new categories

Usage:
    encoder = ExtendedLabelEncoder()
    encoder.fit(known_categories)
    encoded_values = encoder.transform(new_categories)  # Handles both known and unknown categories

Dependencies:
- scikit-learn: For base LabelEncoder functionality
- numpy: For array operations and numerical computations

Note:
    This encoder is particularly useful in production environments where new categories
    may appear that weren't present during the initial training phase.
"""

from sklearn.preprocessing import LabelEncoder
import numpy as np

class ExtendedLabelEncoder(LabelEncoder):
    def __init__(self, *args, **kwargs):
        super(ExtendedLabelEncoder, self).__init__(*args, **kwargs)
        self.classes_ = None
        self.unknown_mapping = {}
        self.max_label = -1

    def fit(self, y):
        super().fit(list(y) + ['unknown'])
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
