"""
This script provides utility functions for retrieving IMSI and MSISDN values using an external API.
It loads API endpoint configuration from a JSON file and exposes functions to fetch the IMSI for a given MSISDN,
or the MSISDN for a given IMSI. The script handles API requests, error logging, and response parsing,
enabling seamless integration with telecom systems that require dynamic lookup of subscriber identifiers.

Key operations include:
- Loading API endpoint configuration from a file.
- Fetching IMSI from MSISDN using a REST API.
- Fetching MSISDN from IMSI using a REST API.
- Logging request status and errors for traceability.
"""
import traceback
import requests
from logging_config import LoggingConfig
import json
import os
import re

logging_config = LoggingConfig()
logger = logging_config.setup_logger('imsi_fetcher')

# Load URL from configuration file
script_dir = os.path.dirname(os.path.abspath(__file__))
config_path = os.path.join(script_dir, "api_config.json")
with open(config_path, 'r') as config_file:
    config = json.load(config_file)
    url = config['ldap_profile_url']
    logger.info("Ldap profile url loaded successfully.")

def get_imsi_from_msisdn(msisdn):
    """
    Fetches the IMSI corresponding to a given MSISDN using an external API.

    Args:
        msisdn (str): The MSISDN value to look up.

    Returns:
        str or None: The IMSI if found, otherwise None.
    """
    params = {
        "identifier": "msisdn",
        "value": msisdn
    }
    try:
        if url.startswith('https://'):
            response = requests.get(url, params=params)
            response.raise_for_status()
        else:
            logger.error("Invalid URL format. Ensure the URL starts with 'https://'.")
            return None
        data = response.json()

        imsi = data.get("imsi")
        if imsi:
            logger.info("Got the IMSI from MSISDN")
            return imsi
        else:
            logger.info(f"No IMSI found for MSISDN: {msisdn}")
            return None

    except requests.RequestException as e:
        logger.info(f"Request failed: {e}")
        err = traceback.format_exc()
        logger.error(f"Error Traceback: {err}")
        return None
    except ValueError as v:
        logger.info(f"Invalid JSON response: {v}")
        err = traceback.format_exc()
        logger.error(f"Error Traceback: {err}")
        return None

def get_msisdn_from_imsi(imsi):
    """
    Fetches the MSISDN corresponding to a given IMSI using an external API.

    Args:
        imsi (str): The IMSI value to look up.

    Returns:
        str or None: The MSISDN if found, otherwise None.
    """
    params = {
        "identifier": "imsi",
        "value": imsi
    }

    try:
        response = requests.get(url, params=params)
        response.raise_for_status()
        data = response.json()

        msisdn = data.get("msisdn")
        if msisdn:
            logger.info("Got the MSISDN from IMSI")
            return msisdn
        else:
            logger.info(f"No MSISDN found for IMSI: {imsi}")
            return None

    except requests.RequestException as e:
        logger.info(f"Request failed: {e}")
        err = traceback.format_exc()
        logger.error(f"Error Traceback: {err}")
        return None
    except ValueError as v:
        logger.info(f"Invalid JSON response: {v}")
        err = traceback.format_exc()
        logger.error(f"Error Traceback: {err}")
        return None

def is_valid_imsi(imsi):
    # Extract only digits
    digits = ''.join(re.findall(r'\d', imsi))
    return 14 <= len(digits) <= 16 # IMSI should be 14 to 16 digits

def is_valid_msisdn(msisdn):
    # Extract only digits
    digits = ''.join(re.findall(r'\d', msisdn))
    return 10 <= len(digits) <= 15  # MSISDN should be 10 to 15 digits
