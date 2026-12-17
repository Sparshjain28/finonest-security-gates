import logging
import requests

logger = logging.getLogger(__name__)


def bad(applicant, pan, mobile_number, name):
    # ruleid: dpdp-python-personal-data-in-log
    logger.info("checking", pan)
    # ruleid: dpdp-python-personal-data-in-log
    print("applicant", applicant.aadhaar)
    # ruleid: dpdp-python-personal-data-in-log
    logging.warning("call %s", mobile_number)
    # ruleid: dpdp-python-tls-verification-disabled
    requests.get("https://example.com", verify=False)


def good(applicant, loan_id, name):
    # ok: dpdp-python-personal-data-in-log
    logger.info("checking loan", loan_id)
    # ok: dpdp-python-personal-data-in-log
    print("applicant", name)
    # ok: dpdp-python-tls-verification-disabled
    requests.get("https://example.com", timeout=10)
