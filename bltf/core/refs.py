"""Canonical OWASP / CWE references, cited by the test cases.

Sources (verified Dec 2026):
  - OWASP API Security Top 10 (2023 edition), https://owasp.org/API-Security/
  - OWASP Top 10 (2021), https://owasp.org/Top10/
  - OWASP Web Security Testing Guide, Business Logic Testing (WSTG-BUSL)
  - MITRE CWE, https://cwe.mitre.org/
"""
from .finding import Reference

# --- MITRE CWE ---
CWE_840 = Reference("CWE-840", "Business Logic Errors", "https://cwe.mitre.org/data/definitions/840.html")
CWE_841 = Reference("CWE-841", "Improper Enforcement of Behavioral Workflow", "https://cwe.mitre.org/data/definitions/841.html")
CWE_20 = Reference("CWE-20", "Improper Input Validation", "https://cwe.mitre.org/data/definitions/20.html")
CWE_362 = Reference("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')", "https://cwe.mitre.org/data/definitions/362.html")
CWE_367 = Reference("CWE-367", "Time-of-check Time-of-use (TOCTOU) Race Condition", "https://cwe.mitre.org/data/definitions/367.html")
CWE_639 = Reference("CWE-639", "Authorization Bypass Through User-Controlled Key", "https://cwe.mitre.org/data/definitions/639.html")
CWE_915 = Reference("CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes (Mass Assignment)", "https://cwe.mitre.org/data/definitions/915.html")
CWE_799 = Reference("CWE-799", "Improper Control of Interaction Frequency", "https://cwe.mitre.org/data/definitions/799.html")
CWE_306 = Reference("CWE-306", "Missing Authentication for Critical Function", "https://cwe.mitre.org/data/definitions/306.html")

# --- OWASP API Security Top 10 (2023) ---
API1 = Reference("OWASP-API1:2023", "Broken Object Level Authorization", "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/")
API3 = Reference("OWASP-API3:2023", "Broken Object Property Level Authorization", "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/")
API4 = Reference("OWASP-API4:2023", "Unrestricted Resource Consumption", "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/")
API6 = Reference("OWASP-API6:2023", "Unrestricted Access to Sensitive Business Flows", "https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/")

# --- OWASP Top 10 (2021) ---
A01 = Reference("OWASP-A01:2021", "Broken Access Control", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/")
A04 = Reference("OWASP-A04:2021", "Insecure Design", "https://owasp.org/Top10/A04_2021-Insecure_Design/")

# --- OWASP WSTG business logic tests ---
WSTG_BUSL_01 = Reference("WSTG-BUSL-01", "Test Business Logic Data Validation", "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/01-Test_Business_Logic_Data_Validation")
WSTG_BUSL_03 = Reference("WSTG-BUSL-03", "Test Integrity Checks", "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/03-Test_Integrity_Checks")
WSTG_BUSL_06 = Reference("WSTG-BUSL-06", "Testing for the Circumvention of Work Flows", "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/06-Testing_for_the_Circumvention_of_Work_Flows")
