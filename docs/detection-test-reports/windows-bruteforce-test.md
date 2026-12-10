\# SentinelX Detection Test Report



\## Detection 001 – Windows Failed Login Brute Force



\### 1. Objective

Detect repeated failed Windows authentication attempts against the same account and source IP within a five-minute window.



\### 2. Detection Details

\- Detection ID: SENTINELX-WIN-001

\- Detection Name: Windows Failed Login Brute Force

\- Windows Event ID: 4625

\- Threshold: 3 or more failed attempts within 5 minutes

\- Initial Severity: High

\- MITRE ATT\&CK: T1110 – Brute Force



\### 3. Test Environment

\- SIEM: Splunk Enterprise

\- Endpoint: Windows 11 VM

\- Log Collection: Splunk Universal Forwarder

\- Test Account: SentinelX\_Test

\- Endpoint: DESKTOP-01LOC5F



\### 4. Test Procedure

1\. Created a dedicated local Windows test account.

2\. Generated controlled failed authentication attempts using the Windows runas command.

3\. Verified Windows Security Event ID 4625.

4\. Confirmed that Splunk received the events.

5\. Executed the SPL detection query.

6\. Verified the rolling five-minute threshold.

7\. Configured a scheduled Splunk alert.

8\. Generated a fresh test pattern and verified a new triggered-alert record.



\### 5. Expected Result

The detection should identify three or more failed authentication attempts against the same account and source IP within five minutes.



\### 6. Actual Result

\- Windows Event ID 4625 successfully collected.

\- Three controlled failed-login events detected.

\- Detection query returned matching results.

\- Scheduled alert generated a new triggered-alert record.



\### 7. Test Status

PASS – Positive detection test completed.



\### 8. Limitations and Future Testing

\- Legitimate authentication failures have not yet been tested for false positives.

\- Different source IP scenarios have not yet been validated.

\- Detection performance and latency have not been benchmarked.

\- The initial severity classification requires further validation.



\### 9. Conclusion

The first SentinelX Windows failed-login detection has successfully passed a controlled positive test using Splunk Enterprise.

## 10. Negative Test – False Positive Validation

### Objective
Verify that fewer than three failed login attempts do not trigger the detection.

### Test Procedure
1. Generated two controlled failed login attempts.
2. Confirmed both events reached Splunk.
3. Executed the rolling five-minute detection query.
4. Verified that no detection was returned.

### Expected Result
No alert should be generated for two failed attempts.

### Actual Result
- Two Event ID 4625 records received.
- Rolling failure counts were 1 and 2.
- Detection query returned zero matching results.

### Test Status
PASS – Negative detection test completed.

## 11. Positive Test – Threshold Validation

### Test Procedure
1. Generated a third failed login within five minutes.
2. Executed the detection query.
3. Verified the rolling failure count reached 3.

### Actual Result
- Detection returned a matching result.
- failed_attempts = 3.
- Severity classification: High.

### Scheduled Alert Validation
- Scheduled alert: SentinelX - Windows Brute Force Detection
- A new triggered-alert record was generated after the controlled test.

### Test Status
PASS – Positive detection and scheduled alert validation completed.

## 12. Test Limitations
- All failed login attempts originated from the local test environment.
- Source IP was ::1 (IPv6 loopback).
- External-source brute-force scenarios have not yet been tested.
- Production performance and false-positive rates have not been established.



