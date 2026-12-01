\# SentinelX – Detection Engineering \& Incident Investigation Platform



SentinelX is a cybersecurity portfolio project that extends Splunk Enterprise with custom detection engineering, automated detection testing, and incident investigation capabilities.



The project aims to simulate real-world Security Operations Center (SOC) workflows and help security analysts identify, investigate, and validate suspicious activities.



\## Project Objectives



\- Develop custom security detection rules using Splunk Search Processing Language (SPL).

\- Collect and analyze Windows and Linux security logs.

\- Simulate controlled attack scenarios to test detection rules.

\- Map detections to MITRE ATT\&CK.

\- Validate detection results through repeatable test cases.

\- Build incident investigation and response simulation capabilities.



\## Technology Stack



\- SIEM: Splunk Enterprise

\- Log Collection: Splunk Universal Forwarder

\- Endpoint: Windows 11

\- Testing Environment: Kali Linux

\- Detection Language: Splunk SPL

\- Version Control: Git and GitHub



\## Project Architecture



The current lab uses:



\- Physical Windows host: Splunk Enterprise SIEM.

\- Windows 11 virtual machine: monitored endpoint with Splunk Universal Forwarder.

\- Kali Linux virtual machine: controlled security testing environment.



\## Implemented Features



\- Windows Security Event Log collection.

\- Windows failed-login detection using Event ID 4625.

\- Rolling five-minute failed-login threshold.

\- Scheduled Splunk alert.

\- Controlled positive detection test.

\- Initial MITRE ATT\&CK mapping.

\- Detection test documentation.



\## Planned Features



\- Additional Windows and Linux detection rules.

\- Automated attack simulation and detection validation.

\- Detection correlation and incident creation.

\- Incident investigation timelines.

\- Response simulation with analyst approval.

\- Security dashboards and reporting.



\## Project Status



\*\*In Progress – Detection Engineering Phase\*\*



This is an educational cybersecurity lab. All attack simulations are intended for controlled environments and authorized testing only.

