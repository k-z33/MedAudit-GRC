# Remediation roadmap: Meridian Clinical and Dental Network (fictional)

Assessment date: 2026-12-16. Compliance score: 25.0%. Synthetic data.

| ID | Severity | HIPAA | Finding | Affected | Owner | Due | Action |
|---|---|---|---|---|---|---|---|
| C04 | Critical | 164.312(a)(2)(iv) | Encryption at rest | Imaging PACS server | Infrastructure lead | 7 days | Encrypt imaging storage with AES-256 |
| C09 | Critical | 164.308(a)(6)(ii) | Incident response exercise | Organization-wide | SecOps lead | 7 days | Write the IR plan and run a tabletop exercise |
| C01 | Critical | 164.312(d) | Multi-factor authentication | Imaging PACS server, Intraoral scanner workstations | IAM lead | 7 days | Enforce MFA on all ePHI systems |
| C05 | Critical | 164.308(a)(7)(ii)(D) | Backup restore tested within 90 days | Imaging PACS server | Infrastructure lead | 7 days | Run and document a restore test |
| C02 | High | 164.312(b) | Audit logging | Patient intake portal, Intraoral scanner workstations | SecOps lead | 30 days | Forward logs to a central SIEM |
| C03 | High | 164.312(e)(1) | Encryption in transit (TLS 1.2+) | Imaging PACS server | Network lead | 30 days | Disable TLS 1.0 and 1.1 |
| C06 | High | 164.308(a)(5)(ii)(B) | Endpoint malware protection (EDR) | Intraoral scanner workstations | Clinical IT lead | 30 days | Deploy a vendor-approved EDR agent |
| C08 | Medium | 164.308(a)(5)(i) | Security awareness training | Organization-wide | HR and compliance | 60 days | Complete training for remaining staff |

## Vendors

- **CloudDent EHR** (Low): No issues
- **QuickSmile AI** (Critical): No signed BAA; No SOC 2 Type II report; Breach notice over 48 hours (internal policy)
- **MedBilling Pro** (Low): No issues
