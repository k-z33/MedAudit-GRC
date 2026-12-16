# MedAudit-GRC

A healthcare information security and compliance assessment for a fictional clinic network. All data is synthetic.

It checks 5 systems and 3 vendors against 10 controls, mapped to the HIPAA Security Rule, NIST CSF 2.0 and ISO/IEC 27001:2022, then produces an HTML dashboard and a remediation roadmap.

![Dashboard](docs/screenshots/dashboard.png)

## Run it (Python 3.9+, no packages needed)

    python3 run_assessment.py
    open reports/executive_dashboard.html
    python3 -m unittest discover -s tests

## Method

- Inherent risk = likelihood x impact (each 1 to 5).
- Residual = inherent x 0.2 (compliant), 0.6 (partial), 0.8 (gap) or 1.0 (gap on a critical system or organization-wide).
- Severity: Critical 20+, High 12+, Medium 6+.
- Score: compliant = 1, partial = 0.5, gap = 0.

## Limitations

- A sample of 10 controls, not a full HIPAA assessment. Framework mappings are indicative.
- Configurations are read from JSON files, not collected from live systems.
- Severity deadlines and the 48-hour vendor notice limit are example internal policy, not HIPAA requirements.
- Based on the Security Rule in force in December 2026. The January 2025 proposed changes are not final.
