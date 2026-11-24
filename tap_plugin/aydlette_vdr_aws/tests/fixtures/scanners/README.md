# AWS scanner grid fixture data

Inputs for `tests/aws_scanner_grid.py`. **Simulated, not recorded.** Each file is written from the documented response
shape; neither came from an AWS account.

| File | Shaped like |
| --- | --- |
| `inspector_list_findings.json` | Amazon Inspector, `inspector2:ListFindings` (package vulnerability findings on Lambda functions) |
| `securityhub_get_findings.json` | AWS Security Hub, `securityhub:GetFindings` in the AWS Security Finding Format: four control findings and one finding forwarded by Inspector |

The account id is AWS's documentation account (`111122223333`); the functions, API, bucket and finding ids are invented.
The CVE ids are real, and are ones whose advisory records the core plugin's CVE grid fixture holds. The packages named
beside them are illustrative.
