# Phishing triage • A payroll reply goes off-domain

**Decision — Escalate M02 to email security.** The message claims to come from payroll but sends replies to a different domain. It asks for bank details within 30 minutes. The recipient gateway recorded failures for SPF, DKIM and DMARC.

Synthetic inbox · 10 December 2026 · All times UTC · Python standard library

## Three messages, three decisions

| Message | Evidence | Disposition |
| --- | --- | --- |
| [M01](M01.eml) · 09:00 | Both addresses use `corp.test`. All three checks pass. The sender directs the employee to an existing bookmark. | **Close** as consistent with the known payroll process. |
| [M02](M02.eml) · 09:01 | `payroll@corp.test` redirects replies to `settle@payroll-help.test`. Authentication fails, and the sender threatens a delay in pay. | **Escalate** for suspected impersonation and attempted collection of bank details. |
| [M03](M03.eml) · 09:02 | The sender authenticates as `benefits-vendor.test` and asks for a login. The vendor relationship is unknown. | **Verify** through HR using a known contact before trusting the sign-in request. |

## Reproduce the review

Run `python3 triage.py` with Python 3.10 or newer. The [parser](triage.py) prints the sender domains, gateway verdicts, message body and attachment names. Compare the output with [the saved review](review.txt). Only M02 should show a domain mismatch.

The lab treats `gateway.test` as the receiving mail server. The script reads its results and does no live DNS or signature verification. An authenticated domain can still send an unsafe request.

## Handoff

Ask the mail team to preserve M02, search for the same reply address across recipients and quarantine matching messages after confirming scope. Contact the recipient through a trusted channel to determine whether they replied. If bank details were shared, bring in the incident lead and payroll team.

The email alone cannot establish disclosure. [Follow the attachment investigation](https://github.com/jayakrishnareddysatyavolu/soc-attachment-investigation) for the endpoint and network timeline. All addresses are fictional and the attachment is inert text.
