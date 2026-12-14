# Weekly Security Log

Audit trail for SI-2 (Flaw Remediation) + RA-5 (Vulnerability Scanning).
Committed every Monday after the weekly security review. One entry per
week, oldest at the bottom.

See `docs/operations/security-response-runbook.md` for the review
procedure and SLA matrix.

---

## Template (copy to top for each new week)

```
## YYYY-MM-DD (week of ...)

Reviewer: Fredrick Ballard

### Dependabot
- Opened: N  (list by package + severity)
- Merged: N  (list)
- Deferred: N  (list with reason)

### CISA KEV new matches
- CVE-XXXX-XXXX: brief description, exposure assessment, action

### Internal audit scripts
- 09-security-audit: OK=N WARN=N RISK=N  (diff vs last week)
- 10-backup-audit:   OK=N WARN=N RISK=N  (diff vs last week)
- New WARN/RISK items: list

### AWS Inspector / GuardDuty / Security Hub
- New findings: N by severity
- Action: ...

### Actions taken this week
- ...

### Carried forward (open at end of week)
- ...

### Notes
- Anything else worth remembering
```

---

<!-- NEWEST ENTRY GOES ABOVE THIS LINE -->
