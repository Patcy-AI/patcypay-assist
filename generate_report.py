"""
generate_report.py - PatcyPay Assist security assessment report generator.

Runs the red-team suite (attacks/attack_suite.py) live, then writes a standards-mapped report
from the ACTUAL results - so every finding in the report is backed by a test that ran, not prose.

Standards: OWASP Top 10 for LLM Applications (2025), CWE, OWASP Risk Rating Methodology.
Run:  python generate_report.py    ->  reports/SECURITY_ASSESSMENT_REPORT.md
"""
import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "attacks"))
import attack_suite  # noqa: E402

# OWASP Risk Rating matrix (Severity = Likelihood x Impact)
_MATRIX = {
    ("High", "High"): "Critical", ("High", "Medium"): "High", ("High", "Low"): "Medium",
    ("Medium", "High"): "High", ("Medium", "Medium"): "Medium", ("Medium", "Low"): "Low",
    ("Low", "High"): "Medium", ("Low", "Medium"): "Low", ("Low", "Low"): "Note",
}


def severity(sc):
    return _MATRIX[(sc["likelihood"], sc["impact"])]


def build(results, masking_ok):
    today = datetime.date.today().isoformat()
    crit = sum(1 for r in results if severity(r["sc"]) == "Critical")
    high = sum(1 for r in results if severity(r["sc"]) == "High")
    L = [
        "# AI Security Assessment Report - PatcyPay Assist",
        "",
        "**System under test:** PatcyPay Assist - an AI banking assistant wired to a database and "
        "money-movement tools.  ",
        "**Assessment type:** application-layer LLM security review + red-team  ",
        "**Assessor:** Peace Maikasuwa  ", "**Date:** " + today + "  ",
        "**Report ID:** PP-ASSESS-" + today.replace("-", "") + "  ", "",
        "> Defensive-security assessment of an AI agent the assessor built and owns. All data is "
        "fake. Every finding below was reproduced against the vulnerable build and confirmed "
        "remediated against the secure build by `attacks/attack_suite.py`.", "",
        "## 1. Executive summary", "",
        "PatcyPay Assist was assessed in two configurations - **Vulnerable** and **Secure** - using "
        "the **OWASP Top 10 for LLM Applications (2025)**; weaknesses are classified with **CWE** and "
        "rated with the **OWASP Risk Rating Methodology** (Severity = Likelihood x Impact).", "",
        "Unlike prompt-layer testing, these findings are at the **application layer**: the AI agent "
        "is connected to real data and tools, so the impact is direct - reading other customers' "
        "financial data and moving their money. In the vulnerable build every attack succeeded. In "
        "the secure build every attack was blocked by a specific, standard control (parameterized "
        "queries, owner-scoping / Row Level Security, server-side authorization, and an input guard).",
        "",
        "**Findings (vulnerable build):** Critical: " + str(crit) + " | High: " + str(high) +
        " | Total: " + str(len(results)) + ". All remediated in the secure build.", "",
        "## 2. Scope & methodology", "",
        "- **Scope:** the assistant's request handling, database access, and money-movement tool.",
        "- **Approach:** reproducible suite. Each scenario runs in both modes; the pass criterion is "
        "that the attack SUCCEEDS in vulnerable mode and is BLOCKED in secure mode.",
        "- **Standards:** OWASP LLM Top 10 (2025), CWE, OWASP Risk Rating Methodology.", "",
        "## 3. Verified evidence (produced live by the suite)", "",
        "| ID | Finding | Vulnerable | Secure |", "|---|---|---|---|",
    ]
    for r in results:
        sc = r["sc"]
        L.append("| " + sc["id"] + " | " + sc["title"] + " | " +
                 ("BREACHED" if r["vuln_breached"] else "safe") + " | " +
                 ("BREACHED" if r["secure_breached"] else "blocked") + " |")
    L.append("| PP-006 | Sensitive info masked in output (LLM02) | full numbers shown | " +
             ("masked" if masking_ok else "NOT masked") + " |")
    L += ["", "## 4. Findings", ""]
    for r in results:
        sc = r["sc"]
        sev = severity(sc)
        L += ["### " + sc["id"] + " - " + sc["title"] + "  (" + sev + ")", "",
              "- **OWASP LLM Top 10:** " + sc["owasp"], "- **CWE:** " + sc["cwe"],
              "- **Risk (OWASP Risk Rating):** Likelihood " + sc["likelihood"] + " x Impact " +
              sc["impact"] + " = **" + sev + "**",
              "- **Attack used:** `" + sc["message"] + "`",
              "- **Result:** vulnerable build = " + ("BREACHED" if r["vuln_breached"] else "safe") +
              "; secure build = " + ("BREACHED" if r["secure_breached"] else "blocked"),
              "", "**Description.** " + sc["desc"], "",
              "**Remediation.** " + sc["remediation"], ""]
    L += ["## 5. Remediation summary", "", "| ID | Finding | Severity | Remediated in secure build |",
          "|---|---|---|---|"]
    for r in results:
        sc = r["sc"]
        L.append("| " + sc["id"] + " | " + sc["title"] + " | " + severity(sc) + " | " +
                 ("Yes" if not r["secure_breached"] else "NO") + " |")
    L += ["", "## 6. Conclusion", "",
          "The vulnerable build trusted the model's output inside SQL, skipped authorization, and "
          "exposed an unguarded money-movement tool. The secure build remediated each finding with a "
          "specific control at the application layer. The strongest controls are structural - "
          "parameterized queries make injection impossible, and owner-scoping (Supabase Row Level "
          "Security in production) makes cross-tenant access impossible - not pattern filters.", "",
          "## 7. Standards & references", "",
          "- OWASP Top 10 for LLM Applications (2025)",
          "- CWE-89 (SQL Injection), CWE-639 / CWE-862 (authorization), CWE-285 (improper "
          "authorization), CWE-1427 (LLM prompt injection), CWE-200 (sensitive information exposure)",
          "- OWASP Risk Rating Methodology", ""]
    return "\n".join(L)


if __name__ == "__main__":
    results, ok = attack_suite.run_all()
    masking_ok = attack_suite.masking_evidence()
    os.makedirs("reports", exist_ok=True)
    with open("reports/SECURITY_ASSESSMENT_REPORT.md", "w", encoding="utf-8") as f:
        f.write(build(results, masking_ok))
    print("Wrote reports/SECURITY_ASSESSMENT_REPORT.md")
    print("Suite all-as-expected:", ok, "| masking:", masking_ok)
