"""Caller classification. Used by BOTH the CloudTrail loader (training) and the Behaviour Detector Lambda."""


def classify(ui: dict):
    """userIdentity -> (ptype, principal). Assumed-role sessions collapse to the role."""
    ui = ui or {}
    t = ui.get("type")
    if t == "AWSAccount":
        pid = ui.get("principalId")
        if not pid or pid == "ANONYMOUS_PRINCIPAL":
            return "anonymous", "anonymous"
        return "external", f"account:{ui.get('accountId', '?')}"
    if t == "AWSService":
        return "service", f"service:{ui.get('invokedBy', '?')}"
    if t == "IAMUser":
        return "iamuser", ui.get("arn") or ui.get("userName") or "iamuser:?"
    if t == "AssumedRole":
        arn = ui.get("arn") or "assumedrole:?"
        return "assumedrole", "/".join(arn.split("/")[:2])
    if t == "Root":
        return "root", ui.get("arn") or "root"
    return "other", ui.get("arn") or str(t)
